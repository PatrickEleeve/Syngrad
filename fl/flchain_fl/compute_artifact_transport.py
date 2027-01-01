"""Certificate-bound, expiring transport for immutable compute artifacts.

The grant issuer is trusted to authorize scope and retention; workers never hold
its HMAC key. HTTPS origins are configured by operators, never fetched from
untrusted task paths. Exact retries reuse a nonce; changed payloads cannot.

This pilot caps each artifact at 64 MiB. Larger checkpoints/models must use
separately pinned shards, not an unbounded download. Network I/O is staged in
bounded chunks; the existing LocalArtifactStore publish API still allocates at
most that capped object in memory. At most 16 connections run concurrently.
Tokens must expire no later than the authoritative execution lease; this server
does not consult the chain to revoke an already issued token after cancellation.
Short expiry grants data access only, never payment authority or retention closure.
Canonical attempt_id is ``coordinator_epoch-attempt`` (decimal components).
The issuer constructs ACLs/retention from trusted policy, not worker metadata.
"""

from __future__ import annotations

import base64
from dataclasses import asdict, dataclass
import hashlib
import hmac
import http.client
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path
import secrets
import ssl
import tempfile
import time
import threading
from typing import BinaryIO
from urllib.parse import urlsplit

from .compute_artifacts import ArtifactManifest, LocalArtifactStore, safe_name

MAX_ARTIFACT_BYTES = 64 * 1024 * 1024
MAX_TOKEN_BYTES = 16384
CHUNK = 64 * 1024
DOMAIN = b"FLCHAIN_COMPUTE_ARTIFACT_GRANT_V1\x00"


def _canonical(value: dict) -> bytes:
    return json.dumps(
        value, sort_keys=True, separators=(",", ":"), allow_nan=False
    ).encode()


def _hex(value: str) -> str:
    if (
        not isinstance(value, str)
        or len(value) != 64
        or any(c not in "0123456789abcdef" for c in value)
    ):
        raise ValueError("expected lowercase SHA256 digest")
    return value


def manifest_from_dict(value: dict) -> ArtifactManifest:
    if not isinstance(value, dict) or set(value) != set(
        ArtifactManifest.__dataclass_fields__
    ):
        raise ValueError("invalid artifact manifest fields")
    value = dict(value)
    for field in ("chunks", "readers"):
        if not isinstance(value[field], (list, tuple)) or len(value[field]) > 4096:
            raise ValueError("invalid manifest list")
        value[field] = tuple(value[field])
    m = ArtifactManifest(**value)
    _hex(m.content_sha256)
    for chunk in m.chunks:
        _hex(chunk)
    safe_name(m.tenant)
    for reader in m.readers:
        safe_name(reader)
    if m.readers != tuple(sorted(set(m.readers))):
        raise ValueError("noncanonical readers")
    if any(
        type(v) is not int or v < 0
        for v in (m.size, m.chunk_size, m.retain_until, m.safety_period)
    ):
        raise ValueError("invalid manifest bounds")
    if not 1 <= m.chunk_size <= MAX_ARTIFACT_BYTES or m.size > MAX_ARTIFACT_BYTES:
        raise ValueError("artifact exceeds transport bound")
    if len(m.chunks) != (m.size + m.chunk_size - 1) // m.chunk_size:
        raise ValueError("manifest chunk count mismatch")
    if (
        type(m.version) is not int
        or m.version != 1
        or m.logical_uri != "sha256:" + m.content_sha256
    ):
        raise ValueError("unsupported manifest")
    if any(
        not isinstance(v, str) or len(v) > 512 for v in (m.format, m.environment_digest)
    ):
        raise ValueError("invalid manifest metadata")
    return m


@dataclass(frozen=True)
class ArtifactScope:
    tenant: str
    principal: str
    tls_sha256: str
    job_id: str
    unit_id: str
    reservation_id: str
    generation: int
    attempt_id: str

    def __post_init__(self):
        for field in (
            self.tenant,
            self.principal,
            self.job_id,
            self.unit_id,
            self.reservation_id,
            self.attempt_id,
        ):
            safe_name(field)
            if len(field) > 128:
                raise ValueError("scope identifier too long")
        _hex(self.tls_sha256)
        if type(self.generation) is not int or not 0 <= self.generation <= 0xFFFFFFFF:
            raise ValueError("invalid generation")


@dataclass(frozen=True)
class ArtifactGrant:
    scope: ArtifactScope
    action: str
    manifest: ArtifactManifest
    expires_at: int
    issued_at: int
    max_bytes: int
    nonce: str
    obligations: tuple[str, ...]
    version: int = 1

    def payload(self) -> dict:
        return asdict(self)


def _decode(token: str) -> tuple[dict, bytes, bytes]:
    if not isinstance(token, str) or len(token) > MAX_TOKEN_BYTES:
        raise ValueError("invalid capability")
    pieces = token.split(".")
    if len(pieces) != 2:
        raise ValueError("invalid capability")
    try:
        payload, signature = (
            base64.b64decode(p + "=" * (-len(p) % 4), altchars=b"-_", validate=True)
            for p in pieces
        )
        obj = json.loads(payload)
    except (ValueError, TypeError) as exc:
        raise ValueError("invalid capability") from exc
    if not isinstance(obj, dict) or _canonical(obj) != payload or len(signature) != 32:
        raise ValueError("noncanonical capability")
    return obj, payload, signature


def _grant(obj: dict) -> ArtifactGrant:
    if set(obj) != set(ArtifactGrant.__dataclass_fields__):
        raise ValueError("invalid grant fields")
    if not isinstance(obj["scope"], dict) or set(obj["scope"]) != set(
        ArtifactScope.__dataclass_fields__
    ):
        raise ValueError("invalid scope fields")
    scope = ArtifactScope(**obj["scope"])
    manifest = manifest_from_dict(obj["manifest"])
    if (
        obj["action"] not in {"upload", "download"}
        or type(obj["version"]) is not int
        or obj["version"] != 1
    ):
        raise ValueError("invalid grant policy")
    if any(
        type(obj[k]) is not int or obj[k] < 0
        for k in ("expires_at", "issued_at", "max_bytes")
    ):
        raise ValueError("invalid grant limits")
    if not obj["issued_at"] < obj["expires_at"] <= obj["issued_at"] + 86400:
        raise ValueError("invalid expiry")
    if (
        not manifest.size <= obj["max_bytes"] <= MAX_ARTIFACT_BYTES
        or scope.tenant != manifest.tenant
    ):
        raise ValueError("invalid scope bounds")
    _hex(obj["nonce"])
    if (
        not isinstance(obj["obligations"], (tuple, list))
        or not 1 <= len(obj["obligations"]) <= 64
    ):
        raise ValueError("retention obligation required")
    obligations = tuple(obj["obligations"])
    for obligation in obligations:
        safe_name(obligation)
        if len(obligation) > 128:
            raise ValueError("invalid obligation")
    if scope.principal not in manifest.readers:
        raise PermissionError("principal absent from immutable ACL")
    return ArtifactGrant(
        scope,
        obj["action"],
        manifest,
        obj["expires_at"],
        obj["issued_at"],
        obj["max_bytes"],
        obj["nonce"],
        obligations,
    )


class GrantAuthority:
    def __init__(self, secret: bytes, *, clock=time.time):
        if not isinstance(secret, bytes) or len(secret) < 32:
            raise ValueError("at least 256 bits of issuer secret required")
        self._secret, self._clock = secret, clock

    def issue(
        self,
        scope: ArtifactScope,
        action: str,
        manifest: ArtifactManifest,
        *,
        expires_at: int,
        max_bytes: int,
        obligations: tuple[str, ...],
        nonce: str | None = None,
    ) -> str:
        now = int(self._clock())
        grant = ArtifactGrant(
            scope,
            action,
            manifest,
            expires_at,
            now,
            max_bytes,
            nonce or secrets.token_hex(32),
            obligations,
        )
        _grant(grant.payload())
        payload = _canonical(grant.payload())
        signature = hmac.digest(self._secret, DOMAIN + payload, "sha256")
        token = ".".join(
            base64.urlsafe_b64encode(p).rstrip(b"=").decode()
            for p in (payload, signature)
        )
        if len(token) > MAX_TOKEN_BYTES:
            raise ValueError("grant exceeds transport bound")
        return token

    def verify(
        self, token: str, *, tls_sha256: str, action: str, artifact_id: str
    ) -> ArtifactGrant:
        obj, payload, signature = _decode(token)
        if not hmac.compare_digest(
            hmac.digest(self._secret, DOMAIN + payload, "sha256"), signature
        ):
            raise PermissionError("invalid capability signature")
        grant = _grant(obj)
        now = int(self._clock())
        if now < grant.issued_at or now >= grant.expires_at:
            raise PermissionError("capability expired or not yet valid")
        if (
            not hmac.compare_digest(grant.scope.tls_sha256, tls_sha256)
            or grant.action != action
            or grant.manifest.manifest_hash != artifact_id
        ):
            raise PermissionError("capability scope mismatch")
        return grant


def _check_data(stream: BinaryIO, manifest: ArtifactManifest) -> None:
    content = hashlib.sha256()
    chunks = []
    size = 0
    while True:
        part = stream.read(manifest.chunk_size)
        if not part:
            break
        content.update(part)
        chunks.append(hashlib.sha256(part).hexdigest())
        size += len(part)
    if (
        size != manifest.size
        or content.hexdigest() != manifest.content_sha256
        or tuple(chunks) != manifest.chunks
    ):
        raise ValueError("artifact integrity failure")
    stream.seek(0)


def _ensure_transport_grants_schema(db) -> None:
    columns = {row[1] for row in db.execute("PRAGMA table_info(transport_grants)")}
    if not columns:
        db.execute(
            "CREATE TABLE IF NOT EXISTS transport_grants (nonce TEXT PRIMARY KEY, binding TEXT NOT NULL, expires_at INTEGER NOT NULL DEFAULT 0)"
        )
        db.execute(
            "CREATE INDEX IF NOT EXISTS transport_grants_expires ON transport_grants (expires_at)"
        )
    elif "expires_at" not in columns:
        db.execute(
            "ALTER TABLE transport_grants ADD COLUMN expires_at INTEGER NOT NULL DEFAULT 0"
        )
        db.execute(
            "CREATE INDEX IF NOT EXISTS transport_grants_expires ON transport_grants (expires_at)"
        )


class ArtifactHTTPServer(ThreadingHTTPServer):
    daemon_threads = True

    def __init__(
        self,
        bind,
        root: Path,
        authority: GrantAuthority,
        context: ssl.SSLContext,
        *,
        request_timeout: float = 30.0,
    ):
        if context.verify_mode != ssl.CERT_REQUIRED:
            raise ValueError("artifact server requires verified client certificates")
        if (
            isinstance(request_timeout, bool)
            or not isinstance(request_timeout, (int, float))
            or request_timeout <= 0
        ):
            raise ValueError("positive request_timeout required")
        self.root, self.authority = Path(root), authority
        self.tls_context = context
        self.request_timeout = float(request_timeout)
        self._slots = threading.BoundedSemaphore(16)
        # Establish schema before concurrent requests. Each handler opens its own connection.
        store = LocalArtifactStore(self.root)
        try:
            _ensure_transport_grants_schema(store.db)
            store.db.commit()
        finally:
            store.close()
        super().__init__(bind, ArtifactHandler)

    def get_request(self):
        raw, address = super().get_request()
        raw.settimeout(min(10.0, self.request_timeout))
        return self.tls_context.wrap_socket(
            raw, server_side=True, do_handshake_on_connect=False
        ), address

    def process_request(self, request, client_address):
        if not self._slots.acquire(blocking=False):
            self.shutdown_request(request)
            return
        try:
            super().process_request(request, client_address)
        except BaseException:
            self._slots.release()
            raise

    def handle_error(self, request, client_address):
        # Do not serialize capabilities through generic exception logging.
        pass

    def process_request_thread(self, request, client_address):
        try:
            super().process_request_thread(request, client_address)
        finally:
            self._slots.release()


class ArtifactHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *_):
        pass  # Request paths and capabilities must not reach generic access logs.

    def _remaining_timeout(self) -> float:
        remaining = self._deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError("artifact request deadline exceeded")
        return remaining

    def setup(self):
        self._deadline = time.monotonic() + self.server.request_timeout
        self.request.settimeout(min(10.0, self._remaining_timeout()))
        self.request.do_handshake()
        super().setup()

    def _error(self, status: int):
        body = b'{"error":"artifact request rejected"}'
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(body)
        self.close_connection = True

    def _request(self, action):
        store = None
        started = False
        try:
            self.connection.settimeout(self._remaining_timeout())
            prefix = "/v1/artifacts/"
            if not self.path.startswith(prefix) or len(self.path[len(prefix) :]) != 64:
                raise ValueError("invalid artifact path")
            identifier = _hex(self.path[len(prefix) :])
            if (
                self.headers.get_all("Authorization") is None
                or len(self.headers.get_all("Authorization")) != 1
            ):
                raise PermissionError("capability required")
            auth = self.headers["Authorization"]
            if not auth.startswith("Bearer "):
                raise PermissionError("capability required")
            token = auth[7:]
            certificate = self.connection.getpeercert(binary_form=True)
            if not certificate:
                raise PermissionError("client certificate required")
            grant = self.server.authority.verify(
                token,
                tls_sha256=hashlib.sha256(certificate).hexdigest(),
                action=action,
                artifact_id=identifier,
            )
            if self.headers.get("Transfer-Encoding") is not None:
                raise ValueError("chunked uploads unsupported")
            lengths = self.headers.get_all("Content-Length", [])
            if len(lengths) > 1:
                raise ValueError("ambiguous length")
            length = int(lengths[0]) if lengths else 0
            if (
                length < 0
                or (
                    action == "upload"
                    and (
                        not lengths
                        or length != grant.manifest.size
                        or length > grant.max_bytes
                    )
                )
                or (action == "download" and length)
            ):
                raise ValueError("invalid content length")
            store = LocalArtifactStore(self.server.root)
            binding = hashlib.sha256(_canonical(grant.payload())).hexdigest()
            now = int(self.server.authority._clock())
            # Commit the nonce binding before any publication side effect. Failed
            # uploads can retry that exact binding, but cannot reuse the nonce.
            store.db.execute("BEGIN IMMEDIATE")
            _ensure_transport_grants_schema(store.db)
            store.db.execute(
                "DELETE FROM transport_grants WHERE expires_at > 0 AND expires_at <= ?",
                (now,),
            )
            row = store.db.execute(
                "SELECT binding FROM transport_grants WHERE nonce=?", (grant.nonce,)
            ).fetchone()
            if row is not None and row[0] != binding:
                store.db.rollback()
                # Only drain an authenticated, size-checked upload. This lets a
                # client finish sending and observe the definite HTTP rejection,
                # without allowing an unbounded slow-body denial of service.
                if action == "upload":
                    deadline = min(self._deadline, time.monotonic() + 2)
                    remaining = length
                    while remaining and time.monotonic() < deadline:
                        self.connection.settimeout(
                            max(0.001, deadline - time.monotonic())
                        )
                        try:
                            part = self.rfile.read(min(CHUNK, remaining))
                        except (OSError, TimeoutError):
                            break
                        if not part:
                            break
                        remaining -= len(part)
                raise PermissionError("nonce reused for different grant")
            store.db.execute(
                "INSERT OR IGNORE INTO transport_grants(nonce, binding, expires_at) VALUES (?,?,?)",
                (grant.nonce, binding, grant.expires_at),
            )
            store.db.commit()
            if action == "upload":
                with tempfile.TemporaryFile() as staged:
                    remaining = length
                    while remaining:
                        self.connection.settimeout(self._remaining_timeout())
                        part = self.rfile.read(min(CHUNK, remaining))
                        if not part:
                            raise ValueError("incomplete artifact")
                        staged.write(part)
                        remaining -= len(part)
                    staged.seek(0)
                    _check_data(staged, grant.manifest)
                    self.server.authority.verify(
                        token,
                        tls_sha256=grant.scope.tls_sha256,
                        action=action,
                        artifact_id=identifier,
                    )
                    if (
                        grant.manifest.format
                        == "application/vnd.flchain.checkpoint.v2+json"
                    ):
                        from .compute_checkpoint_store import (
                            checkpoint_from_bytes,
                            pin_checkpoint_manifest,
                            MAX_INDEX_BYTES,
                        )

                        checkpoint = checkpoint_from_bytes(
                            staged.read(MAX_INDEX_BYTES + 1)
                        )
                        if (
                            checkpoint.tenant,
                            checkpoint.readers,
                            checkpoint.retain_until,
                            checkpoint.safety_period,
                            checkpoint.metadata.environment_digest,
                        ) != (
                            grant.manifest.tenant,
                            grant.manifest.readers,
                            grant.manifest.retain_until,
                            grant.manifest.safety_period,
                            grant.manifest.environment_digest,
                        ):
                            raise PermissionError("checkpoint root policy mismatch")
                        pin_checkpoint_manifest(
                            store, checkpoint, identifier, grant.obligations
                        )
                        staged.seek(0)
                    # The baseline immutable adapter takes bytes; bounded staging keeps
                    # network reads streaming and caps this publication allocation.
                    manifest = store.publish(
                        staged.read(),
                        tenant=grant.manifest.tenant,
                        readers=grant.manifest.readers,
                        obligations=grant.obligations,
                        retain_until=grant.manifest.retain_until,
                        safety_period=grant.manifest.safety_period,
                        format=grant.manifest.format,
                        environment_digest=grant.manifest.environment_digest,
                        chunk_size=grant.manifest.chunk_size,
                    )
                    if manifest != grant.manifest:
                        raise ValueError("published manifest mismatch")
                body = manifest.canonical_bytes()
                mime = "application/json"
            else:
                manifest = store.manifest(identifier)
                if manifest != grant.manifest or manifest.size > grant.max_bytes:
                    raise PermissionError("manifest scope mismatch")
                # Pin responsibility under the store's write transaction before
                # reading bytes: cleanup must not win a read-then-pin race.
                if manifest.format == "application/vnd.flchain.checkpoint.v2+json":
                    from .compute_checkpoint_store import pin_checkpoint_obligations

                    pin_checkpoint_obligations(
                        store,
                        identifier,
                        grant.obligations,
                        tenant=grant.scope.tenant,
                        principal=grant.scope.principal,
                    )
                else:
                    store.add_obligations(identifier, grant.obligations)
                body = store.read(
                    identifier,
                    tenant=grant.scope.tenant,
                    principal=grant.scope.principal,
                )
                self.server.authority.verify(
                    token,
                    tls_sha256=grant.scope.tls_sha256,
                    action=action,
                    artifact_id=identifier,
                )
                mime = "application/octet-stream"
            store.db.execute("BEGIN IMMEDIATE")
            row = store.db.execute(
                "SELECT binding FROM transport_grants WHERE nonce=?", (grant.nonce,)
            ).fetchone()
            if row is not None and row[0] != binding:
                store.db.rollback()
                raise PermissionError("nonce reused for different grant")
            store.db.execute(
                "INSERT OR IGNORE INTO transport_grants(nonce, binding, expires_at) VALUES (?,?,?)",
                (grant.nonce, binding, grant.expires_at),
            )
            store.db.commit()
            self.connection.settimeout(self._remaining_timeout())
            self.send_response(200)
            self.send_header("Content-Type", mime)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("X-Artifact-Manifest", identifier)
            self.end_headers()
            started = True
            for offset in range(0, len(body), CHUNK):
                self.connection.settimeout(self._remaining_timeout())
                self.server.authority.verify(
                    token,
                    tls_sha256=grant.scope.tls_sha256,
                    action=action,
                    artifact_id=identifier,
                )
                self.wfile.write(body[offset : offset + CHUNK])
        except PermissionError:
            if not started:
                self._error(403)
            else:
                self.close_connection = True
        except FileNotFoundError:
            if not started:
                self._error(404)
        except (ValueError, TypeError, KeyError):
            if not started:
                self._error(400)
        except (OSError, TimeoutError):
            self.close_connection = True
        finally:
            if store is not None:
                store.close()

    def do_PUT(self):
        self._request("upload")

    def do_GET(self):
        self._request("download")


def make_artifact_server(
    bind: tuple[str, int],
    root: Path,
    authority: GrantAuthority,
    ssl_context: ssl.SSLContext,
    *,
    request_timeout: float = 30.0,
) -> ArtifactHTTPServer:
    return ArtifactHTTPServer(
        bind, root, authority, ssl_context, request_timeout=request_timeout
    )


class HTTPSArtifactClient:
    def __init__(
        self, base_url: str, ssl_context: ssl.SSLContext, *, timeout: float = 15
    ):
        parsed = urlsplit(base_url)
        if (
            parsed.scheme != "https"
            or not parsed.hostname
            or parsed.username
            or parsed.password
            or parsed.query
            or parsed.fragment
            or parsed.path not in {"", "/"}
        ):
            raise ValueError("configured HTTPS artifact origin required")
        if (
            ssl_context.verify_mode != ssl.CERT_REQUIRED
            or not ssl_context.check_hostname
        ):
            raise ValueError("verified server hostname required")
        self.host, self.port, self.context, self.timeout = (
            parsed.hostname,
            parsed.port or 443,
            ssl_context,
            timeout,
        )
        self.origin = base_url.rstrip("/")

    def _prepare(self, token: str, scope: ArtifactScope, action: str):
        # Authentication is performed by the server; local parsing prevents a
        # valid capability for another assigned scope from being accidentally used.
        grant = _grant(_decode(token)[0])
        if grant.scope != scope or grant.action != action:
            raise PermissionError("assigned artifact scope mismatch")
        connection = http.client.HTTPSConnection(
            self.host, self.port, context=self.context, timeout=self.timeout
        )
        return grant, connection, "/v1/artifacts/" + grant.manifest.manifest_hash

    def upload(
        self, token: str, source: BinaryIO, length: int, *, scope: ArtifactScope
    ) -> ArtifactManifest:
        grant, connection, path = self._prepare(token, scope, "upload")
        if (
            type(length) is not int
            or length != grant.manifest.size
            or length > grant.max_bytes
        ):
            raise ValueError("upload size mismatch")
        try:
            connection.putrequest("PUT", path)
            connection.putheader("Authorization", "Bearer " + token)
            connection.putheader("Content-Length", str(length))
            connection.putheader("Connection", "close")
            connection.endheaders()
            remaining = length
            while remaining:
                part = source.read(min(CHUNK, remaining))
                if not isinstance(part, bytes) or not part:
                    raise ValueError("incomplete upload source")
                if len(part) > remaining:
                    raise ValueError("upload source exceeds requested read")
                try:
                    connection.send(part)
                except OSError as send_error:
                    try:
                        rejected = connection.getresponse()
                        rejected.read(MAX_TOKEN_BYTES + 1)
                    except (OSError, http.client.HTTPException):
                        raise send_error
                    if rejected.status == 429 or 500 <= rejected.status < 600:
                        raise ConnectionError(
                            f"transient artifact upload error: HTTP {rejected.status}"
                        ) from send_error
                    if rejected.status in (400, 401, 403, 404, 413):
                        raise PermissionError(
                            "artifact upload rejected"
                        ) from send_error
                    raise send_error
                remaining -= len(part)
            response = connection.getresponse()
            body = response.read(MAX_TOKEN_BYTES + 1)
            if response.status == 429 or 500 <= response.status < 600:
                raise ConnectionError(
                    f"transient artifact upload error: HTTP {response.status}"
                )
            if response.status != 200 or len(body) > MAX_TOKEN_BYTES:
                raise PermissionError("artifact upload rejected")
            manifest = manifest_from_dict(json.loads(body))
            if (
                manifest != grant.manifest
                or response.getheader("X-Artifact-Manifest") != manifest.manifest_hash
            ):
                raise ValueError("upload manifest mismatch")
            return manifest
        finally:
            connection.close()

    def download(
        self, token: str, destination: BinaryIO, *, scope: ArtifactScope
    ) -> ArtifactManifest:
        grant, connection, path = self._prepare(token, scope, "download")
        try:
            connection.request(
                "GET",
                path,
                headers={"Authorization": "Bearer " + token, "Connection": "close"},
            )
            response = connection.getresponse()
            if response.status == 429 or 500 <= response.status < 600:
                raise ConnectionError(
                    f"transient artifact download error: HTTP {response.status}"
                )
            if (
                response.status != 200
                or response.getheader("Content-Length") != str(grant.manifest.size)
                or response.getheader("X-Artifact-Manifest")
                != grant.manifest.manifest_hash
            ):
                raise PermissionError("artifact download rejected")
            with tempfile.TemporaryFile() as staged:
                remaining = grant.manifest.size
                while remaining:
                    part = response.read(min(CHUNK, remaining))
                    if not part:
                        raise http.client.IncompleteRead(b"", remaining)
                    staged.write(part)
                    remaining -= len(part)
                staged.seek(0)
                _check_data(staged, grant.manifest)
                while part := staged.read(CHUNK):
                    destination.write(part)
            return grant.manifest
        finally:
            connection.close()
