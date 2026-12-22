"""Authenticated, write-once S3 transport for selected audit reveals.

The raw ``publish_encoded`` / ``peek_encoded`` interface stores canonical
versioned envelope bytes without interpreting their protocol schema. The
``publish`` / ``peek`` convenience methods preserve the signed-v2 codec from
``audit_transport``. S3 supplies a remote, role-scoped transport boundary; it
does not replace the worker signature or choose the FL wire protocol.

The production trust boundary is explicit: TLS, the S3 service, IAM and the
configured customer-managed KMS key are trusted.  The adapter does not expose
presigned URLs and does not claim client-side or selected-committee encryption.
"""

from __future__ import annotations

import base64
import hashlib
import os
import re
from collections.abc import Mapping
from dataclasses import dataclass
from enum import Enum
from pathlib import Path
from typing import TYPE_CHECKING, Any, NoReturn
from urllib.parse import urlsplit

from .audit_transport import (
    MAX_AUDIT_REVEAL_BYTES,
    AuditRevealConflictError,
    AuditRevealSigner,
    AuditRevealStore,
    AuditRevealStoreError,
    AuditRevealVerifier,
    audit_reveal_entry_name,
    decode_audit_reveal_envelope,
    encode_audit_reveal_envelope,
    load_bounded_audit_reveal_payload,
    normalize_audit_reveal_key,
)
from .config import normalize_deployment_mode
from .settlement import AuditReveal

if TYPE_CHECKING:
    from .audit_object_store_gcs import GCSAuditRevealStore

__all__ = [
    "AuditRevealConflictError",
    "AuditRevealIntegrityError",
    "AuditRevealNotFoundError",
    "AuditRevealObjectRef",
    "AuditRevealRoleError",
    "AuditRevealRemoteUnavailableError",
    "AuditRevealS3UnavailableError",
    "AuditRevealStoreRole",
    "S3AuditRevealStore",
    "audit_reveal_worker_prefix",
    "build_audit_reveal_store",
]

_SAFE_PREFIX = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._/\-]*$")
_HEX_32 = re.compile(r"^[0-9a-fA-F]{64}$")
_KMS_KEY_ARN = re.compile(
    r"^arn:[a-z0-9-]+:kms:[a-z0-9-]+:[0-9]{12}:key/[A-Za-z0-9-]+$"
)
_WORKER_PREFIX_DOMAIN = b"FLCHAIN-AUDIT-REVEAL-WORKER-PREFIX-V1\x00"
_DIGEST_METADATA_KEY = "flchain-sha256"
_FORMAT_METADATA_KEY = "flchain-format"
_FORMAT_METADATA_VALUE = "canonical-json"
_S3_CONNECT_TIMEOUT_SECONDS = 10
_S3_READ_TIMEOUT_SECONDS = 30
_S3_MAX_ATTEMPTS = 3


class AuditRevealStoreRole(str, Enum):
    WRITER = "writer"
    READER = "reader"
    JANITOR = "janitor"


class AuditRevealRemoteUnavailableError(OSError):
    """Remote storage did not provide a determinate reveal result."""


class AuditRevealS3UnavailableError(AuditRevealRemoteUnavailableError):
    """S3, TLS, IAM or KMS did not provide a determinate reveal result."""


class AuditRevealNotFoundError(AuditRevealRemoteUnavailableError):
    """The requested object key does not currently exist."""


class AuditRevealIntegrityError(AuditRevealStoreError):
    """S3 returned bytes or security metadata inconsistent with the upload."""


class AuditRevealRoleError(PermissionError):
    """The configured process role attempted a forbidden store operation."""


@dataclass(frozen=True)
class AuditRevealObjectRef:
    """Local observation of one immutable S3 object, not a protocol receipt."""

    object_key: str
    sha256: str
    version_id: str | None
    reused: bool


def audit_reveal_worker_prefix(worker: str) -> str:
    """Return the opaque IAM prefix component for a normalized worker."""
    worker_value = normalize_audit_reveal_key(worker, 0, 0, 0)[0]
    return hashlib.sha256(
        _WORKER_PREFIX_DOMAIN + worker_value.encode("utf-8")
    ).hexdigest()


class S3AuditRevealStore:
    """Role-scoped remote repository for canonical reveal-envelope bytes.

    ``IfNoneMatch='*'`` makes the application write-once. Production bucket
    policy must independently require the same header so a compromised worker
    cannot bypass this client and overwrite an already-published reveal.
    """

    def __init__(
        self,
        bucket: str,
        *,
        genesis_hash: str | bytes,
        expected_bucket_owner: str,
        kms_key_id: str,
        role: AuditRevealStoreRole | str,
        signer: AuditRevealSigner | None = None,
        verifier: AuditRevealVerifier | None = None,
        prefix: str = "audit-reveals",
        endpoint_url: str | None = None,
        region_name: str | None = None,
        ca_bundle: str | os.PathLike[str] | None = None,
        client: Any | None = None,
        max_reveal_bytes: int = MAX_AUDIT_REVEAL_BYTES,
        require_auth: bool = True,
    ) -> None:
        self.bucket = _validate_bucket(bucket)
        self.genesis_hash = _normalize_genesis_hash(genesis_hash)
        self.expected_bucket_owner = _validate_bucket_owner(expected_bucket_owner)
        self.kms_key_id = _validate_kms_key_id(kms_key_id)
        self.role = _normalize_role(role)
        self.prefix = _normalize_prefix(prefix)
        self._signer = signer
        self._verifier = verifier
        self._require_auth = bool(require_auth)
        self.max_reveal_bytes = int(max_reveal_bytes)
        if self.max_reveal_bytes <= 0 or self.max_reveal_bytes > MAX_AUDIT_REVEAL_BYTES:
            raise ValueError(
                "S3 audit reveal byte limit must be in "
                f"1..{MAX_AUDIT_REVEAL_BYTES}"
            )

        endpoint = _validate_https_endpoint(endpoint_url)
        verify: bool | str = True
        if ca_bundle is not None:
            ca_path = Path(os.fspath(ca_bundle)).expanduser().absolute()
            if not ca_path.is_file():
                raise ValueError("S3 audit reveal CA bundle must be a file")
            verify = str(ca_path)
        if client is None:
            try:
                import boto3  # type: ignore[import-untyped]
                from botocore.config import Config  # type: ignore[import-untyped]
            except ImportError as exc:  # pragma: no cover - optional dependency
                raise ImportError(
                    "boto3 is required for the S3 audit reveal store; install "
                    "with `pip install flchain-fl[s3]`"
                ) from exc
            client = boto3.client(
                "s3",
                endpoint_url=endpoint,
                region_name=region_name or None,
                verify=verify,
                config=Config(
                    signature_version="s3v4",
                    # Only the dedicated, HTTPS-validated endpoint above may
                    # override AWS endpoint resolution. Ignore global SDK
                    # endpoint env/config that could silently select HTTP.
                    ignore_configured_endpoint_urls=True,
                    connect_timeout=_S3_CONNECT_TIMEOUT_SECONDS,
                    read_timeout=_S3_READ_TIMEOUT_SECONDS,
                    retries={
                        "max_attempts": _S3_MAX_ATTEMPTS,
                        "mode": "standard",
                    },
                ),
            )
        self._client = client

    @property
    def backend_name(self) -> str:
        return "s3-audit-reveal"

    def object_key(
        self,
        worker: str,
        task_id: int,
        epoch: int,
        shard_index: int,
    ) -> str:
        key = normalize_audit_reveal_key(worker, task_id, epoch, shard_index)
        relative = "/".join(
            (
                self.genesis_hash,
                "workers",
                audit_reveal_worker_prefix(key[0]),
                audit_reveal_entry_name(*key),
            )
        )
        return f"{self.prefix}/{relative}" if self.prefix else relative

    def publish(
        self,
        worker: str,
        task_id: int,
        epoch: int,
        shard_index: int,
        reveal: AuditReveal | Mapping[str, Any],
    ) -> AuditRevealObjectRef:
        self._require_role(AuditRevealStoreRole.WRITER)
        key = normalize_audit_reveal_key(worker, task_id, epoch, shard_index)
        encoded = encode_audit_reveal_envelope(
            *key,
            reveal,
            signer=self._signer,
            require_auth=self._require_auth,
        )
        return self.publish_encoded(*key, encoded)

    def publish_encoded(
        self,
        worker: str,
        task_id: int,
        epoch: int,
        shard_index: int,
        encoded: bytes | bytearray | memoryview,
    ) -> AuditRevealObjectRef:
        """Conditionally put pre-encoded bytes and reconcile ambiguous retries.

        A caller persists these bytes before its first network attempt and
        reuses them exactly. A randomized re-signature is different bytes and
        therefore conflicts: the chain anchor is over the complete envelope.
        """
        self._require_role(AuditRevealStoreRole.WRITER)
        key = normalize_audit_reveal_key(worker, task_id, epoch, shard_index)
        if not isinstance(encoded, (bytes, bytearray, memoryview)):
            raise AuditRevealStoreError("audit reveal entry must be bytes")
        size = encoded.nbytes if isinstance(encoded, memoryview) else len(encoded)
        if size > self.max_reveal_bytes:
            raise AuditRevealStoreError("audit reveal entry exceeds size limit")
        raw = bytes(encoded)
        # The repository is schema-neutral; the v2 or V5 codec performs its
        # own key/signature validation. We still enforce the shared JSON
        # resource contract before any remote side effect.
        load_bounded_audit_reveal_payload(raw)
        object_key = self.object_key(*key)
        digest = hashlib.sha256(raw).digest()
        digest_hex = digest.hex()
        checksum = base64.b64encode(digest).decode("ascii")
        request = {
            "Bucket": self.bucket,
            "Key": object_key,
            "Body": raw,
            "ContentType": "application/json",
            "ExpectedBucketOwner": self.expected_bucket_owner,
            "IfNoneMatch": "*",
            "ServerSideEncryption": "aws:kms",
            "SSEKMSKeyId": self.kms_key_id,
            "ChecksumSHA256": checksum,
            "Metadata": {
                _DIGEST_METADATA_KEY: digest_hex,
                _FORMAT_METADATA_KEY: _FORMAT_METADATA_VALUE,
            },
        }
        try:
            response = self._client.put_object(**request)
        except Exception as exc:  # noqa: BLE001 - boto exceptions are optional
            status, code = _s3_error_details(exc)
            if status in {409, 412} or code in {
                "ConditionalRequestConflict",
                "PreconditionFailed",
            }:
                return self._reconcile_existing(raw, object_key)
            if status is None or status >= 500:
                try:
                    return self._reconcile_existing(raw, object_key)
                except AuditRevealNotFoundError:
                    pass
            _raise_s3_unavailable("put", exc)
        if not isinstance(response, Mapping):
            raise AuditRevealIntegrityError("S3 put response is malformed")
        self._validate_security_metadata(response)
        if response.get("ChecksumSHA256") != checksum:
            raise AuditRevealIntegrityError("S3 put checksum confirmation is missing")
        put_version_id = response.get("VersionId")
        if put_version_id is not None and (
            not isinstance(put_version_id, str) or not put_version_id
        ):
            raise AuditRevealIntegrityError("S3 put version id is malformed")

        observed, reference = self._get_encoded(
            object_key, version_id=put_version_id
        )
        if put_version_id is not None and reference.version_id != put_version_id:
            raise AuditRevealIntegrityError(
                "S3 post-publish version id differs from put confirmation"
            )
        if observed != raw:
            raise AuditRevealIntegrityError(
                "S3 post-publish bytes differ from the signed reveal"
            )
        return AuditRevealObjectRef(
            object_key=reference.object_key,
            sha256=reference.sha256,
            version_id=reference.version_id,
            reused=False,
        )

    def peek(
        self,
        worker: str,
        task_id: int,
        epoch: int,
        shard_index: int,
    ) -> AuditReveal | None:
        key = normalize_audit_reveal_key(worker, task_id, epoch, shard_index)
        encoded = self.peek_encoded(*key)
        if encoded is None:
            return None
        return decode_audit_reveal_envelope(
            encoded,
            *key,
            verifier=self._verifier,
            require_auth=self._require_auth,
        )

    def peek_encoded(
        self,
        worker: str,
        task_id: int,
        epoch: int,
        shard_index: int,
    ) -> bytes | None:
        """Fetch exact signed-envelope bytes without deleting the object."""
        self._require_role(AuditRevealStoreRole.READER)
        key = normalize_audit_reveal_key(worker, task_id, epoch, shard_index)
        try:
            encoded, _reference = self._get_encoded(self.object_key(*key))
        except AuditRevealNotFoundError:
            return None
        load_bounded_audit_reveal_payload(encoded)
        return encoded

    def delete(
        self,
        worker: str,
        task_id: int,
        epoch: int,
        shard_index: int,
    ) -> bool:
        """Delete only from the janitor role after chain-terminal selection."""
        self._require_role(AuditRevealStoreRole.JANITOR)
        key = normalize_audit_reveal_key(worker, task_id, epoch, shard_index)
        object_key = self.object_key(*key)
        try:
            head = self._client.head_object(
                Bucket=self.bucket,
                Key=object_key,
                ExpectedBucketOwner=self.expected_bucket_owner,
            )
        except Exception as exc:  # noqa: BLE001 - boto exceptions are optional
            if _is_not_found(exc):
                return False
            _raise_s3_unavailable("head", exc)
        if not isinstance(head, Mapping):
            raise AuditRevealIntegrityError("S3 head response is malformed")
        self._validate_security_metadata(head)
        request: dict[str, Any] = {
            "Bucket": self.bucket,
            "Key": object_key,
            "ExpectedBucketOwner": self.expected_bucket_owner,
        }
        version_id = head.get("VersionId")
        if not isinstance(version_id, str) or not version_id:
            # Never degrade to an unversioned DELETE. On a versioned bucket that
            # would create a current delete marker rather than remove the
            # retained object version, reopening the key to a later conditional
            # PutObject. Missing version identity is configuration drift or an
            # incompatible endpoint and therefore fails closed.
            raise AuditRevealIntegrityError(
                "S3 audit reveal deletion requires a non-empty object version"
            )
        request["VersionId"] = version_id
        try:
            self._client.delete_object(**request)
        except Exception as exc:  # noqa: BLE001 - boto exceptions are optional
            _raise_s3_unavailable("delete", exc)
        return True

    def _reconcile_existing(
        self,
        candidate: bytes,
        object_key: str,
    ) -> AuditRevealObjectRef:
        existing, reference = self._get_encoded(object_key)
        if existing == candidate:
            return AuditRevealObjectRef(
                object_key=reference.object_key,
                sha256=reference.sha256,
                version_id=reference.version_id,
                reused=True,
            )
        raise AuditRevealConflictError(
            "immutable audit reveal key already contains different bytes"
        )

    def _get_encoded(
        self, object_key: str, *, version_id: str | None = None
    ) -> tuple[bytes, AuditRevealObjectRef]:
        request: dict[str, Any] = {
            "Bucket": self.bucket,
            "Key": object_key,
            "ExpectedBucketOwner": self.expected_bucket_owner,
            "ChecksumMode": "ENABLED",
        }
        if version_id is not None:
            request["VersionId"] = version_id
        try:
            response = self._client.get_object(**request)
        except Exception as exc:
            if _is_not_found(exc):
                raise AuditRevealNotFoundError(
                    "S3 audit reveal object is absent"
                ) from exc
            _raise_s3_unavailable("get", exc)
        if not isinstance(response, Mapping):
            raise AuditRevealIntegrityError("S3 get response is malformed")
        body = response.get("Body")
        close = getattr(body, "close", None)
        try:
            self._validate_security_metadata(response)
            content_length = response.get("ContentLength")
            if type(content_length) is not int or content_length < 0:
                raise AuditRevealIntegrityError("S3 content length is malformed")
            if content_length > self.max_reveal_bytes:
                raise AuditRevealIntegrityError("S3 audit reveal exceeds size limit")
            reader = getattr(body, "read", None)
            if not callable(reader):
                raise AuditRevealIntegrityError("S3 response body is missing")
            try:
                raw = reader(self.max_reveal_bytes + 1)
            except Exception as exc:
                raise AuditRevealS3UnavailableError(
                    "S3 audit reveal body could not be read"
                ) from exc
        finally:
            if callable(close):
                close()
        if not isinstance(raw, (bytes, bytearray, memoryview)):
            raise AuditRevealIntegrityError("S3 response body is not bytes")
        encoded = bytes(raw)
        if len(encoded) > self.max_reveal_bytes:
            raise AuditRevealIntegrityError("S3 audit reveal exceeds size limit")
        if len(encoded) != content_length:
            raise AuditRevealIntegrityError("S3 audit reveal body is truncated")
        digest = hashlib.sha256(encoded).digest()
        digest_hex = digest.hex()
        checksum = base64.b64encode(digest).decode("ascii")
        metadata = response.get("Metadata")
        if not isinstance(metadata, Mapping):
            raise AuditRevealIntegrityError("S3 audit reveal metadata is missing")
        if metadata.get(_DIGEST_METADATA_KEY) != digest_hex:
            raise AuditRevealIntegrityError("S3 audit reveal metadata digest differs")
        if metadata.get(_FORMAT_METADATA_KEY) != _FORMAT_METADATA_VALUE:
            raise AuditRevealIntegrityError("S3 audit reveal format metadata differs")
        if response.get("ChecksumSHA256") != checksum:
            raise AuditRevealIntegrityError("S3 audit reveal checksum differs")
        response_version_id = response.get("VersionId")
        if response_version_id is not None and not isinstance(response_version_id, str):
            raise AuditRevealIntegrityError("S3 object version is malformed")
        return encoded, AuditRevealObjectRef(
            object_key=object_key,
            sha256=digest_hex,
            version_id=response_version_id or None,
            reused=False,
        )

    def _validate_security_metadata(self, response: Mapping[str, Any]) -> None:
        if response.get("ServerSideEncryption") not in {"aws:kms", "aws:kms:dsse"}:
            raise AuditRevealIntegrityError("S3 audit reveal is not SSE-KMS encrypted")
        if response.get("SSEKMSKeyId") != self.kms_key_id:
            raise AuditRevealIntegrityError("S3 audit reveal used an unexpected KMS key")

    def _require_role(self, expected: AuditRevealStoreRole) -> None:
        if self.role is not expected:
            raise AuditRevealRoleError(
                f"audit reveal {self.role.value} role cannot perform {expected.value} operation"
            )


def build_audit_reveal_store(
    env: Mapping[str, str] | None = None,
    *,
    role: AuditRevealStoreRole | str | None = None,
    genesis_hash: bytes | str | None = None,
    signer: AuditRevealSigner | None = None,
    verifier: AuditRevealVerifier | None = None,
    client: Any | None = None,
) -> AuditRevealStore | S3AuditRevealStore | GCSAuditRevealStore:
    """Build an explicitly selected local, S3 or GCS reveal repository."""
    environ = dict(os.environ if env is None else env)
    backend = environ.get("FLCHAIN_AUDIT_REVEAL_STORE", "").strip().lower()
    chosen_role = role or environ.get("FLCHAIN_AUDIT_REVEAL_ROLE", "")
    if backend == "local":
        deployment_mode = normalize_deployment_mode(
            environ.get("FLCHAIN_DEPLOYMENT_MODE", "local")
        )
        if deployment_mode == "production" and not _env_bool(
            environ,
            "FLCHAIN_SINGLE_HOST_REHEARSAL",
            default=False,
        ):
            raise ValueError(
                "production local audit reveal storage is permitted only for "
                "an explicitly acknowledged single-host rehearsal"
            )
        directory = environ.get("FLCHAIN_DP_AUDIT_REVEAL_DIR", "").strip()
        if not directory:
            raise ValueError(
                "FLCHAIN_AUDIT_REVEAL_STORE=local requires "
                "FLCHAIN_DP_AUDIT_REVEAL_DIR"
            )
        require_auth = _env_bool(
            environ,
            "FLCHAIN_AUDIT_REVEAL_REQUIRE_AUTH",
            default=deployment_mode == "production",
        )
        return AuditRevealStore(
            directory,
            signer=signer,
            verifier=verifier,
            require_auth=require_auth,
        )
    if backend not in {"s3", "gcs"}:
        raise ValueError(
            "FLCHAIN_AUDIT_REVEAL_STORE must explicitly be local, s3 or gcs"
        )
    if not chosen_role:
        raise ValueError(
            f"{backend.upper()} audit reveal store requires an explicit role"
        )
    if genesis_hash is None:
        raise ValueError(
            f"{backend.upper()} audit reveal store requires caller-pinned chain genesis_hash"
        )
    pinned_genesis = _normalize_genesis_hash(genesis_hash)
    configured_genesis = environ.get("FLCHAIN_AUDIT_REVEAL_GENESIS_HASH", "").strip()
    if configured_genesis and _normalize_genesis_hash(configured_genesis) != pinned_genesis:
        raise ValueError(
            "configured audit reveal genesis hash differs from the connected chain"
        )

    def required(name: str) -> str:
        value = environ.get(name, "").strip()
        if not value:
            raise ValueError(f"{backend.upper()} audit reveal store requires {name}")
        return value

    if backend == "gcs":
        from .audit_object_store_gcs import GCSAuditRevealStore

        return GCSAuditRevealStore(
            required("FLCHAIN_AUDIT_REVEAL_GCS_BUCKET"),
            genesis_hash=pinned_genesis,
            expected_project_number=required("FLCHAIN_AUDIT_REVEAL_GCS_PROJECT_NUMBER"),
            kms_key_name=required("FLCHAIN_AUDIT_REVEAL_GCS_KMS_KEY_NAME"),
            role=chosen_role,
            signer=signer,
            verifier=verifier,
            prefix=environ.get("FLCHAIN_AUDIT_REVEAL_GCS_PREFIX", "audit-reveals"),
            client=client,
            require_auth=True,
        )

    return S3AuditRevealStore(
        required("FLCHAIN_AUDIT_REVEAL_S3_BUCKET"),
        genesis_hash=pinned_genesis,
        expected_bucket_owner=required(
            "FLCHAIN_AUDIT_REVEAL_S3_EXPECTED_BUCKET_OWNER"
        ),
        kms_key_id=required("FLCHAIN_AUDIT_REVEAL_S3_KMS_KEY_ID"),
        role=chosen_role,
        signer=signer,
        verifier=verifier,
        prefix=environ.get(
            "FLCHAIN_AUDIT_REVEAL_S3_PREFIX", "audit-reveals"
        ),
        endpoint_url=environ.get("FLCHAIN_AUDIT_REVEAL_S3_ENDPOINT") or None,
        region_name=required("FLCHAIN_AUDIT_REVEAL_S3_REGION"),
        ca_bundle=environ.get("FLCHAIN_AUDIT_REVEAL_S3_CA_BUNDLE") or None,
        client=client,
        require_auth=True,
    )


def _normalize_role(role: AuditRevealStoreRole | str) -> AuditRevealStoreRole:
    if isinstance(role, AuditRevealStoreRole):
        return role
    try:
        return AuditRevealStoreRole(str(role).strip().lower())
    except ValueError as exc:
        raise ValueError("audit reveal role must be writer, reader or janitor") from exc


def _validate_bucket(bucket: str) -> str:
    value = str(bucket).strip()
    if (
        not value
        or len(value) > 255
        or any(marker in value for marker in ("@", "?", ":", "/"))
        or any(character.isspace() for character in value)
    ):
        raise ValueError("S3 audit reveal bucket must be a plain bucket name")
    return value


def _normalize_prefix(prefix: str) -> str:
    value = str(prefix).strip().strip("/")
    if not value:
        return ""
    if (
        not _SAFE_PREFIX.fullmatch(value)
        or "//" in value
        or any(part in {"", ".", ".."} for part in value.split("/"))
    ):
        raise ValueError("S3 audit reveal prefix is unsafe")
    return value


def _normalize_genesis_hash(value: str | bytes) -> str:
    if isinstance(value, bytes):
        if len(value) != 32:
            raise ValueError("audit reveal genesis hash must be 32 bytes")
        return value.hex()
    encoded = str(value).strip().removeprefix("0x")
    if not _HEX_32.fullmatch(encoded):
        raise ValueError("audit reveal genesis hash must be 32-byte hex")
    return encoded.lower()


def _validate_bucket_owner(value: str) -> str:
    owner = str(value).strip()
    if len(owner) != 12 or not owner.isascii() or not owner.isdigit():
        raise ValueError("expected S3 bucket owner must be a 12-digit account ID")
    return owner


def _validate_kms_key_id(value: str) -> str:
    key_id = str(value).strip()
    if not _KMS_KEY_ARN.fullmatch(key_id):
        raise ValueError("S3 audit reveal KMS key must be a full key ARN")
    return key_id


def _validate_https_endpoint(endpoint_url: str | None) -> str | None:
    if endpoint_url is None or not str(endpoint_url).strip():
        return None
    endpoint = str(endpoint_url).strip()
    parsed = urlsplit(endpoint)
    if (
        parsed.scheme.lower() != "https"
        or not parsed.hostname
        or parsed.username is not None
        or parsed.password is not None
        or parsed.query
        or parsed.fragment
        or parsed.path not in {"", "/"}
    ):
        raise ValueError(
            "S3 audit reveal endpoint must be a credential-free HTTPS origin"
        )
    return endpoint.rstrip("/")


def _s3_error_details(exc: Exception) -> tuple[int | None, str]:
    response = getattr(exc, "response", None)
    if not isinstance(response, Mapping):
        return None, ""
    metadata = response.get("ResponseMetadata")
    status = metadata.get("HTTPStatusCode") if isinstance(metadata, Mapping) else None
    error = response.get("Error")
    code = error.get("Code") if isinstance(error, Mapping) else ""
    return (status if type(status) is int else None), str(code)


def _is_not_found(exc: Exception) -> bool:
    status, code = _s3_error_details(exc)
    if code == "NoSuchBucket":
        return False
    return status == 404 or code in {"404", "NoSuchKey", "NotFound"}


def _raise_s3_unavailable(operation: str, exc: Exception) -> NoReturn:
    raise AuditRevealS3UnavailableError(
        f"S3 audit reveal {operation} is unavailable"
    ) from exc


def _env_bool(
    env: Mapping[str, str], name: str, *, default: bool
) -> bool:
    raw = env.get(name)
    if raw is None or not raw.strip():
        return default
    normalized = raw.strip().lower()
    if normalized in {"1", "true", "yes", "on"}:
        return True
    if normalized in {"0", "false", "no", "off"}:
        return False
    raise ValueError(f"{name} must be an explicit boolean")
