"""Actual localhost mutual TLS, immutable content and capability boundaries."""

from dataclasses import asdict, replace
import hashlib
import http.client
import io
import ssl
import subprocess
import threading
import pytest
from flchain_fl.compute_artifacts import LocalArtifactStore
from flchain_fl.compute_artifact_transport import (
    ArtifactScope,
    GrantAuthority,
    HTTPSArtifactClient,
    MAX_ARTIFACT_BYTES,
    make_artifact_server,
    manifest_from_dict,
)


def openssl(*args, cwd):
    subprocess.run(
        ["openssl", *args],
        cwd=cwd,
        check=True,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )


@pytest.fixture(scope="module")
def tls(tmp_path_factory):
    root = tmp_path_factory.mktemp("artifact-certs")
    openssl(
        "req",
        "-x509",
        "-newkey",
        "rsa:2048",
        "-nodes",
        "-keyout",
        "ca.key",
        "-out",
        "ca.pem",
        "-days",
        "1",
        "-subj",
        "/CN=ArtifactTestCA",
        "-addext",
        "basicConstraints=critical,CA:TRUE",
        "-addext",
        "keyUsage=critical,keyCertSign,cRLSign",
        "-addext",
        "subjectKeyIdentifier=hash",
        cwd=root,
    )
    for name, usage in (
        ("server", "serverAuth"),
        ("worker", "clientAuth"),
        ("other", "clientAuth"),
    ):
        openssl(
            "req",
            "-newkey",
            "rsa:2048",
            "-nodes",
            "-keyout",
            f"{name}.key",
            "-out",
            f"{name}.csr",
            "-subj",
            f"/CN={name}",
            cwd=root,
        )
        (root / f"{name}.ext").write_text(
            f"extendedKeyUsage={usage}\nsubjectAltName=DNS:localhost\n"
            "authorityKeyIdentifier=keyid,issuer\nsubjectKeyIdentifier=hash\n"
        )
        openssl(
            "x509",
            "-req",
            "-in",
            f"{name}.csr",
            "-CA",
            "ca.pem",
            "-CAkey",
            "ca.key",
            "-CAcreateserial",
            "-out",
            f"{name}.pem",
            "-days",
            "1",
            "-extfile",
            f"{name}.ext",
            cwd=root,
        )
    return root


def context(tls, identity="worker"):
    ctx = ssl.create_default_context(cafile=str(tls / "ca.pem"))
    if identity:
        ctx.load_cert_chain(str(tls / f"{identity}.pem"), str(tls / f"{identity}.key"))
    return ctx


@pytest.fixture
def transport(tmp_path, tls):
    now = [1000]
    authority = GrantAuthority(b"k" * 32, clock=lambda: now[0])
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(str(tls / "server.pem"), str(tls / "server.key"))
    ctx.load_verify_locations(str(tls / "ca.pem"))
    ctx.verify_mode = ssl.CERT_REQUIRED
    server = make_artifact_server(("127.0.0.1", 0), tmp_path / "remote", authority, ctx)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    url = f"https://localhost:{server.server_port}"
    client = HTTPSArtifactClient(url, context(tls))
    cert = ssl.PEM_cert_to_DER_cert((tls / "worker.pem").read_text())
    scope = ArtifactScope(
        "tenant",
        "worker",
        hashlib.sha256(cert).hexdigest(),
        "job",
        "unit",
        "reservation",
        7,
        "3-2",
    )
    data = b"deterministic compute artifact\x00" * 12000
    source = LocalArtifactStore(tmp_path / "source")
    manifest = source.publish(
        data,
        tenant="tenant",
        readers=("worker",),
        obligations=("reservation",),
        retain_until=2000,
        safety_period=20,
        chunk_size=128 * 1024,
    )
    source.db.close()
    yield authority, client, scope, data, manifest, now, server, url
    server.shutdown()
    server.server_close()
    thread.join(timeout=3)


def issue(authority, scope, manifest, action="upload", **overrides):
    kwargs = dict(
        expires_at=1100, max_bytes=manifest.size, obligations=("reservation",)
    )
    kwargs.update(overrides)
    return authority.issue(scope, action, manifest, **kwargs)


def test_actual_mtls_stream_upload_download_exact_retry_retention(transport):
    auth, client, scope, data, m, now, server, url = transport
    token = issue(auth, scope, m)
    for _ in range(2):
        assert client.upload(token, io.BytesIO(data), len(data), scope=scope) == m
    download = issue(auth, scope, m, "download")
    for _ in range(2):
        out = io.BytesIO()
        assert client.download(download, out, scope=scope) == m
        assert out.getvalue() == data
    store = LocalArtifactStore(server.root)
    assert not store.cleanup(m.manifest_hash, now=999999)
    store.close_obligation(m.manifest_hash, "reservation", now=2100)
    assert not store.cleanup(m.manifest_hash, now=2119)
    assert store.cleanup(m.manifest_hash, now=2120)
    store.db.close()


def test_certificate_binding_no_bearer_only_access(transport, tls):
    auth, client, scope, data, m, _, _, url = transport
    token = issue(auth, scope, m)
    with pytest.raises(OSError):
        HTTPSArtifactClient(url, context(tls, "other")).upload(
            token, io.BytesIO(data), len(data), scope=scope
        )
    with pytest.raises((OSError, http.client.HTTPException)):
        HTTPSArtifactClient(url, context(tls, None)).upload(
            token, io.BytesIO(data), len(data), scope=scope
        )


def test_tampered_expired_cross_scope_rejected(transport):
    auth, client, scope, data, m, now, server, _ = transport
    token = issue(auth, scope, m)
    payload, sig = token.split(".")
    tampered = payload + "." + ("A" if sig[0] != "A" else "B") + sig[1:]
    with pytest.raises(OSError):
        client.upload(tampered, io.BytesIO(data), len(data), scope=scope)
    for wrong in (
        replace(scope, tenant="other"),
        replace(scope, principal="other"),
        replace(scope, job_id="other"),
        replace(scope, unit_id="other"),
        replace(scope, reservation_id="other"),
        replace(scope, generation=8),
        replace(scope, attempt_id="4-2"),
    ):
        with pytest.raises(PermissionError):
            client.upload(token, io.BytesIO(data), len(data), scope=wrong)
    now[0] = 1100
    with pytest.raises(OSError):
        client.upload(token, io.BytesIO(data), len(data), scope=scope)
    store = LocalArtifactStore(server.root)
    with pytest.raises(FileNotFoundError):
        store.manifest(m.manifest_hash)
    store.db.close()


def test_tamper_size_caps_nonce_binding(transport):
    auth, client, scope, data, m, _, server, _ = transport
    for limit in (len(data) - 1, MAX_ARTIFACT_BYTES + 1):
        with pytest.raises(ValueError):
            issue(auth, scope, m, max_bytes=limit)
    token = issue(auth, scope, m, nonce="a" * 64)
    with pytest.raises(ValueError):
        client.upload(token, io.BytesIO(data), len(data) + 1, scope=scope)
    with pytest.raises(PermissionError):
        client.upload(token, io.BytesIO(b"x" + data[1:]), len(data), scope=scope)
    assert client.upload(token, io.BytesIO(data), len(data), scope=scope) == m
    other = replace(scope, attempt_id="3-3")
    changed = issue(auth, other, m, nonce="a" * 64)
    with pytest.raises(PermissionError):
        client.upload(changed, io.BytesIO(data), len(data), scope=other)
    store = LocalArtifactStore(server.root)
    assert (
        store.read(m.manifest_hash, tenant=scope.tenant, principal=scope.principal)
        == data
    )
    store.db.close()


def test_corrupted_download_never_writes_destination(transport):
    auth, client, scope, data, m, _, server, _ = transport
    client.upload(issue(auth, scope, m), io.BytesIO(data), len(data), scope=scope)
    path = server.root / m.manifest_hash
    path.chmod(0o600)
    path.write_bytes(b"z" + data[1:])
    out = io.BytesIO(b"preserve")
    with pytest.raises(PermissionError):
        client.download(issue(auth, scope, m, "download"), out, scope=scope)
    assert out.getvalue() == b"preserve"


def test_origin_manifest_and_acl_policy_strict(transport):
    auth, client, scope, data, m, _, server, _ = transport
    for url in (
        "http://localhost",
        "https://user:pass@localhost",
        "https://localhost/private",
        "https://localhost?redirect=evil",
        "file:///tmp/a",
    ):
        with pytest.raises(ValueError):
            HTTPSArtifactClient(url, ssl.create_default_context())
    with pytest.raises(ValueError):
        make_artifact_server(
            ("127.0.0.1", 0),
            server.root / "bad",
            auth,
            ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER),
        )
    bad = asdict(m)
    bad["arbitrary_path"] = "/etc/passwd"
    with pytest.raises(ValueError):
        manifest_from_dict(bad)
    with pytest.raises(PermissionError):
        issue(auth, replace(scope, principal="notreader"), m)
    with pytest.raises(ValueError):
        issue(auth, scope, m, obligations=())


def test_server_rejects_oversized_and_ambiguous_framing_before_body(transport, tls):
    auth, client, scope, data, m, _, server, _ = transport
    token = issue(auth, scope, m)
    for extra in (
        {"Content-Length": str(len(data) + 1)},
        {"Content-Length": str(len(data)), "Transfer-Encoding": "chunked"},
    ):
        conn = http.client.HTTPSConnection(
            "localhost", server.server_port, context=context(tls), timeout=3
        )
        conn.request(
            "PUT",
            "/v1/artifacts/" + m.manifest_hash,
            body=None,
            headers={"Authorization": "Bearer " + token, **extra},
        )
        response = conn.getresponse()
        assert response.status == 400
        response.read()
        conn.close()
    store = LocalArtifactStore(server.root)
    with pytest.raises(FileNotFoundError):
        store.manifest(m.manifest_hash)
    store.db.close()


def test_expiry_during_staged_upload_never_publishes(transport):
    auth, client, scope, data, m, now, server, _ = transport
    token = issue(auth, scope, m)
    verify = auth.verify
    calls = [0]

    def expire_after_authentication(*args, **kwargs):
        result = verify(*args, **kwargs)
        calls[0] += 1
        if calls[0] == 1:
            now[0] = 1100
        return result

    auth.verify = expire_after_authentication
    with pytest.raises(OSError):
        client.upload(token, io.BytesIO(data), len(data), scope=scope)
    store = LocalArtifactStore(server.root)
    with pytest.raises(FileNotFoundError):
        store.manifest(m.manifest_hash)
    store.db.close()
    auth.verify = verify
    now[0] = 1000
    assert client.upload(token, io.BytesIO(data), len(data), scope=scope) == m


def test_download_pins_retention_before_read_cleanup_race(transport, monkeypatch):
    auth, client, scope, data, m, now, server, _ = transport
    client.upload(issue(auth, scope, m), io.BytesIO(data), len(data), scope=scope)
    store = LocalArtifactStore(server.root)
    store.close_obligation(m.manifest_hash, "reservation", now=2100)
    store.db.close()
    now[0] = 2200
    original = LocalArtifactStore.read
    observed = []

    def racing_read(self, identifier, **kwargs):
        observed.append(self.cleanup(identifier, now=2200))
        return original(self, identifier, **kwargs)

    monkeypatch.setattr(LocalArtifactStore, "read", racing_read)
    token = issue(
        auth,
        scope,
        m,
        "download",
        expires_at=2300,
        obligations=("download-responsibility",),
    )
    out = io.BytesIO()
    client.download(token, out, scope=scope)
    assert out.getvalue() == data and observed == [False]


def test_checkpoint_root_first_transfer_is_incomplete_until_all_scoped_shards_arrive(
    transport, tmp_path
):
    from flchain_fl.compute_checkpoint_store import (
        CheckpointMetadata,
        publish_checkpoint,
        checkpoint_from_bytes,
        close_checkpoint_obligation,
    )

    auth, client, scope, data, _, now, server, _ = transport
    source = tmp_path / "weights"
    source.write_bytes(data)
    local = LocalArtifactStore(tmp_path / "checkpoint-local")
    checkpoint, root = publish_checkpoint(
        local,
        {"model/weights": source},
        metadata=CheckpointMetadata(
            "model", "a" * 64, "b" * 64, 1, "application/octet-stream"
        ),
        tenant=scope.tenant,
        readers=(scope.principal,),
        obligations=("reservation",),
        retain_until=2000,
        safety_period=20,
        shard_size=64 * 1024,
    )
    raw = checkpoint.canonical_bytes()
    client.upload(issue(auth, scope, root), io.BytesIO(raw), len(raw), scope=scope)
    with pytest.raises(OSError):
        client.download(issue(auth, scope, root, "download"), io.BytesIO(), scope=scope)
    remote = LocalArtifactStore(server.root)
    for shard in checkpoint.shard_manifests():
        assert remote.db.execute(
            "SELECT 1 FROM obligations WHERE artifact=? AND obligation LIKE 'root-%'",
            (shard.manifest_hash,),
        ).fetchone()
        chunk = local.read(
            shard.manifest_hash, tenant=scope.tenant, principal=scope.principal
        )
        client.upload(
            issue(auth, scope, shard), io.BytesIO(chunk), len(chunk), scope=scope
        )
    destination = io.BytesIO()
    client.download(issue(auth, scope, root, "download"), destination, scope=scope)
    assert checkpoint_from_bytes(destination.getvalue()) == checkpoint
    close_checkpoint_obligation(
        remote,
        root.manifest_hash,
        "reservation",
        tenant=scope.tenant,
        principal=scope.principal,
        now=2100,
    )
    reopened = issue(auth, scope, root, "download", obligations=("new-root-use",))
    client.download(reopened, io.BytesIO(), scope=scope)
    for shard in checkpoint.shard_manifests():
        assert not remote.cleanup(shard.manifest_hash, now=99999)
    local.db.close()
    remote.db.close()


def test_upload_disconnect_without_http_rejection_stays_infrastructure(
    transport, monkeypatch
):
    auth, client, scope, data, m, _, _, _ = transport
    from flchain_fl.compute_artifact_transport import _grant, _decode

    grant = _grant(_decode(issue(auth, scope, m))[0])
    failure = ssl.SSLEOFError("connection lost")

    class Disconnected:
        def putrequest(self, *args):
            pass

        def putheader(self, *args):
            pass

        def endheaders(self):
            pass

        def send(self, part):
            raise failure

        def getresponse(self):
            raise http.client.RemoteDisconnected()

        def close(self):
            pass

    monkeypatch.setattr(client, "_prepare", lambda *args: (grant, Disconnected(), "/"))
    with pytest.raises(ssl.SSLEOFError) as exc:
        client.upload(issue(auth, scope, m), io.BytesIO(data), len(data), scope=scope)
    assert exc.value is failure
