"""Real >64 MiB artifact HTTPS round trip through worker/coordinator composition.

Artifact transfer uses actual mutual TLS sockets and immutable backend storage.
The queue transport, chain authorizer and receipt signer are explicit test ports;
this test makes no remote-host, GPU, production-chain or model-training claim.
The installed CPU workload executes before generating the large checkpoint file.
"""

from __future__ import annotations

import hashlib
from pathlib import Path
import ssl
import threading

import pytest

from flchain_fl.compute.service import WorkerLoop
from flchain_fl.compute_artifact_transport import (
    HTTPSArtifactClient,
    _decode,
    make_artifact_server,
    manifest_from_dict,
)
from flchain_fl.compute_checkpoint_store import CHECKPOINT_FORMAT, checkpoint_from_bytes
from flchain_fl.compute_service_remote import materialize_remote_output
from test_compute_artifact_transport import context
from test_compute_artifact_transport import tls as tls
import test_compute_service_remote as remote_fixture


@pytest.fixture
def composed(tmp_path, request):
    yield from remote_fixture.composed.__wrapped__(tmp_path, request)


@pytest.mark.parametrize(
    "composed",
    [
        {
            "delivery": {
                "version": 2,
                "max_total_bytes": 80 * 1024**2,
                "shard_bytes": 8 * 1024**2,
            }
        }
    ],
    indirect=True,
)
def test_large_checkpoint_actual_mtls_worker_coordinator_round_trip(
    composed, tls, tmp_path, monkeypatch
):
    c = composed
    server_context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    server_context.load_cert_chain(str(tls / "server.pem"), str(tls / "server.key"))
    server_context.load_verify_locations(str(tls / "ca.pem"))
    server_context.verify_mode = ssl.CERT_REQUIRED
    certificate = ssl.PEM_cert_to_DER_cert((tls / "worker.pem").read_text())
    fingerprint = hashlib.sha256(certificate).hexdigest()
    server = make_artifact_server(
        ("127.0.0.1", 0), c.base.artifacts.root, c.dispatcher.authority, server_context
    )
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    origin = f"https://localhost:{server.server_port}"
    client = HTTPSArtifactClient(origin, context(tls))
    c.dispatcher.artifact_url = origin
    c.dispatcher.workers["worker"]["tls_sha256"] = fingerprint
    c.worker.tls_sha256 = fingerprint
    c.worker.artifact_clients = {origin: client}

    class CertificateTransport(remote_fixture.LocalTransport):
        def input_grant(self, lease_id, identity, artifact_id, request_id):
            assignment = self.queue.assignment("worker", lease_id, identity)
            assignment["worker_tls_sha256"] = fingerprint
            return self.dispatcher.grant_input(assignment, artifact_id)

        def output_grant(self, lease_id, identity, manifest, request_id):
            assignment = self.queue.assignment("worker", lease_id, identity)
            assignment["worker_tls_sha256"] = fingerprint
            return self.dispatcher.grant_output(assignment, manifest)

    c.worker.transport = CertificateTransport(c.queue, c.dispatcher)
    original_read = Path.read_bytes

    def bounded_read(path):
        if path.is_file() and path.stat().st_size > 64 * 1024**2:
            raise AssertionError("large checkpoint read wholesale")
        return original_read(path)

    monkeypatch.setattr(Path, "read_bytes", bounded_read)

    original_run = c.backend.run
    size = 70 * 1024**2 + 17
    expected = hashlib.sha256()

    def execute_then_checkpoint(spec, lease):
        result = original_run(spec, lease)
        with (spec.output_dir / "checkpoint.bin").open("wb") as target:
            remaining = size
            sequence = 0
            while remaining:
                block = sequence.to_bytes(8, "little") + bytes(1024 * 1024 - 8)
                part = block[: min(len(block), remaining)]
                target.write(part)
                expected.update(part)
                remaining -= len(part)
                sequence += 1
        return result

    c.backend.run = execute_then_checkpoint
    original_upload = client.upload
    uploaded = {}
    downloaded = []

    def observe_upload(token, source, length, *, scope):
        manifest = manifest_from_dict(_decode(token)[0]["manifest"])
        result = original_upload(token, source, length, scope=scope)
        uploaded[manifest.manifest_hash] = length
        return result

    original_download = client.download

    def observe_download(token, destination, *, scope):
        manifest = original_download(token, destination, scope=scope)
        downloaded.append(manifest.manifest_hash)
        return manifest

    client.upload = observe_upload
    client.download = observe_download
    try:
        result = WorkerLoop(
            c.control, c.port, owner="coordinator", coordinator_ttl=60, attempt_ttl=30
        ).run_once()
        assert result.progressed == 1 and result.waiting == 0
        assert c.backend.calls == 1 and c.signer.calls == 1 and len(c.deliveries) == 1
        unit = c.control._unit(c.job.job_id, "unit")
        assert unit["verification"] == "accepted"
        root = c.base.artifacts.manifest(unit["output"].removeprefix("sha256:"))
        assert root.format == CHECKPOINT_FORMAT and root.size < 64 * 1024
        index = checkpoint_from_bytes(
            c.base.artifacts.read(
                root.manifest_hash, tenant="tenant", principal="verifier"
            )
        )
        file = index.file("checkpoint.bin")
        assert file.size == size and file.content_sha256 == expected.hexdigest()
        assert downloaded  # Funded workload and input data also crossed actual TLS.
        assert sum(uploaded.values()) > 64 * 1024**2
        assert root.manifest_hash in uploaded
        assert all(shard.manifest.manifest_hash in uploaded for shard in file.shards)
        checkpoint_ids = {shard.manifest.manifest_hash for shard in file.shards}
        assert sum(uploaded[identifier] for identifier in checkpoint_ids) == size
        assert all(length <= 64 * 1024**2 for length in uploaded.values())
        destination = tmp_path / "verified-checkpoint"
        materialize_remote_output(
            c.base.artifacts,
            root.manifest_hash,
            destination,
            tenant="tenant",
            principal="verifier",
            resume_dir=tmp_path / "verified-cache",
        )
        actual = hashlib.sha256()
        with (destination / "checkpoint.bin").open("rb") as source:
            while part := source.read(64 * 1024):
                actual.update(part)
        assert actual.hexdigest() == expected.hexdigest()
        # Server-side certificate verification, capability authentication and
        # immutable publication occurred for every distinct uploaded object.
        assert c.base.artifacts.db.execute(
            "SELECT COUNT(*) FROM transport_grants"
        ).fetchone()[0] >= len(uploaded)
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=3)
