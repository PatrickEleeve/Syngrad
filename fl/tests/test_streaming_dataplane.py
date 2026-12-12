"""M6 streaming data plane (WorkerDataPlaneV2): sequenced client-streaming
upload, idempotent resume via QueryUpload, and backpressure limits."""

from __future__ import annotations

import hashlib

import pytest

pytest.importorskip("grpc")

import grpc  # noqa: E402

from flchain_fl.aggregator import AggregatorGrpcServer  # noqa: E402
from flchain_fl.payload_manifest import (  # noqa: E402
    PAYLOAD_PROTOCOL_VERSION,
    build_payload_manifest,
)
from flchain_fl.proto import worker_pb2, worker_pb2_grpc  # noqa: E402
from flchain_fl.worker import AggregatorClient  # noqa: E402


@pytest.fixture(autouse=True)
def allow_local_insecure_modes(monkeypatch):
    monkeypatch.setenv("FLCHAIN_ALLOW_SIMPLE_AGG", "1")


_UPDATE_ROOT = hashlib.sha256(b"streaming-test-update-root-v4").digest()


def _upload_token(worker_id: str, task_id: int, epoch: int, payload_root: bytes) -> str:
    return hashlib.sha256(
        b"flchain-upload-session-v1"
        + worker_id.encode()
        + int(task_id).to_bytes(8, "big")
        + int(epoch).to_bytes(4, "big")
        + bytes(payload_root)
    ).hexdigest()


def _v4_batch(
    client,
    worker_id: str,
    task_id: int,
    epoch: int,
    chunks,
    *,
    vector_length: int | None = None,
    prepare: bool = True,
):
    exact_chunks = tuple(bytes(chunk) for chunk in chunks)
    vector_length = len(exact_chunks) if vector_length is None else int(vector_length)
    manifest = build_payload_manifest(
        exact_chunks,
        protocol_version=PAYLOAD_PROTOCOL_VERSION,
        task_id=task_id,
        epoch=epoch,
        shard_index=0,
        vector_len=vector_length,
    )
    if prepare:
        _, public_key = client._ensure_dh_keypair(epoch)
        request = worker_pb2.VectorPrepareRequest(
                worker_id=worker_id,
                task_id=task_id,
                epoch=epoch,
                shard_index=0,
                dh_public_key=public_key,
                vector_length=vector_length,
                total_chunks=len(exact_chunks),
                protocol_version=PAYLOAD_PROTOCOL_VERSION,
            )
        prepared = client._stub.PrepareVectorUpload(request, **client._vector_prepare_kwargs(request))
        assert prepared.ready is True, prepared.message
    return {
        "worker_id": worker_id,
        "task_id": task_id,
        "epoch": epoch,
        "chunks": exact_chunks,
        "vector_length": vector_length,
        "manifest": manifest,
        "token": _upload_token(worker_id, task_id, epoch, manifest.root),
    }


def _frame(batch, index, *, sequence=None):
    chunk_bytes = batch["chunks"][index]
    manifest = batch["manifest"]
    return worker_pb2.ChunkFrame(
        chunk=worker_pb2.GradientChunkRequest(
            worker_id=batch["worker_id"],
            task_id=batch["task_id"],
            epoch=batch["epoch"],
            shard_index=0,
            chunk_index=index,
            masked_chunk=chunk_bytes,
            payload_hash=hashlib.sha256(chunk_bytes).digest(),
            commitment_ref=_UPDATE_ROOT,
            total_chunks=len(batch["chunks"]),
            vector_length=batch["vector_length"],
            payload_root=manifest.root,
            payload_proof=manifest.proof(index),
            protocol_version=PAYLOAD_PROTOCOL_VERSION,
        ),
        sequence=index if sequence is None else sequence,
        idempotency_token=batch["token"],
    )


def _query(stub, batch):
    return stub.QueryUpload(
        worker_pb2.UploadQuery(
            worker_id=batch["worker_id"],
            task_id=batch["task_id"],
            epoch=batch["epoch"],
            idempotency_token=batch["token"],
            payload_root=batch["manifest"].root,
            protocol_version=PAYLOAD_PROTOCOL_VERSION,
        )
    )


class _FakeReceiptSigner:
    """Deterministic signer stand-in: records the digests it signed."""

    public_key = b"\xEE" * 32

    def __init__(self) -> None:
        self.signed: list[bytes] = []

    def sign(self, digest: bytes) -> bytes:
        self.signed.append(bytes(digest))
        return hashlib.sha256(b"fake-sig" + digest).digest() * 2  # 64 bytes


def _start(**server_kwargs):
    server = AggregatorGrpcServer(
        port=0, min_steps=1, secure_agg_protocol="dh", **server_kwargs
    )
    bound_port = server.start()
    channel = grpc.insecure_channel(f"127.0.0.1:{bound_port}")
    stub = worker_pb2_grpc.WorkerDataPlaneV2Stub(channel)
    client = AggregatorClient(f"127.0.0.1:{bound_port}", secure_agg_protocol="dh")
    client.wait_until_ready(timeout=5)
    return server, channel, stub, client


def test_stream_upload_end_to_end():
    server, channel, stub, client = _start()
    try:
        client.register_worker("worker-s", 3)
        batch = _v4_batch(
            client,
            "worker-s",
            11,
            3,
            [f"chunk-{index}".encode() for index in range(4)],
        )
        ack = stub.StreamGradientChunks(
            iter(_frame(batch, index) for index in range(4))
        )
        assert ack.accepted is True
        assert ack.last_sequence == 3
        assert ack.chunks_received == 4
        assert ack.payload_root == batch["manifest"].root
        assert ack.protocol_version == PAYLOAD_PROTOCOL_VERSION
        assert ack.verified_chunks_bitmap == b"\x0f"
        # The unary round state saw the same chunks (shared validation path).
        status = _query(stub, batch)
        assert status.known is True and status.last_sequence == 3
        assert status.payload_root == batch["manifest"].root
        assert status.protocol_version == PAYLOAD_PROTOCOL_VERSION
        assert status.verified_chunks_bitmap == b"\x0f"
    finally:
        client.close()
        channel.close()
        server.stop(0)


def test_stream_resume_after_partial_upload():
    server, channel, stub, client = _start()
    try:
        client.register_worker("worker-r", 5)
        batch = _v4_batch(
            client,
            "worker-r",
            12,
            5,
            [f"chunk-{index}".encode() for index in range(4)],
        )
        # First session: only chunks 0-1 arrive.
        ack = stub.StreamGradientChunks(
            iter(_frame(batch, index) for index in range(2))
        )
        assert ack.last_sequence == 1
        assert ack.verified_chunks_bitmap == b"\x03"
        # Restarted worker asks where to resume.
        status = _query(stub, batch)
        assert status.known is True and status.last_sequence == 1
        assert status.payload_root == batch["manifest"].root
        assert status.protocol_version == PAYLOAD_PROTOCOL_VERSION
        assert status.verified_chunks_bitmap == b"\x03"
        # Resume from sequence 2 completes the vector.
        ack = stub.StreamGradientChunks(
            iter(_frame(batch, index) for index in range(2, 4))
        )
        assert ack.accepted is True
        assert ack.last_sequence == 3
        assert ack.chunks_received == 4
        assert ack.payload_root == batch["manifest"].root
        assert ack.protocol_version == PAYLOAD_PROTOCOL_VERSION
        assert ack.verified_chunks_bitmap == b"\x0f"
    finally:
        client.close()
        channel.close()
        server.stop(0)


def test_stream_rejects_out_of_order_sequence():
    server, channel, stub, client = _start()
    try:
        client.register_worker("worker-o", 7)
        batch = _v4_batch(
            client,
            "worker-o",
            13,
            7,
            [f"chunk-{index}".encode() for index in range(4)],
        )
        with pytest.raises(grpc.RpcError) as excinfo:
            stub.StreamGradientChunks(
                iter([_frame(batch, 2)])  # session expects sequence 0
            )
        assert excinfo.value.code() == grpc.StatusCode.OUT_OF_RANGE
    finally:
        client.close()
        channel.close()
        server.stop(0)


def test_stream_rejects_missing_token_and_unregistered_worker():
    server, channel, stub, client = _start()
    try:
        client.register_worker("worker-t", 9)
        batch = _v4_batch(client, "worker-t", 14, 9, [b"chunk-0"])
        frame = _frame(batch, 0)
        frame.idempotency_token = ""
        with pytest.raises(grpc.RpcError) as excinfo:
            stub.StreamGradientChunks(iter([frame]))
        assert excinfo.value.code() == grpc.StatusCode.INVALID_ARGUMENT
        # Unregistered worker: inner unary validation aborts the stream.
        ghost = _v4_batch(
            client,
            "worker-ghost",
            14,
            9,
            [b"chunk-0"],
            prepare=False,
        )
        with pytest.raises(grpc.RpcError) as excinfo:
            stub.StreamGradientChunks(iter([_frame(ghost, 0)]))
        assert excinfo.value.code() == grpc.StatusCode.FAILED_PRECONDITION
    finally:
        client.close()
        channel.close()
        server.stop(0)


def test_client_stream_helper_resumes(monkeypatch):
    server, channel, stub, client = _start()
    try:
        client.register_worker("worker-c", 2)
        chunks = [f"payload-{i}".encode() for i in range(3)]
        batch = _v4_batch(client, "worker-c", 15, 2, chunks, vector_length=3)
        # Pre-load chunk 0 under the SAME derived token, as if a previous
        # process died mid-upload.
        ack = stub.StreamGradientChunks(
            iter([_frame(batch, 0)])
        )
        assert ack.last_sequence == 0
        # The client helper queries the session and only streams 1..2.
        total = client._stream_v2_chunks(
            worker_id="worker-c",
            task_id=15,
            epoch=2,
            shard_index=0,
            chunks=chunks,
            commitment_ref=_UPDATE_ROOT,
            vector_length=3,
            stream_hashes={},
            payload_root=batch["manifest"].root,
            payload_hashes=list(batch["manifest"].chunk_hashes),
            payload_proofs=[
                tuple(batch["manifest"].proof(index)) for index in range(3)
            ],
            protocol_version=PAYLOAD_PROTOCOL_VERSION,
        )
        assert total == 3
        status = _query(stub, batch)
        assert status.known is True
        assert status.last_sequence == 2
        assert status.chunks_received == 3
        assert status.payload_root == batch["manifest"].root
        assert status.protocol_version == PAYLOAD_PROTOCOL_VERSION
        assert status.verified_chunks_bitmap == b"\x07"
    finally:
        client.close()
        channel.close()
        server.stop(0)


# ---------------------------------------------------------------------------
# M4 receipts on the streaming plane: the final ack (and QueryUpload) carry
# signed receipts for the FULL stored round vector, so an aborted stream —
# whose UploadAck never returned — cannot lose receipt evidence.
# ---------------------------------------------------------------------------


def test_stream_ack_carries_receipts_for_all_stored_chunks():
    from flchain_fl.receipts import receipt_digest_v3

    substrate = pytest.importorskip("flchain_fl._substrate")
    account = substrate.Keypair.create_from_uri("//WorkerRC")
    signer = _FakeReceiptSigner()
    chain_pubkey = bytes(account.public_key)
    server, channel, stub, client = _start(receipt_signer=signer)
    server.service.set_receipt_context(21, 7, 1, task_epoch=4)
    try:
        client.register_worker(
            "worker-rc", 4, chain_pubkey=chain_pubkey, registration_signer=account.sign
        )
        batch = _v4_batch(
            client,
            "worker-rc",
            21,
            4,
            [f"chunk-{index}".encode() for index in range(4)],
        )
        # First (interrupted) session: chunks 0-1 land, ack receipts cover them.
        ack = stub.StreamGradientChunks(
            iter(_frame(batch, index) for index in range(2))
        )
        assert [r.chunk_index for r in ack.receipts] == [0, 1]
        assert ack.payload_root == batch["manifest"].root
        assert ack.protocol_version == PAYLOAD_PROTOCOL_VERSION
        assert ack.verified_chunks_bitmap == b"\x03"
        # Resume with chunks 2-3: the ack covers ALL FOUR stored chunks, so
        # the receipts from the "lost" first ack are recoverable.
        ack = stub.StreamGradientChunks(
            iter(_frame(batch, index) for index in range(2, 4))
        )
        assert [r.chunk_index for r in ack.receipts] == [0, 1, 2, 3]
        assert ack.payload_root == batch["manifest"].root
        assert ack.protocol_version == PAYLOAD_PROTOCOL_VERSION
        assert ack.verified_chunks_bitmap == b"\x0f"
        for entry in ack.receipts:
            payload = f"chunk-{entry.chunk_index}".encode()
            assert entry.payload_hash == hashlib.sha256(payload).digest()
            assert entry.payload_root == batch["manifest"].root
            assert entry.protocol_version == PAYLOAD_PROTOCOL_VERSION
            expected = receipt_digest_v3(
                PAYLOAD_PROTOCOL_VERSION,
                chain_pubkey,
                21,
                0,
                7,
                1,
                0,
                batch["manifest"].root,
                entry.chunk_index,
                entry.payload_hash,
            )
            assert (
                entry.receipt_signature
                == hashlib.sha256(b"fake-sig" + expected).digest() * 2
            )
            assert entry.receipt_signer == signer.public_key
            assert entry.receipt_round_id == 7
            assert entry.receipt_attempt == 1
        # QueryUpload recovers the same receipts idempotently (a fully
        # uploaded worker restarting never streams again).
        status = _query(stub, batch)
        assert [r.chunk_index for r in status.receipts] == [0, 1, 2, 3]
        assert status.payload_root == batch["manifest"].root
        assert status.protocol_version == PAYLOAD_PROTOCOL_VERSION
        assert status.verified_chunks_bitmap == b"\x0f"
    finally:
        client.close()
        channel.close()
        server.stop(0)


def test_stream_receipts_empty_without_signer_or_pubkey():
    # No signing key on the server: no receipts on the streaming plane.
    server, channel, stub, client = _start()
    try:
        client.register_worker("worker-ns", 6)
        batch = _v4_batch(client, "worker-ns", 22, 6, [b"chunk-0"])
        ack = stub.StreamGradientChunks(iter([_frame(batch, 0)]))
        assert ack.accepted is True and len(ack.receipts) == 0
        assert ack.payload_root == batch["manifest"].root
        assert ack.protocol_version == PAYLOAD_PROTOCOL_VERSION
        assert ack.verified_chunks_bitmap == b"\x01"
    finally:
        client.close()
        channel.close()
        server.stop(0)
    # Signing key but no chain pubkey at registration: receipts cannot bind
    # a chain identity, so none are issued.
    server, channel, stub, client = _start(receipt_signer=_FakeReceiptSigner())
    try:
        client.register_worker("worker-np", 6)
        batch = _v4_batch(client, "worker-np", 22, 6, [b"chunk-0"])
        ack = stub.StreamGradientChunks(iter([_frame(batch, 0)]))
        assert ack.accepted is True and len(ack.receipts) == 0
        assert ack.payload_root == batch["manifest"].root
        assert ack.protocol_version == PAYLOAD_PROTOCOL_VERSION
        assert ack.verified_chunks_bitmap == b"\x01"
    finally:
        client.close()
        channel.close()
        server.stop(0)


def test_client_stream_helper_persists_receipts(tmp_path, monkeypatch):
    from flchain_fl.receipts import ReceiptStore

    substrate = pytest.importorskip("flchain_fl._substrate")
    account = substrate.Keypair.create_from_uri("//WorkerPR")
    signer = _FakeReceiptSigner()
    chain_pubkey = bytes(account.public_key)
    server = AggregatorGrpcServer(
        port=0, min_steps=1, secure_agg_protocol="dh", receipt_signer=signer
    )
    bound_port = server.start()
    server.service.set_receipt_context(23, 9, 2, task_epoch=8)
    monkeypatch.setenv("FLCHAIN_RECEIPT_DIR", str(tmp_path))
    client = AggregatorClient(
        f"127.0.0.1:{bound_port}", secure_agg_protocol="dh"
    )
    try:
        client.wait_until_ready(timeout=5)
        client.register_worker(
            "worker-pr", 8, chain_pubkey=chain_pubkey, registration_signer=account.sign
        )
        chunks = [f"payload-{i}".encode() for i in range(3)]
        batch = _v4_batch(client, "worker-pr", 23, 8, chunks, vector_length=3)
        total = client._stream_v2_chunks(
            worker_id="worker-pr",
            task_id=23,
            epoch=8,
            shard_index=0,
            chunks=chunks,
            commitment_ref=_UPDATE_ROOT,
            vector_length=3,
            stream_hashes={},
            payload_root=batch["manifest"].root,
            payload_hashes=list(batch["manifest"].chunk_hashes),
            payload_proofs=[
                tuple(batch["manifest"].proof(index)) for index in range(3)
            ],
            protocol_version=PAYLOAD_PROTOCOL_VERSION,
        )
        assert total == 3
        receipts = ReceiptStore(str(tmp_path)).load()
        assert [r.index for r in receipts] == [0, 1, 2]
        assert all(r.scope == 0 for r in receipts)
        assert all(r.round_id == 9 and r.attempt == 2 for r in receipts)
        assert all(r.signer == signer.public_key.hex() for r in receipts)
        assert all(r.payload_root == batch["manifest"].root.hex() for r in receipts)
        assert all(r.protocol_version == PAYLOAD_PROTOCOL_VERSION for r in receipts)
        assert receipts[1].payload_hash == hashlib.sha256(b"payload-1").digest().hex()

        # A restarted worker whose upload already completed recovers the
        # receipts from QueryUpload without re-streaming.
        restart_dir = tmp_path / "restart"
        monkeypatch.setenv("FLCHAIN_RECEIPT_DIR", str(restart_dir))
        restarted = AggregatorClient(
            f"127.0.0.1:{bound_port}", secure_agg_protocol="dh"
        )
        try:
            restarted.wait_until_ready(timeout=5)
            total = restarted._stream_v2_chunks(
                worker_id="worker-pr",
                task_id=23,
                epoch=8,
                shard_index=0,
                chunks=chunks,
                commitment_ref=_UPDATE_ROOT,
                vector_length=3,
                stream_hashes={},
                payload_root=batch["manifest"].root,
                payload_hashes=list(batch["manifest"].chunk_hashes),
                payload_proofs=[
                    tuple(batch["manifest"].proof(index)) for index in range(3)
                ],
                protocol_version=PAYLOAD_PROTOCOL_VERSION,
            )
            assert total == 3
            recovered = ReceiptStore(str(restart_dir)).load()
            assert [r.index for r in recovered] == [0, 1, 2]
            assert all(
                r.payload_root == batch["manifest"].root.hex() for r in recovered
            )
            assert all(
                r.protocol_version == PAYLOAD_PROTOCOL_VERSION for r in recovered
            )
        finally:
            restarted.close()
    finally:
        client.close()
        server.stop(0)
