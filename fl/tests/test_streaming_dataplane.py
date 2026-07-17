"""M6 streaming data plane (WorkerDataPlaneV2): sequenced client-streaming
upload, idempotent resume via QueryUpload, and backpressure limits."""

from __future__ import annotations

import hashlib

import pytest

pytest.importorskip("grpc")

import grpc  # noqa: E402

from flchain_fl.aggregator import AggregatorGrpcServer  # noqa: E402
from flchain_fl.proto import worker_pb2, worker_pb2_grpc  # noqa: E402
from flchain_fl.worker import AggregatorClient  # noqa: E402


@pytest.fixture(autouse=True)
def allow_local_insecure_modes(monkeypatch):
    monkeypatch.setenv("FLCHAIN_ALLOW_SIMPLE_AGG", "1")


def _frame(worker_id, task_id, epoch, index, total, token, payload=None):
    chunk_bytes = payload if payload is not None else f"chunk-{index}".encode()
    return worker_pb2.ChunkFrame(
        chunk=worker_pb2.GradientChunkRequest(
            worker_id=worker_id,
            task_id=task_id,
            epoch=epoch,
            shard_index=0,
            chunk_index=index,
            masked_chunk=chunk_bytes,
            payload_hash=hashlib.sha256(chunk_bytes).digest(),
            commitment_ref=b"commitment-ref",
            total_chunks=total,
            vector_length=total,
        ),
        sequence=index,
        idempotency_token=token,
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
        port=0, min_steps=1, secure_agg_protocol="simple", **server_kwargs
    )
    bound_port = server.start()
    channel = grpc.insecure_channel(f"127.0.0.1:{bound_port}")
    stub = worker_pb2_grpc.WorkerDataPlaneV2Stub(channel)
    client = AggregatorClient(f"127.0.0.1:{bound_port}", secure_agg_protocol="simple")
    client.wait_until_ready(timeout=5)
    return server, channel, stub, client


def test_stream_upload_end_to_end():
    server, channel, stub, client = _start()
    try:
        client.register_worker("worker-s", 3)
        ack = stub.StreamGradientChunks(
            iter(_frame("worker-s", 11, 3, i, 4, "tok-a") for i in range(4))
        )
        assert ack.accepted is True
        assert ack.last_sequence == 3
        assert ack.chunks_received == 4
        # The unary round state saw the same chunks (shared validation path).
        status = stub.QueryUpload(
            worker_pb2.UploadQuery(
                worker_id="worker-s", task_id=11, epoch=3, idempotency_token="tok-a"
            )
        )
        assert status.known is True and status.last_sequence == 3
    finally:
        client.close()
        channel.close()
        server.stop(0)


def test_stream_resume_after_partial_upload():
    server, channel, stub, client = _start()
    try:
        client.register_worker("worker-r", 5)
        # First session: only chunks 0-1 arrive.
        ack = stub.StreamGradientChunks(
            iter(_frame("worker-r", 12, 5, i, 4, "tok-b") for i in range(2))
        )
        assert ack.last_sequence == 1
        # Restarted worker asks where to resume.
        status = stub.QueryUpload(
            worker_pb2.UploadQuery(
                worker_id="worker-r", task_id=12, epoch=5, idempotency_token="tok-b"
            )
        )
        assert status.known is True and status.last_sequence == 1
        # Resume from sequence 2 completes the vector.
        ack = stub.StreamGradientChunks(
            iter(_frame("worker-r", 12, 5, i, 4, "tok-b") for i in range(2, 4))
        )
        assert ack.accepted is True
        assert ack.last_sequence == 3
        assert ack.chunks_received == 4
    finally:
        client.close()
        channel.close()
        server.stop(0)


def test_stream_rejects_out_of_order_sequence():
    server, channel, stub, client = _start()
    try:
        client.register_worker("worker-o", 7)
        with pytest.raises(grpc.RpcError) as excinfo:
            stub.StreamGradientChunks(
                iter([_frame("worker-o", 13, 7, 2, 4, "tok-c")])  # expects seq 0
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
        frame = _frame("worker-t", 14, 9, 0, 1, "tok-d")
        frame.idempotency_token = ""
        with pytest.raises(grpc.RpcError) as excinfo:
            stub.StreamGradientChunks(iter([frame]))
        assert excinfo.value.code() == grpc.StatusCode.INVALID_ARGUMENT
        # Unregistered worker: inner unary validation aborts the stream.
        with pytest.raises(grpc.RpcError) as excinfo:
            stub.StreamGradientChunks(
                iter([_frame("worker-ghost", 14, 9, 0, 1, "tok-e")])
            )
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
        # Pre-load chunk 0 under the SAME derived token, as if a previous
        # process died mid-upload.
        token = hashlib.sha256(
            b"flchain-upload-session-v1"
            + b"worker-c"
            + (15).to_bytes(8, "big")
            + (2).to_bytes(4, "big")
            + b"commitment-ref"
        ).hexdigest()
        ack = stub.StreamGradientChunks(
            iter(
                [
                    worker_pb2.ChunkFrame(
                        chunk=worker_pb2.GradientChunkRequest(
                            worker_id="worker-c",
                            task_id=15,
                            epoch=2,
                            shard_index=0,
                            chunk_index=0,
                            masked_chunk=chunks[0],
                            payload_hash=hashlib.sha256(chunks[0]).digest(),
                            commitment_ref=b"commitment-ref",
                            total_chunks=3,
                            vector_length=3,
                        ),
                        sequence=0,
                        idempotency_token=token,
                    )
                ]
            )
        )
        assert ack.last_sequence == 0
        # The client helper queries the session and only streams 1..2.
        total = client._stream_v2_chunks(
            worker_id="worker-c",
            task_id=15,
            epoch=2,
            shard_index=0,
            chunks=chunks,
            commitment_ref=b"commitment-ref",
            vector_length=3,
            stream_hashes={},
        )
        assert total == 3
        status = stub.QueryUpload(
            worker_pb2.UploadQuery(
                worker_id="worker-c", task_id=15, epoch=2, idempotency_token=token
            )
        )
        assert status.known is True
        assert status.last_sequence == 2
        assert status.chunks_received == 3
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
    from flchain_fl.receipts import receipt_digest

    signer = _FakeReceiptSigner()
    chain_pubkey = b"\x21" * 32
    server, channel, stub, client = _start(receipt_signer=signer)
    server.service.set_receipt_context(21, 7, 1)
    try:
        client.register_worker("worker-rc", 4, chain_pubkey=chain_pubkey)
        # First (interrupted) session: chunks 0-1 land, ack receipts cover them.
        ack = stub.StreamGradientChunks(
            iter(_frame("worker-rc", 21, 4, i, 4, "tok-rc") for i in range(2))
        )
        assert [r.chunk_index for r in ack.receipts] == [0, 1]
        # Resume with chunks 2-3: the ack covers ALL FOUR stored chunks, so
        # the receipts from the "lost" first ack are recoverable.
        ack = stub.StreamGradientChunks(
            iter(_frame("worker-rc", 21, 4, i, 4, "tok-rc") for i in range(2, 4))
        )
        assert [r.chunk_index for r in ack.receipts] == [0, 1, 2, 3]
        for entry in ack.receipts:
            payload = f"chunk-{entry.chunk_index}".encode()
            assert entry.payload_hash == hashlib.sha256(payload).digest()
            expected = receipt_digest(
                chain_pubkey, 21, 7, 1, 0, entry.chunk_index, entry.payload_hash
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
        status = stub.QueryUpload(
            worker_pb2.UploadQuery(
                worker_id="worker-rc", task_id=21, epoch=4, idempotency_token="tok-rc"
            )
        )
        assert [r.chunk_index for r in status.receipts] == [0, 1, 2, 3]
    finally:
        client.close()
        channel.close()
        server.stop(0)


def test_stream_receipts_empty_without_signer_or_pubkey():
    # No signing key on the server: no receipts on the streaming plane.
    server, channel, stub, client = _start()
    try:
        client.register_worker("worker-ns", 6)
        ack = stub.StreamGradientChunks(
            iter([_frame("worker-ns", 22, 6, 0, 1, "tok-ns")])
        )
        assert ack.accepted is True and len(ack.receipts) == 0
    finally:
        client.close()
        channel.close()
        server.stop(0)
    # Signing key but no chain pubkey at registration: receipts cannot bind
    # a chain identity, so none are issued.
    server, channel, stub, client = _start(receipt_signer=_FakeReceiptSigner())
    try:
        client.register_worker("worker-np", 6)
        ack = stub.StreamGradientChunks(
            iter([_frame("worker-np", 22, 6, 0, 1, "tok-np")])
        )
        assert ack.accepted is True and len(ack.receipts) == 0
    finally:
        client.close()
        channel.close()
        server.stop(0)


def test_client_stream_helper_persists_receipts(tmp_path, monkeypatch):
    from flchain_fl.receipts import ReceiptStore

    signer = _FakeReceiptSigner()
    chain_pubkey = b"\x37" * 32
    server = AggregatorGrpcServer(
        port=0, min_steps=1, secure_agg_protocol="simple", receipt_signer=signer
    )
    bound_port = server.start()
    server.service.set_receipt_context(23, 9, 2)
    monkeypatch.setenv("FLCHAIN_RECEIPT_DIR", str(tmp_path))
    client = AggregatorClient(
        f"127.0.0.1:{bound_port}", secure_agg_protocol="simple"
    )
    try:
        client.wait_until_ready(timeout=5)
        client.register_worker("worker-pr", 8, chain_pubkey=chain_pubkey)
        chunks = [f"payload-{i}".encode() for i in range(3)]
        total = client._stream_v2_chunks(
            worker_id="worker-pr",
            task_id=23,
            epoch=8,
            shard_index=0,
            chunks=chunks,
            commitment_ref=b"commitment-ref",
            vector_length=3,
            stream_hashes={},
        )
        assert total == 3
        receipts = ReceiptStore(str(tmp_path)).load()
        assert [r.index for r in receipts] == [0, 1, 2]
        assert all(r.scope == 0 for r in receipts)
        assert all(r.round_id == 9 and r.attempt == 2 for r in receipts)
        assert all(r.signer == signer.public_key.hex() for r in receipts)
        assert receipts[1].payload_hash == hashlib.sha256(b"payload-1").digest().hex()

        # A restarted worker whose upload already completed recovers the
        # receipts from QueryUpload without re-streaming.
        restart_dir = tmp_path / "restart"
        monkeypatch.setenv("FLCHAIN_RECEIPT_DIR", str(restart_dir))
        restarted = AggregatorClient(
            f"127.0.0.1:{bound_port}", secure_agg_protocol="simple"
        )
        try:
            restarted.wait_until_ready(timeout=5)
            total = restarted._stream_v2_chunks(
                worker_id="worker-pr",
                task_id=23,
                epoch=8,
                shard_index=0,
                chunks=chunks,
                commitment_ref=b"commitment-ref",
                vector_length=3,
                stream_hashes={},
            )
            assert total == 3
            recovered = ReceiptStore(str(restart_dir)).load()
            assert [r.index for r in recovered] == [0, 1, 2]
        finally:
            restarted.close()
    finally:
        client.close()
        server.stop(0)
