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


def test_stream_rejects_malformed_frames_without_evicting_honest_sessions():
    server, channel, stub, client = _start()
    try:
        server._dataplane_service._max_sessions = 1
        client.register_worker("worker-honest", 2)
        batch = _v4_batch(
            client,
            "worker-honest",
            30,
            2,
            [b"chunk-0", b"chunk-1"],
        )
        ack = stub.StreamGradientChunks(iter([_frame(batch, 0)]))
        assert ack.last_sequence == 0
        assert len(server._dataplane_service._sessions) == 1

        # Malformed frames (missing chunk, empty masked_chunk, bad payload_root,
        # wrong protocol_version, unregistered worker) must NOT evict the honest session.
        bad_empty = worker_pb2.ChunkFrame(idempotency_token="bad-1", sequence=0)
        with pytest.raises(grpc.RpcError) as excinfo:
            stub.StreamGradientChunks(iter([bad_empty]))
        assert excinfo.value.code() == grpc.StatusCode.INVALID_ARGUMENT

        bad_root = _frame(batch, 0)
        bad_root.idempotency_token = "bad-2"
        bad_root.chunk.worker_id = "attacker"
        bad_root.chunk.payload_root = b"\x00" * 5
        with pytest.raises(grpc.RpcError) as excinfo:
            stub.StreamGradientChunks(iter([bad_root]))
        assert excinfo.value.code() == grpc.StatusCode.INVALID_ARGUMENT

        bad_ver = _frame(batch, 0)
        bad_ver.idempotency_token = "bad-3"
        bad_ver.chunk.worker_id = "attacker"
        bad_ver.chunk.protocol_version = 999
        with pytest.raises(grpc.RpcError) as excinfo:
            stub.StreamGradientChunks(iter([bad_ver]))
        assert excinfo.value.code() == grpc.StatusCode.FAILED_PRECONDITION

        # Honest session is still intact and resumes at sequence 1.
        status = _query(stub, batch)
        assert status.known is True and status.last_sequence == 0
    finally:
        client.close()
        channel.close()
        server.stop(0)


@pytest.fixture
def legacy_round_db(tmp_path):
    import sqlite3
    from flchain_fl.aggregator_round_state import AggregatorRoundStateStore

    v2_path = tmp_path / "private-v2" / "rounds.sqlite3"
    v2_path.parent.mkdir(mode=0o700, parents=True)
    conn = sqlite3.connect(v2_path)
    conn.executescript(
        """
        CREATE TABLE metadata (key TEXT PRIMARY KEY, value TEXT NOT NULL) WITHOUT ROWID;
        CREATE TABLE rounds (
            task_id BLOB NOT NULL CHECK(length(task_id)=8),
            epoch INTEGER NOT NULL CHECK(epoch>=0 AND epoch<4294967296),
            status TEXT NOT NULL CHECK(status IN ('active','finalizing','complete')),
            round_seed BLOB, survivors TEXT, dropped TEXT,
            first_chunk_at REAL, seed_fixed_at REAL, reveal_phase_at REAL,
            phase_hash BLOB, result BLOB, result_hash BLOB,
            PRIMARY KEY(task_id, epoch)
        ) WITHOUT ROWID;
        CREATE TABLE records (
            kind TEXT NOT NULL CHECK(kind IN ('submission','chunk','opening','completion')),
            task_id BLOB NOT NULL, epoch INTEGER NOT NULL,
            worker_id TEXT NOT NULL, item_index INTEGER NOT NULL,
            payload BLOB NOT NULL, payload_hash BLOB NOT NULL CHECK(length(payload_hash)=32),
            PRIMARY KEY(kind, task_id, epoch, worker_id, item_index),
            FOREIGN KEY(task_id, epoch) REFERENCES rounds(task_id, epoch) ON DELETE CASCADE
        ) WITHOUT ROWID;
        CREATE TABLE settled_rounds (
            task_id BLOB NOT NULL CHECK(length(task_id)=8),
            epoch INTEGER NOT NULL CHECK(epoch>=0 AND epoch<4294967296),
            applied INTEGER NOT NULL CHECK(applied IN (0,1)),
            settled_hash BLOB NOT NULL CHECK(length(settled_hash)=32),
            PRIMARY KEY(task_id, epoch)
        ) WITHOUT ROWID;
        INSERT INTO metadata(key, value) VALUES ('schema_version', '2');
        """
    )
    task_bytes = (42).to_bytes(8, "big")
    phase_hash = AggregatorRoundStateStore._phase_hash(
        task_bytes, 3, None, None, None, 1_800_000_000.0, None, None, shard_index=0
    )
    conn.execute(
        "INSERT INTO rounds(task_id, epoch, status, first_chunk_at, phase_hash) "
        "VALUES (?, 3, 'active', ?, ?)",
        (task_bytes, 1_800_000_000.0, phase_hash),
    )
    conn.commit()
    v2_path.chmod(0o600)

    def insert(kind, worker, index, payload):
        conn.execute(
            "INSERT INTO records VALUES (?, ?, 3, ?, ?, ?, ?)",
            (kind, task_bytes, worker, index, payload, hashlib.sha256(payload).digest()),
        )
        conn.commit()

    try:
        yield v2_path, conn, insert
    finally:
        conn.close()


def test_v2_migration_splits_phase_and_preserves_retries(legacy_round_db):
    from flchain_fl.aggregator_round_state import AggregatorRoundStateStore

    path, conn, insert = legacy_round_db
    chunks = {}
    for shard in (0, 7):
        worker = f"worker-{shard}"
        chunks[shard] = worker_pb2.GradientChunkRequest(
            task_id=42, epoch=3, worker_id=worker, shard_index=shard, masked_chunk=b"abc"
        ).SerializeToString()
        insert("chunk", worker, 0, chunks[shard])
    message = worker_pb2.MaskedGradientRequest(task_id=42, epoch=3, worker_id="w")
    message.commitment.shard_index = 7
    insert("submission", "w", -1, message.SerializeToString())
    conn.close()
    store = AggregatorRoundStateStore(path)
    rows = store.load()
    assert [(r.shard_index, r.chunks) for r in rows] == [(0, (chunks[0],)), (7, (chunks[7],))]
    assert rows[1].submissions == (message.SerializeToString(),)
    assert rows[0].first_chunk_at == rows[1].first_chunk_at == 1_800_000_000.0
    assert not store.put_chunk(
        42, 3, "worker-7", 0, chunks[7], first_chunk_at=1_800_000_001.0, shard_index=7
    )
    store.close()
    store = AggregatorRoundStateStore(path)
    assert store.load() == rows
    store.delete_round(42, 3, shard_index=7)
    store.close()
    store = AggregatorRoundStateStore(path)
    assert store.load() == (rows[0],)
    store.close()


@pytest.mark.parametrize("complete", [False, True])
def test_v2_completion_identifies_nonzero_shard(legacy_round_db, complete):
    from flchain_fl.aggregator import _encode_completion_record
    from flchain_fl.receipts import COMPLETION_RECEIPT_PROTOCOL_VERSION
    from flchain_fl.aggregator_round_state import (
        AggregatorRoundStateStore, _encode_result, _RESULT_HASH_DOMAIN,
    )

    path, conn, insert = legacy_round_db
    request = worker_pb2.SketchOpeningRequest(task_id=42, epoch=3, worker_id="w")
    request.opening.task_id = 42
    request.opening.epoch = 3
    request.opening.worker_id = "w"
    request.opening.shard_index = 5
    response = worker_pb2.SketchOpeningResponse(
        accepted=True, completion_receipt=True, receipt_shard_index=5,
        receipt_signature=b"s" * 64, receipt_signer=b"k" * 32,
        receipt_protocol_version=COMPLETION_RECEIPT_PROTOCOL_VERSION,
        payload_root=b"p" * 32, masked_payload_hash=b"h" * 32,
    )
    framed = _encode_completion_record(request, response, b"w" * 32)
    insert("completion", "w", 0, framed)
    if complete:
        result = _encode_result(dict(
            task_id=42, epoch=3, num_workers=1, vector_length=4,
            shard_ranges=True, round_seed=b"s" * 32, survivors=["w"], dropped=[],
            participant_set_hash=b"p" * 32, transcript_hash=b"t" * 32,
            aggregate_sketch_hash=b"a" * 32,
        ))
        conn.execute(
            "UPDATE rounds SET status='complete', result=?, result_hash=?",
            (result, hashlib.sha256(_RESULT_HASH_DOMAIN + result).digest()),
        )
        conn.commit()
    else:
        insert("opening", "w", -1, request.SerializeToString())
    conn.close()
    store = AggregatorRoundStateStore(path)
    row, = store.load()
    assert row.shard_index == 5 and row.completions == (framed,)
    assert row.openings == (() if complete else (request.SerializeToString(),))
    assert (row.result is not None) == complete
    store.close()


@pytest.mark.parametrize("problem", ["empty", "malformed", "wrong-key", "bad-phase"])
def test_v2_ambiguous_records_roll_back(legacy_round_db, problem):
    import sqlite3
    from flchain_fl.aggregator_round_state import (
        AggregatorRoundStateError, AggregatorRoundStateStore,
    )

    path, conn, insert = legacy_round_db
    if problem != "empty":
        payload = worker_pb2.GradientChunkRequest(
            task_id=42, epoch=3, worker_id="w", shard_index=4
        ).SerializeToString()
        insert("chunk", "w", 0, payload)
        if problem == "bad-phase":
            conn.execute("UPDATE rounds SET phase_hash=zeroblob(32)")
            conn.commit()
        else:
            insert("chunk", "x", 0, payload if problem == "wrong-key" else b"invalid")
    original = conn.execute("SELECT * FROM records").fetchall()
    conn.close()
    with pytest.raises(AggregatorRoundStateError, match="v2"):
        AggregatorRoundStateStore(path)
    conn = sqlite3.connect(path)
    assert conn.execute("SELECT value FROM metadata").fetchone() == ("2",)
    assert conn.execute("SELECT * FROM records").fetchall() == original
    assert not conn.execute("SELECT name FROM sqlite_master WHERE name LIKE '%_v3'").fetchall()
    conn.close()


def test_round_state_multi_shard_isolation_and_abandon_purge(tmp_path, monkeypatch):
    from flchain_fl.aggregator import AggregatorWorkerService
    from flchain_fl.aggregator_round_state import AggregatorRoundStateStore

    # Multi-shard isolation in schema v3: same (task, epoch, worker) on
    #    different shards never collide.
    store_path = tmp_path / "private-ms" / "rounds.sqlite3"
    store = AggregatorRoundStateStore(store_path)
    assert store.put_chunk(
        7, 5, "w1", 0, b"shard-0-chunk", first_chunk_at=1_800_000_000.0, shard_index=0
    )
    assert store.put_chunk(
        7, 5, "w1", 0, b"shard-1-chunk", first_chunk_at=1_800_000_001.0, shard_index=1
    )
    loaded = store.load()
    assert [(r.task_id, r.epoch, r.shard_index) for r in loaded] == [(7, 5, 0), (7, 5, 1)]
    assert loaded[0].chunks == (b"shard-0-chunk",)
    assert loaded[1].chunks == (b"shard-1-chunk",)
    store.close()

    # _abandon_round_locked purges prior-attempt SQLite rows and *_wall_at
    #    entries so retries with different bytes do not trip _round_state_fault.
    monkeypatch.setenv("FLCHAIN_DEPLOYMENT_MODE", "local")
    monkeypatch.setenv("FLCHAIN_THRESHOLD_UNMASK", "1")
    rs_path = tmp_path / "svc-rounds" / "rounds.sqlite3"
    svc = AggregatorWorkerService(
        min_steps=1,
        secure_agg_protocol="dh",
        state_file=str(tmp_path / "svc-model" / "global.json"),
        round_state_file=str(rs_path),
    )
    try:
        svc._round_state_store.put_chunk(
            9, 2, "w1", 0, b"attempt-1-bytes", first_chunk_at=1_800_000_000.0, shard_index=1
        )
        svc._v2_seed_fixed_wall_at[(9, 2)] = 1_800_000_010.0
        svc._v2_reveal_phase_wall_at[(9, 2)] = 1_800_000_020.0
        with svc._lock:
            svc._abandon_round_locked((9, 2), 2, {}, shard_index=1)
        assert (9, 2) not in svc._v2_seed_fixed_wall_at
        assert (9, 2) not in svc._v2_reveal_phase_wall_at
        assert svc._round_state_store.load() == ()
        # Retry with different bytes succeeds cleanly without tripping _round_state_fault.
        svc._round_state_store.put_chunk(
            9, 2, "w1", 0, b"attempt-2-different-bytes", first_chunk_at=1_800_000_030.0, shard_index=1
        )
        assert svc._round_state_fault is None
    finally:
        svc.close()


def test_aggregator_caps_merkle_proof_exchange_payload_and_wraps_i128():
    from flchain_fl.aggregator import (
        MAX_THRESHOLD_EXCHANGE_BYTES,
        THRESHOLD_UNMASK_PROTOCOL_VERSION,
        AggregatorWorkerService,
    )
    from flchain_fl.proto import flchain_pb2
    from flchain_fl.sketch import derive_signed_coordinates, wrap_i128

    class _Abort(RuntimeError):
        def __init__(self, code, details):
            super().__init__(details)
            self.code = code

    class _Ctx:
        def abort(self, code, details):
            raise _Abort(code, details)

        @staticmethod
        def invocation_metadata():
            return []

    svc = AggregatorWorkerService(min_steps=1, secure_agg_protocol="dh")
    # 1. _verify_sketch_opening_or_abort rejects oversized merkle_proof pre-parse.
    seed = b"\x05" * 32
    coords = derive_signed_coordinates(seed, 4, min(svc._v2_sketch_dim, 4))
    opening = flchain_pb2.SketchOpening(
        worker_id="w1",
        task_id=1,
        epoch=1,
        shard_index=0,
        update_root=b"\xaa" * 32,
        sketch_seed=seed,
        vector_length=4,
        sketch_values=[c.sign * 1 for c in coords],
        openings=[
            flchain_pb2.SketchCoordinateOpening(
                coordinate_index=c.index,
                quantized_value=1,
                chunk_salt=b"salt",
                merkle_proof=[b"\x11" * 32] * 100,  # exceeds depth 2
            )
            for c in coords
        ],
    )
    with pytest.raises(_Abort) as exc:
        svc._verify_sketch_opening_or_abort(opening, _Ctx())
    assert exc.value.code == grpc.StatusCode.INVALID_ARGUMENT
    assert "merkle proof length" in str(exc.value)

    # 2. ExchangeThresholdShares caps serialized request payload under 4 MiB.
    oversized = worker_pb2.ExchangeThresholdSharesRequest(
        worker_id="w1",
        task_id=1,
        epoch=1,
        shard_index=0,
        context_id=1,
        protocol_version=THRESHOLD_UNMASK_PROTOCOL_VERSION,
        uploads=[
            worker_pb2.EncryptedThresholdShare(
                dealer_worker_id="w1",
                holder_worker_id="w2",
                holder_id=2,
                secret_kind=worker_pb2.PAIRWISE_DH_SK,
                nonce=b"\x01" * 12,
                ciphertext=b"\x02" * (MAX_THRESHOLD_EXCHANGE_BYTES // 2),
                envelope_hash=b"\x03" * 32,
            ),
            worker_pb2.EncryptedThresholdShare(
                dealer_worker_id="w1",
                holder_worker_id="w3",
                holder_id=3,
                secret_kind=worker_pb2.SELF_MASK_SEED,
                nonce=b"\x01" * 12,
                ciphertext=b"\x02" * (MAX_THRESHOLD_EXCHANGE_BYTES // 2),
                envelope_hash=b"\x03" * 32,
            ),
        ],
    )
    with pytest.raises(_Abort) as exc:
        svc.ExchangeThresholdShares(oversized, _Ctx())
    assert exc.value.code == grpc.StatusCode.RESOURCE_EXHAUSTED
    assert "4 MiB" in str(exc.value)

    # 3. aggregate_sketch_for uses wrapping i128 arithmetic (no overflow).
    max_i128 = (1 << 127) - 1
    svc._sketch_openings_by_round[(99, 1)] = {
        "w1": {"sketch_values": [max_i128]},
        "w2": {"sketch_values": [1]},
    }
    assert svc.aggregate_sketch_for(99, 1) == [wrap_i128(max_i128 + 1)]

    # 4. Stale protocol version error strings report THRESHOLD_UNMASK_PROTOCOL_VERSION.
    wrong_ver = worker_pb2.ExchangeThresholdSharesRequest(
        worker_id="w1",
        task_id=1,
        epoch=1,
        shard_index=0,
        context_id=1,
        protocol_version=1,
    )
    with pytest.raises(_Abort) as exc:
        svc.ExchangeThresholdShares(wrong_ver, _Ctx())
    assert f"FL protocol {THRESHOLD_UNMASK_PROTOCOL_VERSION}" in str(exc.value)

    # 5. RevealThresholdShares rejects malformed non-empty chain_key even in local mode.
    import flchain_fl.aggregator as agg_mod

    if agg_mod._rust_privacy is not None and all(
        hasattr(agg_mod._rust_privacy, name)
        for name in (
            "verify_key_share_v2",
            "reconstruct_threshold_secret_v2",
            "x25519_public_key_from_private",
        )
    ):
        svc._threshold_contexts[77] = {
            "context_id": 77,
            "round_key": (1, 1, 0, 1, 1),
            "cohort_hash": b"\x11" * 32,
            "threshold": 2,
            "participants_by_id": {
                "w1": {
                    "worker_id": "w1",
                    "holder_id": 1,
                    "chain_pubkey": b"\x99" * 16,  # malformed (not 0 or 32 bytes)
                    "self_mask_commitment": b"\x22" * 32,
                }
            },
            "envelopes": {},
            "persisted": {"w1": set()},
            "plan": {
                "plan_hash": b"\x33" * 32,
                "survivors": ["w1"],
                "dropped": [],
            },
            "reveals": {},
            "recovered_self": {},
            "recovered_pairwise": {},
            "recovery_complete": False,
        }
        reveal_req = worker_pb2.RevealThresholdSharesRequest(
            worker_id="w1",
            task_id=1,
            epoch=1,
            shard_index=0,
            context_id=77,
            plan_hash=b"\x33" * 32,
            protocol_version=THRESHOLD_UNMASK_PROTOCOL_VERSION,
            reveals=[
                worker_pb2.ThresholdShareReveal(
                    dealer_worker_id="w1",
                    holder_worker_id="w1",
                    holder_id=1,
                    secret_kind=worker_pb2.SELF_MASK_SEED,
                    direct_self_seed=b"\x44" * 32,
                )
            ],
        )
        with pytest.raises(_Abort) as exc:
            svc.RevealThresholdShares(reveal_req, _Ctx())
        assert exc.value.code == grpc.StatusCode.FAILED_PRECONDITION
        assert "32-byte account key" in str(exc.value)
