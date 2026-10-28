"""V2 vector-path dropout recovery: survivor-set freezing at the round
deadline, hash-bound mask-stream reveals, and mask subtraction at finalize."""

from __future__ import annotations

import hashlib
import time

import pytest

pytest.importorskip("grpc")
flchain_privacy = pytest.importorskip("flchain_privacy")
if not hasattr(flchain_privacy, "derive_x25519_mask_stream"):
    pytest.skip("Rust derive_x25519_mask_stream binding required", allow_module_level=True)

import grpc as grpc_module  # noqa: E402

from flchain_fl.aggregator import AggregatorGrpcServer  # noqa: E402
from flchain_fl.sketch import coordinate_merkle_root  # noqa: E402
from flchain_fl.worker import AggregatorClient, build_sketch_opening  # noqa: E402

TASK_ID = 21
EPOCH = 9
QUANT_BITS = 16
SKETCH_DIM = 4
DEADLINE = 0.3


def _start_stack(
    num_workers: int,
    vector_length: int,
    *,
    deadline: float | None = DEADLINE,
    abort: float | None = None,
    shard_indexes: list[int] | None = None,
):
    shard_indexes = shard_indexes or [0] * num_workers
    assert len(shard_indexes) == num_workers
    server = AggregatorGrpcServer(
        port=0,
        min_steps=1,
        secure_agg_protocol="dh",
        v2_vector_length=vector_length,
        v2_sketch_dim=SKETCH_DIM,
        v2_quantization_bits=QUANT_BITS,
        v2_round_deadline_seconds=deadline,
        v2_round_abort_seconds=abort,
    )
    bound_port = server.start()
    clients = []
    for index in range(num_workers):
        client = AggregatorClient(f"127.0.0.1:{bound_port}", secure_agg_protocol="dh")
        client.wait_until_ready(timeout=5)
        registration = client.register_worker(
            f"worker-{index}",
            EPOCH,
            chain_shard_index=shard_indexes[index],
        )
        assert registration.accepted is True
        clients.append(client)
    return server, clients


def _committed_update(worker_id: str, values: list[int]):
    salts = [hashlib.sha256(f"{worker_id}:{i}".encode()).digest()[:16] for i in range(len(values))]
    update_root = coordinate_merkle_root(values, salts)
    return salts, update_root


def _submit_vector(client, index: int, values: list[int], *, shard_index: int = 0):
    worker_id = f"worker-{index}"
    salts, update_root = _committed_update(worker_id, values)
    client.submit_v2_vector(
        worker_id=worker_id,
        task_id=TASK_ID,
        epoch=EPOCH,
        shard_index=shard_index,
        quantized_values=values,
        commitment_ref=update_root,
        chunk_size=2,
    )
    return salts, update_root


def _open(
    client,
    index: int,
    values: list[int],
    salts,
    update_root,
    seed,
    *,
    shard_index: int = 0,
):
    worker_id = f"worker-{index}"
    opening = build_sketch_opening(
        worker_id=worker_id,
        task_id=TASK_ID,
        epoch=EPOCH,
        shard_index=shard_index,
        quantized_values=values,
        salts=salts,
        update_root=update_root,
        sketch_seed=seed,
        sketch_dim=SKETCH_DIM,
    )
    return client.submit_sketch_opening(
        worker_id=worker_id, task_id=TASK_ID, epoch=EPOCH, opening=opening
    )


def test_dropout_before_chunks_recovers_survivor_aggregate(monkeypatch):
    """worker-2 is a same-shard peer and never submits.

    At the deadline the survivor set freezes, survivors learn the dropped id,
    reveal their signed mask streams vs it, and the finalized aggregate equals
    the survivors' plaintext sum — the dead peer's masks are subtracted out.
    worker-3 is registered in another shard and must not enter this dropout or
    quorum calculation, even when legacy shard-range folding is disabled."""
    monkeypatch.setenv("FLCHAIN_SHARD_RANGES", "0")
    vectors = [
        [11, -22, 33, -4, 5, 60],
        [7, 8, -9, 10, -11, 12],
    ]
    server, clients = _start_stack(
        4,
        len(vectors[0]),
        shard_indexes=[0, 0, 0, 1],
    )
    try:
        committed = [_submit_vector(clients[i], i, vectors[i]) for i in range(2)]
        # worker-2 vanishes: no chunks, ever.

        for index in range(2):
            seed, dropped = clients[index].wait_for_round_sketch(
                worker_id=f"worker-{index}", task_id=TASK_ID, epoch=EPOCH, timeout=5
            )
            assert dropped == ["worker-2"]
            assert "worker-3" not in dropped
            if index == 0:
                assert (
                    clients[3]
                    .get_round_sketch_seed(
                        worker_id="worker-3", task_id=TASK_ID, epoch=EPOCH
                    )
                    .ready
                    is False
                )
            clients[index].reveal_vector_unmask(
                worker_id=f"worker-{index}",
                task_id=TASK_ID,
                epoch=EPOCH,
                dropped_worker_ids=dropped,
                vector_length=len(vectors[0]),
                shard_index=0,
            )
            salts, update_root = committed[index]
            _open(clients[index], index, vectors[index], salts, update_root, seed)

        result = server.service.v2_round_result(TASK_ID, EPOCH)
        assert result is not None
        expected_sum = [a + b for a, b in zip(*vectors)]
        assert result["aggregate_quantized"] == expected_sum
        assert result["survivors"] == ["worker-0", "worker-1"]
        assert result["dropped"] == ["worker-2"]
        scale = 2 * (1 << QUANT_BITS)
        assert result["mean_delta"] == pytest.approx([v / scale for v in expected_sum])
    finally:
        server.stop()


def test_below_quorum_sibling_shard_cannot_create_cross_shard_reveals(monkeypatch):
    """Two active frozen cohorts are evaluated independently.

    Shard 1 enters the round but retains only one of two workers, so that
    cohort is omitted. Shard 0 still finalizes, never advertises shard 1's
    drops to its survivors, and rejects an attempted cross-shard reveal.
    """

    monkeypatch.setenv("FLCHAIN_SHARD_RANGES", "0")
    vectors = {
        0: [1, 2, 3, 4],
        1: [5, 6, 7, 8],
        2: [9, 10, 11, 12],
        3: [100, 200, 300, 400],
    }
    server, clients = _start_stack(
        5,
        4,
        shard_indexes=[0, 0, 0, 1, 1],
    )
    try:
        committed = {
            index: _submit_vector(
                clients[index],
                index,
                vectors[index],
                shard_index=1 if index == 3 else 0,
            )
            # Enter shard 1 before shard 0 completes, so both Prepare cohorts
            # are active when the deadline freezes the survivor set.
            for index in (0, 1, 3, 2)
        }

        seed, dropped = clients[0].wait_for_round_sketch(
            worker_id="worker-0", task_id=TASK_ID, epoch=EPOCH, timeout=5
        )
        assert dropped == []
        assert (
            clients[3]
            .get_round_sketch_seed(
                worker_id="worker-3", task_id=TASK_ID, epoch=EPOCH
            )
            .ready
            is False
        )

        from flchain_fl.proto import worker_pb2

        cross_shard_reveal = worker_pb2.VectorUnmaskRequest(
            worker_id="worker-0",
            task_id=TASK_ID,
            epoch=EPOCH,
            dropped_worker_id="worker-3",
            stream=b"not-a-cross-shard-mask",
        )
        with pytest.raises(grpc_module.RpcError) as excinfo:
            clients[0]._stub.RevealVectorUnmask(cross_shard_reveal)
        assert excinfo.value.code() == grpc_module.StatusCode.INVALID_ARGUMENT
        assert "outside" in excinfo.value.details()

        for index in (0, 1, 2):
            salts, update_root = committed[index]
            _open(clients[index], index, vectors[index], salts, update_root, seed)

        result = server.service.v2_round_result(TASK_ID, EPOCH)
        assert result is not None
        assert result["survivors"] == ["worker-0", "worker-1", "worker-2"]
        assert result["aggregate_quantized"] == [
            sum(values) for values in zip(vectors[0], vectors[1], vectors[2])
        ]
    finally:
        server.stop()


def test_tampered_unmask_reveal_is_rejected_by_precommitted_hash():
    """A survivor cannot reveal a stream other than the one it precommitted
    with chunk 0 — a poisoned reveal is rejected before touching the round."""
    vectors = [
        [1, 2, 3, 4],
        [5, 6, 7, 8],
    ]
    server, clients = _start_stack(3, len(vectors[0]))
    try:
        for i in range(2):
            _submit_vector(clients[i], i, vectors[i])
        _, dropped = clients[0].wait_for_round_sketch(
            worker_id="worker-0", task_id=TASK_ID, epoch=EPOCH, timeout=5
        )
        assert dropped == ["worker-2"]

        from flchain_fl.proto import worker_pb2
        from flchain_fl.sketch import encode_int_vector

        poisoned = worker_pb2.VectorUnmaskRequest(
            worker_id="worker-0",
            task_id=TASK_ID,
            epoch=EPOCH,
            dropped_worker_id="worker-2",
            stream=encode_int_vector([999] * len(vectors[0])),
        )
        with pytest.raises(grpc_module.RpcError) as excinfo:
            clients[0]._stub.RevealVectorUnmask(poisoned)
        assert excinfo.value.code() == grpc_module.StatusCode.INVALID_ARGUMENT
        assert "precommitted" in excinfo.value.details()

        # The honest reveal for the same pair still succeeds afterwards.
        response = clients[0].reveal_vector_unmask(
            worker_id="worker-0",
            task_id=TASK_ID,
            epoch=EPOCH,
            dropped_worker_ids=["worker-2"],
            vector_length=len(vectors[0]),
            shard_index=0,
        )
        assert response["worker-2"].accepted is True
    finally:
        server.stop()


def test_dropout_after_chunks_before_opening_recovers():
    """worker-2 submits its masked vector but never opens: at the opening
    deadline it is dropped too, its vector is excluded, and the remaining
    survivors' reveals cancel their masks vs it."""
    vectors = [
        [11, -22, 33, -4],
        [7, 8, -9, 10],
        [100, -200, 300, -400],  # masked but never opened
    ]
    server, clients = _start_stack(3, len(vectors[0]))
    try:
        committed = [_submit_vector(clients[i], i, vectors[i]) for i in range(3)]

        # All chunks in: the seed fixes immediately with no dropped workers.
        seed, dropped = clients[0].wait_for_round_sketch(
            worker_id="worker-0", task_id=TASK_ID, epoch=EPOCH, timeout=5
        )
        assert dropped == []

        # Survivors 0 and 1 open; worker-2 goes silent.
        for index in range(2):
            salts, update_root = committed[index]
            _open(clients[index], index, vectors[index], salts, update_root, seed)

        # Past the opening deadline, polls demote worker-2 to dropped.
        deadline = time.monotonic() + 5
        while True:
            _, dropped = clients[0].wait_for_round_sketch(
                worker_id="worker-0", task_id=TASK_ID, epoch=EPOCH, timeout=5
            )
            if dropped == ["worker-2"] or time.monotonic() >= deadline:
                break
            time.sleep(0.05)
        assert dropped == ["worker-2"]

        for index in range(2):
            clients[index].reveal_vector_unmask(
                worker_id=f"worker-{index}",
                task_id=TASK_ID,
                epoch=EPOCH,
                dropped_worker_ids=dropped,
                vector_length=len(vectors[0]),
                shard_index=0,
            )

        result = server.service.v2_round_result(TASK_ID, EPOCH)
        assert result is not None
        expected_sum = [a + b for a, b in zip(vectors[0], vectors[1])]
        assert result["aggregate_quantized"] == expected_sum
        assert result["survivors"] == ["worker-0", "worker-1"]
        assert result["dropped"] == ["worker-2"]
    finally:
        server.stop()


def test_opening_deadline_falls_back_to_abort_cap_when_unset():
    """Default deploys leave AGGREGATOR_V2_ROUND_DEADLINE_SECONDS unset.
    The hard abort cap must still drop a survivor that never opens (Codex P1)."""
    vectors = [
        [11, -22, 33, -4],
        [7, 8, -9, 10],
        [100, -200, 300, -400],
    ]
    server, clients = _start_stack(3, len(vectors[0]), deadline=None, abort=0.3)
    try:
        committed = [_submit_vector(clients[i], i, vectors[i]) for i in range(3)]
        seed, dropped = clients[0].wait_for_round_sketch(
            worker_id="worker-0", task_id=TASK_ID, epoch=EPOCH, timeout=5
        )
        assert dropped == []
        for index in range(2):
            salts, update_root = committed[index]
            _open(clients[index], index, vectors[index], salts, update_root, seed)

        deadline = time.monotonic() + 5
        while True:
            _, dropped = clients[0].wait_for_round_sketch(
                worker_id="worker-0", task_id=TASK_ID, epoch=EPOCH, timeout=5
            )
            if dropped == ["worker-2"] or time.monotonic() >= deadline:
                break
            time.sleep(0.05)
        assert dropped == ["worker-2"]
    finally:
        server.stop()
