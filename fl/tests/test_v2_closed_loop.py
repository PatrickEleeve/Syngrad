"""V2 closed-loop round driver: mask → chunk → delayed seed → open → unmask →
sketch audit → FedAvg global model update, over a real in-process gRPC server."""

from __future__ import annotations

import hashlib

import pytest

pytest.importorskip("grpc")
flchain_privacy = pytest.importorskip("flchain_privacy")
if not hasattr(flchain_privacy, "mask_vector"):
    pytest.skip("Rust mask_vector binding required", allow_module_level=True)

from flchain_fl.aggregator import AggregatorGrpcServer  # noqa: E402
from flchain_fl.sketch import coordinate_merkle_root  # noqa: E402
from flchain_fl.worker import AggregatorClient, build_sketch_opening  # noqa: E402

TASK_ID = 11
EPOCH = 7
QUANT_BITS = 16
SKETCH_DIM = 4


def _start_stack(num_workers: int, vector_length: int):
    server = AggregatorGrpcServer(
        port=0,
        min_steps=1,
        secure_agg_protocol="dh",
        v2_vector_length=vector_length,
        v2_sketch_dim=SKETCH_DIM,
        v2_quantization_bits=QUANT_BITS,
    )
    bound_port = server.start()
    clients = []
    for index in range(num_workers):
        client = AggregatorClient(f"127.0.0.1:{bound_port}", secure_agg_protocol="dh")
        client.wait_until_ready(timeout=5)
        # These workers intentionally form one masking cohort. Workers assigned
        # to different shards have independent Prepare cohorts and never apply
        # pairwise DH masks to each other.
        registration = client.register_worker(
            f"worker-{index}", EPOCH, chain_shard_index=0
        )
        assert registration.accepted is True
        clients.append(client)
    return server, clients


def _committed_update(worker_id: str, values: list[int]):
    salts = [hashlib.sha256(f"{worker_id}:{i}".encode()).digest()[:16] for i in range(len(values))]
    update_root = coordinate_merkle_root(values, salts)
    return salts, update_root


def _run_round(server, clients, vectors, *, opened_vectors=None):
    """Drive one full round; opened_vectors lets a test open values that differ
    from what was masked (an inconsistent submission)."""
    opened_vectors = opened_vectors or vectors
    committed = {}
    for index, client in enumerate(clients):
        worker_id = f"worker-{index}"
        salts, update_root = _committed_update(worker_id, opened_vectors[index])
        committed[worker_id] = (salts, update_root)
        client.submit_v2_vector(
            worker_id=worker_id,
            task_id=TASK_ID,
            epoch=EPOCH,
            shard_index=0,
            quantized_values=vectors[index],
            commitment_ref=update_root,
            chunk_size=2,
        )

    responses = []
    for index, client in enumerate(clients):
        worker_id = f"worker-{index}"
        seed = client.wait_for_round_sketch_seed(
            worker_id=worker_id, task_id=TASK_ID, epoch=EPOCH, timeout=5
        )
        salts, update_root = committed[worker_id]
        opening = build_sketch_opening(
            worker_id=worker_id,
            task_id=TASK_ID,
            epoch=EPOCH,
            shard_index=0,
            quantized_values=opened_vectors[index],
            salts=salts,
            update_root=update_root,
            sketch_seed=seed,
            sketch_dim=SKETCH_DIM,
        )
        responses.append(
            client.submit_sketch_opening(
                worker_id=worker_id, task_id=TASK_ID, epoch=EPOCH, opening=opening
            )
        )
    return responses


def test_two_worker_closed_loop_unmasks_and_updates_global_model():
    vectors = [
        [11, -22, 33, -4, 5, 60],
        [7, 8, -9, 10, -11, 12],
    ]
    server, clients = _start_stack(2, len(vectors[0]))
    try:
        _run_round(server, clients, vectors)

        result = server.service.v2_round_result(TASK_ID, EPOCH)
        assert result is not None
        expected_sum = [a + b for a, b in zip(*vectors)]
        assert result["aggregate_quantized"] == expected_sum
        scale = 2 * (1 << QUANT_BITS)
        assert result["mean_delta"] == pytest.approx([v / scale for v in expected_sum])

        # Both workers see the same accumulated global delta.
        for index, client in enumerate(clients):
            response = client.get_global_model(worker_id=f"worker-{index}", task_id=TASK_ID)
            assert response.rounds_aggregated == 1
            assert response.vector_length == len(expected_sum)
            assert list(response.accumulated_delta) == pytest.approx(
                [v / scale for v in expected_sum]
            )

        # Phase A anchor material: available in the result and over gRPC.
        for field in ("participant_set_hash", "transcript_hash", "aggregate_sketch_hash"):
            assert len(result[field]) == 32
        anchor = clients[0].get_round_anchor(
            worker_id="worker-0", task_id=TASK_ID, epoch=EPOCH
        )
        assert anchor.ready is True
        assert bytes(anchor.participant_set_hash) == result["participant_set_hash"]
        assert bytes(anchor.transcript_hash) == result["transcript_hash"]
        assert bytes(anchor.aggregate_sketch_hash) == result["aggregate_sketch_hash"]
        assert anchor.num_workers == 2
        not_ready = clients[0].get_round_anchor(
            worker_id="worker-0", task_id=TASK_ID, epoch=EPOCH + 1
        )
        assert not_ready.ready is False
    finally:
        server.stop()


def test_inconsistent_masked_vector_is_caught_by_sketch_audit():
    import grpc as grpc_module

    honest = [11, -22, 33, -4, 5, 60]
    # The sketch audit samples coordinates, so a cheat must differ at every
    # coordinate for the test to be deterministic: any sampled index catches it.
    cheat_masked = [v + 999 for v in honest]  # masks this...
    cheat_opened = list(honest)  # ...but committed/opens this
    server, clients = _start_stack(2, len(honest))
    try:
        with pytest.raises(grpc_module.RpcError) as excinfo:
            _run_round(
                server,
                clients,
                [honest, cheat_masked],
                opened_vectors=[honest, cheat_opened],
            )
        assert excinfo.value.code() == grpc_module.StatusCode.FAILED_PRECONDITION
        assert "sketch mismatch" in excinfo.value.details()
        assert server.service.v2_round_result(TASK_ID, EPOCH) is None
    finally:
        server.stop()


def test_opening_with_wrong_seed_is_rejected_after_round_seed_fixed():
    import grpc as grpc_module

    vectors = [[1, 2, 3, 4], [5, 6, 7, 8]]
    server, clients = _start_stack(2, 4)
    try:
        committed = {}
        for index, client in enumerate(clients):
            worker_id = f"worker-{index}"
            salts, update_root = _committed_update(worker_id, vectors[index])
            committed[worker_id] = (salts, update_root)
            client.submit_v2_vector(
                worker_id=worker_id,
                task_id=TASK_ID,
                epoch=EPOCH,
                shard_index=0,
                quantized_values=vectors[index],
                commitment_ref=update_root,
            )
        clients[0].wait_for_round_sketch_seed(
            worker_id="worker-0", task_id=TASK_ID, epoch=EPOCH, timeout=5
        )
        salts, update_root = committed["worker-0"]
        rogue = build_sketch_opening(
            worker_id="worker-0",
            task_id=TASK_ID,
            epoch=EPOCH,
            shard_index=0,
            quantized_values=vectors[0],
            salts=salts,
            update_root=update_root,
            sketch_seed=b"a" * 32,  # self-chosen, not the shared round seed
            sketch_dim=SKETCH_DIM,
        )
        with pytest.raises(grpc_module.RpcError) as excinfo:
            clients[0].submit_sketch_opening(
                worker_id="worker-0", task_id=TASK_ID, epoch=EPOCH, opening=rogue
            )
        assert excinfo.value.code() == grpc_module.StatusCode.FAILED_PRECONDITION
    finally:
        server.stop()


def test_global_model_pages_match_whole_vector_fetch():
    import grpc as grpc_module

    vectors = [
        [11, -22, 33, -4, 5, 60],
        [7, 8, -9, 10, -11, 12],
    ]
    server, clients = _start_stack(2, len(vectors[0]))
    try:
        _run_round(server, clients, vectors)

        whole = clients[0].get_global_model(worker_id="worker-0", task_id=TASK_ID)
        rounds, paged = clients[0].fetch_global_model(
            worker_id="worker-0", task_id=TASK_ID, page_size=2
        )
        assert rounds == whole.rounds_aggregated == 1
        assert paged == list(whole.accumulated_delta)
        assert len(paged) == whole.vector_length

        # A single bounded page returns the slice plus the full length.
        page = clients[0].get_global_model(
            worker_id="worker-0", task_id=TASK_ID, offset=4, limit=2
        )
        assert page.offset == 4
        assert list(page.accumulated_delta) == paged[4:6]
        assert page.vector_length == len(paged)

        with pytest.raises(grpc_module.RpcError) as excinfo:
            clients[0].get_global_model(
                worker_id="worker-0", task_id=TASK_ID, offset=len(paged) + 1, limit=1
            )
        assert excinfo.value.code() == grpc_module.StatusCode.OUT_OF_RANGE
    finally:
        server.stop()
