"""Evidence gate regressions: statistical labels never authorize mask recovery.

The retained S6b cache and all-shards barrier now hold/abort suspicious rounds;
only a cleared evidence verdict permits the unchanged cohort to aggregate.
"""

from __future__ import annotations

import hashlib
import json

import pytest

pytest.importorskip("grpc")
flchain_privacy = pytest.importorskip("flchain_privacy")
if not hasattr(flchain_privacy, "derive_x25519_mask_stream"):
    pytest.skip("Rust derive_x25519_mask_stream binding required", allow_module_level=True)

from flchain_fl.aggregator import AggregatorGrpcServer  # noqa: E402
from flchain_fl.sketch import coordinate_merkle_root  # noqa: E402
from flchain_fl.worker import AggregatorClient, build_sketch_opening  # noqa: E402

TASK_ID = 31
EPOCH = 4
QUANT_BITS = 16
SKETCH_DIM = 4

substrate = pytest.importorskip("flchain_fl._substrate")

ACCOUNTS = [substrate.Keypair.create_from_uri(f"//S6bWorker{i}") for i in range(4)]
PUBKEYS = [bytes(account.public_key) for account in ACCOUNTS]


def _start_stack(
    num_workers: int,
    vector_length: int,
    monkeypatch,
    wait="0",
    *,
    shard_indexes: list[int] | None = None,
):
    monkeypatch.setenv("AGGREGATOR_ENFORCE_EXCLUSION", "1")
    monkeypatch.setenv("AGGREGATOR_EXCLUSION_WAIT_SECONDS", wait)
    # The frozen Prepare cohort, not this legacy fold flag, must scope S6b.
    monkeypatch.setenv("FLCHAIN_SHARD_RANGES", "0")
    shard_indexes = shard_indexes or [0] * num_workers
    assert len(shard_indexes) == num_workers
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
        assert client.register_worker(
            f"worker-{index}",
            EPOCH,
            chain_pubkey=PUBKEYS[index],
            chain_shard_index=shard_indexes[index],
            registration_signer=ACCOUNTS[index].sign,
        ).accepted
        clients.append(client)
    return server, clients


def _submit(client, index: int, values: list[int], *, shard_index: int = 0):
    worker_id = f"worker-{index}"
    salts = [
        hashlib.sha256(f"{worker_id}:{i}".encode()).digest()[:16]
        for i in range(len(values))
    ]
    root = coordinate_merkle_root(values, salts)
    client.submit_v2_vector(
        worker_id=worker_id,
        task_id=TASK_ID,
        epoch=EPOCH,
        shard_index=shard_index,
        quantized_values=values,
        commitment_ref=root,
        chunk_size=2,
    )
    return salts, root


def _open(client, index, values, salts, root, seed, *, shard_index: int = 0):
    worker_id = f"worker-{index}"
    return client.submit_sketch_opening(
        worker_id=worker_id,
        task_id=TASK_ID,
        epoch=EPOCH,
        opening=build_sketch_opening(
            worker_id=worker_id,
            task_id=TASK_ID,
            epoch=EPOCH,
            shard_index=shard_index,
            quantized_values=values,
            salts=salts,
            update_root=root,
            sketch_seed=seed,
            sketch_dim=SKETCH_DIM,
        ),
    )


def test_statistical_anomaly_never_creates_a_dropout_plan(monkeypatch):
    vectors = [[1, 2, 3, 4], [5, 6, 7, 8], [999] * 4]
    server, clients = _start_stack(3, 4, monkeypatch)
    try:
        server.service.set_round_exclusion(TASK_ID, [PUBKEYS[2]], shard_index=0, known=True)
        for index in range(3):
            _submit(clients[index], index, vectors[index])
        for index in range(3):
            reply = clients[index].get_round_sketch_seed(worker_id=f"worker-{index}", task_id=TASK_ID, epoch=EPOCH)
            assert not reply.ready
            assert not reply.dropped_worker_ids
        assert server.service.v2_round_result(TASK_ID, EPOCH) is None
    finally:
        server.stop()


def test_anomalous_sibling_shard_cannot_be_silently_removed(monkeypatch):
    server, clients = _start_stack(4, 4, monkeypatch, shard_indexes=[0, 0, 0, 1])
    try:
        server.service.set_round_exclusion(TASK_ID, [], shard_index=0, known=True)
        server.service.set_round_exclusion(TASK_ID, [PUBKEYS[3]], shard_index=1, known=True)
        for index in (0, 1, 3, 2):
            _submit(clients[index], index, [index + 1] * 4, shard_index=1 if index == 3 else 0)
        assert not clients[0].get_round_sketch_seed(worker_id="worker-0", task_id=TASK_ID, epoch=EPOCH).ready
        assert server.service.v2_round_result(TASK_ID, EPOCH) is None
    finally:
        server.stop()


def test_mass_exclusion_stalls_the_round_instead_of_folding_a_rump(monkeypatch):
    """A statistic that flags most of the cohort is far likelier to be
    miscalibrated than to have caught a majority attack. Below the dropout
    quorum the round must stall, not fold a 1-worker "aggregate"."""
    vectors = [[1, 2, 3, 4], [5, 6, 7, 8], [9, 10, 11, 12]]
    server, clients = _start_stack(3, 4, monkeypatch)
    try:
        server.service.set_round_exclusion(
            TASK_ID, [PUBKEYS[1], PUBKEYS[2]], shard_index=0, known=True
        )
        for i in range(3):
            _submit(clients[i], i, vectors[i])

        response = clients[0].get_round_sketch_seed(
            worker_id="worker-0", task_id=TASK_ID, epoch=EPOCH
        )
        assert response.ready is False  # survivors under quorum: no seed
        assert server.service.v2_round_result(TASK_ID, EPOCH) is None
    finally:
        server.stop()


def test_the_round_waits_for_a_pending_verdict_then_applies_it(monkeypatch):
    """The bounded wait: when the last chunk lands before the chain has
    decided, the seed must NOT be fixed yet — fixing it freezes the survivor
    set and closes the only window in which exclusion can be applied."""
    vectors = [[1, 2, 3, 4], [5, 6, 7, 8], [900, 900, 900, 900]]
    server, clients = _start_stack(3, 4, monkeypatch, wait="30")
    try:
        server.service.set_round_exclusion(
            TASK_ID, [], shard_index=0, known=False
        )
        committed = [_submit(clients[i], i, vectors[i]) for i in range(3)]

        # Everyone uploaded, but the chain has not spoken: no seed.
        assert (
            clients[0]
            .get_round_sketch_seed(worker_id="worker-0", task_id=TASK_ID, epoch=EPOCH)
            .ready
            is False
        )

        server.service.set_round_exclusion(
            TASK_ID, [], shard_index=0, known=True
        )

        seed, dropped = clients[0].wait_for_round_sketch(
            worker_id="worker-0", task_id=TASK_ID, epoch=EPOCH, timeout=5
        )
        assert dropped == []
        assert seed  # the verdict arrived and the round resumed

        for index in (0, 1, 2):
            salts, root = committed[index]
            _open(clients[index], index, vectors[index], salts, root, seed)

        result = server.service.v2_round_result(TASK_ID, EPOCH)
        assert result["aggregate_quantized"] == [
            sum(values) for values in zip(*vectors)
        ]
    finally:
        server.stop()


def test_a_verdict_that_never_arrives_degrades_to_observe_only(monkeypatch, tmp_path):
    """Liveness beats enforcement at the margin: an exclusion that never
    lands must not wedge the round forever. It folds unexcluded, and says so
    in the ops report — the reward-side consequence of RoundExcluded is
    on-chain and applies either way."""
    vectors = [[1, 2, 3, 4], [5, 6, 7, 8], [9, 10, 11, 12]]
    ops_path = tmp_path / "ops.json"
    monkeypatch.setenv("FLCHAIN_OPS_REPORT_PATH", str(ops_path))
    server, clients = _start_stack(3, 4, monkeypatch)  # wait = 0s
    try:
        committed = [_submit(clients[i], i, vectors[i]) for i in range(3)]
        seed, dropped = clients[0].wait_for_round_sketch(
            worker_id="worker-0", task_id=TASK_ID, epoch=EPOCH, timeout=5
        )
        assert dropped == []  # no verdict ever cached: nobody excluded

        for index in range(3):
            salts, root = committed[index]
            _open(clients[index], index, vectors[index], salts, root, seed)

        result = server.service.v2_round_result(TASK_ID, EPOCH)
        assert result["survivors"] == ["worker-0", "worker-1", "worker-2"]
        report = json.loads(ops_path.read_text())
        assert report["summary"]["exclusion_verdict_missing"] >= 1
    finally:
        server.stop()
