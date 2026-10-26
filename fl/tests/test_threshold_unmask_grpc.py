"""Live-gRPC protocol-v6 threshold-unmask integration tests.

These tests exercise the worker client and aggregator server through real
loopback gRPC channels.  Direct service inspection is limited to asserting
the relay/ACK state and recovered secret classes; all protocol transitions
are driven by RPCs (apart from the documented embedded-test plan hook).
"""

from __future__ import annotations

import hashlib
import threading
import time
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from types import SimpleNamespace
from typing import Any

import pytest

pytest.importorskip("grpc")
pytest.importorskip("cryptography")
flchain_privacy = pytest.importorskip("flchain_privacy")
if not all(
    hasattr(flchain_privacy, name)
    for name in (
        "sign_key_share_v2",
        "verify_key_share_v2",
        "reconstruct_threshold_secret_v2",
    )
):
    pytest.skip("protocol-v6 PyO3 bindings are required", allow_module_level=True)

import grpc

from flchain_fl.aggregator import AggregatorGrpcServer
from flchain_fl.proto import worker_pb2
from flchain_fl.sketch import coordinate_merkle_root
from flchain_fl.gradient_quantizer import GradientQuantizer
from flchain_fl.round_commitment import build_commitment_bundle
from flchain_fl.worker import AggregatorClient, build_sketch_opening

EPOCH = 41
SHARD_INDEX = 0
QUANTIZATION_BITS = 16
SKETCH_DIM = 4
VECTOR_LENGTH = 6
WORKER_IDS = ("worker-0", "worker-1", "worker-2")



class _BundleBuilder:
    """Stand-in for the VSSProver removed in protocol 9 (ADR 0055)."""

    def commit_and_prove(
        self,
        *,
        gradient_norm,
        shard_index,
        dp_noise_seed,
        dp_sigma,
        proof_context=None,
        dp_policy=None,
    ):
        return build_commitment_bundle(
            quantized_norm=GradientQuantizer(quantization_bits=16).quantize_norm(
                gradient_norm
            ),
            shard_index=shard_index,
            dp_noise_seed=dp_noise_seed,
            dp_sigma=dp_sigma,
            dp_policy=dp_policy,
            proof_worker=b"" if proof_context is None else bytes(proof_context.worker),
        )


class _ReceiptSigner:
    public_key = b"r" * 32

    @staticmethod
    def sign(digest: bytes) -> bytes:
        return hashlib.sha256(b"threshold-receipt" + bytes(digest)).digest() * 2


class _ChangingReceiptSigner:
    public_key = b"r" * 32

    def __init__(self) -> None:
        self.calls = 0
        self._lock = threading.Lock()

    def sign(self, digest: bytes) -> bytes:
        with self._lock:
            self.calls += 1
            nonce = self.calls
        return hashlib.sha256(
            b"changing-threshold-receipt"
            + nonce.to_bytes(8, "big")
            + bytes(digest)
        ).digest() * 2


class _ThresholdChain:
    def __init__(self) -> None:
        self.commitments: dict[tuple[int, bytes, int, int], dict[str, Any]] = {}
        self.outcomes: dict[tuple[int, int, int], dict[str, Any]] = {}

    @staticmethod
    def get_task_shard_workers(_task_id: int, _shard_index: int):
        # These tests exercise the local scheduler fallback; finalized vector
        # commitments below are still exact and authoritative for receipts.
        return None

    def get_vector_commitment(
        self, task_id: int, worker_identity: bytes, epoch: int, shard_index: int
    ):
        return self.commitments.get(
            (int(task_id), bytes(worker_identity), int(epoch), int(shard_index))
        )

    def get_finalized_round_outcome(
        self, task_id: int, round_id: int, *, shard_index: int = 0
    ):
        return self.outcomes.get(
            (int(task_id), int(shard_index), int(round_id))
        )


def _completion_identity(worker_id: str) -> bytes:
    return hashlib.sha256(b"threshold-completion:" + worker_id.encode()).digest()


@pytest.fixture(autouse=True)
def enable_threshold_unmask(monkeypatch, tmp_path):
    monkeypatch.setenv("FLCHAIN_THRESHOLD_UNMASK", "1")
    monkeypatch.setenv("FLCHAIN_DEPLOYMENT_MODE", "local")
    monkeypatch.setenv("FLCHAIN_SHARD_RANGES", "0")
    monkeypatch.setenv(
        "FLCHAIN_UNMASK_RELAY_STATE_FILE",
        str(tmp_path / "relay-state" / "state.json"),
    )


def _parallel(calls: list[Callable[[], Any]]) -> list[Any]:
    with ThreadPoolExecutor(max_workers=len(calls)) as executor:
        futures = [executor.submit(call) for call in calls]
        return [future.result(timeout=30) for future in futures]


def _start_stack(
    tmp_path,
    *,
    deadline: float | None,
    chain_reader: _ThresholdChain | None = None,
    receipt_signer: Any | None = None,
):
    chain_reader = chain_reader or _ThresholdChain()
    server = AggregatorGrpcServer(
        port=0,
        min_steps=1,
        max_workers=16,
        secure_agg_protocol="dh",
        v2_vector_length=VECTOR_LENGTH,
        v2_sketch_dim=SKETCH_DIM,
        v2_quantization_bits=QUANTIZATION_BITS,
        v2_round_deadline_seconds=deadline,
        state_file=str(tmp_path / "aggregator-model" / "global-model.json"),
        round_state_file=str(
            tmp_path / "aggregator-rounds" / "active-rounds.sqlite3"
        ),
        chain_reader=chain_reader,
        receipt_signer=receipt_signer or _ReceiptSigner(),
    )
    bound_port = server.start()
    clients: list[AggregatorClient] = []
    try:
        for index, worker_id in enumerate(WORKER_IDS):
            client = AggregatorClient(
                f"127.0.0.1:{bound_port}",
                secure_agg_protocol="dh",
                rpc_timeout_seconds=5,
                max_retries=0,
                threshold_state_dir=str(tmp_path / f"client-{index}"),
            )
            client.wait_until_ready(timeout=5)
            registration = client.register_worker(
                worker_id,
                EPOCH,
                chain_shard_index=SHARD_INDEX,
            )
            assert registration.accepted is True
            clients.append(client)
    except Exception:
        for client in clients:
            client.close()
        server.stop(0)
        raise
    return server, clients


def _close_stack(server, clients) -> None:
    for client in clients:
        client.close()
    server.stop(0)


def _prepare_share_barrier(server, clients, *, task_id: int):
    # Presence matters: protocol round/attempt 0/0 is valid, but a missing
    # context is never completion-receipt authority.
    server.service.set_receipt_context(
        task_id, 0, 0, shard_index=SHARD_INDEX, task_epoch=EPOCH
    )
    exchange_events: dict[str, list[dict[str, Any]]] = {
        worker_id: [] for worker_id in WORKER_IDS
    }
    for worker_id, client in zip(WORKER_IDS, clients, strict=True):
        original = client._stub.ExchangeThresholdShares

        def observed_exchange(
            request,
            *args,
            _original=original,
            _events=exchange_events[worker_id],
            **kwargs,
        ):
            response = _original(request, *args, **kwargs)
            _events.append(
                {
                    "uploads": len(request.uploads),
                    "persisted": len(request.persisted_envelope_hashes),
                    "relayed": len(response.shares_for_holder),
                    "accepted": len(response.accepted_envelope_hashes),
                    "barrier_ready": bool(response.barrier_ready),
                }
            )
            return response

        client._stub.ExchangeThresholdShares = observed_exchange

    states = _parallel(
        [
            lambda client=client, worker_id=worker_id: client.prepare_threshold_unmask(
                worker_id=worker_id,
                task_id=task_id,
                epoch=EPOCH,
                shard_index=SHARD_INDEX,
                timeout=15,
                poll_interval=0.01,
            )
            for worker_id, client in zip(WORKER_IDS, clients, strict=True)
        ]
    )
    assert len({int(state["context_id"]) for state in states}) == 1
    assert all(state["barrier_ready"] for state in states)
    assert all(len(state["received"]) == 4 for state in states)
    for state in states:
        assert {kind for _dealer, kind in state["received"]} == {
            int(worker_pb2.PAIRWISE_DH_SK),
            int(worker_pb2.SELF_MASK_SEED),
        }
    # Every worker uploads two secret classes to each of two other holders,
    # receives four opaque relays, then exits only after a globally-ready ACK.
    for events in exchange_events.values():
        assert events
        assert sum(event["accepted"] for event in events) == 4
        assert max(event["relayed"] for event in events) == 4
        assert events[-1]["barrier_ready"] is True
    assert any(
        not event["barrier_ready"]
        for events in exchange_events.values()
        for event in events
    )
    return states


def _assert_relay_and_ack_state(server, context_id: int) -> None:
    state = server.service._threshold_contexts[context_id]
    assert len(state["envelopes"]) == 12
    assert {kind for _dealer, _holder, kind in state["envelopes"]} == {
        int(worker_pb2.PAIRWISE_DH_SK),
        int(worker_pb2.SELF_MASK_SEED),
    }
    assert all(len(hashes) == 4 for hashes in state["persisted"].values())
    # The aggregator relay retains the opaque canonical ciphertext envelope,
    # never the plaintext Shamir share or dealer signature.
    assert all(
        "share" not in envelope and "signature" not in envelope
        for envelope in state["envelopes"].values()
    )


def _commitment(worker_id: str, values: list[int]) -> tuple[list[bytes], bytes]:
    salts = [
        hashlib.sha256(f"{worker_id}:{index}".encode()).digest()[:16]
        for index in range(len(values))
    ]
    return salts, coordinate_merkle_root(values, salts)


def _submit_vectors(
    server,
    clients,
    *,
    task_id: int,
    vectors: list[list[int]],
    active_indexes: tuple[int, ...],
):
    committed = {
        index: _commitment(WORKER_IDS[index], vectors[index])
        for index in active_indexes
    }
    prepared = _parallel(
        [
            lambda index=index: clients[index].prepare_v2_payload(
                worker_id=WORKER_IDS[index],
                task_id=task_id,
                epoch=EPOCH,
                shard_index=SHARD_INDEX,
                quantized_values=vectors[index],
                chunk_size=2,
                timeout=10,
                poll_interval=0.01,
            )
            for index in active_indexes
        ]
    )
    for index, payload in zip(active_indexes, prepared, strict=True):
        salts, update_root = committed[index]
        committed[index] = (salts, update_root, payload)
        worker_id = WORKER_IDS[index]
        identity = _completion_identity(worker_id)
        chain = server.service._chain_reader
        assert isinstance(chain, _ThresholdChain)
        record = {
            "worker_id": worker_id,
            "worker": identity,
            "epoch": EPOCH,
            "shard_index": SHARD_INDEX,
            "update_root": update_root,
            "masked_payload_hash": bytes(payload["masked_payload_hash"]),
            "vector_meta": {
                "vector_len": VECTOR_LENGTH,
                "chunk_count": len(payload["chunks"]),
                "payload_root": bytes(payload["payload_root"]),
            },
        }
        # Chunk admission still uses the local worker-id fallback because the
        # threshold key bundle was frozen before a chain receipt identity was
        # attached. Completion signing attaches that identity only after all
        # worker-side threshold retries are done.
        chain.commitments[
            (task_id, worker_id.encode(), EPOCH, SHARD_INDEX)
        ] = record
        chain.commitments[(task_id, identity, EPOCH, SHARD_INDEX)] = record
        assert (
            clients[index].submit_v2_vector(
                worker_id=worker_id,
                task_id=task_id,
                epoch=EPOCH,
                shard_index=SHARD_INDEX,
                quantized_values=vectors[index],
                commitment_ref=update_root,
                chunk_size=2,
                prepared_payload=payload,
            )
            == 3
        )
    return committed


def _freeze_plan(
    server,
    client,
    *,
    task_id: int,
    context_id: int,
    survivors: set[str],
    dropped: set[str],
):
    finality_reference = hashlib.sha256(
        f"finalized:{task_id}:{sorted(survivors)}".encode()
    ).digest()
    server.service.set_threshold_unmask_plan(
        context_id,
        survivors=survivors,
        dropped=dropped,
        finality_reference=finality_reference,
    )
    plan = client._stub.GetThresholdUnmaskPlan(
        worker_pb2.GetThresholdUnmaskPlanRequest(
            worker_id=next(iter(sorted(survivors))),
            task_id=task_id,
            epoch=EPOCH,
            shard_index=SHARD_INDEX,
            protocol_version=8,
            context_id=context_id,
        )
    )
    assert plan.ready is True
    assert plan.immutable is True
    assert set(plan.survivor_worker_ids) == survivors
    assert set(plan.dropped_worker_ids) == dropped
    assert len(plan.plan_hash) == 32
    return plan


def _seed_relay_only_scalar_contributions(server, *, task_id: int) -> None:
    """Give reveal-only tests a completed data-plane admission boundary."""

    server.service._submissions_by_round[(task_id, EPOCH)] = {
        worker_id: {"worker_id": worker_id} for worker_id in WORKER_IDS
    }


def _assert_plan_is_frozen(server, context_id: int, *, survivors: set[str]) -> None:
    replacement_survivors = set(WORKER_IDS) - {WORKER_IDS[-1]}
    replacement_dropped = {WORKER_IDS[-1]}
    if replacement_survivors == survivors:
        replacement_survivors = set(WORKER_IDS)
        replacement_dropped = set()
    with pytest.raises(ValueError, match="immutable"):
        server.service.set_threshold_unmask_plan(
            context_id,
            survivors=replacement_survivors,
            dropped=replacement_dropped,
            finality_reference=b"d" * 32,
        )


def _reveal_for(
    round_state: dict[str, Any],
    *,
    dealer_id: str,
    proto_kind: int,
    holder_worker_id: str = WORKER_IDS[0],
    share_override: bytes | None = None,
) -> Any:
    own = round_state["participants_by_id"][holder_worker_id]
    package = round_state["received"][(dealer_id, int(proto_kind))]
    return worker_pb2.ThresholdShareReveal(
        dealer_worker_id=dealer_id,
        holder_worker_id=holder_worker_id,
        holder_id=int(own["holder_id"]),
        secret_kind=int(proto_kind),
        share=(
            bytes(package["share"]) if share_override is None else bytes(share_override)
        ),
        dealer_signature=bytes(package["signature"]),
        envelope_hash=bytes(package["envelope_hash"]),
    )


def _reveal_request(
    *,
    task_id: int,
    context_id: int,
    plan_hash: bytes,
    reveal,
    worker_id: str = WORKER_IDS[0],
):
    return worker_pb2.RevealThresholdSharesRequest(
        worker_id=worker_id,
        task_id=task_id,
        epoch=EPOCH,
        shard_index=SHARD_INDEX,
        protocol_version=8,
        context_id=context_id,
        plan_hash=bytes(plan_hash),
        reveals=[reveal],
    )


def _submit_openings(
    server,
    clients,
    *,
    task_id: int,
    vectors: list[list[int]],
    committed: dict[int, tuple[list[bytes], bytes]],
    active_indexes: tuple[int, ...],
    sketch_seed: bytes,
) -> None:
    for index in active_indexes:
        salts, update_root, payload = committed[index]
        opening = build_sketch_opening(
            worker_id=WORKER_IDS[index],
            task_id=task_id,
            epoch=EPOCH,
            shard_index=SHARD_INDEX,
            quantized_values=vectors[index],
            salts=salts,
            update_root=update_root,
            sketch_seed=sketch_seed,
            sketch_dim=SKETCH_DIM,
        )
        worker_record = server.service._workers_by_epoch[EPOCH][WORKER_IDS[index]]
        worker_record.chain_pubkey = _completion_identity(WORKER_IDS[index])
        try:
            response = clients[index].submit_sketch_opening(
                worker_id=WORKER_IDS[index],
                task_id=task_id,
                epoch=EPOCH,
                opening=opening,
                payload_root=bytes(payload["payload_root"]),
                masked_payload_hash=bytes(payload["masked_payload_hash"]),
            )
        finally:
            # The threshold context was deliberately frozen in local mode
            # without a chain key. Keep later key-bundle retries on that same
            # context while the completion receipt remains independently
            # bound to the temporary finalized worker identity above.
            worker_record.chain_pubkey = b""
        assert response.accepted is True


def _assert_correct_vector_result(
    server,
    *,
    task_id: int,
    vectors: list[list[int]],
    active_indexes: tuple[int, ...],
) -> None:
    result = server.service.v2_round_result(task_id, EPOCH)
    assert result is not None
    expected_sum = [
        sum(vectors[index][coordinate] for index in active_indexes)
        for coordinate in range(VECTOR_LENGTH)
    ]
    assert result["aggregate_quantized"] == expected_sum
    assert result["survivors"] == sorted(WORKER_IDS[index] for index in active_indexes)
    assert result["dropped"] == sorted(set(WORKER_IDS) - set(result["survivors"]))
    scale = len(active_indexes) * (1 << QUANTIZATION_BITS)
    assert result["mean_delta"] == pytest.approx(
        [value / scale for value in expected_sum]
    )


def test_live_grpc_threshold_unmask_all_workers_survive(tmp_path):
    task_id = 611
    vectors = [
        [11, -22, 33, -44, 55, -66],
        [7, 8, -9, 10, -11, 12],
        [-5, 14, 3, 21, -8, 1],
    ]
    server, clients = _start_stack(tmp_path, deadline=0.2)
    try:
        threshold_states = _prepare_share_barrier(server, clients, task_id=task_id)
        context_id = int(threshold_states[0]["context_id"])
        _assert_relay_and_ack_state(server, context_id)

        active = (0, 1, 2)
        committed = _submit_vectors(
            server,
            clients,
            task_id=task_id,
            vectors=vectors,
            active_indexes=active,
        )
        sketch_seed, dropped = clients[0].wait_for_round_sketch(
            worker_id=WORKER_IDS[0],
            task_id=task_id,
            epoch=EPOCH,
            timeout=5,
            interval=0.01,
        )
        assert dropped == []

        survivors = set(WORKER_IDS)
        early_finality = hashlib.sha256(
            f"finalized:{task_id}:{sorted(survivors)}".encode()
        ).digest()
        server.service.set_threshold_unmask_plan(
            context_id,
            survivors=survivors,
            dropped=set(),
            finality_reference=early_finality,
        )
        before_openings = clients[0]._stub.GetThresholdUnmaskPlan(
            worker_pb2.GetThresholdUnmaskPlanRequest(
                worker_id=WORKER_IDS[0],
                task_id=task_id,
                epoch=EPOCH,
                shard_index=SHARD_INDEX,
                protocol_version=8,
                context_id=context_id,
            )
        )
        assert before_openings.ready is False
        assert "durable sketch openings" in before_openings.message
        _submit_openings(
            server,
            clients,
            task_id=task_id,
            vectors=vectors,
            committed=committed,
            active_indexes=active,
            sketch_seed=sketch_seed,
        )
        plan = _freeze_plan(
            server,
            clients[0],
            task_id=task_id,
            context_id=context_id,
            survivors=survivors,
            dropped=set(),
        )
        _assert_plan_is_frozen(server, context_id, survivors=survivors)
        responses = [
            client.reveal_threshold_shares(
                worker_id=worker_id,
                task_id=task_id,
                epoch=EPOCH,
                shard_index=SHARD_INDEX,
                timeout=5,
                poll_interval=0.01,
            )
            for worker_id, client in zip(WORKER_IDS, clients, strict=True)
        ]
        assert responses[-1].complete is True
        recovered = server.service._threshold_contexts[context_id]
        assert recovered["recovery_complete"] is True
        assert set(recovered["recovered_self"]) == survivors
        assert recovered["recovered_pairwise"] == {}
        assert recovered["plan"]["plan_hash"] == bytes(plan.plan_hash)

        _assert_correct_vector_result(
            server,
            task_id=task_id,
            vectors=vectors,
            active_indexes=active,
        )
    finally:
        _close_stack(server, clients)


def test_live_grpc_threshold_unmask_one_dropout_and_rejects_bypasses(tmp_path):
    task_id = 612
    vectors = [
        [101, -202, 303, -404, 505, -606],
        [-17, 28, 39, -40, 51, 62],
        [999, 999, 999, 999, 999, 999],  # dropped: never uploaded
    ]
    server, clients = _start_stack(tmp_path, deadline=0.1)
    try:
        threshold_states = _prepare_share_barrier(server, clients, task_id=task_id)
        context_id = int(threshold_states[0]["context_id"])
        _assert_relay_and_ack_state(server, context_id)

        active = (0, 1)
        _submit_vectors(
            server,
            clients,
            task_id=task_id,
            vectors=vectors,
            active_indexes=active,
        )
        # n=3 uses a 2-share reconstruction threshold. Freezing only two
        # survivors would leave one holder after a post-plan outage, so the
        # aggregator must keep the round pending instead of freezing an
        # unauthorizable survivor partition.
        time.sleep(0.15)
        pending_seed = clients[0].get_round_sketch_seed(
            worker_id=WORKER_IDS[0],
            task_id=task_id,
            epoch=EPOCH,
        )
        assert pending_seed.ready is False

        survivors = {WORKER_IDS[0], WORKER_IDS[1]}
        dropped_set = {WORKER_IDS[2]}
        with pytest.raises(ValueError, match="post-plan survivor outage"):
            server.service.set_threshold_unmask_plan(
                context_id,
                survivors=survivors,
                dropped=dropped_set,
                finality_reference=b"f" * 32,
            )
        # No secret class becomes authorized from an undersized release plan.
        assert server.service._threshold_contexts[context_id]["plan"] is None
        assert server.service._threshold_contexts[context_id]["reveals"] == {}
    finally:
        _close_stack(server, clients)


def test_restart_after_frozen_plan_uses_offline_survivor_durable_data(tmp_path):
    """A survivor may be offline after its chunks/opening were acknowledged."""

    task_id = 614
    vectors = [
        [31, -42, 53, -64, 75, -86],
        [-9, 18, -27, 36, -45, 54],
        [7, -14, 21, -28, 35, -42],
    ]
    server, clients = _start_stack(tmp_path, deadline=0.1)
    chain_reader = server.service._chain_reader
    duplicate_chunk = None
    committed = {}
    sketch_seed = b""
    try:
        threshold_states = _prepare_share_barrier(server, clients, task_id=task_id)
        context_id = int(threshold_states[0]["context_id"])
        active = (0, 1, 2)
        committed = _submit_vectors(
            server,
            clients,
            task_id=task_id,
            vectors=vectors,
            active_indexes=active,
        )
        sketch_seed, dropped = clients[0].wait_for_round_sketch(
            worker_id=WORKER_IDS[0],
            task_id=task_id,
            epoch=EPOCH,
            timeout=5,
            interval=0.01,
        )
        assert dropped == []
        # Every survivor publishes its opening before the release plan. Once
        # worker-1 goes offline, those acknowledged bytes must remain usable.
        _submit_openings(
            server,
            clients,
            task_id=task_id,
            vectors=vectors,
            committed=committed,
            active_indexes=active,
            sketch_seed=sketch_seed,
        )
        _freeze_plan(
            server,
            clients[0],
            task_id=task_id,
            context_id=context_id,
            survivors=set(WORKER_IDS),
            dropped=set(),
        )
        # worker-1 is now offline. Persist one holder's share batch before
        # the crash; worker-0 supplies the second batch after restart.
        clients[2].reveal_threshold_shares(
            worker_id=WORKER_IDS[2],
            task_id=task_id,
            epoch=EPOCH,
            shard_index=SHARD_INDEX,
            timeout=5,
            poll_interval=0.01,
        )
        assert server.service._threshold_contexts[context_id].get(
            "recovery_complete", False
        ) is False

        durable = server.service._round_state_store.load()
        active_round = next(
            item for item in durable if (item.task_id, item.epoch) == (task_id, EPOCH)
        )
        for encoded in active_round.chunks:
            candidate = worker_pb2.GradientChunkRequest()
            candidate.ParseFromString(encoded)
            if candidate.worker_id == WORKER_IDS[0]:
                duplicate_chunk = candidate
                break
        assert duplicate_chunk is not None
    finally:
        _close_stack(server, clients)

    # Restart only worker-0. worker-1 remains offline for the rest of the
    # round; its journaled bytes are nevertheless sufficient to finalize.
    restarted = AggregatorGrpcServer(
        port=0,
        min_steps=1,
        max_workers=8,
        secure_agg_protocol="dh",
        v2_vector_length=VECTOR_LENGTH,
        v2_sketch_dim=SKETCH_DIM,
        v2_quantization_bits=QUANTIZATION_BITS,
        v2_round_deadline_seconds=0.1,
        state_file=str(tmp_path / "aggregator-model" / "global-model.json"),
        round_state_file=str(
            tmp_path / "aggregator-rounds" / "active-rounds.sqlite3"
        ),
        chain_reader=chain_reader,
        receipt_signer=_ReceiptSigner(),
    )
    port = restarted.start()
    client = AggregatorClient(
        f"127.0.0.1:{port}",
        secure_agg_protocol="dh",
        rpc_timeout_seconds=5,
        max_retries=0,
        threshold_state_dir=str(tmp_path / "client-0"),
    )
    try:
        client.wait_until_ready(timeout=5)
        restarted.service.set_receipt_context(
            task_id, 0, 0, shard_index=SHARD_INDEX, task_epoch=EPOCH
        )
        assert client.register_worker(
            WORKER_IDS[0],
            EPOCH,
            chain_shard_index=SHARD_INDEX,
        ).accepted
        replay = client._stub.SubmitGradientChunk(duplicate_chunk)
        assert replay.accepted is True
        assert replay.chunks_received == 3

        salts, update_root, payload = committed[0]
        opening = build_sketch_opening(
            worker_id=WORKER_IDS[0],
            task_id=task_id,
            epoch=EPOCH,
            shard_index=SHARD_INDEX,
            quantized_values=vectors[0],
            salts=salts,
            update_root=update_root,
            sketch_seed=sketch_seed,
            sketch_dim=SKETCH_DIM,
        )
        restarted_worker = restarted.service._workers_by_epoch[EPOCH][WORKER_IDS[0]]
        restarted_worker.chain_pubkey = _completion_identity(WORKER_IDS[0])
        try:
            assert client.submit_sketch_opening(
                worker_id=WORKER_IDS[0],
                task_id=task_id,
                epoch=EPOCH,
                opening=opening,
                payload_root=bytes(payload["payload_root"]),
                masked_payload_hash=bytes(payload["masked_payload_hash"]),
            ).accepted
        finally:
            restarted_worker.chain_pubkey = b""
        assert client.reveal_threshold_shares(
            worker_id=WORKER_IDS[0],
            task_id=task_id,
            epoch=EPOCH,
            shard_index=SHARD_INDEX,
            timeout=5,
            poll_interval=0.01,
        ).complete
        _assert_correct_vector_result(
            restarted,
            task_id=task_id,
            vectors=vectors,
            active_indexes=(0, 1, 2),
        )
        stored = restarted.service._round_state_store.load()
        completed = next(
            item for item in stored if (item.task_id, item.epoch) == (task_id, EPOCH)
        )
        assert completed.status == "complete"
        assert completed.chunks == ()
        assert completed.openings == ()
        assert len(completed.completions) == len(WORKER_IDS)
    finally:
        client.close()
        restarted.stop(0)


def test_completion_response_loss_rolls_attempt_and_replays_after_restart(tmp_path):
    """Attempt rollover appends evidence and exact-replays the current receipt."""

    task_id = 617
    vectors = [
        [2, -4, 6, -8, 10, -12],
        [3, 6, 9, 12, 15, 18],
        [-5, 10, -15, 20, -25, 30],
    ]
    server, clients = _start_stack(tmp_path, deadline=None)
    chain_reader = server.service._chain_reader
    request = None
    response_b = None
    payload = None
    try:
        _prepare_share_barrier(server, clients, task_id=task_id)
        committed = _submit_vectors(
            server,
            clients,
            task_id=task_id,
            vectors=vectors,
            active_indexes=(0, 1, 2),
        )
        seed, dropped = clients[0].wait_for_round_sketch(
            worker_id=WORKER_IDS[0],
            task_id=task_id,
            epoch=EPOCH,
            timeout=5,
            interval=0.01,
        )
        assert dropped == []
        salts, update_root, payload = committed[0]
        opening = build_sketch_opening(
            worker_id=WORKER_IDS[0],
            task_id=task_id,
            epoch=EPOCH,
            shard_index=SHARD_INDEX,
            quantized_values=vectors[0],
            salts=salts,
            update_root=update_root,
            sketch_seed=seed,
            sketch_dim=SKETCH_DIM,
        )
        request = worker_pb2.SketchOpeningRequest(
            worker_id=WORKER_IDS[0],
            task_id=task_id,
            epoch=EPOCH,
            opening=opening,
        )
        worker = server.service._workers_by_epoch[EPOCH][WORKER_IDS[0]]
        worker.chain_pubkey = _completion_identity(WORKER_IDS[0])
        response_a = clients[0]._stub.SubmitSketchOpening(request)
        assert response_a.completion_receipt is True
        assert (response_a.receipt_round_id, response_a.receipt_attempt) == (0, 0)

        # Model a lost A response followed by a chain timeout/crank to B.
        server.service.set_receipt_context(
            task_id, 0, 1, shard_index=SHARD_INDEX, task_epoch=EPOCH
        )
        response_b = clients[0]._stub.SubmitSketchOpening(request)
        assert response_b.completion_receipt is True
        assert (response_b.receipt_round_id, response_b.receipt_attempt) == (0, 1)
        assert bytes(response_b.receipt_signature) != bytes(
            response_a.receipt_signature
        )
        durable = server.service._round_state_store.load()
        active = next(
            item for item in durable if (item.task_id, item.epoch) == (task_id, EPOCH)
        )
        assert len(active.completions) == 2
    finally:
        _close_stack(server, clients)

    assert request is not None and response_b is not None and payload is not None
    restarted = AggregatorGrpcServer(
        port=0,
        min_steps=1,
        max_workers=8,
        secure_agg_protocol="dh",
        v2_vector_length=VECTOR_LENGTH,
        v2_sketch_dim=SKETCH_DIM,
        v2_quantization_bits=QUANTIZATION_BITS,
        state_file=str(tmp_path / "aggregator-model" / "global-model.json"),
        round_state_file=str(
            tmp_path / "aggregator-rounds" / "active-rounds.sqlite3"
        ),
        chain_reader=chain_reader,
        receipt_signer=_ReceiptSigner(),
    )
    port = restarted.start()
    client = AggregatorClient(
        f"127.0.0.1:{port}",
        secure_agg_protocol="dh",
        rpc_timeout_seconds=5,
        max_retries=0,
        threshold_state_dir=str(tmp_path / "rollover-client"),
    )
    try:
        client.wait_until_ready(timeout=5)
        restarted.service.set_receipt_context(
            task_id, 0, 1, shard_index=SHARD_INDEX, task_epoch=EPOCH
        )
        assert client.register_worker(
            WORKER_IDS[0], EPOCH, chain_shard_index=SHARD_INDEX
        ).accepted
        worker = restarted.service._workers_by_epoch[EPOCH][WORKER_IDS[0]]
        worker.chain_pubkey = _completion_identity(WORKER_IDS[0])
        replay = client._stub.SubmitSketchOpening(request)
        assert replay.SerializeToString(deterministic=True) == (
            response_b.SerializeToString(deterministic=True)
        )
        restarted.service.set_receipt_context(
            task_id, 1, 0, shard_index=SHARD_INDEX, task_epoch=EPOCH + 1
        )
        chain_reader.outcomes[(task_id, SHARD_INDEX, 0)] = {
            "round_id": 0,
            "attempt": 1,
            "shard_index": SHARD_INDEX,
            "task_epoch": EPOCH + 1,
            "phase": "Finalized",
        }
        with pytest.raises(grpc.RpcError) as wrong_epoch:
            client._stub.SubmitSketchOpening(request)
        assert wrong_epoch.value.code() == grpc.StatusCode.FAILED_PRECONDITION

        # Once the immutable outcome proves the original task epoch, replay
        # remains possible even though the task has advanced to its next epoch.
        chain_reader.outcomes[(task_id, SHARD_INDEX, 0)]["task_epoch"] = EPOCH
        archived = client._stub.SubmitSketchOpening(request)
        assert archived.SerializeToString(deterministic=True) == (
            response_b.SerializeToString(deterministic=True)
        )
        completed = restarted.service._round_state_store.load()
        active = next(
            item for item in completed if (item.task_id, item.epoch) == (task_id, EPOCH)
        )
        assert len(active.completions) == 2
    finally:
        client.close()
        restarted.stop(0)


def test_concurrent_completion_issuance_is_one_durable_response(
    monkeypatch, tmp_path
):
    """Randomized signatures cannot race the one-response-per-authority journal."""

    task_id = 618
    vectors = [
        [1, -2, 3, -4, 5, -6],
        [7, -8, 9, -10, 11, -12],
        [13, -14, 15, -16, 17, -18],
    ]
    signer = _ChangingReceiptSigner()
    server, clients = _start_stack(
        tmp_path, deadline=None, receipt_signer=signer
    )
    try:
        _prepare_share_barrier(server, clients, task_id=task_id)
        committed = _submit_vectors(
            server,
            clients,
            task_id=task_id,
            vectors=vectors,
            active_indexes=(0, 1, 2),
        )
        seed, dropped = clients[0].wait_for_round_sketch(
            worker_id=WORKER_IDS[0],
            task_id=task_id,
            epoch=EPOCH,
            timeout=5,
            interval=0.01,
        )
        assert dropped == []
        salts, update_root, _payload = committed[0]
        opening = build_sketch_opening(
            worker_id=WORKER_IDS[0],
            task_id=task_id,
            epoch=EPOCH,
            shard_index=SHARD_INDEX,
            quantized_values=vectors[0],
            salts=salts,
            update_root=update_root,
            sketch_seed=seed,
            sketch_dim=SKETCH_DIM,
        )
        request = worker_pb2.SketchOpeningRequest(
            worker_id=WORKER_IDS[0],
            task_id=task_id,
            epoch=EPOCH,
            opening=opening,
        )
        worker = server.service._workers_by_epoch[EPOCH][WORKER_IDS[0]]
        worker.chain_pubkey = _completion_identity(WORKER_IDS[0])

        # Hold both first submissions after their lock-free chain/hash checks,
        # so both observed no completion binding at the initial lock boundary.
        initial_barrier = threading.Barrier(2)
        original_validate = server.service._validate_chain_payload_binding_values

        def gated_validate(*args, **kwargs):
            value = original_validate(*args, **kwargs)
            initial_barrier.wait(timeout=5)
            return value

        monkeypatch.setattr(
            server.service,
            "_validate_chain_payload_binding_values",
            gated_validate,
        )
        calls_before = signer.calls
        first = _parallel(
            [
                lambda: clients[0]._stub.SubmitSketchOpening(request),
                lambda: clients[0]._stub.SubmitSketchOpening(request),
            ]
        )
        assert first[0].SerializeToString(deterministic=True) == (
            first[1].SerializeToString(deterministic=True)
        )
        assert signer.calls == calls_before + 1
        assert server.service._round_state_fault is None
        durable = server.service._round_state_store.load()[0]
        assert len(durable.completions) == 1

        # Force both rollover retries to snapshot attempt B as absent before
        # either enters the serialized sign/persist boundary.
        server.service.set_receipt_context(
            task_id, 0, 1, shard_index=SHARD_INDEX, task_epoch=EPOCH
        )
        rollover_barrier = threading.Barrier(2)
        original_roll = server.service._replay_or_roll_completion

        def gated_roll(**kwargs):
            rollover_barrier.wait(timeout=5)
            return original_roll(**kwargs)

        monkeypatch.setattr(
            server.service, "_replay_or_roll_completion", gated_roll
        )
        calls_before = signer.calls
        second = _parallel(
            [
                lambda: clients[0]._stub.SubmitSketchOpening(request),
                lambda: clients[0]._stub.SubmitSketchOpening(request),
            ]
        )
        assert second[0].SerializeToString(deterministic=True) == (
            second[1].SerializeToString(deterministic=True)
        )
        assert (second[0].receipt_round_id, second[0].receipt_attempt) == (0, 1)
        assert signer.calls == calls_before + 1
        assert server.service._round_state_fault is None
        durable = server.service._round_state_store.load()[0]
        assert len(durable.completions) == 2
    finally:
        _close_stack(server, clients)


def test_deterministic_global_shape_rejection_does_not_enter_finalizing(tmp_path):
    task_id = 616
    vectors = [
        [1, 2, 3, 4, 5, 6],
        [7, 8, 9, 10, 11, 12],
        [-1, -2, -3, -4, -5, -6],
    ]
    server, clients = _start_stack(tmp_path, deadline=0.1)
    try:
        states = _prepare_share_barrier(server, clients, task_id=task_id)
        context_id = int(states[0]["context_id"])
        committed = _submit_vectors(
            server,
            clients,
            task_id=task_id,
            vectors=vectors,
            active_indexes=(0, 1, 2),
        )
        seed, dropped = clients[0].wait_for_round_sketch(
            worker_id=WORKER_IDS[0],
            task_id=task_id,
            epoch=EPOCH,
            timeout=5,
            interval=0.01,
        )
        assert dropped == []
        server.service._global_model = {
            "rounds": 1,
            "vector_length": VECTOR_LENGTH + 1,
            "delta": [0.0] * (VECTOR_LENGTH + 1),
        }
        _submit_openings(
            server,
            clients,
            task_id=task_id,
            vectors=vectors,
            committed=committed,
            active_indexes=(0, 1, 2),
            sketch_seed=seed,
        )
        _freeze_plan(
            server,
            clients[0],
            task_id=task_id,
            context_id=context_id,
            survivors=set(WORKER_IDS),
            dropped=set(),
        )
        clients[0].reveal_threshold_shares(
            worker_id=WORKER_IDS[0],
            task_id=task_id,
            epoch=EPOCH,
            shard_index=SHARD_INDEX,
            timeout=5,
            poll_interval=0.01,
        )
        with pytest.raises(grpc.RpcError) as rejected:
            clients[1].reveal_threshold_shares(
                worker_id=WORKER_IDS[1],
                task_id=task_id,
                epoch=EPOCH,
                shard_index=SHARD_INDEX,
                timeout=5,
                poll_interval=0.01,
            )
        assert rejected.value.code() == grpc.StatusCode.FAILED_PRECONDITION
        durable = server.service._round_state_store.load()
        round_state = next(
            item for item in durable if (item.task_id, item.epoch) == (task_id, EPOCH)
        )
        assert round_state.status == "active"
    finally:
        _close_stack(server, clients)


def test_live_grpc_threshold_unmask_recovers_scalar_dropout(tmp_path):
    task_id = 613
    server, clients = _start_stack(tmp_path, deadline=None)
    try:
        threshold_states = _prepare_share_barrier(server, clients, task_id=task_id)
        context_id = int(threshold_states[0]["context_id"])
        prover = _BundleBuilder()
        bundles = []
        samples = (10, 30, 20)
        for index in (0, 1, 2):
            worker_id = WORKER_IDS[index]
            bundles.append(
                prover.commit_and_prove(
                    gradient_norm=1.25 + index,
                    shard_index=SHARD_INDEX,
                    dp_noise_seed=hashlib.sha256(
                        f"threshold-scalar:{worker_id}".encode()
                    ).digest(),
                    dp_sigma=0.8,
                    proof_context=SimpleNamespace(
                        task_id=task_id,
                        epoch=EPOCH,
                        shard_index=SHARD_INDEX,
                        worker=worker_id.encode(),
                        model_hash=hashlib.sha256(
                            b"threshold-scalar-model"
                        ).digest(),
                    ),
                )
            )

        for index in (0, 1, 2):
            response = clients[index].submit_masked_gradient(
                worker_id=WORKER_IDS[index],
                task_id=task_id,
                epoch=EPOCH,
                peer_worker_ids=[
                    worker_id
                    for worker_id in WORKER_IDS
                    if worker_id != WORKER_IDS[index]
                ],
                shard_index=SHARD_INDEX,
                bundle=bundles[index],
                num_samples=samples[index],
                num_steps=1,
                model_hash="threshold-scalar-model",
            )
            assert response.accepted is True

        survivors = set(WORKER_IDS)
        _freeze_plan(
            server,
            clients[0],
            task_id=task_id,
            context_id=context_id,
            survivors=survivors,
            dropped=set(),
        )
        responses = [
            clients[index].reveal_threshold_shares(
                worker_id=WORKER_IDS[index],
                task_id=task_id,
                epoch=EPOCH,
                shard_index=SHARD_INDEX,
                timeout=5,
                poll_interval=0.01,
            )
            for index in (0, 1, 2)
        ]
        assert responses[-1].complete is True

        result = server.service.aggregate_round(task_id, EPOCH)
        expected = sum(
            bundle.quantized_norm * sample
            for bundle, sample in zip(bundles, samples, strict=True)
        ) / sum(samples)
        assert result.num_workers == 3
        assert result.total_samples == sum(samples)
        assert result.weighted_average_quantized_norm == pytest.approx(expected)
    finally:
        _close_stack(server, clients)


def test_worker_restart_replays_the_exact_journaled_reveal(tmp_path):
    task_id = 614
    server, clients = _start_stack(tmp_path, deadline=None)
    try:
        threshold_states = _prepare_share_barrier(server, clients, task_id=task_id)
        context_id = int(threshold_states[0]["context_id"])
        _seed_relay_only_scalar_contributions(server, task_id=task_id)
        _freeze_plan(
            server,
            clients[0],
            task_id=task_id,
            context_id=context_id,
            survivors=set(WORKER_IDS),
            dropped=set(),
        )
        first = clients[0].reveal_threshold_shares(
            worker_id=WORKER_IDS[0],
            task_id=task_id,
            epoch=EPOCH,
            shard_index=SHARD_INDEX,
            timeout=5,
            poll_interval=0.01,
        )
        assert first.complete is False
        store = clients[0]._threshold_store(WORKER_IDS[0])
        entry_id = f"reveal-{context_id}"
        journaled = bytes(store.load().reveal_journal[entry_id])
        before = dict(server.service._threshold_contexts[context_id]["reveals"])

        clients[0].close()
        restarted = AggregatorClient(
            clients[0].target,
            secure_agg_protocol="dh",
            rpc_timeout_seconds=5,
            max_retries=0,
            threshold_state_dir=str(tmp_path / "client-0"),
        )
        restarted.wait_until_ready(timeout=5)
        clients[0] = restarted
        replay = restarted.reveal_threshold_shares(
            worker_id=WORKER_IDS[0],
            task_id=task_id,
            epoch=EPOCH,
            shard_index=SHARD_INDEX,
            timeout=5,
            poll_interval=0.01,
        )

        assert replay.accepted is True
        assert replay.complete is False
        assert restarted._threshold_store(WORKER_IDS[0]).load().reveal_journal[
            entry_id
        ] == journaled
        assert server.service._threshold_contexts[context_id]["reveals"] == before
    finally:
        _close_stack(server, clients)


def test_live_grpc_rejects_direct_self_seed_outside_frozen_commitment(tmp_path):
    task_id = 615
    server, clients = _start_stack(tmp_path, deadline=None)
    try:
        threshold_states = _prepare_share_barrier(server, clients, task_id=task_id)
        context_id = int(threshold_states[0]["context_id"])
        _seed_relay_only_scalar_contributions(server, task_id=task_id)
        plan = _freeze_plan(
            server,
            clients[0],
            task_id=task_id,
            context_id=context_id,
            survivors=set(WORKER_IDS),
            dropped=set(),
        )
        correct_seed = bytes(threshold_states[0]["self_seed"])
        wrong_seed = bytes([correct_seed[0] ^ 1]) + correct_seed[1:]
        own = threshold_states[0]["participants_by_id"][WORKER_IDS[0]]
        reveal = worker_pb2.ThresholdShareReveal(
            dealer_worker_id=WORKER_IDS[0],
            holder_worker_id=WORKER_IDS[0],
            holder_id=int(own["holder_id"]),
            secret_kind=int(worker_pb2.SELF_MASK_SEED),
            direct_self_seed=wrong_seed,
        )

        with pytest.raises(grpc.RpcError) as rejected:
            clients[0]._stub.RevealThresholdShares(
                _reveal_request(
                    task_id=task_id,
                    context_id=context_id,
                    plan_hash=plan.plan_hash,
                    reveal=reveal,
                )
            )

        assert rejected.value.code() == grpc.StatusCode.INVALID_ARGUMENT
        assert "frozen commitment" in rejected.value.details()
        state = server.service._threshold_contexts[context_id]
        assert state["direct_self_seeds"] == {}
        assert state.get("recovered_self", {}) == {}
    finally:
        _close_stack(server, clients)


def test_live_grpc_rejects_reconstructed_self_seed_outside_frozen_commitment(
    monkeypatch, tmp_path
):
    import flchain_fl.aggregator as aggregator_module

    task_id = 616
    server, clients = _start_stack(tmp_path, deadline=None)
    try:
        threshold_states = _prepare_share_barrier(server, clients, task_id=task_id)
        context_id = int(threshold_states[0]["context_id"])
        _seed_relay_only_scalar_contributions(server, task_id=task_id)
        plan = _freeze_plan(
            server,
            clients[0],
            task_id=task_id,
            context_id=context_id,
            survivors=set(WORKER_IDS),
            dropped=set(),
        )
        dealer_id = WORKER_IDS[2]
        first = _reveal_for(
            threshold_states[0],
            dealer_id=dealer_id,
            proto_kind=int(worker_pb2.SELF_MASK_SEED),
            holder_worker_id=WORKER_IDS[0],
        )
        second = _reveal_for(
            threshold_states[1],
            dealer_id=dealer_id,
            proto_kind=int(worker_pb2.SELF_MASK_SEED),
            holder_worker_id=WORKER_IDS[1],
        )

        accepted = clients[0]._stub.RevealThresholdShares(
            _reveal_request(
                task_id=task_id,
                context_id=context_id,
                plan_hash=plan.plan_hash,
                reveal=first,
                worker_id=WORKER_IDS[0],
            )
        )
        assert accepted.accepted is True
        assert accepted.complete is False

        real_privacy = aggregator_module._rust_privacy
        wrong_seed = b"\xA7" * 32
        assert wrong_seed != bytes(threshold_states[2]["self_seed"])
        monkeypatch.setattr(
            aggregator_module,
            "_rust_privacy",
            SimpleNamespace(
                verify_key_share_v2=real_privacy.verify_key_share_v2,
                reconstruct_threshold_secret_v2=lambda *_args, **_kwargs: wrong_seed,
                x25519_public_key_from_private=(
                    real_privacy.x25519_public_key_from_private
                ),
            ),
        )
        before = dict(server.service._threshold_contexts[context_id]["reveals"])
        with pytest.raises(grpc.RpcError) as rejected:
            clients[1]._stub.RevealThresholdShares(
                _reveal_request(
                    task_id=task_id,
                    context_id=context_id,
                    plan_hash=plan.plan_hash,
                    reveal=second,
                    worker_id=WORKER_IDS[1],
                )
            )

        assert rejected.value.code() == grpc.StatusCode.INVALID_ARGUMENT
        assert "reconstructed self-mask seed" in rejected.value.details()
        state = server.service._threshold_contexts[context_id]
        assert state["reveals"] == before
        assert dealer_id not in state["recovered_self"]
    finally:
        _close_stack(server, clients)
