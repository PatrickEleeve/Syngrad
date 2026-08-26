"""Cross-module golden vectors for protocol-v6 authorization transcripts."""

from __future__ import annotations

import pytest

pytest.importorskip("grpc")

from flchain_fl import aggregator, threshold_unmask_relay_state, worker
from flchain_fl.proto import worker_pb2
from flchain_fl.threshold_unmask import UnmaskRoundContext


def _fixture():
    participants = []
    for index, worker_id in enumerate(("worker-a", "worker-b", "worker-c"), 1):
        participants.append(
            {
                "worker_id": worker_id,
                "holder_id": index,
                "dh_public_key": bytes([10 + index]) * 32,
                "identity_public_key": bytes([20 + index]) * 32,
                "relay_public_key": bytes([30 + index]) * 32,
                "chain_pubkey": bytes([40 + index]) * 32,
                "self_mask_commitment": bytes([50 + index]) * 32,
            }
        )
    return (801, 17, 2, 22, 3), bytes(range(32)), participants, 2


def test_cohort_hash_is_identical_across_worker_aggregator_and_relay():
    round_key, genesis_hash, participants, threshold = _fixture()
    task_id, epoch, shard_index, chain_round_id, attempt = round_key

    worker_hash = worker._threshold_cohort_hash(
        task_id=task_id,
        epoch=epoch,
        shard_index=shard_index,
        chain_round_id=chain_round_id,
        attempt=attempt,
        genesis_hash=genesis_hash,
        participants=participants,
        threshold=threshold,
    )
    aggregator_hash = aggregator._threshold_cohort_hash(
        round_key=round_key,
        genesis_hash=genesis_hash,
        participants=participants,
        threshold=threshold,
    )
    relay_hash = threshold_unmask_relay_state._cohort_hash(
        {
            "round_key": round_key,
            "genesis_hash": genesis_hash,
            "participants": participants,
            "threshold": threshold,
        }
    )

    assert worker_hash == aggregator_hash == relay_hash
    assert worker_hash.hex() == (
        "9d44bdf226e38c696401c7757164596dca2e43ba3a9ccc15f825169adf52fc21"
    )


def test_plan_hash_is_identical_across_worker_aggregator_and_relay():
    round_key, genesis_hash, participants, threshold = _fixture()
    cohort_hash = aggregator._threshold_cohort_hash(
        round_key=round_key,
        genesis_hash=genesis_hash,
        participants=participants,
        threshold=threshold,
    )
    context_id = aggregator._threshold_context_id(cohort_hash)
    survivors = {"worker-a", "worker-c"}
    dropped = {"worker-b"}
    finality_reference = bytes(range(32, 64))
    context = UnmaskRoundContext(
        protocol_version=6,
        genesis_hash=genesis_hash,
        task_id=round_key[0],
        epoch=round_key[1],
        shard_id=round_key[2],
        chain_round=round_key[3],
        attempt=round_key[4],
        cohort=tuple(participant["worker_id"] for participant in participants),
    )
    worker_state = {
        "context": context,
        "context_id": context_id,
        "cohort_hash": cohort_hash,
    }
    relay_state = {"context_id": context_id, "cohort_hash": cohort_hash}
    arguments = (survivors, dropped, finality_reference, 24, 7)

    worker_hash = worker._threshold_plan_hash(worker_state, *arguments)
    aggregator_hash = aggregator._threshold_plan_hash(relay_state, *arguments)
    relay_hash = threshold_unmask_relay_state._plan_hash(relay_state, *arguments)

    assert worker_hash == aggregator_hash == relay_hash
    assert worker_hash.hex() == (
        "4fdd76b60e090073db90280f0d9ee3f136eb44004122873a598b1742a11c6653"
    )


def test_exchange_and_self_mask_digests_are_shared_golden_vectors():
    round_key, genesis_hash, participants, threshold = _fixture()
    cohort_hash = aggregator._threshold_cohort_hash(
        round_key=round_key,
        genesis_hash=genesis_hash,
        participants=participants,
        threshold=threshold,
    )
    context_id = aggregator._threshold_context_id(cohort_hash)
    request = worker_pb2.ExchangeThresholdSharesRequest(
        worker_id="worker-a",
        task_id=round_key[0],
        epoch=round_key[1],
        shard_index=round_key[2],
        protocol_version=6,
        context_id=context_id,
        fetch_pending=True,
    )
    request.uploads.add(
        dealer_worker_id="worker-a",
        holder_worker_id="worker-b",
        holder_id=2,
        secret_kind=worker_pb2.PAIRWISE_DH_SK,
        nonce=bytes(range(24)),
        ciphertext=b"ciphertext-golden",
        envelope_hash=bytes([0xA5]) * 32,
    )
    request.persisted_envelope_hashes.append(bytes([0x5A]) * 32)

    worker_exchange = worker._threshold_exchange_digest(request, cohort_hash)
    aggregator_exchange = aggregator._threshold_exchange_digest(
        request, cohort_hash
    )
    assert worker_exchange == aggregator_exchange
    assert worker_exchange.hex() == (
        "983e06d53306b36548afd926c126a60c2d92c6a5eb400c574974f06226fa78f9"
    )

    seed = bytes(range(255, 223, -1))
    worker_commitment = worker._threshold_self_mask_commitment(seed)
    aggregator_commitment = aggregator._threshold_self_mask_commitment(seed)
    assert worker_commitment == aggregator_commitment
    assert worker_commitment.hex() == (
        "2f72fc7bf041212d5ca6107bd92c253b575d271be67164fa356829cdb6666d53"
    )
