"""Worker-side authorization tests for protocol-v6 secret release plans."""

from types import SimpleNamespace

import pytest

pytest.importorskip("grpc")

from flchain_fl.threshold_unmask import UnmaskRoundContext
from flchain_fl.worker import (
    AggregatorClient,
    _threshold_plan_hash,
    _verify_threshold_chain_signature,
)


def _round_state():
    accounts = {
        "worker-0": b"a" * 32,
        "worker-1": b"b" * 32,
        "worker-2": b"c" * 32,
    }
    return {
        "context": UnmaskRoundContext(
            protocol_version=8,
            genesis_hash=b"g" * 32,
            task_id=7,
            epoch=9,
            shard_id=2,
            chain_round=11,
            attempt=3,
            cohort=tuple(accounts),
        ),
        "context_id": 42,
        "cohort_hash": b"h" * 32,
        "threshold": 2,
        "participants_by_id": {
            worker_id: {"chain_pubkey": account}
            for worker_id, account in accounts.items()
        },
    }


def _client(finalized_plan):
    client = object.__new__(AggregatorClient)
    client._production_mode = True
    client._chain_client = SimpleNamespace(
        get_finalized_threshold_unmask_plan=lambda *args, **kwargs: finalized_plan
    )
    return client


def _plan(round_state, survivors, finality_reference):
    survivors = set(survivors)
    dropped = set(round_state["participants_by_id"]) - survivors
    release_chain_round_id = int(round_state["context"].chain_round)
    release_attempt = int(round_state["context"].attempt)
    return SimpleNamespace(
        survivor_worker_ids=sorted(survivors),
        dropped_worker_ids=sorted(dropped),
        finality_reference=finality_reference,
        release_chain_round_id=release_chain_round_id,
        release_attempt=release_attempt,
        plan_hash=_threshold_plan_hash(
            round_state,
            survivors,
            dropped,
            finality_reference,
            release_chain_round_id,
            release_attempt,
        ),
    )


def test_worker_accepts_only_the_independently_finalized_release_plan():
    state = _round_state()
    finality = b"f" * 32
    finalized = {
        "survivors": [b"a" * 32, b"b" * 32, b"c" * 32],
        "finality_reference": finality,
        "round_id": 11,
        "attempt": 3,
    }

    assert _client(finalized)._threshold_plan_matches_finalized_chain(
        state,
        _plan(state, {"worker-0", "worker-1", "worker-2"}, finality),
    )


def test_worker_rejects_aggregator_dropout_equivocation():
    state = _round_state()
    finality = b"f" * 32
    finalized = {
        "survivors": [b"a" * 32, b"b" * 32, b"c" * 32],
        "finality_reference": finality,
        "round_id": 11,
        "attempt": 3,
    }
    forged = _plan(state, {"worker-0", "worker-2"}, finality)

    with pytest.raises(RuntimeError, match="contradicts"):
        _client(finalized)._threshold_plan_matches_finalized_chain(state, forged)


@pytest.mark.parametrize("survivors", [[], [b"a" * 32, b"a" * 32], "not-a-list"])
def test_worker_rejects_malformed_finalized_survivor_sets(survivors):
    state = _round_state()
    finalized = {
        "survivors": survivors,
        "finality_reference": b"f" * 32,
        "round_id": 11,
        "attempt": 3,
    }

    with pytest.raises(RuntimeError, match="participant set"):
        _client(finalized)._threshold_plan_matches_finalized_chain(
            state, _plan(state, {"worker-0", "worker-1"}, b"f" * 32)
        )


def test_worker_rejects_duplicate_workers_in_aggregator_plan():
    state = _round_state()
    finalized = {
        "survivors": [b"a" * 32, b"b" * 32, b"c" * 32],
        "finality_reference": b"f" * 32,
        "round_id": 11,
        "attempt": 3,
    }
    forged = _plan(state, {"worker-0", "worker-1", "worker-2"}, b"f" * 32)
    forged.survivor_worker_ids.append("worker-0")

    with pytest.raises(RuntimeError, match="duplicate workers"):
        _client(finalized)._threshold_plan_matches_finalized_chain(state, forged)


def test_worker_waits_when_its_finalized_view_has_not_reached_the_plan():
    assert (
        _client(None)._threshold_plan_matches_finalized_chain(
            _round_state(), _plan(_round_state(), {"worker-0", "worker-1"}, b"f" * 32)
        )
        is False
    )


def test_worker_rejects_a_different_finality_reference():
    state = _round_state()
    finalized = {
        "survivors": [b"a" * 32, b"b" * 32, b"c" * 32],
        "finality_reference": b"f" * 32,
        "round_id": 11,
        "attempt": 3,
    }
    forged = _plan(
        state, {"worker-0", "worker-1", "worker-2"}, b"x" * 32
    )

    with pytest.raises(RuntimeError, match="different finality"):
        _client(finalized)._threshold_plan_matches_finalized_chain(state, forged)


def test_worker_requires_one_more_survivor_than_the_share_threshold():
    state = _round_state()
    finality = b"f" * 32
    finalized = {
        "survivors": [b"a" * 32, b"b" * 32],
        "finality_reference": finality,
        "round_id": 11,
        "attempt": 3,
    }

    with pytest.raises(RuntimeError, match="survivor quorum"):
        _client(finalized)._threshold_plan_matches_finalized_chain(
            state, _plan(state, {"worker-0", "worker-1"}, finality)
        )


def test_threshold_roster_signature_uses_the_registered_sr25519_key():
    substrate = pytest.importorskip("flchain_fl._substrate")
    signer = substrate.Keypair.create_from_uri("//Alice")
    digest = b"threshold-key-roster" * 2
    signature = bytes(signer.sign(digest))

    assert _verify_threshold_chain_signature(
        bytes(signer.public_key), digest, signature
    )
    assert not _verify_threshold_chain_signature(
        bytes(signer.public_key), digest + b"!", signature
    )
