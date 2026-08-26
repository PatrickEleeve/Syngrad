"""S6b — enforced exclusion on the aggregator's data plane.

S6a publishes WHO the robust statistic flags; S6b is what actually keeps
them out of the aggregate. The mechanism is not obvious and these tests pin
it: because the aggregate is a sum of MASKED vectors, pairwise masks cancel
only over the exact survivor set. Dropping a term from the sum leaves that
worker's masks uncancelled and corrupts every coordinate. Exclusion is
therefore a RETROACTIVE DROP — the excluded worker joins the dropped set
before the seed is fixed, and survivors reveal their mask streams against it
through the ordinary dropout path.

Which is why the timing matters: the exclusion must land BEFORE
`_maybe_fix_round_seed_locked` freezes the survivor set. Afterwards the
reveal obligations have already been advertised and it is too late.
"""

from __future__ import annotations


import pytest

from flchain_fl.aggregator import (
    AggregatorWorkerService,
    RegisteredWorker,
    _account_key,
)


ALICE = b"\x01" * 32
BOB = b"\x02" * 32


def _service(monkeypatch, *, enforce=True, wait="0") -> AggregatorWorkerService:
    monkeypatch.setenv("AGGREGATOR_ENFORCE_EXCLUSION", "1" if enforce else "0")
    monkeypatch.setenv("AGGREGATOR_EXCLUSION_WAIT_SECONDS", wait)
    return AggregatorWorkerService()


def _workers(*specs) -> dict[str, RegisteredWorker]:
    return {
        worker_id: RegisteredWorker(
            worker_id=worker_id,
            epoch=1,
            capability={},
            assignment_index=index,
            chain_pubkey=pubkey,
            declared_shard=shard,
        )
        for index, (worker_id, pubkey, shard) in enumerate(specs)
    }


def test_chain_accounts_join_to_workers_by_registered_pubkey(monkeypatch):
    service = _service(monkeypatch)
    workers = _workers(("w-a", ALICE, 0), ("w-b", BOB, 0))
    service.set_round_exclusion(7, [ALICE], shard_index=0)

    known, excluded = service._excluded_worker_ids_locked(7, 1, workers)
    assert known is True
    assert excluded == {"w-a"}


def test_a_worker_without_a_registered_pubkey_can_never_be_excluded(monkeypatch):
    """A real enforcement hole, pinned rather than left to be discovered:
    the chain names accounts, the data plane names gRPC worker_ids, and the
    join is the registration pubkey. No pubkey, no join, no exclusion."""
    service = _service(monkeypatch)
    workers = _workers(("w-a", b"", 0))
    service.set_round_exclusion(7, [ALICE], shard_index=0)

    _, excluded = service._excluded_worker_ids_locked(7, 1, workers)
    assert excluded == set()


def test_an_undecided_shard_makes_the_whole_barrier_unknown(monkeypatch):
    """All-shards barrier: folding on a partial verdict would exclude
    shard 0's outliers while shard 1's ride along in the same aggregate."""
    service = _service(monkeypatch)
    workers = _workers(("w-a", ALICE, 0), ("w-b", BOB, 1))
    service.set_round_exclusion(7, [ALICE], shard_index=0, known=True)
    service.set_round_exclusion(7, [], shard_index=1, known=False)

    known, _ = service._excluded_worker_ids_locked(7, 1, workers)
    assert known is False


def test_absent_and_empty_verdicts_are_different(monkeypatch):
    """`known=True` with no accounts means "scored, nobody flagged" and the
    round folds. `known=False` means "not scored yet" and the round waits.
    Collapsing the two would silently fold every round unexcluded."""
    service = _service(monkeypatch)
    workers = _workers(("w-a", ALICE, 0))

    service.set_round_exclusion(7, [], shard_index=0, known=True)
    assert service._excluded_worker_ids_locked(7, 1, workers) == (True, set())

    service.set_round_exclusion(7, [], shard_index=0, known=False)
    assert service._excluded_worker_ids_locked(7, 1, workers) == (False, set())


def test_ss58_and_raw_pubkeys_compare_equal():
    """The chain returns ss58 strings, registrations carry raw bytes. A
    string comparison of the two renderings never matches, so enforcement
    would look wired up and do nothing."""
    pytest.importorskip("substrateinterface")
    from substrateinterface.utils.ss58 import ss58_encode

    assert _account_key(ss58_encode(ALICE)) == _account_key(ALICE)
    assert _account_key("0x" + ALICE.hex()) == _account_key(ALICE)


def test_enforcement_is_off_by_default(monkeypatch):
    """Without a chain-backed refresher every round reads as "verdict
    missing"; defaulting to on would stall each round for the full wait
    before folding anyway."""
    monkeypatch.delenv("AGGREGATOR_ENFORCE_EXCLUSION", raising=False)
    assert AggregatorWorkerService()._enforce_exclusion is False
