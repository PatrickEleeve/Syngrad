"""Evidence gate regressions: statistical labels never authorize mask recovery.

The retained S6b cache and all-shards barrier now hold/abort suspicious rounds;
only a cleared evidence verdict permits the unchanged cohort to aggregate.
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
    pytest.importorskip("flchain_fl._substrate")
    from flchain_fl._substrate.utils.ss58 import ss58_encode

    assert _account_key(ss58_encode(ALICE)) == _account_key(ALICE)
    assert _account_key("0x" + ALICE.hex()) == _account_key(ALICE)


def test_enforcement_is_off_by_default(monkeypatch):
    """Without a chain-backed refresher every round reads as "verdict
    missing"; defaulting to on would stall each round for the full wait
    before folding anyway."""
    monkeypatch.delenv("AGGREGATOR_ENFORCE_EXCLUSION", raising=False)
    assert AggregatorWorkerService()._enforce_exclusion is False


# === Production fail-closed (P0-3) ==========================================

import hashlib  # noqa: E402
import time  # noqa: E402

from flchain_fl import aggregator as aggregator_module  # noqa: E402


class _ReceiptSigner:
    public_key = b"s" * 32

    @staticmethod
    def sign(digest):
        return hashlib.sha256(bytes(digest)).digest() * 2


class _ChainReader:
    @staticmethod
    def get_genesis_hash():
        return hashlib.sha256(b"s6b-production-genesis").digest()


def _production_service(monkeypatch, tmp_path, **kwargs) -> AggregatorWorkerService:
    monkeypatch.setenv("FLCHAIN_DEPLOYMENT_MODE", "production")
    monkeypatch.setenv(
        "FLCHAIN_UNMASK_RELAY_STATE_FILE", str(tmp_path / "relay" / "state.json")
    )
    monkeypatch.setenv(
        "FLCHAIN_AGGREGATOR_ROUND_STATE_FILE",
        str(tmp_path / "rounds" / "rounds.sqlite3"),
    )
    return AggregatorWorkerService(
        min_steps=1,
        secure_agg_protocol="dh",
        state_file=str(tmp_path / "model" / "global-model.json"),
        chain_reader=_ChainReader(),
        receipt_signer=_ReceiptSigner(),
        **kwargs,
    )


def test_production_enforces_exclusion_without_opt_in(monkeypatch, tmp_path):
    monkeypatch.delenv("AGGREGATOR_ENFORCE_EXCLUSION", raising=False)
    service = _production_service(monkeypatch, tmp_path)
    assert service._enforce_exclusion is True
    assert service._exclusion_fail_closed is True


@pytest.mark.parametrize("value", ["0", "false", "off"])
def test_production_refuses_to_start_with_exclusion_disabled(monkeypatch, value):
    monkeypatch.setenv("FLCHAIN_DEPLOYMENT_MODE", "production")
    monkeypatch.setenv("AGGREGATOR_ENFORCE_EXCLUSION", value)
    with pytest.raises(RuntimeError, match="S6b exclusion enforcement"):
        AggregatorWorkerService(min_steps=1, secure_agg_protocol="dh")


def test_production_refuses_an_unbounded_exclusion_hold(monkeypatch, tmp_path):
    """Fail-closed holds a verdict-less round until the abort cap; with no cap
    a verdict that never arrives would wedge the round forever."""
    monkeypatch.delenv("AGGREGATOR_ENFORCE_EXCLUSION", raising=False)
    with pytest.raises(RuntimeError, match="AGGREGATOR_ROUND_ABORT_SECONDS"):
        _production_service(monkeypatch, tmp_path, v2_round_abort_seconds=0)


def test_production_refuses_to_disable_the_verdict_refresher(monkeypatch):
    monkeypatch.setenv("FLCHAIN_DEPLOYMENT_MODE", "production")
    monkeypatch.setenv("AGGREGATOR_RECEIPT_CONTEXT", "0")
    with pytest.raises(RuntimeError, match="AGGREGATOR_RECEIPT_CONTEXT=1"):
        aggregator_module._build_receipt_context_refresher(object(), object())


def test_local_mode_keeps_the_refresher_optional(monkeypatch):
    monkeypatch.setenv("FLCHAIN_DEPLOYMENT_MODE", "local")
    monkeypatch.setenv("AGGREGATOR_RECEIPT_CONTEXT", "0")
    assert aggregator_module._build_receipt_context_refresher(object()) is None


class _Folded(Exception):
    """Raised by the stubbed survivor step: the round got past exclusion."""


def _arm_verdictless_round(service, monkeypatch, *, age_seconds: float):
    """One fully uploaded two-worker round whose shard verdict is missing."""
    key = (7, 1)
    service._workers_by_epoch[1] = _workers(("w-a", ALICE, 0), ("w-b", BOB, 0))
    service._chunks_by_round[key] = {"w-a": {}, "w-b": {}}
    service._v2_first_chunk_at[key] = time.monotonic() - age_seconds
    service.set_round_exclusion(7, [], shard_index=0, known=False)
    monkeypatch.setattr(
        service, "_prepared_round_cohorts_locked", lambda _key: {0: {"w-a", "w-b"}}
    )
    monkeypatch.setattr(service, "_worker_chunks_complete", lambda _chunks: True)

    def folded(*_args, **_kwargs):
        raise _Folded

    monkeypatch.setattr(service, "_demote_unrecoverable_survivors_locked", folded)
    abandoned: list = []
    monkeypatch.setattr(
        service,
        "_abandon_round_locked",
        lambda key, epoch, workers: abandoned.append((key, epoch)),
    )
    return key, abandoned


def test_local_mode_folds_unexcluded_when_the_verdict_is_late(monkeypatch):
    """Development keeps the historical liveness-first behaviour."""
    service = _service(monkeypatch, wait="0")
    assert service._exclusion_fail_closed is False
    key, abandoned = _arm_verdictless_round(service, monkeypatch, age_seconds=1)
    with pytest.raises(_Folded):
        service._maybe_fix_round_seed_locked(key)
    assert abandoned == []


def test_production_holds_a_verdictless_round_instead_of_folding(
    monkeypatch, tmp_path
):
    monkeypatch.setenv("AGGREGATOR_EXCLUSION_WAIT_SECONDS", "0")
    service = _production_service(monkeypatch, tmp_path, v2_round_abort_seconds=600)
    key, abandoned = _arm_verdictless_round(service, monkeypatch, age_seconds=1)
    service._maybe_fix_round_seed_locked(key)  # no _Folded: the round waits
    assert abandoned == []
    assert key not in service._round_seed_by_round


def test_production_abandons_a_verdictless_round_at_the_abort_cap(
    monkeypatch, tmp_path
):
    monkeypatch.setenv("AGGREGATOR_EXCLUSION_WAIT_SECONDS", "0")
    service = _production_service(monkeypatch, tmp_path, v2_round_abort_seconds=5)
    key, abandoned = _arm_verdictless_round(service, monkeypatch, age_seconds=10)
    service._maybe_fix_round_seed_locked(key)
    assert abandoned == [(key, 1)]
    assert key not in service._round_seed_by_round


def test_production_folds_once_the_verdict_is_known(monkeypatch, tmp_path):
    monkeypatch.setenv("AGGREGATOR_EXCLUSION_WAIT_SECONDS", "0")
    service = _production_service(monkeypatch, tmp_path, v2_round_abort_seconds=600)
    key, abandoned = _arm_verdictless_round(service, monkeypatch, age_seconds=1)
    service.set_round_exclusion(7, [], shard_index=0, known=True)
    with pytest.raises(_Folded):
        service._maybe_fix_round_seed_locked(key)
    assert abandoned == []


@pytest.mark.parametrize("abort", [float("inf"), float("nan")])
def test_production_rejects_a_non_finite_abort_cap(monkeypatch, tmp_path, abort):
    with pytest.raises(RuntimeError, match="finite"):
        _production_service(monkeypatch, tmp_path, v2_round_abort_seconds=abort)


def test_production_abort_cap_wins_over_a_longer_soft_wait(monkeypatch, tmp_path):
    """A soft verdict wait longer than the hard cap must not outlive it."""
    monkeypatch.setenv("AGGREGATOR_EXCLUSION_WAIT_SECONDS", "inf")
    service = _production_service(monkeypatch, tmp_path, v2_round_abort_seconds=5)
    key, abandoned = _arm_verdictless_round(service, monkeypatch, age_seconds=10)
    service._maybe_fix_round_seed_locked(key)
    assert abandoned == [(key, 1)]


def test_context_switch_drops_the_previous_attempts_verdict(monkeypatch):
    service = _service(monkeypatch)
    workers = _workers(("w-a", ALICE, 0))
    service.set_receipt_context(7, 3, 0, shard_index=0)
    service.set_round_exclusion(7, [], shard_index=0, round_context=(3, 0))
    assert service._excluded_worker_ids_locked(7, 1, workers) == (True, set())

    # The retry opens before the refresher re-reads the verdict: the old
    # attempt's clean verdict must not stand in for the new attempt.
    service.set_receipt_context(7, 3, 1, shard_index=0)
    assert service._excluded_worker_ids_locked(7, 1, workers) == (False, set())


def test_verdict_for_a_stale_attempt_is_recorded_unknown(monkeypatch):
    service = _service(monkeypatch)
    workers = _workers(("w-a", ALICE, 0))
    service.set_receipt_context(7, 3, 1, shard_index=0)
    service.set_round_exclusion(7, [], shard_index=0, round_context=(3, 0))
    assert service._excluded_worker_ids_locked(7, 1, workers) == (False, set())


class _VerdictChain:
    def __init__(self, *, scored=True, accounts=(), head="0xfinal"):
        self.scored = scored
        self.accounts = list(accounts)
        self.head = head
        self.reads: list = []

    def get_finalized_receipt_authority(self, task_id, *, shard_index=0):
        return {
            "round_id": 3,
            "attempt": 1,
            "task_epoch": 1,
            "phase": "OpeningsVerified",
            "finalized_head": self.head,
        }

    def get_round_exclusion_verdict(self, task_id, *, shard_index=0, block_hash=None):
        self.reads.append(block_hash)
        return self.scored, self.accounts


def test_refresher_reads_the_verdict_at_the_authority_finalized_head(monkeypatch):
    from flchain_fl.aggregator import ReceiptContextRefresher

    service = _service(monkeypatch)
    service._receipt_context_tasks.add(7)
    chain = _VerdictChain(accounts=[ALICE])
    assert ReceiptContextRefresher(service, chain, shards=[0]).refresh_once() == 1
    assert chain.reads == ["0xfinal"]
    assert service._round_exclusion[(7, 0)] == (True, {_account_key(ALICE)})
    assert (7, 0) not in service._round_exclusion_unscored


def test_production_refresher_without_a_finalized_head_stays_unknown(
    monkeypatch, tmp_path
):
    from flchain_fl.aggregator import ReceiptContextRefresher

    service = _production_service(monkeypatch, tmp_path, v2_round_abort_seconds=600)
    service._receipt_context_tasks.add(7)
    chain = _VerdictChain(head=None)
    ReceiptContextRefresher(service, chain, shards=[0]).refresh_once()
    assert chain.reads == []
    assert service._round_exclusion[(7, 0)] == (False, set())


def test_unscored_cohort_folds_and_is_counted(monkeypatch):
    from flchain_fl.aggregator import ReceiptContextRefresher

    service = _service(monkeypatch)
    service._receipt_context_tasks.add(7)
    ReceiptContextRefresher(
        service, _VerdictChain(scored=False), shards=[0]
    ).refresh_once()
    assert service._round_exclusion[(7, 0)] == (True, set())
    assert (7, 0) in service._round_exclusion_unscored


def test_in_memory_chain_keeps_absent_apart_from_empty():
    from flchain_fl.chain_client import InMemoryChainClient

    chain = InMemoryChainClient()
    chain.rounds[(7, 0)] = {"phase": "OpeningsVerified"}
    assert chain.get_round_exclusion_verdict(7, shard_index=0) == (False, [])
    chain.set_round_excluded(7, [], shard_index=0)
    assert chain.get_round_exclusion_verdict(7, shard_index=0) == (True, [])


def test_statistical_label_waits_then_aborts_without_mask_recovery(monkeypatch, tmp_path):
    service = _production_service(monkeypatch, tmp_path, v2_round_abort_seconds=5)
    key, abandoned = _arm_verdictless_round(service, monkeypatch, age_seconds=1)
    service.set_round_exclusion(7, [ALICE], shard_index=0, known=True)
    service._maybe_fix_round_seed_locked(key)
    assert abandoned == []
    key, abandoned = _arm_verdictless_round(service, monkeypatch, age_seconds=10)
    service._maybe_fix_round_seed_locked(key)
    assert abandoned == [(key, 1)]
    assert key not in service._round_seed_by_round
