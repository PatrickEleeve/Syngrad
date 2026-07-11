"""AuditorDaemon / SettlementDriver logic against a scripted chain client."""

from __future__ import annotations

from flchain_fl.settlement import AuditorDaemon, AuditReveal, SettlementDriver
from flchain_fl.vss_prover import _dp_noise_commitment, quantize_dp_sigma


class _FakeChain:
    def __init__(self, pending=None, commitments=None):
        self.pending = pending or []
        self.commitments = commitments or []
        self.resolved = []
        self.failures = []
        self.contributions = []
        self.settled = []
        self.pruned = []
        self.pruned_audit_results = []

    def list_pending_audits(self, task_id):
        return [e for e in self.pending if e["task_id"] == task_id]

    def resolve_audit(self, **kwargs):
        self.resolved.append(kwargs)

    def list_commitments(self, task_id):
        return self.commitments

    def settle_epoch_rewards_batch(self, **kwargs):
        self.settled.append(kwargs)

    def prune_verified_commitments(self, task_id, *, before_epoch):
        self.pruned.append((task_id, before_epoch))

    def prune_audit_results(self, task_id, *, before_epoch):
        self.pruned_audit_results.append((task_id, before_epoch))

    def get_reward_balance(self, worker):
        return 400

    def get_reputation(self, worker):
        return 8000

    def get_slash_count(self, worker):
        return 0


def _reveal(sigma: float = 0.3, *, commitment_sigma: float | None = None) -> AuditReveal:
    """A reveal whose on-chain commitment was made with ``commitment_sigma``."""
    seed = b"s" * 32
    committed = commitment_sigma if commitment_sigma is not None else sigma
    return AuditReveal(
        dp_noise_seed=seed,
        dp_sigma=sigma,
        dp_sigma_quantized=quantize_dp_sigma(committed),
        dp_noise_commitment=_dp_noise_commitment(seed, committed),
    )


def _pending(worker="alice", epoch=1, shard=0, task=7):
    return {"worker": worker, "task_id": task, "epoch": epoch, "shard_index": shard}


def test_auditor_passes_consistent_reveal():
    chain = _FakeChain(pending=[_pending()])
    outcomes = AuditorDaemon(chain).resolve_pending(7, {(7, 1, 0): _reveal()})
    assert [o.passed for o in outcomes] == [True]
    assert chain.resolved[0]["passed"] is True
    assert chain.resolved[0]["audit_score_bps"] == 10_000


def test_auditor_fails_sigma_mismatch():
    # Worker committed with sigma 0.3 but reveals 0.9: replay must fail. The
    # failed committee verdict marks the worker slashable on-chain (observer
    # wiring), so no separate failure call is expected.
    chain = _FakeChain(pending=[_pending()])
    outcomes = AuditorDaemon(chain).resolve_pending(
        7, {(7, 1, 0): _reveal(sigma=0.9, commitment_sigma=0.3)}
    )
    assert [o.passed for o in outcomes] == [False]
    assert chain.resolved[0]["passed"] is False
    assert chain.resolved[0]["audit_score_bps"] == 0


def test_auditor_treats_missing_reveal_as_failure():
    chain = _FakeChain(pending=[_pending(epoch=3, shard=2)])
    outcomes = AuditorDaemon(chain).resolve_pending(7, {})
    assert [o.passed for o in outcomes] == [False]
    assert "did not reveal" in outcomes[0].reason
    assert chain.resolved[0]["passed"] is False


def test_auditor_forwards_committee_uris():
    chain = _FakeChain(pending=[_pending()])
    daemon = AuditorDaemon(chain, committee_uris=["//Alice", "//Bob"])
    daemon.resolve_pending(7, {(7, 1, 0): _reveal()})
    assert chain.resolved[0]["committee_uris"] == ["//Alice", "//Bob"]


def test_settlement_counts_only_target_epoch_and_prunes_settled():
    chain = _FakeChain(
        commitments=[
            {"worker": "alice", "epoch": 1, "num_samples": 100, "num_steps": 50},
            {"worker": "alice", "epoch": 2, "num_samples": 128, "num_steps": 60},
        ]
    )
    driver = SettlementDriver(chain)
    # Contributions are recorded on-chain by the fl-pow observer; the driver
    # only counts them for logging.
    assert driver.record_contributions(task_id=7, epoch=2) == 1
    assert chain.contributions == []

    snapshot = driver.settle(2, task_id=7, workers=["alice"])
    assert chain.settled == [{"epoch": 2, "max_recipients": 32}]
    # Prune keeps the epoch being settled? No: keeps only epochs > settled one.
    assert chain.pruned == [(7, 3)]
    # Settled audit results are pruned too, so the append-only AuditResults
    # buffer never fills and deadlocks resolve_audit.
    assert chain.pruned_audit_results == [(7, 3)]
    assert snapshot.reward_balances["alice"] == 400
    assert snapshot.reputations["alice"] == 8000
