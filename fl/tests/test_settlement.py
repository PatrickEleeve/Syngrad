"""AuditorDaemon / SettlementDriver logic against a scripted chain client."""

from __future__ import annotations

from flchain_fl.dp import derive_dp_noise_seed
from flchain_fl.settlement import AuditorDaemon, AuditReveal, SettlementDriver
from flchain_fl.vss_prover import DpPolicy, _dp_noise_commitment, quantize_dp_sigma


POLICY = DpPolicy(sample_rate_milli=1_000, clip_norm_quantized=1_000_000, accountant_id=1)
LOCAL_ENTROPY = b"l" * 32
CHAIN_BEACON = b"b" * 32


class _FakeChain:
    def __init__(self, pending=None, commitments=None, remaining_by_epoch=None):
        self.pending = pending or []
        self.commitments = commitments or []
        self.resolved = []
        self.failures = []
        self.contributions = []
        self.settled = []
        self.pruned = []
        self.pruned_audit_results = []
        self._remaining_by_epoch = dict(remaining_by_epoch or {})
        self._settled_epochs: set[int] = set()

    def list_pending_audits(self, task_id):
        return [e for e in self.pending if e["task_id"] == task_id]

    def resolve_audit(self, **kwargs):
        self.resolved.append(kwargs)

    def list_commitments(self, task_id):
        return self.commitments

    def validate_dp_noise_beacon(self, worker, block_number, block_hash, submitted_at):
        return (
            worker == "alice"
            and block_number == 10
            and block_hash == CHAIN_BEACON
            and submitted_at >= 10
        )

    def verify_dp_vrf(self, worker, **kwargs):
        return (
            worker == "alice"
            and kwargs["pre_output"] == b"p" * 32
            and kwargs["proof"] == b"q" * 64
            and kwargs["expected_output"] == LOCAL_ENTROPY
        )

    def settle_epoch_rewards_batch(self, **kwargs):
        self.settled.append(kwargs)
        epoch = int(kwargs["epoch"])
        batch = int(kwargs.get("max_recipients") or 32)
        if epoch in self._settled_epochs:
            return
        if epoch in self._remaining_by_epoch:
            left = max(0, self._remaining_by_epoch[epoch] - batch)
            self._remaining_by_epoch[epoch] = left
            if left == 0:
                self._settled_epochs.add(epoch)
        else:
            self._settled_epochs.add(epoch)

    def is_epoch_settled(self, epoch):
        return int(epoch) in self._settled_epochs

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


def _seed(epoch=1, shard=0):
    return derive_dp_noise_seed(
        LOCAL_ENTROPY,
        CHAIN_BEACON,
        task_id=7,
        epoch=epoch,
        shard_index=shard,
    )


def _reveal(sigma: float = 0.3, *, epoch=1, shard=0) -> AuditReveal:
    return AuditReveal(
        dp_noise_seed=_seed(epoch, shard),
        dp_sigma=sigma,
        local_entropy=LOCAL_ENTROPY,
        chain_beacon=CHAIN_BEACON,
        beacon_block=10,
        dp_vrf_pre_output=b"p" * 32,
        dp_vrf_proof=b"q" * 64,
    )


def _commitment(worker="alice", epoch=1, shard=0, sigma=0.3):
    seed = _seed(epoch, shard)
    return {
        "worker": worker,
        "epoch": epoch,
        "shard_index": shard,
        "submitted_at": 12,
        "dp_sigma_quantized": quantize_dp_sigma(sigma),
        "dp_noise_commitment": _dp_noise_commitment(seed, sigma, POLICY),
        "dp_policy": POLICY.as_dict(),
    }


def _pending(worker="alice", epoch=1, shard=0, task=7):
    return {"worker": worker, "task_id": task, "epoch": epoch, "shard_index": shard}


def test_auditor_passes_consistent_reveal():
    chain = _FakeChain(pending=[_pending()], commitments=[_commitment()])
    outcomes = AuditorDaemon(chain).resolve_pending(
        7, {("alice", 7, 1, 0): _reveal()}
    )
    assert [o.passed for o in outcomes] == [True]
    assert chain.resolved[0]["passed"] is True
    assert chain.resolved[0]["audit_score_bps"] == 10_000


def test_auditor_fails_sigma_mismatch():
    # Worker committed with sigma 0.3 but reveals 0.9: replay must fail. The
    # failed committee verdict marks the worker slashable on-chain (observer
    # wiring), so no separate failure call is expected.
    chain = _FakeChain(pending=[_pending()], commitments=[_commitment(sigma=0.3)])
    outcomes = AuditorDaemon(chain).resolve_pending(
        7, {("alice", 7, 1, 0): _reveal(sigma=0.9)}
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
    chain = _FakeChain(pending=[_pending()], commitments=[_commitment()])
    daemon = AuditorDaemon(chain, committee_uris=["//Alice", "//Bob"])
    daemon.resolve_pending(7, {("alice", 7, 1, 0): _reveal()})
    assert chain.resolved[0]["committee_uris"] == ["//Alice", "//Bob"]


def test_auditor_defers_when_dp_vrf_verifier_is_unavailable():
    # Codex P1: a stale/incompatible flchain_privacy must not become a
    # fail vote that slashes an honest worker.
    class _BrokenVrf(_FakeChain):
        def verify_dp_vrf(self, worker, **kwargs):
            raise RuntimeError("flchain_privacy verify_sr25519_vrf missing")

    chain = _BrokenVrf(pending=[_pending()], commitments=[_commitment()])
    outcomes = AuditorDaemon(chain).resolve_pending(
        7, {("alice", 7, 1, 0): _reveal()}
    )
    assert len(outcomes) == 1
    assert outcomes[0].resolved is False
    assert "verifier unavailable" in outcomes[0].reason
    assert chain.resolved == []


def test_auditor_fails_when_verified_chain_commitment_is_missing():
    chain = _FakeChain(pending=[_pending()], commitments=[])
    outcomes = AuditorDaemon(chain).resolve_pending(
        7, {("alice", 7, 1, 0): _reveal()}
    )
    assert outcomes[0].passed is False
    assert "on-chain commitment" in outcomes[0].reason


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


def test_settlement_keeps_paging_until_global_epoch_is_drained():
    # This task has one commitment, but the pallet's EpochContributions map
    # still holds 70 workers from other tasks. Stopping at this task's count
    # would leave those rewards unvisited (Codex P1).
    chain = _FakeChain(
        commitments=[{"worker": "alice", "epoch": 2, "num_samples": 128}],
        remaining_by_epoch={2: 70},
    )
    SettlementDriver(chain).settle(2, task_id=7, max_recipients=32)
    assert len(chain.settled) == 3
    assert chain.is_epoch_settled(2)


def test_settlement_yields_after_per_tick_batch_budget_without_pruning():
    chain = _FakeChain(
        commitments=[{"worker": "alice", "epoch": 2, "num_samples": 128}],
        remaining_by_epoch={2: 70},
    )
    driver = SettlementDriver(chain)

    first = driver.settle(
        2,
        task_id=7,
        max_recipients=32,
        max_batches=1,
    )
    assert first.complete is False
    assert first.batches_submitted == 1
    assert chain.pruned == []
    assert chain.pruned_audit_results == []

    second = driver.settle(2, task_id=7, max_recipients=32, max_batches=1)
    assert second.complete is False
    third = driver.settle(2, task_id=7, max_recipients=32, max_batches=1)
    assert third.complete is True
    assert chain.pruned == [(7, 3)]
