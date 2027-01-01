"""AuditorDaemon / SettlementDriver logic against a scripted chain client."""

from __future__ import annotations

from flchain_fl.dp import derive_dp_noise_seed
from flchain_fl.settlement import AuditorDaemon, AuditReveal, SettlementDriver
from flchain_fl.dp import DpPolicy, _dp_noise_commitment, quantize_dp_sigma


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


def test_auditor_defers_on_vrf_connection_and_value_error():
    for exc in (ConnectionError("rpc timeout"), ValueError("malformed vrf input")):
        class _VrfErrChain(_FakeChain):
            def verify_dp_vrf(self, worker, **kwargs):
                raise exc

        chain = _VrfErrChain(pending=[_pending()], commitments=[_commitment()])
        outcomes = AuditorDaemon(chain).resolve_pending(
            7, {("alice", 7, 1, 0): _reveal()}
        )
        assert len(outcomes) == 1
        assert outcomes[0].resolved is False
        assert chain.resolved == []


def test_auditor_defers_on_missing_submitted_at_and_beacon_infra_error():
    no_submitted = _commitment()
    del no_submitted["submitted_at"]
    chain = _FakeChain(pending=[_pending()], commitments=[no_submitted])
    outcomes = AuditorDaemon(chain).resolve_pending(
        7, {("alice", 7, 1, 0): _reveal()}
    )
    assert len(outcomes) == 1
    assert outcomes[0].resolved is False
    assert "submitted_at" in outcomes[0].reason
    assert chain.resolved == []

    class _BeaconErrChain(_FakeChain):
        def validate_dp_noise_beacon(self, worker, block_number, block_hash, submitted_at):
            raise ConnectionError("finalized head unavailable")

    err_chain = _BeaconErrChain(pending=[_pending()], commitments=[_commitment()])
    err_outcomes = AuditorDaemon(err_chain).resolve_pending(
        7, {("alice", 7, 1, 0): _reveal()}
    )
    assert len(err_outcomes) == 1
    assert err_outcomes[0].resolved is False
    assert "beacon verifier unavailable" in err_outcomes[0].reason
    assert err_chain.resolved == []


def test_substrate_is_epoch_settled_propagates_rpc_errors():
    import pytest
    from flchain_fl.chain_client import SubstrateRPCClient

    client = object.__new__(SubstrateRPCClient)
    client._query_value = lambda *args, **kwargs: (_ for _ in ()).throw(
        ConnectionError("node unreachable")
    )
    with pytest.raises(ConnectionError, match="node unreachable"):
        client.is_epoch_settled(4)


def test_chain_client_audit_vote_nonce_and_resolve_audit_hardening():
    import pytest
    from flchain_fl.audit_committee import vote_commitment
    from flchain_fl.chain_client import SubstrateRPCClient

    class _PubOnlyKeypair:
        public_key = b"\x11" * 32
        private_key = None

    with pytest.raises(RuntimeError, match="private_key"):
        SubstrateRPCClient._audit_vote_nonce(_PubOnlyKeypair(), b"\x22" * 32)

    class _FullKeypair:
        public_key = b"\x33" * 32
        private_key = b"\x44" * 64
        ss58_address = "5Verifier"

    kp = _FullKeypair()
    key = b"\x55" * 32
    nonce = SubstrateRPCClient._audit_vote_nonce(kp, key)
    expected = vote_commitment(kp.public_key, key, 0, True, 10_000, None, nonce)

    client = object.__new__(SubstrateRPCClient)
    client._audit_key = lambda *args: key
    client.audit_vote_deadline = lambda k: 20
    client.audit_vote_commit_deadline = lambda k: 10
    client.audit_committee = lambda k: ["5Verifier"]
    client.audit_execution_policy = lambda *args: {"policy_id": 0}
    client._committee_keypairs = lambda uris: [kp]
    client._account_pubkey_bytes = lambda acc: kp.public_key
    finalized_calls = []
    client.get_finalized_block_number = lambda: finalized_calls.append(1) or 5
    client.get_block_number = lambda: (_ for _ in ()).throw(
        AssertionError("should read finalized block height")
    )
    client.commit_audit_vote = lambda *args, **kwargs: (_ for _ in ()).throw(
        RuntimeError("DuplicateAuditVote")
    )
    # Matching commit bytes succeed.
    client.audit_vote_commit = lambda k, account_id=None: expected
    client.resolve_audit(
        task_id=1, worker="5Worker", epoch=2, shard_index=0, passed=True, audit_score_bps=10_000
    )
    assert finalized_calls == [1]

    # Mismatched commit bytes on DuplicateAuditVote must fail closed.
    client.audit_vote_commit = lambda k, account_id=None: b"\xff" * 32
    with pytest.raises(RuntimeError, match="does not match"):
        client.resolve_audit(
            task_id=1, worker="5Worker", epoch=2, shard_index=0, passed=True, audit_score_bps=10_000
        )


def test_chain_client_openings_decode_and_submit_scan_and_nonce_preservation():
    import threading
    import pytest
    from flchain_fl.chain_client import InclusionTimeout, SubstrateRPCClient

    # 1. get_round_openings passes ignore_decoding_errors=False.
    client = object.__new__(SubstrateRPCClient)
    seen_kwargs = {}

    class _Sub:
        def query_map(self, **kwargs):
            seen_kwargs.update(kwargs)
            return []

    client._substrate = _Sub()
    client._retry_rpc = lambda _label, fn: fn()
    assert client.get_round_openings(3, shard_index=1) == {}
    assert seen_kwargs["ignore_decoding_errors"] is False

    # 2. _submit_call scans >= 128 blocks on InclusionTimeout reconciliation.
    scan_calls = []
    client._max_retries = 0
    client._nonce_lock = threading.Lock()
    client._cached_nonces = {"5Signer": 7}
    client._submit_call_once = lambda *args, **kwargs: (_ for _ in ()).throw(
        InclusionTimeout("Timed out waiting for extrinsic 0xaa inclusion", "0xaa")
    )
    client._extrinsic_still_pending = lambda _h: False
    client._substrate = type("_S", (), {"get_chain_head": staticmethod(lambda: "0xhead")})()

    def _scan(**kwargs):
        scan_calls.append(kwargs)
        return True  # already executed -> refuse resubmit

    client._scan_back_for_extrinsic = _scan
    signer = type("_KP", (), {"ss58_address": "5Signer"})()
    with pytest.raises(InclusionTimeout):
        client._submit_call({"call": 1}, keypair=signer)
    assert scan_calls and scan_calls[0]["max_blocks"] >= 128
    # Ambiguous/executed timeout did not destructively pop cached nonce.
    assert client._cached_nonces == {"5Signer": 7}

    # 3. _retry_rpc holds _connection_lock while invoking substrate.
    lock = threading.RLock()
    lock_held = []
    client2 = object.__new__(SubstrateRPCClient)
    client2._connection_lock = lock
    client2._max_retries = 0
    client2._initial_backoff_seconds = 0.0
    client2._max_backoff_seconds = 0.0
    client2._backoff_multiplier = 1.0
    client2._sleep = lambda _d: None
    client2._substrate = object()

    def _check_locked():
        # Verify the current thread holds the RLock (non-blocking acquire by
        # another thread must fail).
        other_acquired = []

        def _probe():
            got = lock.acquire(blocking=False)
            other_acquired.append(got)
            if got:
                lock.release()

        t = threading.Thread(target=_probe)
        t.start()
        t.join()
        lock_held.append(not other_acquired[0])
        return "ok"

    assert client2._retry_rpc("op", _check_locked) == "ok"
    assert lock_held == [True]
