"""P1 commit-reveal audit voting (docs/FLPOW_SECURITY.md S3.2)."""

from __future__ import annotations


from flchain_fl.audit_committee import (
    AuditCommitteeVoter,
    PendingVote,
    audit_key,
    vote_commitment,
)


class _FakeChain:
    def __init__(self, *, committee, deadline=100, block=1):
        self.pending = [{"worker": "w1", "epoch": 1, "shard_index": 0}]
        self.committee = committee
        self.deadline = deadline
        self.block = block
        self.commits: list[tuple] = []
        self.reveals: list[tuple] = []
        self.policy_reads: list[tuple] = []

    def get_block_number(self):
        return self.block

    def list_pending_audits(self, task_id):
        return list(self.pending)

    def audit_committee(self, key):
        return list(self.committee)

    def audit_vote_deadline(self, key):
        return self.deadline

    def audit_steps_for(self, task_id, worker, epoch, shard_index):
        return [1, 2, 3]

    def account_pubkey(self, worker):
        return worker.encode().ljust(32, b"\x00")

    def audit_execution_policy(self, task_id, worker, epoch, shard_index):
        self.policy_reads.append((task_id, worker, epoch, shard_index))
        return {
            "policy_id": 0,
            "epsilon": 1.0,
            "min_reexecuted_steps": 1,
            "model_runtime_fingerprint": b"\x01" * 32,
            "calibration_manifest_hash": b"\x02" * 32,
        }

    def commit_audit_vote(self, task_id, worker, epoch, shard, commitment):
        self.commits.append((task_id, worker, epoch, shard, commitment))

    def reveal_audit_vote(
        self, task_id, worker, epoch, shard, passed, score, ev, nonce
    ):
        self.reveals.append((task_id, worker, epoch, shard, passed, score, ev, nonce))


class _Store:
    """Counts reads so a destructive `consume` would be visible."""

    def __init__(self, present: bool):
        self.present = present
        self.peeks = 0

    def peek(self, worker, task_id, epoch, shard_index):
        self.peeks += 1
        return {"seed": "abc"} if self.present else None


ME = b"verifier-1".ljust(32, b"\x00")


def test_voter_never_commits_before_the_grace_window_expires():
    # Regression for blocker B2: a worker publishes its reveal only AFTER
    # seeing itself in PendingAudits, so "no reveal yet" is the normal early
    # state. Committing FAIL then is irrevocable — that is what a commitment
    # IS — and would slash an honest worker.
    chain = _FakeChain(committee=[ME.hex()], deadline=100, block=1)
    voter = AuditCommitteeVoter(
        chain,
        account_pubkey=ME,
        reveal_store=_Store(present=False),
        grace_blocks=20,
        # MED-7: a voter without an evaluator/auditor ABSTAINS on a missing
        # reveal even after grace, rather than rubber-stamping a FAIL it
        # cannot substantiate. Inject an auditor so the grace-window expiry
        # still produces a decision (the auditor scores the missing reveal).
        auditor=_Auditor(passed=False),
    )

    events = voter.run_once(0)
    assert chain.commits == [], "must not commit while the reveal may still arrive"
    assert events[0]["event"] == "audit_vote_deferred"
    assert events[0]["reason"] == "awaiting_worker_reveal"

    # Once the grace window closes, a missing reveal IS a failure — never an
    # automatic pass.
    chain.block = 85
    voter.run_once(0)
    assert len(chain.commits) == 1


def test_voter_peeks_and_never_consumes_the_reveal():
    # Regression for blocker B1: AuditRevealStore.consume() unlinks, so on a
    # 7-member committee the first poller deletes the entry and the other six
    # vote FAIL — six spurious failures clear ceil(2c/3) and slash an honest
    # worker. The voter must use the non-destructive peek.
    store = _Store(present=True)
    chain = _FakeChain(committee=[ME.hex()], deadline=100, block=1)
    voter = AuditCommitteeVoter(
        chain,
        account_pubkey=ME,
        reveal_store=store,
        grace_blocks=20,
        # MED-7: an auditor is required to substantiate the verdict; without
        # one the voter abstains and never reaches the commit path.
        auditor=_Auditor(passed=True),
    )

    assert not hasattr(store, "consume"), "the voter must not need consume at all"
    voter.run_once(0)
    assert store.peeks == 1
    assert len(chain.commits) == 1


def test_commit_then_reveal_round_trips_the_on_chain_hash(tmp_path):
    chain = _FakeChain(committee=[ME.hex()], deadline=100, block=1)
    state = str(tmp_path / "votes.json")
    voter = AuditCommitteeVoter(
        chain,
        account_pubkey=ME,
        reveal_store=_Store(present=True),
        grace_blocks=0,
        state_path=state,
        # MED-7: an auditor substantiates the committed verdict; without one
        # the voter abstains and no commitment is produced.
        auditor=_Auditor(passed=True),
    )
    voter.run_once(0)
    (_task, _worker, _epoch, _shard, commitment) = chain.commits[0]

    # A fresh voter (restart) must still owe — and be able to produce — the
    # reveal, because an unrevealed commitment is slashed on-chain.
    resumed = AuditCommitteeVoter(
        chain,
        account_pubkey=ME,
        reveal_store=_Store(present=True),
        state_path=state,
        auditor=_Auditor(passed=True),
    )
    resumed.run_once(0)
    assert len(chain.reveals) == 1
    (_t, _w, _e, _s, passed, score, evidence, nonce) = chain.reveals[0]

    key = audit_key(0, chain.account_pubkey("w1"), 1, 0)
    assert vote_commitment(ME, key, 0, passed, score, evidence, nonce) == commitment


def test_voter_ignores_audits_it_was_not_sampled_onto():
    chain = _FakeChain(committee=[b"someone-else".hex()], deadline=100, block=1)
    voter = AuditCommitteeVoter(
        chain, account_pubkey=ME, reveal_store=_Store(present=True), grace_blocks=0
    )
    assert voter.run_once(0) == []
    assert chain.commits == []


def test_audit_key_matches_the_documented_domain():
    key = audit_key(7, b"\x01" * 32, 3, 2)
    assert (
        key.hex() == "7c294f7980999b1b20dcba0974c21418a9a81040ed3b7c211d148c1e143dfe2f"
    )
    # Distinct on every component.
    assert key != audit_key(8, b"\x01" * 32, 3, 2)
    assert key != audit_key(7, b"\x02" * 32, 3, 2)
    assert key != audit_key(7, b"\x01" * 32, 4, 2)
    assert key != audit_key(7, b"\x01" * 32, 3, 3)


def test_vote_commitment_binds_every_field():
    key = audit_key(1, b"\x03" * 32, 1, 0)
    base = vote_commitment(ME, key, 0, True, 9_000, None, b"\x07" * 32)
    assert base != vote_commitment(ME, key, 1, True, 9_000, None, b"\x07" * 32)
    assert base != vote_commitment(ME, key, 0, False, 9_000, None, b"\x07" * 32)
    assert base != vote_commitment(ME, key, 0, True, 8_000, None, b"\x07" * 32)
    assert base != vote_commitment(ME, key, 0, True, 9_000, b"\x09" * 32, b"\x07" * 32)
    assert base != vote_commitment(ME, key, 0, True, 9_000, None, b"\x08" * 32)
    # A different voter cannot replay another's commitment.
    assert base != vote_commitment(
        b"other".ljust(32, b"\x00"), key, 0, True, 9_000, None, b"\x07" * 32
    )

    golden_key = audit_key(7, b"\x01" * 32, 3, 2)
    golden = vote_commitment(
        b"\x02" * 32,
        golden_key,
        9,
        True,
        9_000,
        b"\x03" * 32,
        b"\x04" * 32,
    )
    assert (
        golden.hex()
        == "93bfb4f1438461f0b43046afd089218d76d3fe0c1a5700049d5fe687c30c0c8f"
    )


# --- P2b: the voter's verdict comes from re-execution --------------------


class _Auditor:
    """Stands in for `TranscriptAuditor`, recording what it was asked."""

    def __init__(self, passed: bool, score: int = 10_000):
        self.passed = passed
        self.score = score
        self.calls: list[dict] = []

    def audit(self, **kwargs):
        self.calls.append(kwargs)

        from flchain_fl.transcript_audit import AuditVerdict
        from types import SimpleNamespace

        steps = kwargs.get("steps")
        missing_reveal = kwargs.get("reveal") is None
        if missing_reveal:
            verdict = AuditVerdict.FAIL
        elif steps is None:
            verdict = AuditVerdict.INCONCLUSIVE
        else:
            verdict = AuditVerdict.PASS if self.passed else AuditVerdict.FAIL
        expected = len(steps or [])

        return SimpleNamespace(
            passed=verdict is AuditVerdict.PASS,
            score_bps=(self.score if verdict is not AuditVerdict.INCONCLUSIVE else 0),
            evidence=None if verdict is AuditVerdict.PASS else b"\x05" * 32,
            policy_id=0,
            expected_steps=expected,
            steps_checked=expected,
            steps_reexecuted=expected,
            verdict=verdict,
        )


class _StepChain(_FakeChain):
    def __init__(self, steps, **kwargs):
        super().__init__(**kwargs)
        self.steps = steps

    def audit_steps_for(self, task_id, worker, epoch, shard_index):
        return self.steps


def test_voter_votes_the_auditors_verdict_and_commits_its_evidence():
    chain = _StepChain([1, 2, 3], committee=[ME.hex()], deadline=100, block=1)
    auditor = _Auditor(passed=False)
    voter = AuditCommitteeVoter(
        chain,
        account_pubkey=ME,
        reveal_store=_Store(present=True),
        auditor=auditor,
        grace_blocks=0,
    )
    voter.run_once(0)

    # The steps come from the CHAIN, not from the verifier's own derivation:
    # the worker built its reveal against those indices, and locally
    # recomputing them from moving entropy would reject honest reveals.
    assert auditor.calls[0]["steps"] == [1, 2, 3]
    assert len(chain.commits) == 1

    # And the commitment binds the FAIL verdict plus the evidence hash.
    voter.run_once(0)
    (_t, _w, _e, _s, passed, score, evidence, nonce) = chain.reveals[0]
    assert passed is False and score == 10_000
    assert evidence == b"\x05" * 32
    key = audit_key(0, chain.account_pubkey("w1"), 1, 0)
    assert (
        vote_commitment(ME, key, 0, passed, score, evidence, nonce)
        == chain.commits[0][4]
    )


def test_an_audit_the_chain_cannot_scope_still_reaches_the_auditor():
    # `audit_steps_for` returning None means no pinned beacon / no PoTT
    # binding. That must reach the auditor as `steps=None` — which the
    # tri-state auditor scores INCONCLUSIVE so the voter abstains — rather
    # than being silently skipped, which would read as a pass.
    chain = _StepChain(None, committee=[ME.hex()], deadline=100, block=1)
    auditor = _Auditor(passed=False)
    voter = AuditCommitteeVoter(
        chain,
        account_pubkey=ME,
        reveal_store=_Store(present=True),
        auditor=auditor,
        grace_blocks=0,
    )
    voter.run_once(0)
    assert auditor.calls[0]["steps"] is None
    assert chain.commits == []


def test_inconclusive_audit_abstains_instead_of_committing_fail():
    # FL-002: infrastructure failure is not worker FAIL. The tri-state
    # auditor returns INCONCLUSIVE and the voter must abstain without writing
    # a commit/reveal pair.
    from flchain_fl.transcript_audit import AuditVerdict

    class _InconclusiveAuditor(_Auditor):
        def audit(self, **kwargs):
            super().audit(**kwargs)

            class _Result:
                passed = False
                score_bps = 0
                evidence = b"\x03" * 32
                verdict = AuditVerdict.INCONCLUSIVE

            return _Result()

    chain = _StepChain([1, 2, 3], committee=[ME.hex()], deadline=100, block=1)
    voter = AuditCommitteeVoter(
        chain,
        account_pubkey=ME,
        reveal_store=_Store(present=True),
        auditor=_InconclusiveAuditor(passed=False, score=0),
        grace_blocks=0,
    )
    events = voter.run_once(0)
    assert events[0]["event"] == "audit_vote_abstained"
    assert events[0]["reason"] == "audit_inconclusive"
    assert chain.commits == []
    assert chain.reveals == []


def test_legacy_pending_vote_defaults_to_committed():
    # Records persisted by the previous version have no `committed` field
    # and were written only after commit_audit_vote succeeded. Defaulting
    # those to False would re-submit the commit and, in the reveal phase,
    # drop the vote on AuditVoteClosed (Codex P1).
    payload = {
        "task_id": 1,
        "worker": "w1",
        "epoch": 1,
        "shard_index": 0,
        "passed": True,
        "audit_score_bps": 10_000,
        "evidence_hash": None,
        "nonce": "aa" * 32,
        "committed_at": 42,
    }
    assert PendingVote.from_json(payload).committed is True
    payload["committed"] = False
    assert PendingVote.from_json(payload).committed is False
    payload["committed"] = True
    assert PendingVote.from_json(payload).committed is True


def test_closed_audit_commit_is_not_marked_committed():
    class _ClosedChain(_FakeChain):
        def commit_audit_vote(self, *args, **kwargs):
            raise RuntimeError("AuditVoteClosed: vote window elapsed")

    chain = _ClosedChain(committee=[ME.hex()], deadline=100, block=80)
    voter = AuditCommitteeVoter(
        chain,
        account_pubkey=ME,
        reveal_store=_Store(present=True),
        auditor=_Auditor(passed=True),
        grace_blocks=0,
    )
    events = voter.run_once(0)
    assert events[0]["event"] == "audit_vote_dropped"
    assert voter._pending == {}
    # A later pass must not try to reveal (which would abort the batch).
    later = voter.run_once(0)
    assert all(e.get("event") != "audit_vote_revealed" for e in later)
