"""P1 commit-reveal audit voting (docs/FLPOW_SECURITY.md S3.2)."""

from __future__ import annotations

import hashlib
import os
import stat
from pathlib import Path
from types import SimpleNamespace

import pytest
from flchain_fl.audit_committee import (
    AuditCommitteeVoter,
    AuditVoteStateError,
    DpEnvelopeEvaluator,
    PendingVote,
    audit_key,
    challenge_key,
    vote_commitment,
)
from flchain_fl.audit_reveal_v5 import (
    audit_reveal_v5_digest,
    encode_audit_reveal_envelope_v5,
)
from flchain_fl.settlement import AuditReveal
from flchain_fl.transcript_audit import AuditVerdict


@pytest.fixture(autouse=True)
def explicit_local_audit_mode(monkeypatch):
    monkeypatch.setenv("FLCHAIN_DEPLOYMENT_MODE", "local")


class _FakeChain:
    def __init__(self, *, committee, deadline=100, commit_deadline=90, block=1):
        self.pending = [{"worker": "w1", "epoch": 1, "shard_index": 0}]
        self.committee = committee
        self.deadline = deadline
        self.commit_deadline = commit_deadline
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

    def audit_vote_commit_deadline(self, key):
        return self.commit_deadline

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


def test_v5_reader_requires_finalized_chain_digest_and_context():
    context = SimpleNamespace(
        protocol_version=8,
        finalized_block_hash="0x" + "99" * 32,
        genesis_hash=b"g" * 32,
        worker_account=b"w" * 32,
        audit_key=b"a" * 32,
        beacon=b"b" * 32,
        num_leaves=10,
        selected_steps=(1, 4, 8),
        audit_policy_id=0,
        audit_policy={
            "policy_id": 0,
            "epsilon": 8.0,
            "epsilon_quantized": 8_000_000,
            "epsilon_scale": 6,
            "min_reexecuted_steps": 3,
            "model_runtime_fingerprint": b"m" * 32,
            "calibration_manifest_hash": b"c" * 32,
        },
        update_root=b"u" * 32,
        masked_payload_hash=b"h" * 32,
        transcript_root=b"t" * 32,
        training_commitment=b"r" * 32,
        payload_root=b"p" * 32,
        reveal_digest=None,
    )
    reveal = AuditReveal(
        dp_noise_seed=b"n" * 32,
        dp_sigma=0.3,
        local_entropy=b"l" * 32,
        chain_beacon=b"b" * 32,
        beacon_block=10,
        dp_vrf_pre_output=b"o" * 32,
        dp_vrf_proof=b"v" * 64,
    )

    def sign(message):
        return hashlib.sha512(message).digest()

    encoded = encode_audit_reveal_envelope_v5(
        "w1", 0, 1, 0, reveal, context=context, signer=sign
    )
    context.reveal_digest = audit_reveal_v5_digest(encoded)

    class _V5Chain:
        def get_audit_reveal_context(self, *_args):
            return context

        @staticmethod
        def verify_audit_reveal_signature(_worker, message, signature):
            return signature == sign(message)

    class _RawStore:
        @staticmethod
        def peek_encoded(*_args):
            return encoded

        @staticmethod
        def peek(*_args):
            raise AssertionError("V5 must not use the decoded legacy path")

    voter = AuditCommitteeVoter(
        _V5Chain(), account_pubkey=ME, reveal_store=_RawStore()
    )
    assert voter._peek_reveal("w1", 0, 1, 0) == reveal

    context.reveal_digest = b"x" * 32
    assert voter._peek_reveal("w1", 0, 1, 0) is None


def test_required_vote_state_is_private_durable_and_corruption_fails_closed(
    monkeypatch, tmp_path
):
    monkeypatch.delenv("FLCHAIN_AUDIT_VOTE_STATE", raising=False)
    with pytest.raises(AuditVoteStateError, match="requires FLCHAIN_AUDIT_VOTE_STATE"):
        AuditCommitteeVoter(
            _FakeChain(committee=[]),
            account_pubkey=ME,
            require_persistent_state=True,
        )

    state = tmp_path / "votes.json"
    directory_syncs = []
    original_sync = AuditCommitteeVoter._fsync_state_directory

    def tracked_sync(self):
        directory_syncs.append(Path(self._state_path).parent)
        return original_sync(self)

    monkeypatch.setattr(
        AuditCommitteeVoter,
        "_fsync_state_directory",
        tracked_sync,
    )
    AuditCommitteeVoter(
        _FakeChain(committee=[]),
        account_pubkey=ME,
        state_path=str(state),
        require_persistent_state=True,
    )
    assert directory_syncs == [tmp_path]
    if os.name == "posix":
        assert stat.S_IMODE(state.stat().st_mode) == 0o600
        assert stat.S_IMODE(tmp_path.stat().st_mode) == 0o700

    state.write_text("{not-json", encoding="utf-8")
    if os.name == "posix":
        state.chmod(0o600)
    with pytest.raises(AuditVoteStateError, match="could not be read"):
        AuditCommitteeVoter(
            _FakeChain(committee=[]),
            account_pubkey=ME,
            state_path=str(state),
            require_persistent_state=True,
        )


def test_duplicate_commit_is_acknowledged_only_after_exact_chain_match(tmp_path):
    key = b"k" * 32
    vote = PendingVote(
        task_id=0,
        worker="w1",
        epoch=1,
        shard_index=0,
        policy_id=0,
        passed=True,
        audit_score_bps=9_000,
        evidence_hash=None,
        nonce=b"n" * 32,
    )
    expected = vote_commitment(
        ME,
        key,
        vote.policy_id,
        vote.passed,
        vote.audit_score_bps,
        vote.evidence_hash,
        vote.nonce,
    )

    class _DuplicateChain:
        def __init__(self, stored):
            self.stored = stored

        def commit_audit_vote(self, *_args):
            raise RuntimeError("DuplicateAuditVote")

        def audit_vote_commit(self, observed_key):
            assert observed_key == key
            return self.stored

    matched = AuditCommitteeVoter(
        _DuplicateChain(expected),
        account_pubkey=ME,
        state_path=str(tmp_path / "matched.json"),
    )
    event = matched._commit(key.hex(), vote)
    assert event["event"] == "audit_vote_committed"
    assert vote.committed is True
    assert vote.commit_may_be_on_chain is False

    mismatched_vote = PendingVote(
        task_id=0,
        worker="w1",
        epoch=1,
        shard_index=0,
        policy_id=0,
        passed=True,
        audit_score_bps=9_000,
        evidence_hash=None,
        nonce=b"x" * 32,
    )
    mismatched = AuditCommitteeVoter(
        _DuplicateChain(b"z" * 32),
        account_pubkey=ME,
        state_path=str(tmp_path / "mismatched.json"),
    )
    with pytest.raises(AuditVoteStateError, match="does not match"):
        mismatched._commit(key.hex(), mismatched_vote)
    assert mismatched_vote.committed is False
    assert mismatched_vote.commit_may_be_on_chain is True
    assert key.hex() in mismatched._pending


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

    # Once the grace window closes, absence is still ambiguous: a remote
    # filesystem/DA outage cannot be distinguished from worker withholding.
    # The real tri-state auditor abstains, so model that outcome here.
    chain.block = 85

    class _MissingIsInconclusive(_Auditor):
        def audit(self, **kwargs):
            result = super().audit(**kwargs)
            result.verdict = AuditVerdict.INCONCLUSIVE
            result.passed = False
            result.score_bps = 0
            return result

    voter._auditor = _MissingIsInconclusive(passed=False)
    events = voter.run_once(0)
    assert events[0]["event"] == "audit_vote_abstained"
    assert chain.commits == []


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
    chain.block = chain.commit_deadline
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


def test_lost_commit_response_keeps_nonce_and_reveals_after_restart(tmp_path):
    class _IncludedThenDisconnected(_FakeChain):
        def commit_audit_vote(self, *args):
            super().commit_audit_vote(*args)
            raise ConnectionError("websocket closed after inclusion")

    chain = _IncludedThenDisconnected(
        committee=[ME.hex()], commit_deadline=50, deadline=100, block=1
    )
    state = str(tmp_path / "votes.json")
    voter = AuditCommitteeVoter(
        chain,
        account_pubkey=ME,
        reveal_store=_Store(present=True),
        grace_blocks=0,
        state_path=state,
        auditor=_Auditor(passed=True),
    )

    with pytest.raises(ConnectionError, match="after inclusion"):
        voter.run_once(0)
    pending = next(iter(voter._pending.values()))
    original_nonce = pending.nonce
    assert pending.committed is False
    assert pending.commit_may_be_on_chain is True

    # The local acknowledgement was lost, but the chain may already have the
    # commit. A restart in reveal phase must use the retained nonce instead of
    # deleting state and exposing an honest verifier to MissedRevealSlashBps.
    chain.block = chain.commit_deadline
    resumed = AuditCommitteeVoter(
        chain,
        account_pubkey=ME,
        reveal_store=_Store(present=True),
        state_path=state,
        auditor=_Auditor(passed=True),
    )
    events = resumed.run_once(0)
    assert events[0]["event"] == "audit_vote_revealed"
    assert chain.reveals[0][-1] == original_nonce
    assert resumed._pending == {}


def test_voter_never_reveals_while_commit_phase_is_open():
    chain = _FakeChain(committee=[ME.hex()], commit_deadline=50, deadline=100, block=1)
    voter = AuditCommitteeVoter(
        chain,
        account_pubkey=ME,
        reveal_store=_Store(present=True),
        grace_blocks=0,
        auditor=_Auditor(passed=True),
    )

    assert voter.run_once(0)[0]["event"] == "audit_vote_committed"
    assert voter.run_once(0)[0]["event"] == "audit_vote_reveal_deferred"
    assert chain.reveals == []

    chain.block = 50
    assert voter.run_once(0)[0]["event"] == "audit_vote_revealed"
    assert len(chain.reveals) == 1


def test_voter_abstains_when_spec33_commit_deadline_rpc_is_missing():
    chain = _FakeChain(committee=[ME.hex()])
    chain.audit_vote_commit_deadline = None
    voter = AuditCommitteeVoter(
        chain,
        account_pubkey=ME,
        reveal_store=_Store(present=True),
        auditor=_Auditor(passed=True),
    )

    events = voter.run_once(0)
    assert events[0]["reason"] == "audit_vote_phase_rpc_unavailable"
    assert chain.commits == []
    assert chain.reveals == []


def test_voter_records_coverage_warning_for_missing_committee():
    chain = _FakeChain(committee=[])
    voter = AuditCommitteeVoter(
        chain,
        account_pubkey=ME,
        reveal_store=_Store(present=True),
        auditor=_Auditor(passed=True),
    )

    events = voter.run_once(0)
    assert events[0]["reason"] == "audit_committee_unavailable"
    assert chain.commits == []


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
    assert (
        challenge_key(key).hex()
        == "396f1cc3febca140a355038213b8b0078fd942643f885453e1c6dcc56437deea"
    )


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


class _ChallengeChain(_StepChain):
    def __init__(self):
        super().__init__([1, 2, 3], committee=["5Verifier"])
        self.pending = []
        self.challenge_work = [{"worker": "w1", "epoch": 1, "shard_index": 0}]
        self.challenge_commits: list[tuple] = []
        self.challenge_reveals: list[tuple] = []
        self.committee_keys: list[bytes] = []
        self.attempt = 1

    def list_open_audit_challenges(self, task_id):
        assert task_id == 0
        return list(self.challenge_work)

    def account_pubkey(self, account):
        if account == "5Verifier":
            return ME
        return super().account_pubkey(account)

    def audit_committee(self, key):
        self.committee_keys.append(bytes(key))
        return list(self.committee)

    def audit_challenge_attempt(self, key):
        return self.attempt

    def commit_audit_challenge_vote(self, *args):
        self.challenge_commits.append(args)

    def reveal_audit_challenge_vote(self, *args):
        self.challenge_reveals.append(args)


class _ReopenedChallengeChain(_ChallengeChain):
    """Models an inconclusive close/reopen that cleared the old commit map."""

    missing_commit_error: str | None = None

    def reveal_audit_challenge_vote(self, *args):
        if self.missing_commit_error is not None:
            message = self.missing_commit_error
            self.missing_commit_error = None
            raise RuntimeError(message)
        super().reveal_audit_challenge_vote(*args)


def test_voter_enumerates_and_uses_public_challenge_vote_calls(tmp_path):
    chain = _ChallengeChain()
    state = str(tmp_path / "challenge-votes.json")
    voter = AuditCommitteeVoter(
        chain,
        account_pubkey=ME,
        reveal_store=_Store(present=True),
        auditor=_Auditor(passed=True),
        state_path=state,
        grace_blocks=0,
    )

    events = voter.run_once(0)
    base = audit_key(0, chain.account_pubkey("w1"), 1, 0)
    scoped = challenge_key(base)
    assert chain.committee_keys == [scoped]
    assert events[0]["challenge"] is True
    assert len(chain.challenge_commits) == 1
    assert chain.commits == []
    commitment = chain.challenge_commits[0][-1]

    chain.block = chain.commit_deadline
    resumed = AuditCommitteeVoter(
        chain,
        account_pubkey=ME,
        reveal_store=_Store(present=True),
        auditor=_Auditor(passed=True),
        state_path=state,
    )
    events = resumed.run_once(0)
    assert events[0]["event"] == "audit_vote_revealed"
    assert events[0]["challenge"] is True
    assert len(chain.challenge_reveals) == 1
    (_task, _worker, _epoch, _shard, passed, score, evidence, nonce) = (
        chain.challenge_reveals[0]
    )
    assert vote_commitment(ME, scoped, 0, passed, score, evidence, nonce) == commitment
    assert chain.reveals == []


def test_reopened_challenge_recommits_in_new_commit_phase_with_fresh_nonce(tmp_path):
    chain = _ReopenedChallengeChain()
    state = str(tmp_path / "reopened-challenge-votes.json")
    first = AuditCommitteeVoter(
        chain,
        account_pubkey=ME,
        reveal_store=_Store(present=True),
        auditor=_Auditor(passed=False),
        state_path=state,
        grace_blocks=0,
    )
    first.run_once(0)
    base = audit_key(0, chain.account_pubkey("w1"), 1, 0)
    scoped_hex = challenge_key(base).hex()
    original = first._pending[scoped_hex]
    original_nonce = original.nonce
    original_commitment = chain.challenge_commits[-1][-1]

    # The first challenge closed inconclusively while this process was down,
    # clearing the on-chain commit. The attempt counter lets the restart detect
    # the reuse of the challenge key while the NEW commit phase is still open.
    chain.attempt = 2
    restarted = AuditCommitteeVoter(
        chain,
        account_pubkey=ME,
        reveal_store=_Store(present=True),
        auditor=_Auditor(passed=False),
        state_path=state,
        grace_blocks=0,
    )
    events = restarted.run_once(0)
    assert events[0]["event"] == "audit_vote_committed"
    reset = restarted._pending[scoped_hex]
    assert reset.committed is True
    assert reset.challenge_attempt == 2
    assert reset.nonce != original_nonce
    assert reset.passed is original.passed
    assert reset.audit_score_bps == original.audit_score_bps
    assert reset.evidence_hash == original.evidence_hash

    replacement_commitment = chain.challenge_commits[-1][-1]
    assert replacement_commitment != original_commitment

    # A second process restart proves the replacement was fsync-persisted. It
    # remains secret through the rest of commit phase and reveals only after
    # the chain crosses commit_deadline.
    deferred = AuditCommitteeVoter(
        chain,
        account_pubkey=ME,
        reveal_store=_Store(present=True),
        auditor=_Auditor(passed=False),
        state_path=state,
        grace_blocks=0,
    )
    assert deferred._pending[scoped_hex].nonce == reset.nonce
    events = deferred.run_once(0)
    assert events[0]["event"] == "audit_vote_reveal_deferred"

    chain.block = chain.commit_deadline
    revealer = AuditCommitteeVoter(
        chain,
        account_pubkey=ME,
        reveal_store=_Store(present=True),
        auditor=_Auditor(passed=False),
        state_path=state,
        grace_blocks=0,
    )
    events = revealer.run_once(0)
    assert events[0]["event"] == "audit_vote_revealed"
    (_task, _worker, _epoch, _shard, passed, score, evidence, nonce) = (
        chain.challenge_reveals[-1]
    )
    assert vote_commitment(
        ME,
        bytes.fromhex(scoped_hex),
        0,
        passed,
        score,
        evidence,
        nonce,
    ) == replacement_commitment
    assert scoped_hex not in revealer._pending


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
    chain.block = chain.commit_deadline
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


class _ComponentEvaluator:
    def __init__(self, verdict):
        self.verdict = verdict

    def evaluate(self, **kwargs):
        del kwargs
        evidence = b"\x07" * 32 if self.verdict is AuditVerdict.FAIL else None
        return (
            self.verdict is AuditVerdict.PASS,
            10_000 if self.verdict is AuditVerdict.PASS else 0,
            evidence,
            self.verdict,
            0,
        )


class _ComponentAuditor(_Auditor):
    def __init__(self, verdict):
        super().__init__(passed=verdict is AuditVerdict.PASS)
        self.verdict = verdict

    def audit(self, **kwargs):
        from types import SimpleNamespace

        self.calls.append(kwargs)
        expected = len(kwargs.get("steps") or [])
        return SimpleNamespace(
            passed=self.verdict is AuditVerdict.PASS,
            score_bps=10_000 if self.verdict is AuditVerdict.PASS else 0,
            evidence=b"\x08" * 32 if self.verdict is AuditVerdict.FAIL else None,
            policy_id=0,
            expected_steps=expected,
            steps_checked=expected,
            steps_reexecuted=expected,
            verdict=self.verdict,
        )


def test_dp_and_pott_outcomes_are_conjoined_with_fail_dominating_uncertainty():
    cases = (
        (AuditVerdict.PASS, AuditVerdict.PASS, AuditVerdict.PASS),
        (AuditVerdict.FAIL, AuditVerdict.PASS, AuditVerdict.FAIL),
        (AuditVerdict.PASS, AuditVerdict.FAIL, AuditVerdict.FAIL),
        (AuditVerdict.INCONCLUSIVE, AuditVerdict.PASS, AuditVerdict.INCONCLUSIVE),
        (AuditVerdict.PASS, AuditVerdict.INCONCLUSIVE, AuditVerdict.INCONCLUSIVE),
        # A definite violation remains actionable even if the other component
        # cannot be evaluated; uncertainty must not erase cryptographic proof.
        (AuditVerdict.FAIL, AuditVerdict.INCONCLUSIVE, AuditVerdict.FAIL),
    )
    chain = _StepChain([1, 2, 3], committee=[ME.hex()])
    for dp_verdict, pott_verdict, expected in cases:
        voter = AuditCommitteeVoter(
            chain,
            account_pubkey=ME,
            evaluator=_ComponentEvaluator(dp_verdict),
            auditor=_ComponentAuditor(pott_verdict),
        )
        outcome = voter._evaluate("w1", 0, 1, 0, {"transcript": {}})
        assert outcome[3] is expected
        assert outcome[0] is (expected is AuditVerdict.PASS)
        if expected is AuditVerdict.FAIL:
            assert outcome[2] is not None


class _DpChain(_StepChain):
    def __init__(self, commitment, *, beacon_ok=True, vrf_ok=True):
        super().__init__([1, 2, 3], committee=[ME.hex()])
        self.commitment = commitment
        self.beacon_ok = beacon_ok
        self.vrf_ok = vrf_ok

    def list_commitments(self, task_id):
        assert task_id == 0
        return [dict(self.commitment)]

    def validate_dp_noise_beacon(self, worker, block, block_hash, submitted_at):
        assert worker == "w1"
        assert block == 5 and submitted_at == 10
        assert len(block_hash) == 32
        return self.beacon_ok

    def verify_dp_vrf(self, worker, **kwargs):
        assert worker == "w1"
        assert kwargs["task_id"] == 0
        return self.vrf_ok


def _dp_fixture():
    from flchain_fl.dp import derive_dp_noise_seed
    from flchain_fl.settlement import AuditReveal
    from flchain_fl.dp import DpPolicy, _dp_noise_commitment, quantize_dp_sigma

    local_entropy = b"\x11" * 32
    chain_beacon = b"\x22" * 32
    sigma = 1.25
    policy = DpPolicy(
        sample_rate_milli=1_000,
        clip_norm_quantized=1_000_000,
        accountant_id=1,
    )
    seed = derive_dp_noise_seed(
        local_entropy,
        chain_beacon,
        task_id=0,
        epoch=1,
        shard_index=0,
    )
    reveal = AuditReveal(
        dp_noise_seed=seed,
        dp_sigma=sigma,
        local_entropy=local_entropy,
        chain_beacon=chain_beacon,
        beacon_block=5,
        dp_vrf_pre_output=b"\x33" * 32,
        dp_vrf_proof=b"\x44" * 64,
    )
    commitment = {
        "worker": "w1",
        "epoch": 1,
        "shard_index": 0,
        "submitted_at": 10,
        # substrate-interface commonly decodes H256 values with a 0x prefix.
        "dp_noise_commitment": "0x" + _dp_noise_commitment(seed, sigma, policy),
        "dp_sigma_quantized": quantize_dp_sigma(sigma),
        "dp_policy": policy,
    }
    return commitment, reveal


def test_dp_envelope_evaluator_opens_beacon_vrf_and_noise_commitment():
    commitment, reveal = _dp_fixture()
    evaluator = DpEnvelopeEvaluator(_DpChain(commitment))
    outcome = evaluator.evaluate(
        worker="w1", task_id=0, epoch=1, shard_index=0, reveal=reveal
    )
    assert outcome[:2] == (True, 10_000)
    assert outcome[3] is AuditVerdict.PASS

    # The same signed envelope cannot claim a different sigma than the value
    # pre-committed on chain.
    from dataclasses import replace

    reveal = replace(reveal, dp_sigma=0.25)
    outcome = evaluator.evaluate(
        worker="w1", task_id=0, epoch=1, shard_index=0, reveal=reveal
    )
    assert outcome[3] is AuditVerdict.FAIL
    assert outcome[2] is not None


def test_dp_envelope_evaluator_distinguishes_violation_from_verifier_outage():
    commitment, reveal = _dp_fixture()
    invalid = DpEnvelopeEvaluator(_DpChain(commitment, vrf_ok=False)).evaluate(
        worker="w1", task_id=0, epoch=1, shard_index=0, reveal=reveal
    )
    assert invalid[3] is AuditVerdict.FAIL

    class _UnavailableVrfChain(_DpChain):
        def verify_dp_vrf(self, worker, **kwargs):
            raise ConnectionError("VRF backend unavailable")

    unavailable = DpEnvelopeEvaluator(_UnavailableVrfChain(commitment)).evaluate(
        worker="w1", task_id=0, epoch=1, shard_index=0, reveal=reveal
    )
    assert unavailable[3] is AuditVerdict.INCONCLUSIVE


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
    restored = PendingVote.from_json(payload)
    assert restored.committed is True
    assert restored.commit_may_be_on_chain is False
    payload["committed"] = False
    restored = PendingVote.from_json(payload)
    assert restored.committed is False
    assert restored.commit_may_be_on_chain is True
    payload["committed"] = True
    restored = PendingVote.from_json(payload)
    assert restored.committed is True
    assert restored.commit_may_be_on_chain is False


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


def test_challenge_attempt_zero_is_a_real_attempt_not_an_error(tmp_path):
    """A live attempt counter reading 0 is the first challenge — the vote
    must proceed and be keyed to attempt 0, not abstain as "unavailable"."""
    chain = _ChallengeChain()
    chain.attempt = 0
    voter = AuditCommitteeVoter(
        chain,
        account_pubkey=ME,
        reveal_store=_Store(present=True),
        auditor=_Auditor(passed=True),
        state_path=str(tmp_path / "attempt-zero.json"),
        grace_blocks=0,
    )

    events = voter.run_once(0)
    assert events[0]["event"] == "audit_vote_committed"
    assert len(chain.challenge_commits) == 1
    scoped_hex = challenge_key(
        audit_key(0, chain.account_pubkey("w1"), 1, 0)
    ).hex()
    assert voter._pending[scoped_hex].challenge_attempt == 0


def test_challenge_vote_abstains_when_attempt_reader_is_missing(tmp_path):
    """No `audit_challenge_attempt` RPC means the attempt is UNKNOWN — and a
    fabricated 0 could rotate a live nonce, so the whole entry abstains."""

    class _NoReader(_ChallengeChain):
        audit_challenge_attempt = None  # present but not callable

    chain = _NoReader()
    voter = AuditCommitteeVoter(
        chain,
        account_pubkey=ME,
        reveal_store=_Store(present=True),
        auditor=_Auditor(passed=True),
        state_path=str(tmp_path / "no-reader.json"),
        grace_blocks=0,
    )

    events = voter.run_once(0)
    assert events[0]["event"] == "audit_vote_abstained"
    assert events[0]["challenge"] is True
    assert events[0]["reason"] == "audit_challenge_attempt_rpc_unavailable"
    assert chain.challenge_commits == []
    assert chain.commits == []


def test_challenge_vote_abstains_when_attempt_rpc_raises(tmp_path):
    """An RPC failure is infrastructure, not attempt 0. The abstention is
    non-destructive: the same entry commits once the reader recovers."""

    class _Raising(_ChallengeChain):
        raising = True

        def audit_challenge_attempt(self, key):
            if self.raising:
                raise ConnectionError("attempt rpc down")
            return super().audit_challenge_attempt(key)

    chain = _Raising()
    voter = AuditCommitteeVoter(
        chain,
        account_pubkey=ME,
        reveal_store=_Store(present=True),
        auditor=_Auditor(passed=True),
        state_path=str(tmp_path / "raising.json"),
        grace_blocks=0,
    )

    events = voter.run_once(0)
    assert events[0]["event"] == "audit_vote_abstained"
    assert events[0]["reason"] == "audit_challenge_attempt_rpc_unavailable"
    assert chain.challenge_commits == []

    chain.raising = False
    events = voter.run_once(0)
    assert events[0]["event"] == "audit_vote_committed"
    assert len(chain.challenge_commits) == 1


@pytest.mark.parametrize(
    ("bad_attempt", "reason"),
    [
        (None, "audit_challenge_attempt_unavailable"),
        ("garbage", "audit_challenge_attempt_malformed"),
        (-1, "audit_challenge_attempt_malformed"),
    ],
)
def test_challenge_vote_abstains_on_unreadable_attempt_value(
    tmp_path, bad_attempt, reason
):
    """A malformed or absent attempt value is also not attempt 0."""
    chain = _ChallengeChain()
    chain.attempt = bad_attempt
    voter = AuditCommitteeVoter(
        chain,
        account_pubkey=ME,
        reveal_store=_Store(present=True),
        auditor=_Auditor(passed=True),
        state_path=str(tmp_path / "bad-attempt.json"),
        grace_blocks=0,
    )

    events = voter.run_once(0)
    assert events[0]["event"] == "audit_vote_abstained"
    assert events[0]["reason"] == reason
    assert chain.challenge_commits == []


def test_dp_envelope_evaluator_maps_commitment_schema_keyerror_to_inconclusive():
    for missing_field in ("dp_noise_commitment", "dp_sigma_quantized"):
        commitment, reveal = _dp_fixture()
        del commitment[missing_field]
        outcome = DpEnvelopeEvaluator(_DpChain(commitment)).evaluate(
            worker="w1", task_id=0, epoch=1, shard_index=0, reveal=reveal
        )
        assert outcome[3] is AuditVerdict.INCONCLUSIVE
        assert outcome[0] is False

    bad_policy_commitment, reveal = _dp_fixture()
    bad_policy_commitment["dp_policy"] = {"unexpected": "schema"}
    outcome = DpEnvelopeEvaluator(_DpChain(bad_policy_commitment)).evaluate(
        worker="w1", task_id=0, epoch=1, shard_index=0, reveal=reveal
    )
    assert outcome[3] is AuditVerdict.INCONCLUSIVE


def test_pending_votes_pruned_when_vanished_from_work_and_closed_or_expired(tmp_path):
    chain = _FakeChain(committee=[ME.hex()], commit_deadline=50, deadline=100, block=1)
    state = str(tmp_path / "prune.json")
    voter = AuditCommitteeVoter(
        chain,
        account_pubkey=ME,
        reveal_store=_Store(present=True),
        auditor=_Auditor(passed=True),
        state_path=state,
        grace_blocks=0,
    )
    assert voter.run_once(0)[0]["event"] == "audit_vote_committed"
    assert len(voter._pending) == 1

    # Audit vanishes from work while deadline is still in the future -> keep nonce.
    chain.pending = []
    chain.block = 20
    voter.run_once(0)
    assert len(voter._pending) == 1

    # Once the reveal deadline passes (or on-chain deadline becomes None), prune.
    chain.block = 100
    events = voter.run_once(0)
    assert voter._pending == {}
    assert any(
        e["event"] == "audit_vote_dropped" and e["reason"] == "audit_closed_or_expired"
        for e in events
    )
    reloaded = AuditCommitteeVoter(chain, account_pubkey=ME, state_path=state)
    assert reloaded._pending == {}


def test_peek_reveal_fails_closed_when_deployment_mode_unset_or_non_local(monkeypatch):
    chain = _FakeChain(committee=[ME.hex()], deadline=100, block=1)
    store = _Store(present=True)
    voter = AuditCommitteeVoter(chain, account_pubkey=ME, reveal_store=store)

    monkeypatch.delenv("FLCHAIN_DEPLOYMENT_MODE", raising=False)
    assert voter._peek_reveal("w1", 0, 1, 0) is None

    for mode in ("production", "devnet", "invalid-mode"):
        monkeypatch.setenv("FLCHAIN_DEPLOYMENT_MODE", mode)
        assert voter._peek_reveal("w1", 0, 1, 0) is None

    monkeypatch.setenv("FLCHAIN_DEPLOYMENT_MODE", "local")
    assert voter._peek_reveal("w1", 0, 1, 0) == {"seed": "abc"}


def test_run_once_isolates_per_audit_rpc_error_and_still_reveals_urgent_pending(tmp_path):
    chain = _FakeChain(committee=[ME.hex()], commit_deadline=50, deadline=100, block=1)
    chain.pending = [
        {"worker": "w-good", "epoch": 1, "shard_index": 0},
    ]
    voter = AuditCommitteeVoter(
        chain,
        account_pubkey=ME,
        reveal_store=_Store(present=True),
        auditor=_Auditor(passed=True),
        state_path=str(tmp_path / "iso.json"),
        grace_blocks=0,
    )
    assert voter.run_once(0)[0]["event"] == "audit_vote_committed"

    # Now enter reveal phase and put a broken audit FIRST in work.
    chain.block = 50
    bad_key = audit_key(0, chain.account_pubkey("w-bad"), 2, 0)
    chain.pending = [
        {"worker": "w-bad", "epoch": 2, "shard_index": 0},
        {"worker": "w-good", "epoch": 1, "shard_index": 0},
    ]
    original_committee = chain.audit_committee

    def flaky_committee(key):
        if key == bad_key:
            raise ConnectionError("single-audit rpc timeout")
        return original_committee(key)

    chain.audit_committee = flaky_committee
    with pytest.raises(ConnectionError, match="single-audit rpc timeout"):
        voter.run_once(0)
    # Urgent reveal for w-good MUST still have been submitted and cleared!
    assert len(chain.reveals) == 1
    assert chain.reveals[0][1] == "w-good"
    assert voter._pending == {}


def test_commit_normalizes_error_tokens_consistently_with_reveal():
    class _SpacedClosedChain(_FakeChain):
        def commit_audit_vote(self, *args, **kwargs):
            raise RuntimeError("Audit_Vote-Closed: window elapsed")

    chain = _SpacedClosedChain(committee=[ME.hex()], deadline=100, block=80)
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
