"""P1 commit-reveal audit voting (docs/FLPOW_SECURITY.md S3.2)."""

from __future__ import annotations

import pytest

from flchain_fl.audit_committee import (
    AuditCommitteeVoter,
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

    def get_block_number(self):
        return self.block

    def list_pending_audits(self, task_id):
        return list(self.pending)

    def audit_committee(self, key):
        return list(self.committee)

    def audit_vote_deadline(self, key):
        return self.deadline

    def account_pubkey(self, worker):
        return worker.encode().ljust(32, b"\x00")

    def commit_audit_vote(self, task_id, worker, epoch, shard, commitment):
        self.commits.append((task_id, worker, epoch, shard, commitment))

    def reveal_audit_vote(self, task_id, worker, epoch, shard, passed, score, ev, nonce):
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
        chain, account_pubkey=ME, reveal_store=_Store(present=False), grace_blocks=20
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
        chain, account_pubkey=ME, reveal_store=store, grace_blocks=20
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
    )
    voter.run_once(0)
    (_task, _worker, _epoch, _shard, commitment) = chain.commits[0]

    # A fresh voter (restart) must still owe — and be able to produce — the
    # reveal, because an unrevealed commitment is slashed on-chain.
    resumed = AuditCommitteeVoter(
        chain, account_pubkey=ME, reveal_store=_Store(present=True), state_path=state
    )
    resumed.run_once(0)
    assert len(chain.reveals) == 1
    (_t, _w, _e, _s, passed, score, evidence, nonce) = chain.reveals[0]

    key = audit_key(0, chain.account_pubkey("w1"), 1, 0)
    assert vote_commitment(ME, key, passed, score, evidence, nonce) == commitment


def test_voter_ignores_audits_it_was_not_sampled_onto():
    chain = _FakeChain(committee=[b"someone-else".hex()], deadline=100, block=1)
    voter = AuditCommitteeVoter(
        chain, account_pubkey=ME, reveal_store=_Store(present=True), grace_blocks=0
    )
    assert voter.run_once(0) == []
    assert chain.commits == []


def test_audit_key_matches_the_documented_domain():
    key = audit_key(7, b"\x01" * 32, 3, 2)
    assert len(key) == 32
    # Distinct on every component.
    assert key != audit_key(8, b"\x01" * 32, 3, 2)
    assert key != audit_key(7, b"\x02" * 32, 3, 2)
    assert key != audit_key(7, b"\x01" * 32, 4, 2)
    assert key != audit_key(7, b"\x01" * 32, 3, 3)


def test_vote_commitment_binds_every_field():
    key = audit_key(1, b"\x03" * 32, 1, 0)
    base = vote_commitment(ME, key, True, 9_000, None, b"\x07" * 32)
    assert base != vote_commitment(ME, key, False, 9_000, None, b"\x07" * 32)
    assert base != vote_commitment(ME, key, True, 8_000, None, b"\x07" * 32)
    assert base != vote_commitment(ME, key, True, 9_000, b"\x09" * 32, b"\x07" * 32)
    assert base != vote_commitment(ME, key, True, 9_000, None, b"\x08" * 32)
    # A different voter cannot replay another's commitment.
    assert base != vote_commitment(b"other".ljust(32, b"\x00"), key, True, 9_000, None, b"\x07" * 32)
