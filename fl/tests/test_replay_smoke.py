"""Verify that the real-network rehearsal fails closed under missing evidence."""

from __future__ import annotations

import json
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

pytest.importorskip("scalecodec")
sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from flchain_fl._substrate.utils.ss58 import ss58_encode

from scripts import replay_smoke as smoke


def accounts(start, count, prefix=0):
    return [
        ss58_encode(bytes([i]) * 32, ss58_format=prefix)
        for i in range(start, start + count)
    ]


@pytest.fixture
def dev(monkeypatch):
    for name, value in {
        "FLCHAIN_DEPLOYMENT_MODE": "local",
        "FLCHAIN_STRICT_DEV_GENESIS": "1",
        "CHAIN_RPC_URL": smoke.RPC,
        "SMOKE_STRICT_POTT": "1",
        "SMOKE_STRICT_DATA": "replay",
        "TASK_ID": "0",
    }.items():
        monkeypatch.setenv(name, value)


def test_dev_accounts_never_added_to_other_genesis(dev, monkeypatch):
    with pytest.raises(RuntimeError, match="disposable"):
        smoke.fund_dev_committee({"chainType": "Live"})
    for name, value in (
        ("FLCHAIN_DEPLOYMENT_MODE", "production"),
        ("CHAIN_RPC_URL", "ws://example.com"),
        ("FLCHAIN_STRICT_DEV_GENESIS", "0"),
        ("SMOKE_STRICT_POTT", "0"),
        ("TASK_ID", "1"),
    ):
        with monkeypatch.context() as patch:
            patch.setenv(name, value)
            with pytest.raises(RuntimeError, match="strict local"):
                smoke.register_fixture()


def test_five_workers_seven_voters_and_five_real_steps(tmp_path):
    workers, voters = set(accounts(1, 5)), set(accounts(10, 7))
    for i, voter in enumerate(accounts(10, 7, 42), start=1):
        events = [{"event": "voter_ready", "voter": voter}]
        events.extend(
            dict(
                event="transcript_replay",
                worker=w,
                epoch=2,
                task_id=0,
                shard=0,
                selected=5,
                checked=5,
                replayed=5,
                verdict="pass",
            )
            for w in workers
        )
        path = tmp_path / f"replay-voter-{i}.log"
        path.write_text("\n".join(map(json.dumps, events)))

    check = smoke.require_complete_replay
    assert check(tmp_path, workers, voters) == 175
    good = path.read_text()
    for bad in (
        good.replace('"replayed": 5', '"replayed": 4', 1),
        good.replace('"pass"', '"inconclusive"', 1),
        good.replace('"epoch": 2', '"epoch": 3', 1),
        good.replace(voter, accounts(10, 1)[0]),
        "\n".join(good.splitlines()[:-1]),
    ):
        path.write_text(bad)
        with pytest.raises(RuntimeError):
            check(tmp_path, workers, voters)


class FakeReplayChain:
    def __init__(self):
        self.height = 175
        self.workers = accounts(1, 5)
        self.voters = accounts(10, 7)
        self.trigger = [0, 0, 2, 1, True, 1, 5]
        self.gate = True
        self._substrate = self
        self.final = []
        self.checkpoint = None
        self.provisional = None

    def get_block_hash(self, number):
        return str(number)

    def get_events(self, block_hash):
        return (
            [
                SimpleNamespace(
                    value={
                        "module_id": "Aggregation",
                        "event_id": "RoundOutliersScored",
                        "attributes": self.trigger,
                    }
                )
            ]
            if block_hash == "174"
            else []
        )

    def _get_finalized_head_hash(self):
        return str(self.height)

    def account_pubkey(self, who):
        return smoke._account_identity_bytes(who)

    def get_round_audit_pending(self, task_id, *, shard_index=0, block_hash):
        assert (task_id, shard_index, block_hash) == (0, 0, str(self.height))
        return self.gate

    def _query_value(self, module, storage, params, *, block_hash):
        assert block_hash == str(self.height)
        return {
            "TaskAssignments": [{"worker_id": w} for w in self.workers],
            "RoundParticipants": self.workers,
            "RoundExcluded": None,
            "Rounds": {"phase_deadline": 1774},
            "Number": self.height,
            "CanonicalCheckpoint": self.checkpoint,
            "SettledAuditVotes": self.provisional,
            "SettledAuditCommittees": self.voters,
            "AuditRevealDigests": "0x" + "01" * 32,
            "AuditResults": self.final,
        }[storage]


@pytest.fixture
def evidence(monkeypatch):
    chain = FakeReplayChain()
    monkeypatch.setattr(smoke, "verifier_accounts", lambda: set(accounts(10, 7, 42)))
    return smoke.ReplayEvidence(chain)


@pytest.mark.parametrize(
    "trigger",
    [
        [0, 0, 2, 1, True, 0, 5],
        [0, 0, 2, 1, False, 0, 4],
        [0, 0, 1, 1, True, 1, 5],
    ],
)
def test_unflagged_unscored_or_old_sample_is_no_replay(evidence, trigger):
    evidence.chain.trigger = trigger
    with pytest.raises(RuntimeError, match="MAD"):
        evidence.observe()


def test_provisional_votes_do_not_unlock_checkpoint(evidence):
    chain = evidence.chain
    chain.provisional = (True, [(v, True) for v in chain.voters], 975)
    evidence.observe()
    assert len(evidence.deadlines) == 5 and not evidence.resolved
    chain.height += 1
    chain.gate = False
    with pytest.raises(RuntimeError, match="barrier"):
        evidence.observe()


def test_early_final_or_short_vote_is_rejected(evidence):
    chain = evidence.chain
    chain.provisional = (True, [(v, True) for v in chain.voters[:6]], 975)
    with pytest.raises(RuntimeError, match="provisional"):
        evidence.observe()
    chain.height += 1
    chain.provisional = (True, [(v, True) for v in chain.voters], 975)
    chain.final = [
        dict(
            worker=chain.workers[0],
            task_id=0,
            epoch=2,
            shard_index=0,
            passed=True,
            resolved_at=974,
        )
    ]
    with pytest.raises(RuntimeError, match="premature"):
        evidence.observe()


def test_cannot_confuse_silence_or_vote_with_abstention(tmp_path):
    for i in range(1, 8):
        path = tmp_path / f"replay-voter-{i}.log"
        path.write_text(
            json.dumps(
                dict(
                    event="audit_vote_abstained",
                    audit_key="abc",
                    reason="audit_inconclusive",
                )
            )
        )
    smoke.verify_abstentions(tmp_path, {"0xabc"})
    with path.open("a") as handle:
        handle.write(
            "\n" + json.dumps(dict(event="audit_vote_committed", audit_key="abc"))
        )
    with pytest.raises(RuntimeError, match="voted without"):
        smoke.verify_abstentions(tmp_path, {"0xabc"})
    path.write_text("")
    with pytest.raises(RuntimeError, match="abstention"):
        smoke.verify_abstentions(tmp_path, {"0xabc"})


def test_four_requires_unscored_telemetry(evidence):
    evidence.case = "four"
    chain = evidence.chain
    del evidence.keys[chain.workers.pop()]
    chain.trigger = [0, 0, 2, 1, False, 0, 4]
    evidence.observe()
    assert evidence.pending_at is not None


@pytest.mark.parametrize("case", ["offline", "unavailable"])
def test_missing_votes_cannot_release_barrier_or_create_verdict(evidence, case):
    evidence.case = case
    evidence.inconclusive = True
    chain = evidence.chain
    chain.final = [{"epoch": 2, "passed": False}]
    with pytest.raises(RuntimeError, match="created a worker verdict"):
        evidence.observe()
    chain.final = []
    chain.height += 1
    chain.gate = False
    with pytest.raises(RuntimeError, match="lost the barrier"):
        evidence.observe()


def test_dropout_waits_for_all_five_share_acknowledgements(dev, monkeypatch, capsys):
    monkeypatch.setenv("SMOKE_REPLAY_CASE", "four")
    monkeypatch.setenv("CHAIN_SIGNER_URI", "//One")
    state = {"barrier_ready": False, "participants": range(5), "received": range(8)}
    run = smoke.drop_after_setup(lambda client, **scope: state)
    scope = dict(worker_id="smoke-worker-5", task_id=0, epoch=2, shard_index=0)
    with pytest.raises(RuntimeError, match="incomplete"):
        run(None, **scope)
    state["barrier_ready"] = True
    state["received"] = range(7)
    with pytest.raises(RuntimeError, match="incomplete"):
        run(None, **scope)
    state["received"] = range(8)
    with pytest.raises(RuntimeError, match="unexpected dropout"):
        run(None, **dict(scope, epoch=3))
    assert not capsys.readouterr().out
    with pytest.raises(SystemExit) as stopped:
        run(None, **scope)
    assert stopped.value.code == 0
    assert json.loads(capsys.readouterr().out) == {
        "event": "offline_after_share_barrier",
        "epoch": 2,
        "holders": 5,
        "received": 8,
    }
