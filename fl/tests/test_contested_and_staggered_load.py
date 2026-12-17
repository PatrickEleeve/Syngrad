"""Evidence requirements for the independent challenge and staggered trials."""

from __future__ import annotations

import sys
from hashlib import blake2b
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock

import pytest

pytest.importorskip("scalecodec")
sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from scripts import rehearse_challenge as challenge
from scripts import staggered_load as traffic
from scripts.rehearse_upgrade import key


def test_separation_uses_account_ids_for_both_committees_and_parties():
    names = ["0x" + bytes([i]).hex() * 32 for i in range(1, 24)]
    first = names[:7]
    second = names[7:21]
    who, worker = names[-2:]
    challenge.check_separation(first, second, who, worker)
    with pytest.raises(RuntimeError, match="disjoint"):
        challenge.check_separation(first, [*second[:-1], first[2]], who, worker)
    with pytest.raises(RuntimeError, match="disjoint"):
        challenge.check_separation(first, second[:-1], who, worker)
    with pytest.raises(RuntimeError, match="disjoint"):
        challenge.check_separation(first, second, who, second[-1])
    member = key("Alice")
    with pytest.raises(RuntimeError, match="disjoint"):
        challenge.check_separation(
            [*first[:-1], member.ss58_address],
            second,
            "0x" + member.public_key.hex(),
            worker,
        )


def signed_rejection(monkeypatch, detail, *, event="ExtrinsicFailed", index=1):
    signer = key("Alice")
    wave = Mock(start=47, pending={}, blocks={})
    tx = "0x" + blake2b(b"proof", digest_size=32).hexdigest()

    def send(call, *, keypair):
        assert keypair == signer
        wave.pending[tx] = call
        return tx

    wave.send.side_effect = send
    chain = wave.chain
    chain.get_block_hash.return_value = "head-48"
    chain.rpc_request.return_value = {
        "result": {"block": {"extrinsics": ["0xff", "0x70726f6f66"]}}
    }

    def outcome(i, name):
        return SimpleNamespace(
            value={
                "module_id": "System",
                "event_id": name,
                "extrinsic_idx": i,
                "attributes": {"dispatch_error": "candidate"},
            }
        )

    chain.get_events.return_value = [
        outcome(0, "ExtrinsicFailed"),
        outcome(index, event),
    ]
    finalized = Mock()
    monkeypatch.setattr(challenge, "finalized", finalized)
    monkeypatch.setattr(
        challenge, "_module_dispatch_error_details", lambda chain, error: detail
    )
    monkeypatch.setattr(
        challenge.sc, "block_evidence", lambda chain, head: {"head": head}
    )
    rejected = challenge.reject_short_pool(wave, object(), signer)
    finalized.assert_called_once_with(chain, 48)
    assert rejected["index"] == 1 and rejected["block"] == 48
    assert rejected["tx"] == tx and rejected["signer"] == signer.ss58_address
    assert not wave.pending and wave.blocks == {48: {"head": "head-48"}}
    return rejected


def test_rejection_is_the_signed_call_on_the_finalized_fork(monkeypatch):
    error = "ChallengeCommitteeUnavailable"
    rejected = signed_rejection(monkeypatch, (6, 10, error))
    assert rejected["error"] == error and rejected["size"] == 5


@pytest.mark.parametrize(
    "detail",
    [None, (5, 10, "ChallengeCommitteeUnavailable"), (6, 10, "DuplicateCommitment")],
)
def test_unrelated_or_unknown_rejection_is_not_positive_evidence(monkeypatch, detail):
    with pytest.raises(RuntimeError, match="unexpected challenge rejection"):
        signed_rejection(monkeypatch, detail)


def test_a_failed_neighbor_cannot_mask_a_successful_dispatch(monkeypatch):
    with pytest.raises(RuntimeError, match="short committee accepted"):
        signed_rejection(
            monkeypatch,
            (6, 10, "ChallengeCommitteeUnavailable"),
            event="ExtrinsicSuccess",
        )


def record(entries, selected):
    return {
        "selected": list(selected),
        "results": selected,
        "collateral": {
            "entries": {
                k: {"locked": row[0], "released": row[1]} for k, row in entries.items()
            }
        },
    }


def test_staggered_window_counts_warmup_releases_and_defers_right_boundary():
    records = [
        record({"a": (1, 10), "b": (2, 20)}, {"a": 10, "b": 20}),
        record({"c": (10, 13), "d": (19, 21), "e": (20, 26)}, {"d": 21}),
    ]
    blocks = {10: {"timestamp_ms": 30_000}, 20: {"timestamp_ms": 60_000}}
    r = traffic.summarize_window(records, blocks, 10, 20)
    assert r == {
        "elapsed_ms": 30000,
        "open_at_start": 2,
        "open_at_end": 2,
        "admitted": 2,
        "released": 2,
        "audited_releases": 1,
        "unselected_releases": 1,
        "admissions_per_hour": 240.0,
        "releases_per_hour": 240.0,
        "audit_finals_per_hour": 120.0,
    }


@pytest.mark.parametrize(
    "records",
    [
        [record({"a": (3, 8)}, {"a": 9})],
        [record({"a": (3, 8)}, {"b": 8})],
        [record({"a": (3, None)}, {})],
        [record({"a": (3, 3)}, {})],
        [record({"a": (3, 8)}, {}), record({"a": (4, 9)}, {})],
    ],
)
def test_missing_duplicate_or_inconsistent_release_is_not_counted(records):
    blocks = {1: {"timestamp_ms": 1}, 20: {"timestamp_ms": 60_000}}
    with pytest.raises(RuntimeError):
        traffic.summarize_window(records, blocks, 1, 20)


def test_warmup_exceeds_the_minimum_audit_lifetime_and_rosters_are_distinct():
    groups = traffic.groups()
    assert traffic.STRIDE * traffic.WARMUP > 805
    assert len(groups) == 32 and {len(g) for g in groups} == {10}
    assert len({name for g in groups for name in g}) == 320


def test_staggered_voters_need_fresh_steps_for_every_new_scope():
    scope = (2, "worker", 2, 1)
    page = SimpleNamespace(task=2, selected={scope: "0xabc"})
    wave = Mock()

    def voter():
        steps = {}

        def run_once(task):
            assert task == 2
            steps[scope] = 5
            return [
                {
                    "event": "audit_vote_committed",
                    "audit_key": "abc",
                    "passed": True,
                    "challenge": False,
                }
            ]

        return SimpleNamespace(_auditor=SimpleNamespace(steps=steps), run_once=run_once)

    members = [voter() for _ in range(7)]
    traffic.votes(wave, members, page, "committed")
    wave.flush.assert_called_once_with("committed")
    with pytest.raises(RuntimeError, match="incomplete"):
        traffic.votes(wave, members, page, "committed")
    with pytest.raises(RuntimeError, match="seven voters"):
        traffic.votes(wave, members[:-1], page, "committed")
    wave.flush.assert_called_once_with("committed")
