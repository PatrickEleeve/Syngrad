"""Guard the historical Wasm test against false positives and untrusted builds."""

from __future__ import annotations
from pathlib import Path
import sys
from types import SimpleNamespace

import pytest

pytest.importorskip("scalecodec")
sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from scripts import rehearse_upgrade as up
from scripts import stage_upgrade_nodes as builds


@pytest.mark.parametrize(
    "raw", ["1,2,3,4", "1,2,3,4,5,5", "1,2,3,4,5,--help", "1,2,3,4,5,0", "1,2,3,4,5"]
)
def test_only_six_distinct_build_ids_are_accepted(raw):
    with pytest.raises(ValueError):
        builds.run_ids(raw)


def test_builds_must_be_from_exact_smoke_revisions(monkeypatch):
    assert builds.run_ids("1,2,3,4,5,6") == {
        54: "1",
        55: "2",
        56: "3",
        57: "4",
        58: "5",
        59: "6",
    }
    info = dict(
        repository={"full_name": builds.REPO},
        head_repository={"full_name": builds.REPO},
        event="schedule",
        path=".github/workflows/smoke.yml",
        head_sha=builds.REVISIONS[54],
    )
    builds.verify_origin(54, info)
    monkeypatch.setattr(builds.subprocess, "check_output", lambda *a, **kw: "a" * 40)
    builds.verify_origin(59, {**info, "head_sha": "a" * 40})
    with pytest.raises(ValueError):
        builds.verify_origin(59, info)
    monkeypatch.setattr(builds.subprocess, "check_output", lambda *a, **kw: "")
    with pytest.raises(ValueError):
        builds.verify_origin(59, {**info, "head_sha": ""})
    for wrong in [
        dict(repository={}),
        dict(head_repository={"full_name": "fork/Syngrad"}),
        dict(event="pull_request"),
        dict(path=".github/workflows/ci.yml"),
        dict(head_sha=builds.REVISIONS[55]),
    ]:
        with pytest.raises(ValueError):
            builds.verify_origin(54, {**info, **wrong})


class State:
    cursor = (23, 0)
    marker = "0x0100"
    live = None
    missing = None
    profiles = {"one": ["B", "A"], "two": ["A"]}
    ready = True

    def get_metadata_storage_function(self, pallet, item, block_hash):
        assert block_hash == "final"
        return None if item == self.missing else object()

    def rpc_request(self, method, params):
        key, limit, start, head = params
        assert (method, start, head) == ("state_getKeysPaged", None, "final")
        if key == up.prefix("TaskRegistry", "VerifiersByFingerprint"):
            return {"result": list(self.profiles)[:limit]}
        return {"result": ["key"] if self.live == key else []}

    def query(self, pallet, name, args, block_hash):
        assert block_hash == "final"
        if name == "VerifiersByFingerprint":
            return self.profiles[args[0]]
        return {
            "ActiveTaskCount": 0,
            "NextTaskId": 0,
            "AuditSelectionCursor": self.cursor,
            "VerifierFingerprintIndexBuilt": self.ready,
        }[name]

    def get_block_number(self, head):
        assert head == "final"
        return 22

    def get_storage_by_key(self, head, key):
        assert head == "final" and key == up.prefix("FlPow", ":__STORAGE_VERSION__:")
        return self.marker


def test_empty_queue_requires_the_next_cursor_and_version_marker():
    chain = State()
    assert up.verify_drain(chain, "final", 58) == "0x0100"
    for cursor in (None, (22, 0), (23, 1), (24, 0)):
        chain.cursor = cursor
        with pytest.raises(RuntimeError, match="queue failed to advance"):
            up.verify_drain(chain, "final", 58)
    chain.cursor = (23, 0)
    for spec, marker in ((54, None), (54, "0x0100"), (55, "0x0000"), (58, None)):
        chain.marker = marker
        with pytest.raises(RuntimeError, match="marker|migration"):
            up.verify_drain(chain, "final", spec)


@pytest.mark.parametrize(
    "item",
    [
        "PendingAuditSelections",
        "AuditSelectionEntropy",
        "SettledAuditVotes",
        "ArchivedCommitmentPages",
    ],
)
def test_unavailable_or_nonempty_storage_blocks_cutover(item):
    chain = State()
    chain.live = up.prefix("FlPow", item)
    with pytest.raises(RuntimeError, match="nonempty"):
        up.verify_drain(chain, "final", 58)
    chain.live = None
    chain.missing = item
    with pytest.raises(RuntimeError, match="unknown storage"):
        up.verify_drain(chain, "final", 58)


def test_index_checks_scan_order_extra_buckets_and_marker():
    chain = State()
    base = {
        "voters": ["B", "A"],
        "verifier_profiles": {"A": ["one", "two"], "B": ["one"]},
    }
    assert up.verify_index(chain, "final", base) == chain.profiles
    for profiles in (
        {"one": ["A", "B"], "two": ["A"]},
        {**State.profiles, "unexpected": ["A"]},
    ):
        chain.profiles = profiles
        with pytest.raises(RuntimeError, match="order|number"):
            up.verify_index(chain, "final", base)
    chain.ready = False
    with pytest.raises(RuntimeError, match="uninitialized"):
        up.verify_index(chain, "final", base)


def test_network_failure_does_not_count_as_a_compatibility_refusal(monkeypatch):
    def disconnect(*args, **kwargs):
        raise ConnectionError("RPC unavailable")

    monkeypatch.setattr(up, "SubstrateRPCClient", disconnect)
    with pytest.raises(RuntimeError, match="unrelated failure"):
        up.verify_client_refusal("unused", 54)


def test_accepted_dispatch_without_code_updated_is_not_an_upgrade(monkeypatch):
    monkeypatch.setattr(up, "encoded_call", lambda *_: SimpleNamespace(value={}))
    monkeypatch.setattr(up, "signed", lambda *_: object())
    monkeypatch.setattr(up, "_find_extrinsic_index", lambda *_: 2)
    receipt = SimpleNamespace(block_hash="final", extrinsic_hash="tx")
    events = [
        SimpleNamespace(
            value=dict(extrinsic_idx=i, module_id=m, event_id=e, attributes={})
        )
        for i, m, e in [
            (2, "System", "ExtrinsicSuccess"),
            (2, "Sudo", "Sudid"),
            (3, "System", "CodeUpdated"),
        ]
    ]
    chain = SimpleNamespace(
        submit_extrinsic=lambda *a, **kw: receipt,
        rpc_request=lambda *_: {},
        get_events=lambda *_: events,
    )
    with pytest.raises(RuntimeError, match="failed upgrade"):
        up.install(chain, "0x01")


@pytest.mark.parametrize(
    "marker,cursor,blocked,ready",
    [
        ("0x0100", 0, False, False),
        ("0x0200", None, False, True),
        ("0x0100", None, False, None),
        ("0x0200", 4, False, None),
        ("0x0100", 1, True, None),
        ("0x0200", None, None, None),
        (None, None, False, None),
    ],
)
def test_only_completed_occupancy_marker_opens_gate(marker, cursor, blocked, ready):
    chain = SimpleNamespace(
        get_storage_by_key=lambda head, key: marker,
        query=lambda module, item, params, block_hash: {
            "AssignmentMigrateCursor": cursor,
            "AssignmentMigrationBlocked": blocked,
        }[item],
    )
    if ready is None:
        with pytest.raises(RuntimeError):
            up.occupancy_state(chain, "final")
    else:
        assert up.occupancy_state(chain, "final")["ready"] is ready


def test_overcommit_migration_requires_actual_counts_and_exact_key_set(monkeypatch):
    monkeypatch.setattr(up, "occupancy_state", lambda *_: {"ready": True})
    counts = {"alice": 9, "bob": 9}
    monkeypatch.setattr(up, "storage", lambda *args: counts[args[-1]])
    monkeypatch.setattr(up, "keys_under", lambda *_: list(counts))
    workers = list(counts)
    assert up.checked_occupancy(None, "final", workers, 9) == counts
    for count in (None, 0, 1, 8, 10, True):
        counts["bob"] = count
        with pytest.raises(RuntimeError):
            up.checked_occupancy(None, "final", workers, 9)
    counts.update(bob=9, orphan=1)
    with pytest.raises(RuntimeError):
        up.checked_occupancy(None, "final", workers, 9)
