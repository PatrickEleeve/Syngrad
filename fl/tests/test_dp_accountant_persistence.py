"""M7 (spec 16): RDP accountant persistence — monotone across restart /
retry / replay."""

from __future__ import annotations

import copy
import json
import os
import stat

import pytest
from flchain_fl.dp import RDPAccountant

DELTA = 1e-5


def _spend(accountant: RDPAccountant, steps: int) -> None:
    for _ in range(steps):
        accountant.record_step(sigma=0.8, sampling_rate=0.1)


def test_state_roundtrip_preserves_epsilon(tmp_path):
    accountant = RDPAccountant()
    _spend(accountant, 5)
    path = str(tmp_path / "dp_state.json")
    accountant.save_state(path)

    restored = RDPAccountant.load_state(path)
    assert restored.steps == accountant.steps
    assert restored.rdp_epsilons == accountant.rdp_epsilons
    assert restored.get_epsilon(DELTA) == accountant.get_epsilon(DELTA)


def test_missing_state_file_yields_fresh_accountant(tmp_path):
    restored = RDPAccountant.load_state(str(tmp_path / "nonexistent.json"))
    assert restored.steps == 0
    assert restored.get_epsilon(DELTA) == pytest.approx(
        RDPAccountant().get_epsilon(DELTA)
    )


def test_restart_and_replay_is_monotone(tmp_path):
    """Crash-restart-replay: reported epsilon never decreases.

    Simulates a worker that persists after every step, crashes, reloads an
    OLDER state file, and replays the last step: the merged state is the
    elementwise max, so the reported epsilon is >= both the pre-crash and
    the replayed trajectory.
    """
    path = str(tmp_path / "dp_state.json")
    accountant = RDPAccountant()
    _spend(accountant, 3)
    accountant.save_state(path)
    checkpoint_epsilon = accountant.get_epsilon(DELTA)

    # Progress beyond the checkpoint (persisted state is now stale).
    _spend(accountant, 2)
    live_epsilon = accountant.get_epsilon(DELTA)
    assert live_epsilon > checkpoint_epsilon

    # Loading the STALE state into the live accountant must not roll back.
    with open(path, "r", encoding="utf-8") as handle:
        stale = json.load(handle)
    accountant.load_state_dict(stale)
    assert accountant.get_epsilon(DELTA) == live_epsilon

    # Restart from the stale file and replay the two lost steps: epsilon ends
    # at least at the checkpoint trajectory, and grows monotonically.
    restarted = RDPAccountant.load_state(path)
    previous = restarted.get_epsilon(DELTA)
    assert previous == pytest.approx(checkpoint_epsilon)
    for _ in range(2):
        restarted.record_step(sigma=0.8, sampling_rate=0.1)
        current = restarted.get_epsilon(DELTA)
        assert current > previous
        previous = current
    assert restarted.get_epsilon(DELTA) == pytest.approx(live_epsilon)


def test_epsilon_monotone_under_record_step():
    accountant = RDPAccountant()
    previous = accountant.get_epsilon(DELTA)
    for _ in range(10):
        accountant.record_step(sigma=1.1, sampling_rate=0.05)
        current = accountant.get_epsilon(DELTA)
        assert current >= previous
        previous = current


def test_load_state_dict_rejects_incompatible_states():
    accountant = RDPAccountant()
    with pytest.raises(ValueError):
        accountant.load_state_dict(
            {"schema": "other", "alphas": [], "rdp_epsilons": []}
        )
    with pytest.raises(ValueError):
        accountant.load_state_dict(
            {"alphas": [2.0, 3.0], "rdp_epsilons": [0.0, 0.0], "steps": 0}
        )


@pytest.mark.parametrize(
    "bad_value", [-1.0, float("nan"), float("inf"), True, False, "0.0"]
)
def test_load_state_rejects_invalid_rdp_values_without_partial_restore(bad_value):
    accountant = RDPAccountant()
    _spend(accountant, 2)
    before = accountant.state_dict()
    corrupted = copy.deepcopy(before)
    corrupted["rdp_epsilons"][0] = bad_value

    with pytest.raises(ValueError, match="RDP values"):
        accountant.load_state_dict(corrupted)

    assert accountant.state_dict() == before


@pytest.mark.parametrize("bad_steps", [-1, 1.5, True])
def test_load_state_rejects_invalid_steps_without_partial_restore(bad_steps):
    accountant = RDPAccountant()
    _spend(accountant, 2)
    before = accountant.state_dict()
    corrupted = copy.deepcopy(before)
    corrupted["steps"] = bad_steps

    with pytest.raises(ValueError, match="state steps"):
        accountant.load_state_dict(corrupted)

    assert accountant.state_dict() == before


@pytest.mark.parametrize("bad_count", [-1, 1.5, True, float("nan")])
def test_load_state_rejects_invalid_disclosure_without_partial_restore(bad_count):
    accountant = RDPAccountant()
    _spend(accountant, 2)
    before = accountant.state_dict()
    corrupted = copy.deepcopy(before)
    corrupted["audit_disclosure"]["disclosed_records"] = bad_count

    with pytest.raises(ValueError, match="disclosed record count"):
        accountant.load_state_dict(corrupted)

    assert accountant.state_dict() == before


@pytest.mark.parametrize(
    "mutation",
    [
        lambda state: state.pop("audit_disclosure"),
        lambda state: state["audit_disclosure"].pop("disclosed_records"),
        lambda state: state["audit_disclosure"].pop("audits"),
    ],
)
def test_v2_state_rejects_missing_disclosure_fields_without_partial_restore(mutation):
    accountant = RDPAccountant()
    _spend(accountant, 2)
    accountant.audit_disclosure.record_disclosure(3)
    before = accountant.state_dict()
    corrupted = copy.deepcopy(before)
    mutation(corrupted)

    with pytest.raises(ValueError, match="audit_disclosure"):
        accountant.load_state_dict(corrupted)

    assert accountant.state_dict() == before


def test_save_state_is_atomic_json(tmp_path):
    path = tmp_path / "dp_state.json"
    accountant = RDPAccountant()
    _spend(accountant, 1)
    accountant.save_state(str(path))
    state = json.loads(path.read_text(encoding="utf-8"))
    assert state["schema"] == RDPAccountant.STATE_SCHEMA
    assert state["steps"] == 1
    assert not (tmp_path / "dp_state.json.tmp").exists()


def test_save_state_fsyncs_file_before_replace_and_directory_afterward(
    monkeypatch, tmp_path
):
    path = tmp_path / "dp_state.json"
    accountant = RDPAccountant()
    _spend(accountant, 1)
    events = []
    real_fsync = os.fsync
    real_replace = os.replace

    def record_fsync(descriptor):
        kind = "directory" if stat.S_ISDIR(os.fstat(descriptor).st_mode) else "file"
        events.append(("fsync", kind))
        return real_fsync(descriptor)

    def record_replace(source, destination):
        events.append(("replace", os.path.abspath(destination)))
        return real_replace(source, destination)

    monkeypatch.setattr(os, "fsync", record_fsync)
    monkeypatch.setattr(os, "replace", record_replace)
    accountant.save_state(path)

    expected_events = [
        ("fsync", "file"),
        ("replace", os.path.abspath(path)),
    ]
    if os.name == "posix":
        expected_events.append(("fsync", "directory"))
    assert events == expected_events
    if os.name == "posix":
        assert stat.S_IMODE(path.stat().st_mode) == 0o600


def test_save_state_reports_directory_fsync_failure_after_atomic_replace(
    monkeypatch, tmp_path
):
    path = tmp_path / "dp_state.json"
    accountant = RDPAccountant()
    _spend(accountant, 1)

    def fail_directory_fsync(_directory):
        raise OSError("directory fsync failed")

    monkeypatch.setattr(
        RDPAccountant,
        "_fsync_state_directory",
        staticmethod(fail_directory_fsync),
    )
    with pytest.raises(OSError, match="directory fsync failed"):
        accountant.save_state(path)

    # The atomic replacement may be visible, but callers must not persist a
    # dependent completion marker because save_state did not report success.
    assert json.loads(path.read_text(encoding="utf-8"))["steps"] == 1


@pytest.mark.skipif(os.name != "posix", reason="POSIX ownership modes required")
def test_load_state_rejects_public_or_symlinked_private_state(tmp_path):
    path = tmp_path / "dp_state.json"
    accountant = RDPAccountant()
    accountant.save_state(path)

    path.chmod(0o644)
    with pytest.raises(RuntimeError, match="private"):
        RDPAccountant.load_state(path)

    path.chmod(0o600)
    symlink = tmp_path / "dp_state-link.json"
    symlink.symlink_to(path)
    with pytest.raises(RuntimeError, match="must not be a symlink"):
        RDPAccountant.load_state(symlink)


@pytest.mark.skipif(os.name != "posix", reason="POSIX ownership modes required")
def test_save_state_rejects_non_private_parent_directory(tmp_path):
    directory = tmp_path / "shared"
    directory.mkdir(mode=0o755)
    directory.chmod(0o755)

    with pytest.raises(RuntimeError, match="owner-only"):
        RDPAccountant().save_state(directory / "dp_state.json")


def test_load_state_dict_rejects_missing_schema_unless_legacy_opt_in():
    accountant = RDPAccountant()
    _spend(accountant, 1)
    unversioned = accountant.state_dict()
    unversioned.pop("schema")
    unversioned.pop("audit_disclosure")

    fresh = RDPAccountant()
    with pytest.raises(ValueError, match="missing required schema"):
        fresh.load_state_dict(unversioned)

    fresh.load_state_dict(unversioned, allow_unversioned_legacy=True)
    assert fresh.steps == 1


def test_load_state_rejects_oversized_file(tmp_path, monkeypatch):
    path = tmp_path / "dp_state.json"
    accountant = RDPAccountant()
    accountant.save_state(path)
    monkeypatch.setattr(RDPAccountant, "MAX_STATE_BYTES", 16)
    with pytest.raises(ValueError, match="byte limit"):
        RDPAccountant.load_state(path)
