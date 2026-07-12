"""M7 (spec 16): RDP accountant persistence — monotone across restart /
retry / replay."""

from __future__ import annotations

import json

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
        accountant.load_state_dict({"schema": "other", "alphas": [], "rdp_epsilons": []})
    with pytest.raises(ValueError):
        accountant.load_state_dict(
            {"alphas": [2.0, 3.0], "rdp_epsilons": [0.0, 0.0], "steps": 0}
        )


def test_save_state_is_atomic_json(tmp_path):
    path = tmp_path / "dp_state.json"
    accountant = RDPAccountant()
    _spend(accountant, 1)
    accountant.save_state(str(path))
    state = json.loads(path.read_text(encoding="utf-8"))
    assert state["schema"] == RDPAccountant.STATE_SCHEMA
    assert state["steps"] == 1
    assert not (tmp_path / "dp_state.json.tmp").exists()
