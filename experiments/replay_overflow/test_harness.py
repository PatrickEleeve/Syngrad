"""Tests for reporting only; production replay tests live under fl/tests."""
import importlib.util
import json
from pathlib import Path

import pytest

spec = importlib.util.spec_from_file_location("overflow_run", Path(__file__).with_name("run.py"))
harness = importlib.util.module_from_spec(spec)
spec.loader.exec_module(harness)


def save(tmp_path, observations, events=()):
    path = tmp_path / "steps.json"
    path.write_text(json.dumps(dict(observations=observations, events=events, epsilon=1e-5)))
    return path


def test_empty():
    result = harness.summary([])
    assert result["rounds"] == result["rounds_inconclusive"] == 0
    assert result["tie_histogram"] == result["causes"] == {}


def test_measured(tmp_path):
    path = save(tmp_path, [dict(status="measured", deviation=1e-8)], [dict(
        phase="step", ties=2, branches=4, primary_parameter_deviation=1e-4,
        best_parameter_deviation=1e-8, pool_winner_flips=[dict(layer=0, window=9)],
    )])
    result = harness.summary([path])
    assert result["rounds"] == 1
    assert result["rounds_inconclusive"] == 0
    assert result["tie_histogram"] == {2: 1}
    assert result["branch_histogram"] == {4: 1}
    assert result["pool_winner_flips"] == 1
    assert result["guided_rescued_primary_mismatches"] == 1


@pytest.mark.parametrize("reason,cause", [
    ("TieOverflowError: 17 near-tied windows and gates", "a_step_overflow"),
    ("a rollout step could not be replayed", "a_step_overflow"),
    ("continuous rollout unavailable: continuous rollout branch budget exceeded", "b_rollout_path_budget"),
    ("continuous rollout unavailable: continuous rollout expansion budget exceeded", "b_rollout_path_budget"),
    ("continuous rollout unavailable: 5 near-tied windows and gates (32 branches)", "c_rollout_step_overflow"),
    ("RuntimeError: unavailable backend", "d_other"),
])
def test_error_causes(tmp_path, reason, cause):
    path = save(tmp_path, [dict(status="inconclusive", reason=reason)] * 2)
    result = harness.summary([path])
    assert result["rounds_inconclusive"] == 1
    assert result["causes"] == {cause: 1}


def test_guided_miss_is_distinct_from_calibration_measurement(tmp_path):
    path = save(tmp_path, [dict(status="measured", deviation=1e-4)], [dict(
        phase="step", ties=5, branches=32,
        production_finding=dict(kind="not_reexecutable", detail="overflow"),
    )])
    assert harness.summary([path])["causes"] == {"a_step_overflow": 1}


def test_branch_independent_mismatch_is_not_counted_as_inconclusive(tmp_path):
    path = save(tmp_path, [dict(status="measured", deviation=1e-4)], [dict(
        phase="step", ties=5, branches=32,
        production_finding=dict(kind="step_mismatch", detail="branch independent"),
    )])
    assert harness.summary([path])["rounds_inconclusive"] == 0


def test_kernel_environment():
    assert harness.environment("default")["ATEN_CPU_CAPABILITY"] == "default"
    assert harness.environment("default")["FLCHAIN_PORTABLE_NUMERICS"] == "0"
    assert harness.environment("mkldnn")["FLCHAIN_PORTABLE_NUMERICS"] == "1"


def test_rollout_work_includes_failed_guided_expansion(tmp_path):
    path = save(tmp_path, [], [
        dict(phase="rollout", candidates=5),
        dict(phase="rollout", guided_candidates=10, overflow="ties"),
    ])
    result = harness.summary([path])
    assert result["rollout_windows"] == result["guided_windows"] == 1
    assert result["mean_expansions"] == result["max_expansions"] == 2
    assert result["mean_replays"] == result["max_replays"] == 15
