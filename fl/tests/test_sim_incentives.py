"""Incentive-sim weighting invariants."""

from __future__ import annotations

from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from simulation.sim_incentives import compute_shapley_weights  # noqa: E402


def test_negative_contributions_do_not_reverse_weights():
    weights = compute_shapley_weights({"honest": 1.0, "byzantine": -2.0})
    assert weights["honest"] == 1.0
    assert weights["byzantine"] == 0.0


def test_all_negative_contributions_pay_nothing():
    weights = compute_shapley_weights({"a": -1.0, "b": -2.0})
    assert weights == {"a": 0.0, "b": 0.0}
