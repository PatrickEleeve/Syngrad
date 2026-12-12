"""Regression test for scripts/demo_verifiable_training.py."""

from __future__ import annotations

import argparse
import importlib.util
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
SCRIPT_PATH = ROOT / "scripts" / "demo_verifiable_training.py"


def _load_demo_module():
    spec = importlib.util.spec_from_file_location(
        "demo_verifiable_training", SCRIPT_PATH
    )
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_demo_verifiable_training_catches_cheater_and_converges():
    pytest.importorskip("torch")
    demo = _load_demo_module()
    args = argparse.Namespace(
        rounds=2,
        steps=4,
        audited_steps=2,
        honest_workers=2,
        cheating_workers=1,
        learning_rate=0.05,
        seed=42,
        json=True,
        output=None,
        no_color=True,
    )
    report = demo.run_demo(args)
    summary = report["summary"]
    assert summary["success"] is True
    assert summary["all_honest_passed"] is True
    assert summary["all_cheaters_caught"] is True
    assert summary["cheater_reexecution_catches"] == 2
    assert summary["final_eval_mse_loss"] < summary["initial_eval_mse_loss"]
    assert report["ledger"]["worker-mallory"]["slashed"] > 0
    assert report["ledger"]["worker-mallory"]["rewards"] == 0.0
    assert report["ledger"]["worker-alice"]["rewards"] > 0.0
