"""Regression tests for scripts/demo_verifiable_training.py."""

from __future__ import annotations

import argparse
import importlib.util
import json
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
SCRIPT_PATH = ROOT / "scripts" / "demo_verifiable_training.py"
ALLOWED_CHEATER_FINDINGS = {"reexecution_mismatch", "continuous_rollout_mismatch"}


def _load_demo_module():
    spec = importlib.util.spec_from_file_location(
        "demo_verifiable_training", SCRIPT_PATH
    )
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _assert_structural_invariants(report: dict, *, audited_steps: int) -> None:
    for rnd in report["rounds"]:
        for worker in rnd["workers"]:
            if worker["role"] == "honest":
                assert worker["passed"] is True
                assert worker["findings"] == []
                assert worker["steps_reexecuted"] == audited_steps
            elif worker.get("evicted"):
                assert worker["verdict"] == "evicted"
                assert worker["passed"] is False
                assert worker["findings"] == []
                assert worker["steps_reexecuted"] == 0
            else:
                assert worker["passed"] is False
                finding_set = set(worker["findings"])
                assert "reexecution_mismatch" in finding_set
                assert finding_set <= ALLOWED_CHEATER_FINDINGS
                assert worker["steps_reexecuted"] == audited_steps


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
    assert summary["tampered_transcript_caught"] is True
    assert summary["verifier_fault_inconclusive"] is True
    assert summary["real_rewards_disabled"] is True
    assert report["guarantees"]["honest_training"]["status"] == "PASS"
    assert report["guarantees"]["fabricated_training"]["status"] == "FAIL"
    assert report["guarantees"]["tampered_transcript"]["status"] == "FAIL"
    assert report["guarantees"]["verifier_infra_fault"]["status"] == "INCONCLUSIVE"
    assert report["guarantees"]["verifier_infra_fault"]["slashed"] == 0.0
    assert report["guarantees"]["real_onchain_rewards"]["status"] == "DISABLED"
    assert summary["final_eval_mse_loss"] < summary["initial_eval_mse_loss"]
    assert report["ledger"]["worker-mallory"]["slashed"] == 50.0
    assert report["ledger"]["worker-mallory"]["bond"] == 50.0
    assert report["ledger"]["worker-mallory"]["rewards"] == 0.0
    assert report["ledger"]["worker-alice"]["rewards"] > 0.0
    _assert_structural_invariants(report, audited_steps=2)


def test_demo_protocol13_continuous_rollout_and_bond_eviction():
    pytest.importorskip("torch")
    demo = _load_demo_module()
    args = argparse.Namespace(
        rounds=5,
        steps=8,
        audited_steps=5,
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
    # Slashed 25.0 per round from 100.0 bond -> active in rounds 1..4, evicted in round 5.
    assert summary["cheater_reexecution_catches"] == 4
    assert report["ledger"]["worker-mallory"]["bond"] == 0.0
    assert report["ledger"]["worker-mallory"]["slashed"] == 100.0
    assert report["ledger"]["worker-mallory"]["evicted"] is True
    assert report["ledger"]["worker-mallory"]["audits_failed"] == 4

    round5 = report["rounds"][4]
    assert round5["evicted_workers"] == 1
    assert round5["rejected_workers"] == 0
    mallory_r5 = next(w for w in round5["workers"] if w["worker_id"] == "worker-mallory")
    assert mallory_r5["evicted"] is True
    assert mallory_r5["verdict"] == "evicted"

    _assert_structural_invariants(report, audited_steps=5)


def test_demo_cli_json_and_output(tmp_path: Path, capsys: pytest.CaptureFixture[str]):
    pytest.importorskip("torch")
    demo = _load_demo_module()
    out_file = tmp_path / "demo-report.json"
    rc = demo.main(
        [
            "--rounds",
            "2",
            "--steps",
            "8",
            "--audited-steps",
            "5",
            "--honest-workers",
            "2",
            "--cheating-workers",
            "1",
            "--json",
            "--output",
            str(out_file),
        ]
    )
    assert rc == 0
    stdout_payload = json.loads(capsys.readouterr().out)
    file_payload = json.loads(out_file.read_text(encoding="utf-8"))
    assert stdout_payload == file_payload
    assert stdout_payload["summary"]["success"] is True
    _assert_structural_invariants(stdout_payload, audited_steps=5)


def test_demo_cli_validation_rejects_invalid_args():
    demo = _load_demo_module()
    with pytest.raises(SystemExit):
        demo.main(["--learning-rate", "0"])
    with pytest.raises(SystemExit):
        demo.main(["--learning-rate", "-0.1"])
    with pytest.raises(SystemExit):
        demo.main(["--learning-rate", "nan"])
    with pytest.raises(SystemExit):
        demo.main(["--steps", "70", "--audited-steps", "65"])
