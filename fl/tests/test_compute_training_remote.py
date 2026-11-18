"""Real fixed training, sharded artifacts, replay and signing; chain is a fixture."""

import subprocess
import sys
from dataclasses import replace

import pytest
from flchain_fl.compute.service import WorkerLoop
from flchain_fl.compute_executor import ExecutionResult
from test_compute_service_remote import composed as composed_fixture

composed = composed_fixture


@pytest.mark.parametrize(
    "composed",
    [
        {
            "workload": "byte-lm-train-v1",
            "training_replay": True,
            "delivery": {
                "version": 2,
                "max_total_bytes": 128 * 1024**2,
                "shard_bytes": 8 * 1024**2,
            },
        }
    ],
    indirect=True,
)
def test_training_replay_to_sign_once_and_policy_fencing(composed, monkeypatch):
    pytest.importorskip("torch")
    c = composed

    def run(spec, lease):
        c.backend.calls += 1
        substitutions = {
            "/inputs": str(spec.input_dir),
            "/outputs": str(spec.output_dir),
            "/inputs/config.json": str(spec.input_dir / "config.json"),
        }
        command = [sys.executable] + [
            substitutions.get(arg, arg) for arg in spec.argv[1:]
        ]
        result = subprocess.run(command, capture_output=True, timeout=120, check=False)
        assert result.returncode == 0, result.stderr.decode()
        return ExecutionResult("COMPLETED", 0, "actual 13M CPU training")

    c.backend.run = run
    outcome = WorkerLoop(c.control, c.port, owner="coordinator").run_once()
    row = c.control._unit(c.job.job_id, "unit")
    assert outcome.progressed == 1 and row["verification"] == "accepted"
    assert c.backend.calls == c.signer.calls == len(c.deliveries) == 1
    receipt = c.port.receipt_intent(c.job.job_id, "unit", row["output"])
    assert receipt == c.deliveries[0] and c.signer.calls == 1
    # A fresh observation for identical evidence must produce the same report
    # digest: signing acceptance independently reexecutes this exact result.
    observation = c.base.verify(c.job.job_id, "unit", row["output"])
    assert observation.decision == "accepted"
    with pytest.raises(PermissionError, match="committed output"):
        c.port.verify(c.job.job_id, "unit", "sha256:" + "0" * 64)
    # A well-formed checkpoint never authorizes an unfunded policy.
    changed = replace(
        c.binding, spec=replace(c.job, verification_policy_id="byte-lm-designated-v1")
    )
    c.base.units[(c.job.job_id, "unit")] = changed
    assert c.base.verify(c.job.job_id, "unit", row["output"]).decision == "inconclusive"
    # Only the funded v2 pair may forward the operator's reference. This is a
    # dispatch fixture, not GPU execution or settlement evidence.
    from flchain_fl import compute_service_remote as remote
    from flchain_fl.compute_training_verifier import CUDA_POLICY_ID

    operator_reference = object()
    c.base.cuda_reference = operator_reference
    calls = []

    def observe(params, inputs, outputs, **options):
        calls.append(options)
        return {"status": "INCONCLUSIVE", "reason": "explicit dispatch fixture"}

    monkeypatch.setattr(remote, "verify_builtin_output", observe)
    c.base.units[(c.job.job_id, "unit")] = replace(
        c.binding, spec=replace(c.job, verification_policy_id=CUDA_POLICY_ID)
    )
    assert c.base.verify(c.job.job_id, "unit", row["output"]).decision == "inconclusive"
    assert calls == [
        {"policy_id": CUDA_POLICY_ID, "cuda_reference": operator_reference}
    ]
    c.base.units[(c.job.job_id, "unit")] = changed
    assert c.base.verify(c.job.job_id, "unit", row["output"]).decision == "inconclusive"
    assert len(calls) == 1
