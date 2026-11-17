"""Policy wiring with an explicit compute-port fixture, not real GPU coverage."""

import copy
import hashlib
import json
from pathlib import Path
import sys

import pytest
from flchain_fl.compute_cuda_reference import CUDAReference
from flchain_fl import compute_training_verifier as verifier
from flchain_fl.compute_workloads import run_builtin, verify_builtin_output
from test_compute_training_verifier import baseline as baseline_fixture

baseline = baseline_fixture
GPU = "GPU-9fd26de2-4395-06e2-79ad-5617aba4597c"


def test_cuda_policy_needs_explicit_operator_reference(baseline, monkeypatch):
    config, inputs, outputs = baseline
    config = dict(config, device="cuda")
    monkeypatch.setattr(
        verifier.subprocess,
        "run",
        lambda *a, **k: pytest.fail("unconfigured reference ran"),
    )
    assert (
        verify_builtin_output(
            config, inputs, outputs, policy_id=verifier.CUDA_POLICY_ID
        )["status"]
        == "INCONCLUSIVE"
    )
    injected = dict(config, prepared_reference=str(outputs))
    assert (
        verify_builtin_output(
            injected, inputs, outputs, policy_id=verifier.CUDA_POLICY_ID
        )["status"]
        == "INCONCLUSIVE"
    )
    assert (
        verifier.verify_training_output(
            config, inputs, outputs, policy_id="worker-selected-policy"
        )["status"]
        == "INCONCLUSIVE"
    )


def test_v2_keeps_full_optimizer_comparison_and_abstains_on_reference_failure(
    baseline, tmp_path, monkeypatch
):
    if not hasattr(__import__("os"), "pidfd_open"):
        pytest.skip("Linux pidfd supervision required")
    import torch

    config, inputs, outputs = baseline
    cuda = dict(config, device="cuda")
    actual = tmp_path / "actual"
    actual.mkdir()
    # A compute-port fixture models the same numerical state on CUDA. It does
    # not attest that CPU-created fixture bytes were physically computed on GPU.
    import shutil

    shutil.copyfile(outputs / "checkpoint.pt", actual / "checkpoint.pt")
    result = json.loads((outputs / "result.json").read_text())
    result.update(device="cuda", config_sha256=verifier.canonical_digest(cuda))
    (actual / "result.json").write_text(json.dumps(result))
    reference = CUDAReference(sys.executable, GPU, str(tmp_path / "executor"))
    calls = []

    def compute_port(self, raw, destination, *, timeout):
        calls.append(raw)
        staged = tmp_path / ("independent-" + str(len(calls)))
        run_builtin(copy.deepcopy(config), inputs, staged)
        recorded = json.loads((staged / "result.json").read_text())
        recorded.update(device="cuda", config_sha256=verifier.canonical_digest(cuda))
        shutil.copyfile(staged / "checkpoint.pt", Path(destination) / "checkpoint.pt")
        (Path(destination) / "result.json").write_text(json.dumps(recorded))

    monkeypatch.setattr(CUDAReference, "replay", compute_port)
    verdict = verify_builtin_output(
        cuda,
        inputs,
        actual,
        policy_id=verifier.CUDA_POLICY_ID,
        cuda_reference=reference,
    )
    assert verdict["status"] == "PASS" and len(calls) == 1
    saved = torch.load(actual / "checkpoint.pt", weights_only=True)
    saved["optimizer"]["state"][0]["momentum_buffer"].flatten()[0] += 0.1
    torch.save(saved, actual / "checkpoint.pt")
    result["checkpoint_sha256"] = hashlib.sha256(
        (actual / "checkpoint.pt").read_bytes()
    ).hexdigest()
    (actual / "result.json").write_text(json.dumps(result))
    assert (
        verify_builtin_output(
            cuda,
            inputs,
            actual,
            policy_id=verifier.CUDA_POLICY_ID,
            cuda_reference=reference,
        )["status"]
        == "INCONCLUSIVE"
    )

    def broken_reference(self, raw, destination, *, timeout):
        compute_port(self, raw, destination, timeout=timeout)
        path = Path(destination) / "checkpoint.pt"
        saved = torch.load(path, weights_only=True)
        saved["optimizer"]["state"][0]["momentum_buffer"].flatten()[0] = float("nan")
        torch.save(saved, path)
        metadata = json.loads((Path(destination) / "result.json").read_text())
        metadata["checkpoint_sha256"] = hashlib.sha256(path.read_bytes()).hexdigest()
        (Path(destination) / "result.json").write_text(json.dumps(metadata))

    monkeypatch.setattr(CUDAReference, "replay", broken_reference)
    broken = verify_builtin_output(
        cuda,
        inputs,
        actual,
        policy_id=verifier.CUDA_POLICY_ID,
        cuda_reference=reference,
    )
    assert broken == {
        "status": "INCONCLUSIVE",
        "reason": "complete CUDA reference unavailable",
    }

    def unavailable(*a, **k):
        raise OSError("GPU unavailable")

    monkeypatch.setattr(CUDAReference, "replay", unavailable)
    assert (
        verify_builtin_output(
            cuda,
            inputs,
            actual,
            policy_id=verifier.CUDA_POLICY_ID,
            cuda_reference=reference,
        )["status"]
        == "INCONCLUSIVE"
    )


def test_gpu_policy_cannot_authorize_cpu_contract(baseline):
    assert (
        verify_builtin_output(*baseline, policy_id=verifier.CUDA_POLICY_ID)["status"]
        == "INCONCLUSIVE"
    )


def test_configured_cuda_service_requires_replay_lease_before_rpc():
    from flchain_fl.compute_service_remote import configured_remote_port

    with pytest.raises(ValueError, match="600 seconds"):
        configured_remote_port(
            {"version": 1, "deployment": "local-dev", "cuda_reference": {}}
        )
