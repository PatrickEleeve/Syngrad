import copy
import hashlib
import json
import shutil
import subprocess
from pathlib import Path

import pytest
from flchain_fl import compute_training_verifier as verifier
from flchain_fl.compute_workloads import run_builtin, verify_builtin_output


@pytest.fixture(scope="module")
def baseline(tmp_path_factory):
    torch = pytest.importorskip("torch")
    root = tmp_path_factory.mktemp("training-replay")
    inputs, outputs = root / "inputs", root / "outputs"
    inputs.mkdir()
    source = Path(__file__).parents[1] / "examples/compute-workloads/train.txt"
    shutil.copyfile(source, inputs / "train.txt")
    config = {
        "workload": "byte-lm-train-v1",
        "device": "cpu",
        "dataset": {"name": "train.txt", "sha256": verifier.DATASET_SHA256},
        "model": dict(verifier.MODEL),
        "training": dict(verifier.TRAINING),
    }
    result = run_builtin(config, inputs, outputs)
    saved = torch.load(outputs / "checkpoint.pt", weights_only=True)
    assert sum(t.numel() for t in saved["model"].values()) == 12938240
    assert result["steps"] == 50
    return config, inputs, outputs


def test_real_13m_complete_replay_in_bounded_subprocess(baseline):
    config, inputs, outputs = baseline
    result = verify_builtin_output(config, inputs, outputs)
    assert result["status"] == "PASS", result


@pytest.mark.parametrize(
    "change", ["steps", "seed", "data", "resume", "extra", "boolean"]
)
def test_other_contracts_never_reexecute(baseline, monkeypatch, change):
    config, inputs, outputs = baseline
    config = copy.deepcopy(config)
    if change == "steps":
        config["training"]["steps"] = 49
    elif change == "seed":
        config["model"]["seed"] = 43
    elif change == "data":
        config["dataset"]["sha256"] = "0" * 64
    elif change == "boolean":
        config["training"]["batch_size"] = True
    else:
        config[change] = {}
    monkeypatch.setattr(
        verifier.subprocess, "run", lambda *a, **k: pytest.fail("unsupported replay")
    )
    assert verify_builtin_output(config, inputs, outputs)["status"] == "INCONCLUSIVE"


@pytest.mark.parametrize(
    "field,value",
    [
        ("steps", 49),
        ("steps", True),
        ("config_sha256", "0" * 64),
        ("checkpoint_sha256", "0" * 64),
        ("loss", float("nan")),
    ],
)
def test_result_tampering_fails(baseline, tmp_path, field, value):
    config, inputs, outputs = baseline
    # A real, unmodified checkpoint with a forged result record.
    shutil.copyfile(outputs / "checkpoint.pt", tmp_path / "checkpoint.pt")
    result = json.loads((outputs / "result.json").read_text())
    result[field] = value
    (tmp_path / "result.json").write_text(json.dumps(result))
    assert verifier._verify(config, inputs, tmp_path)["status"] == "FAIL"


def test_forged_checkpoint_step_count_fails_even_with_updated_digest(
    baseline, tmp_path
):
    import torch

    config, inputs, outputs = baseline
    saved = torch.load(outputs / "checkpoint.pt", weights_only=True)
    saved["steps"] = 49
    torch.save(saved, tmp_path / "checkpoint.pt")
    result = json.loads((outputs / "result.json").read_text())
    result["checkpoint_sha256"] = hashlib.sha256(
        (tmp_path / "checkpoint.pt").read_bytes()
    ).hexdigest()
    (tmp_path / "result.json").write_text(json.dumps(result))
    assert verifier._verify(config, inputs, tmp_path)["status"] == "FAIL"


def test_fewer_actual_steps_with_forged_metadata_never_passes(baseline, tmp_path):
    import torch

    config, inputs, _ = baseline
    short = copy.deepcopy(config)
    # Exercise the nearest under-execution case, not just an obviously
    # untrained model: the provider performs 49 steps but claims all 50.
    short["training"]["steps"] = 49
    result = run_builtin(short, inputs, tmp_path)
    saved = torch.load(tmp_path / "checkpoint.pt", weights_only=True)
    saved["steps"] = 50
    torch.save(saved, tmp_path / "checkpoint.pt")
    result.update(
        steps=50,
        config_sha256=verifier.canonical_digest(config),
        checkpoint_sha256=hashlib.sha256(
            (tmp_path / "checkpoint.pt").read_bytes()
        ).hexdigest(),
    )
    (tmp_path / "result.json").write_text(json.dumps(result))
    assert verify_builtin_output(config, inputs, tmp_path)["status"] == "INCONCLUSIVE"


@pytest.mark.parametrize("missing", ["result.json", "checkpoint.pt"])
def test_missing_evidence_abstains(baseline, tmp_path, missing):
    config, inputs, outputs = baseline
    for name in ("result.json", "checkpoint.pt"):
        if name != missing:
            shutil.copyfile(outputs / name, tmp_path / name)
    assert verifier._verify(config, inputs, tmp_path)["status"] == "INCONCLUSIVE"


def test_timeout_abstains(baseline, monkeypatch):
    def timeout(*args, **kwargs):
        raise subprocess.TimeoutExpired("verifier", 120)

    monkeypatch.setattr(verifier.subprocess, "run", timeout)
    assert verifier.verify_training_output(*baseline)["status"] == "INCONCLUSIVE"


def test_tensor_comparison_checks_optimizer_and_finite_values():
    torch = pytest.importorskip("torch")
    expected = {
        "model": {"weight": torch.ones(4)},
        "optimizer": {"momentum": torch.ones(4)},
    }
    actual = copy.deepcopy(expected)
    actual["optimizer"]["momentum"][0] += 0.1
    with pytest.raises(verifier._NumericalDisagreement):
        verifier._compare(actual, expected)
    actual["optimizer"]["momentum"][0] = float("nan")
    with pytest.raises(verifier._InvalidEvidence):
        verifier._compare(actual, expected)
    actual = copy.deepcopy(expected)
    actual["model"]["weight"] = torch.ones(4, dtype=torch.float64)
    with pytest.raises(verifier._InvalidEvidence):
        verifier._compare(actual, expected)


def test_cuda_contract_is_preserved_not_silently_rebound(baseline):
    config, inputs, outputs = baseline
    cuda = dict(config, device="cuda")
    assert verifier.supports(cuda)
    # CPU output cannot masquerade as the funded CUDA result.
    assert verifier._verify(cuda, inputs, outputs)["status"] == "FAIL"


def test_verifier_subprocess_strips_ambient_secrets_and_sets_cwd(
    baseline, monkeypatch
):
    config, inputs, outputs = baseline
    captured = {}

    def inspect_run(command, **kwargs):
        captured["command"] = command
        captured["env"] = kwargs.get("env")
        captured["cwd"] = kwargs.get("cwd")
        return subprocess.CompletedProcess(
            command,
            0,
            stdout=json.dumps({"status": "INCONCLUSIVE", "reason": "probe"}).encode(),
            stderr=b"",
        )

    monkeypatch.setenv("AMBIENT_SECRET_TOKEN", "top-secret")
    monkeypatch.setattr(verifier.subprocess, "run", inspect_run)
    result = verifier.verify_training_output(config, inputs, outputs)
    assert result["status"] == "INCONCLUSIVE"
    assert "-s" in captured["command"]
    assert captured["cwd"] is not None
    assert "AMBIENT_SECRET_TOKEN" not in captured["env"]
    assert "PYTHONPATH" in captured["env"]


def test_read_file_rejects_symlinks(tmp_path):
    secret = tmp_path / "secret.txt"
    secret.write_bytes(b"secret")
    (tmp_path / "link.txt").symlink_to(secret)
    with pytest.raises((OSError, ValueError)):
        verifier._read_file(tmp_path, "link.txt", 1024)
