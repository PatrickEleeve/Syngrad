import hashlib
import json
import subprocess
import sys

import pytest
from flchain_fl.compute_workloads import (
    WorkloadDescriptor,
    WorkloadManifest,
    WorkloadRegistry,
    builtin_registry,
    run_builtin,
)

IMAGE = "registry.example/flchain@sha256:" + "a" * 64


def bound(root, name, data):
    (root / name).write_bytes(data)
    return {"name": name, "sha256": hashlib.sha256(data).hexdigest()}


def config(root, *, steps=2):
    return {
        "workload": "byte-lm-train-v1",
        "device": "cpu",
        "dataset": bound(
            root, "train.txt", b"hello world! a tiny byte language model. " * 8
        ),
        "model": {"context": 8, "width": 8, "heads": 2, "layers": 1, "seed": 4},
        "training": {
            "steps": steps,
            "batch_size": 2,
            "learning_rate": 0.01,
            "max_grad_norm": 1.0,
        },
    }


def test_cpu_batch_cli_without_loading_torch(tmp_path):
    inputs = tmp_path / "inputs"
    inputs.mkdir()
    cfg = {
        "workload": "cpu-batch-v1",
        "dataset": bound(inputs, "numbers.json", b"[2,3,-1]"),
    }
    (inputs / "config.json").write_text(json.dumps(cfg))
    completed = subprocess.run(
        [
            sys.executable,
            "-m",
            "flchain_fl.compute_workloads",
            "run",
            "--config",
            str(inputs / "config.json"),
            "--input",
            str(inputs),
            "--output",
            str(tmp_path / "output"),
            "--workload",
            "cpu-batch-v1",
            "--device",
            "cpu",
        ],
        check=True,
        capture_output=True,
        text=True,
    )
    result = json.loads(completed.stdout)
    assert result["sum"] == 4 and result["verification"] == "UNVERIFIED"


def test_real_training_resume_and_inference_cpu(tmp_path):
    torch = pytest.importorskip("torch")
    inputs = tmp_path / "inputs"
    inputs.mkdir()
    cfg = config(inputs)
    initial = run_builtin(cfg, inputs, tmp_path / "first")
    assert initial["steps"] == 2 and initial["loss"] > 0
    checkpoint = tmp_path / "first/checkpoint.pt"
    resumed = json.loads(json.dumps(cfg))
    resumed["resume"] = bound(inputs, "resume.pt", checkpoint.read_bytes())
    resumed_result = run_builtin(resumed, inputs, tmp_path / "resumed")
    full = json.loads(json.dumps(cfg))
    full["training"]["steps"] = 4
    run_builtin(full, inputs, tmp_path / "full")
    actual = torch.load(tmp_path / "resumed/checkpoint.pt", weights_only=True)
    expected = torch.load(tmp_path / "full/checkpoint.pt", weights_only=True)
    assert resumed_result["steps"] == 4
    assert actual["cursor"] == expected["cursor"]
    assert all(
        torch.equal(actual["model"][key], expected["model"][key])
        for key in expected["model"]
    )
    inference = {
        "workload": "byte-lm-infer-v1",
        "device": "cpu",
        "dataset": bound(inputs, "prompt.txt", b"hello"),
        "model": cfg["model"],
        "checkpoint": bound(
            inputs, "model.pt", (tmp_path / "resumed/checkpoint.pt").read_bytes()
        ),
        "max_new_tokens": 3,
    }
    result = run_builtin(inference, inputs, tmp_path / "infer")
    assert len(bytes.fromhex(result["generated_hex"])) == 8
    assert result["verification"] == "UNVERIFIED"
    resumed["training"]["learning_rate"] = 0.02
    with pytest.raises(ValueError, match="binding mismatch"):
        run_builtin(resumed, inputs, tmp_path / "bad-resume")


def test_cuda_absence_never_falls_back(tmp_path, monkeypatch):
    torch = pytest.importorskip("torch")
    monkeypatch.setattr(torch.cuda, "is_available", lambda: False)
    inputs = tmp_path / "inputs"
    inputs.mkdir()
    cfg = config(inputs)
    cfg["device"] = "cuda"
    with pytest.raises(RuntimeError, match="fallback is forbidden"):
        run_builtin(cfg, inputs, tmp_path / "output")


def test_descriptor_registry_and_manifest_immutable_bindings(tmp_path):
    inputs = tmp_path / "inputs"
    inputs.mkdir()
    params = {
        "workload": "cpu-batch-v1",
        "dataset": bound(inputs, "numbers.json", b"[1,2]"),
    }
    registry = builtin_registry(IMAGE)
    descriptor = registry.resolve("cpu-batch-v1")
    workload = {
        "id": descriptor.workload_id,
        "version": 1,
        "digest": descriptor.digest,
        "params": params,
    }
    manifest = WorkloadManifest(
        workload,
        {
            "numbers.json": {
                "manifest_hash": "b" * 64,
                "sha256": params["dataset"]["sha256"],
            }
        },
    )
    resolved, committed, files = registry.resolve_manifest(
        manifest.canonical_bytes(), expected_hash=manifest.content_hash
    )
    assert resolved == descriptor and committed == params
    assert files["numbers.json"]["manifest_hash"] == "b" * 64
    workload["params"]["device"] = "cuda"
    assert "device" not in manifest.params
    with pytest.raises(ValueError, match="content hash"):
        registry.resolve_manifest(manifest.canonical_bytes(), expected_hash="c" * 64)
    with pytest.raises(ValueError):
        registry.resolve_task(workload)
    with pytest.raises(ValueError, match="cannot be replaced"):
        registry.register(descriptor)
    with pytest.raises(ValueError):
        WorkloadDescriptor("bad", "image:latest", ("python",))


def test_unknown_metadata_cannot_inject_command_or_escape_input(tmp_path):
    inputs = tmp_path / "inputs"
    inputs.mkdir()
    cfg = {
        "workload": "cpu-batch-v1",
        "dataset": bound(inputs, "numbers.json", b"[1]"),
        "argv": ["sh", "-c", "bad"],
    }
    with pytest.raises(ValueError, match="fields"):
        run_builtin(cfg, inputs, tmp_path / "out")
    cfg.pop("argv")
    cfg["dataset"]["name"] = "../outside"
    with pytest.raises(ValueError):
        run_builtin(cfg, inputs, tmp_path / "out2")
    descriptor = builtin_registry(IMAGE).resolve("cpu-batch-v1")
    with pytest.raises(ValueError, match="CPU cannot request"):
        descriptor.execution_spec(
            input_dir=inputs,
            output_dir=tmp_path / "out3",
            cpus=1,
            memory_mib=128,
            gpu_devices=("GPU-test",),
        )


def test_custom_oci_registry_accepts_only_operator_declared_parameters():
    registry = WorkloadRegistry(
        [
            WorkloadDescriptor(
                "reviewed-custom",
                IMAGE,
                ("/app/batch", "--config", "/inputs/config.json"),
                parameter_names=("iterations",),
            )
        ]
    )
    descriptor = registry.resolve("reviewed-custom")
    task = {
        "id": "reviewed-custom",
        "version": 1,
        "digest": descriptor.digest,
        "params": {"iterations": 2},
    }
    assert registry.resolve_task(task) == descriptor
    task["params"]["argv"] = ["evil"]
    with pytest.raises(ValueError):
        registry.resolve_task(task)


def test_only_complete_cpu_reexecution_can_pass(tmp_path):
    from flchain_fl.compute_workloads import verify_builtin_output

    inputs = tmp_path / "inputs"
    inputs.mkdir()
    cfg = {
        "workload": "cpu-batch-v1",
        "dataset": bound(inputs, "numbers.json", b"[1,2,3]"),
    }
    output = tmp_path / "output"
    run_builtin(cfg, inputs, output)
    assert verify_builtin_output(cfg, inputs, output)["status"] == "PASS"
    result = json.loads((output / "result.json").read_text())
    result["sum"] = 99
    (output / "result.json").write_text(json.dumps(result))
    assert verify_builtin_output(cfg, inputs, output)["status"] == "FAIL"
    cfg["workload"] = "byte-lm-train-v1"
    assert verify_builtin_output(cfg, inputs, output)["status"] == "INCONCLUSIVE"


def test_manifest_staging_paths_and_extra_files_rejected(tmp_path):
    inputs = tmp_path / "inputs"
    inputs.mkdir()
    params = {
        "workload": "cpu-batch-v1",
        "dataset": bound(inputs, "numbers.json", b"[1]"),
    }
    desc = builtin_registry(IMAGE).resolve("cpu-batch-v1")
    task = {
        "id": desc.workload_id,
        "version": 1,
        "digest": desc.digest,
        "params": params,
    }
    for name in ("../escape", "/absolute", "x//y", "config.json"):
        with pytest.raises(ValueError):
            WorkloadManifest(
                task, {name: {"manifest_hash": "a" * 64, "sha256": "b" * 64}}
            )
    with pytest.raises(ValueError):
        WorkloadManifest(
            task, {"extra.json": {"manifest_hash": "a" * 64, "sha256": "b" * 64}}
        )
