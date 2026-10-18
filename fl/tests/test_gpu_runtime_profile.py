"""CUDA runtime profile, deterministic mode and the startup self-test.

CI has no GPU, so every CUDA query is mocked; what these tests pin is that
the profile records the right facts and that validation refuses any CUDA
profile with a determinism setting off.
"""

from __future__ import annotations

import os
import sys
from pathlib import Path

import pytest

torch = pytest.importorskip("torch")
from torch import nn  # noqa: E402

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "..", "scripts"))

from flchain_fl import model_zoo, runtime_profile as rp  # noqa: E402
from flchain_fl.trainer import LocalTrainer, TrainerConfig  # noqa: E402


@pytest.fixture
def restore_torch_numerics():
    """Undo the process-wide switches apply_numeric_profile flips."""
    saved = (
        torch.are_deterministic_algorithms_enabled(),
        torch.backends.cudnn.deterministic,
        torch.backends.cudnn.benchmark,
        torch.backends.cudnn.allow_tf32,
        torch.backends.cuda.matmul.allow_tf32,
        torch.get_float32_matmul_precision(),
        torch.backends.mkldnn.enabled,
    )
    yield
    torch.use_deterministic_algorithms(saved[0])
    torch.backends.cudnn.deterministic = saved[1]
    torch.backends.cudnn.benchmark = saved[2]
    torch.backends.cudnn.allow_tf32 = saved[3]
    torch.backends.cuda.matmul.allow_tf32 = saved[4]
    torch.set_float32_matmul_precision(saved[5])
    torch.backends.mkldnn.enabled = saved[6]


@pytest.fixture
def fake_l4(monkeypatch, restore_torch_numerics):
    """Pretend this CPU host is an NVIDIA L4 on the CUDA profile."""
    monkeypatch.setenv("FLCHAIN_EXECUTION_DEVICE", "cuda")
    monkeypatch.setenv("CUBLAS_WORKSPACE_CONFIG", ":4096:8")
    monkeypatch.setattr(torch.cuda, "is_available", lambda: True)
    monkeypatch.setattr(torch.cuda, "get_device_name", lambda index=0: "NVIDIA L4")
    monkeypatch.setattr(torch.cuda, "get_device_capability", lambda index=0: (8, 9))
    monkeypatch.setattr(torch.backends.cudnn, "version", lambda: 91002)
    monkeypatch.setattr(torch.version, "cuda", "12.8")
    monkeypatch.setattr(rp, "_nvidia_driver_major", lambda: 550)


def _trainer(model: nn.Module | None = None) -> LocalTrainer:
    torch.manual_seed(0)
    model = model or nn.Sequential(nn.Linear(4, 8), nn.ReLU(), nn.Linear(8, 2))
    samples = [
        {"input": torch.randn(4), "target": torch.randn(2)} for _ in range(8)
    ]
    loader = torch.utils.data.DataLoader(samples, batch_size=4, shuffle=True)

    class Wrapped(nn.Module):
        def __init__(self, inner):
            super().__init__()
            self.inner = inner

        def forward(self, input, **kwargs):  # noqa: A002 - trainer batch key
            return self.inner(input)

    wrapped = Wrapped(model)
    return LocalTrainer(
        model=wrapped,
        optimizer=torch.optim.SGD(wrapped.parameters(), lr=0.1, momentum=0.9),
        data_loader=loader,
        loss_fn=lambda output, batch: nn.functional.mse_loss(output, batch["target"]),
        config=TrainerConfig(max_grad_norm=1.0),
    )


def _profile(trainer=None, **overrides):
    return rp.build_runtime_profile(
        trainer or _trainer(),
        model_name=overrides.pop("model_name", "demo-v2"),
        batch_size=4,
        max_grad_norm=1.0,
        scale_log2=16,
    )


# --- device selection ------------------------------------------------------


def test_execution_device_defaults_to_cpu(monkeypatch):
    monkeypatch.delenv("FLCHAIN_EXECUTION_DEVICE", raising=False)
    assert rp.execution_device() == "cpu"
    assert rp.torch_device() == torch.device("cpu")


@pytest.mark.parametrize("value", ["gpu", "cuda:1", "auto", "mps"])
def test_execution_device_rejects_anything_unconfigured(monkeypatch, value):
    monkeypatch.setenv("FLCHAIN_EXECUTION_DEVICE", value)
    with pytest.raises(RuntimeError, match="FLCHAIN_EXECUTION_DEVICE"):
        rp.execution_device()


def test_cuda_profile_refuses_to_fall_back_to_cpu(monkeypatch, restore_torch_numerics):
    monkeypatch.setenv("FLCHAIN_EXECUTION_DEVICE", "cuda")
    monkeypatch.setenv("CUBLAS_WORKSPACE_CONFIG", ":4096:8")
    monkeypatch.setattr(torch.cuda, "is_available", lambda: False)
    with pytest.raises(RuntimeError, match="refusing to fall back to CPU"):
        rp.apply_numeric_profile()


@pytest.mark.parametrize("value", [None, ":16:8", ""])
def test_cuda_profile_requires_pinned_cublas_workspace(monkeypatch, value):
    monkeypatch.setenv("FLCHAIN_EXECUTION_DEVICE", "cuda")
    if value is None:
        monkeypatch.delenv("CUBLAS_WORKSPACE_CONFIG", raising=False)
    else:
        monkeypatch.setenv("CUBLAS_WORKSPACE_CONFIG", value)
    with pytest.raises(RuntimeError, match="CUBLAS_WORKSPACE_CONFIG=:4096:8"):
        rp.apply_numeric_profile()


def test_apply_numeric_profile_turns_on_every_cuda_determinism_switch(fake_l4):
    torch.backends.cudnn.allow_tf32 = True
    torch.backends.cudnn.benchmark = True
    torch.set_float32_matmul_precision("high")

    rp.apply_numeric_profile()

    assert torch.are_deterministic_algorithms_enabled()
    assert torch.backends.cudnn.deterministic is True
    assert torch.backends.cudnn.benchmark is False
    assert torch.backends.cudnn.allow_tf32 is False
    assert torch.backends.cuda.matmul.allow_tf32 is False
    assert torch.get_float32_matmul_precision() == "highest"


# --- profile shape and validation --------------------------------------------


def test_cpu_profile_has_no_cuda_facts_and_rejects_them(monkeypatch):
    monkeypatch.delenv("FLCHAIN_EXECUTION_DEVICE", raising=False)
    profile = _profile()
    assert profile["execution_device"] == "cpu"
    assert "cuda" not in profile
    assert "cudnn_allow_tf32" not in profile["floating_point"]
    rp.validate_runtime_profile(profile)

    profile["cuda"] = {"device_name": "NVIDIA L4"}
    with pytest.raises(ValueError, match="must not carry CUDA facts"):
        rp.validate_runtime_profile(profile)


def test_cuda_profile_records_device_and_determinism(fake_l4):
    rp.apply_numeric_profile()
    profile = _profile()

    assert profile["execution_device"] == "cuda"
    assert profile["cuda"] == {
        "device_name": "NVIDIA L4",
        "compute_capability": "sm_89",
        "cuda_runtime": "12.8",
        "cudnn_version": 91002,
        "driver_major": 550,
        "cudnn_deterministic": True,
        "cudnn_benchmark": False,
    }
    assert profile["floating_point"] == {
        "matmul_precision": "highest",
        "deterministic_algorithms": True,
        "cuda_matmul_allow_tf32": False,
        "cudnn_allow_tf32": False,
    }
    assert profile["numeric_environment"]["CUBLAS_WORKSPACE_CONFIG"] == ":4096:8"
    rp.validate_runtime_profile(profile)


def test_same_architecture_different_gpu_model_fingerprints_differently(
    fake_l4, monkeypatch
):
    rp.apply_numeric_profile()
    l4 = rp.runtime_profile_fingerprint(_profile())
    monkeypatch.setattr(
        torch.cuda, "get_device_name", lambda index=0: "NVIDIA GeForce RTX 4090"
    )
    rtx = rp.runtime_profile_fingerprint(_profile())
    assert l4 != rtx


def _break(profile, path, value):
    target = profile
    for key in path[:-1]:
        target = target[key]
    if value is KeyError:
        del target[path[-1]]
    else:
        target[path[-1]] = value
    return profile


@pytest.mark.parametrize(
    ("path", "value", "message"),
    [
        (("floating_point", "cudnn_allow_tf32"), True, "TF32"),
        (("floating_point", "cuda_matmul_allow_tf32"), True, "TF32"),
        (("floating_point", "cudnn_allow_tf32"), KeyError, "TF32"),
        (("floating_point", "matmul_precision"), "high", "matmul precision"),
        (("floating_point", "deterministic_algorithms"), False, "deterministic"),
        (("torch", "deterministic_algorithms"), False, "deterministic"),
        (("cuda", "cudnn_benchmark"), True, "benchmark"),
        (("cuda", "cudnn_deterministic"), False, "deterministic"),
        (("cuda", "compute_capability"), "8.9", "sm_89"),
        (("cuda", "device_name"), "", "device_name"),
        (("cuda", "driver_major"), 0, "driver_major"),
        (("cuda", "cudnn_version"), "9.1", "cudnn_version"),
        (("numeric_environment", "CUBLAS_WORKSPACE_CONFIG"), KeyError, "CUBLAS"),
        (("torch", "cuda_build"), "", "CUDA build"),
        (("cuda",), KeyError, "CUDA facts"),
    ],
)
def test_cuda_profile_with_any_determinism_gap_is_rejected(
    fake_l4, path, value, message
):
    rp.apply_numeric_profile()
    profile = _break(_profile(), path, value)
    with pytest.raises(ValueError, match=message):
        rp.validate_runtime_profile(profile)


def test_driver_major_parses_nvidia_smi(monkeypatch):
    import builtins
    import subprocess

    real_import = builtins.__import__

    def no_pynvml(name, *args, **kwargs):
        if name == "pynvml":
            raise ImportError(name)
        return real_import(name, *args, **kwargs)

    monkeypatch.setattr(builtins, "__import__", no_pynvml)
    monkeypatch.setattr(
        subprocess,
        "run",
        lambda *a, **k: subprocess.CompletedProcess(a, 0, stdout="550.54.15\n"),
    )
    assert rp._nvidia_driver_major() == 550

    def missing(*a, **k):
        raise FileNotFoundError("nvidia-smi")

    monkeypatch.setattr(subprocess, "run", missing)
    with pytest.raises(RuntimeError, match="driver version"):
        rp._nvidia_driver_major()


# --- startup self-test --------------------------------------------------------


def test_self_test_passes_for_a_deterministic_step_and_leaves_state_alone():
    trainer = _trainer()
    before = [p.detach().clone() for p in trainer.model.parameters()]
    rng = torch.get_rng_state()

    rp.determinism_self_test(trainer)

    assert all(torch.equal(a, b) for a, b in zip(before, trainer.model.parameters()))
    assert torch.equal(rng, torch.get_rng_state())
    assert not trainer.optimizer.state
    assert all(p.grad is None for p in trainer.model.parameters())


def test_self_test_catches_active_dropout():
    trainer = _trainer(
        nn.Sequential(nn.Linear(4, 8), nn.Dropout(p=0.5), nn.Linear(8, 2))
    )
    with pytest.raises(RuntimeError, match="determinism self-test failed"):
        rp.determinism_self_test(trainer)


def test_bit_exact_distinguishes_signed_zero_and_matches_nan():
    assert not rp._bit_exact(torch.tensor([0.0]), torch.tensor([-0.0]))
    assert rp._bit_exact(torch.tensor([float("nan")]), torch.tensor([float("nan")]))
    assert rp._bit_exact(
        torch.tensor([1.5], dtype=torch.bfloat16), torch.tensor([1.5], dtype=torch.bfloat16)
    )
    assert not rp._bit_exact(torch.tensor([1.0]), torch.tensor([1.0], dtype=torch.float64))


def test_finish_trainer_self_tests_each_cuda_configuration_once(monkeypatch):
    calls = []
    monkeypatch.setattr(rp, "execution_device", lambda: "cuda")
    monkeypatch.setattr(rp, "place_on_execution_device", lambda trainer: trainer)
    monkeypatch.setattr(rp, "determinism_self_test", lambda trainer: calls.append(trainer))
    monkeypatch.setattr(model_zoo, "_SELF_TESTED", set())

    first, second, other = _trainer(), _trainer(), _trainer()
    model_zoo.finish_trainer(first, key=("mnist-cnn", 8, 10.0))
    model_zoo.finish_trainer(second, key=("mnist-cnn", 8, 10.0))
    model_zoo.finish_trainer(other, key=("mnist-cnn", 16, 10.0))

    assert calls == [first, other]


def test_finish_trainer_skips_self_test_on_cpu(monkeypatch):
    monkeypatch.delenv("FLCHAIN_EXECUTION_DEVICE", raising=False)
    monkeypatch.setattr(
        rp, "determinism_self_test", lambda trainer: pytest.fail("ran on cpu")
    )
    trainer = _trainer()
    assert model_zoo.finish_trainer(trainer, key=("x",)) is trainer


def test_place_on_execution_device_refuses_a_move_that_swaps_parameters(monkeypatch):
    # CPU -> meta cannot move in place, so Module.to swaps in new Parameter
    # objects and the optimizer would keep training the old ones.
    trainer = _trainer()
    monkeypatch.setattr(rp, "torch_device", lambda: torch.device("meta"))
    with pytest.raises(RuntimeError, match="replaced its parameters"):
        rp.place_on_execution_device(trainer)


@pytest.mark.skipif(not torch.cuda.is_available(), reason="needs a CUDA device")
def test_place_on_execution_device_moves_in_place_on_cuda(monkeypatch):
    trainer = _trainer()
    monkeypatch.setenv("FLCHAIN_EXECUTION_DEVICE", "cuda")
    rp.place_on_execution_device(trainer)
    assert all(p.device.type == "cuda" for p in trainer.model.parameters())
    trainer.train_steps(1)


def test_place_on_execution_device_refuses_a_stepped_optimizer(monkeypatch):
    trainer = _trainer()
    trainer.train_steps(1)
    monkeypatch.setattr(rp, "torch_device", lambda: torch.device("meta"))
    with pytest.raises(RuntimeError, match="no state yet"):
        rp.place_on_execution_device(trainer)


# --- calibration harness takes the production numeric path -----------------------


@pytest.mark.parametrize("model_name", ["demo", "demo-v2", "mnist-cnn"])
def test_calibration_build_applies_numeric_profile_for_every_model(
    monkeypatch, model_name
):
    import calibrate_audit_epsilon as cal

    calls = []
    monkeypatch.setattr(cal, "apply_numeric_profile", lambda: calls.append("cal"))
    monkeypatch.setattr(rp, "apply_numeric_profile", lambda: calls.append("zoo"))
    cal.build(model_name, 4, 10.0)
    assert calls and calls[0] == "cal"


def test_calibration_build_disables_onednn_under_portable_numerics(
    monkeypatch, restore_torch_numerics
):
    import calibrate_audit_epsilon as cal

    monkeypatch.setenv("FLCHAIN_PORTABLE_NUMERICS", "1")
    for key, value in rp.PORTABLE_NUMERICS_ENV.items():
        monkeypatch.setenv(key, value)
    torch.backends.mkldnn.enabled = True

    trainer = cal.build("mnist-cnn", 4, 10.0)

    assert torch.backends.mkldnn.enabled is False
    profile = cal._runtime_profile(
        trainer, model_name="mnist-cnn", batch_size=4, max_grad_norm=10.0, scale_log2=16
    )
    assert profile["torch"]["mkldnn_enabled"] is False


# --- LoRA model identity (folded in from the LoRA calibration thread) ------------


def _lora_identity():
    return {
        "family": "lora",
        "base_weights_sha256": "a" * 64,
        "base_config_sha256": "b" * 64,
        "base_dtype": "torch.float32",
        "lora_r": 4,
        "lora_alpha": 8,
        "lora_dropout": 0.0,
        "target_modules": ["q_proj", "v_proj"],
        "adapter_only": True,
    }


def test_lora_profile_binds_model_identity(monkeypatch):
    monkeypatch.delenv("FLCHAIN_EXECUTION_DEVICE", raising=False)
    trainer = _trainer()
    trainer.model_identity = _lora_identity()
    profile = _profile(trainer, model_name="lora")
    assert profile["model_identity"] == _lora_identity()
    rp.validate_runtime_profile(profile)

    del profile["model_identity"]
    with pytest.raises(ValueError, match="base model identity"):
        rp.validate_runtime_profile(profile)


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("lora_dropout", 0.1),
        ("target_modules", ["v_proj", "q_proj"]),
        ("base_weights_sha256", "not-a-hash"),
        ("lora_r", 0),
        ("adapter_only", "yes"),
    ],
)
def test_lora_profile_rejects_malformed_identity(monkeypatch, field, value):
    monkeypatch.delenv("FLCHAIN_EXECUTION_DEVICE", raising=False)
    trainer = _trainer()
    trainer.model_identity = {**_lora_identity(), field: value}
    with pytest.raises(ValueError, match=field):
        rp.validate_runtime_profile(_profile(trainer, model_name="lora"))


def test_non_lora_profile_must_not_carry_model_identity(monkeypatch):
    monkeypatch.delenv("FLCHAIN_EXECUTION_DEVICE", raising=False)
    trainer = _trainer()
    trainer.model_identity = _lora_identity()
    with pytest.raises(ValueError, match="only the lora family"):
        rp.validate_runtime_profile(_profile(trainer))


def test_runtime_profile_module_is_fingerprinted():
    assert "fl/flchain_fl/runtime_profile.py" in rp.RUNTIME_SOURCE_FILES
    assert "fl/flchain_fl/model_zoo.py" in rp.RUNTIME_SOURCE_FILES
    assert Path(rp.__file__).name == "runtime_profile.py"
