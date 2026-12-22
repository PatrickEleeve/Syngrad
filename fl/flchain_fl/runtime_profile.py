"""Canonical execution-profile fingerprint for PoTT re-execution.

The chain stores only the 32-byte fingerprint.  Calibration emitters,
calibration auditors, and production verifier sidecars must all derive that
fingerprint from the runtime they are actually executing; accepting an
operator-supplied digest would reduce the policy check to a self-assertion.
"""

from __future__ import annotations

import hashlib
import math
import os
import platform
import re
from importlib import metadata
from pathlib import Path
from typing import Any


NUMERIC_ENV_KEYS = (
    "OMP_NUM_THREADS",
    "MKL_NUM_THREADS",
    "OPENBLAS_NUM_THREADS",
    "VECLIB_MAXIMUM_THREADS",
    "NUMEXPR_NUM_THREADS",
    "KMP_AFFINITY",
    "MKL_CBWR",
    # Forces torch's kernel dispatch level. Recorded when set so a forced
    # host is distinguishable from one that detected its own capability.
    "ATEN_CPU_CAPABILITY",
    "MKL_ENABLE_INSTRUCTIONS",
    "ONEDNN_MAX_CPU_ISA",
    "FLCHAIN_PORTABLE_NUMERICS",
    # cuBLAS picks a reduction workspace per call unless this pins it; with
    # it unset, deterministic mode refuses cuBLAS ops (see CUDA_NUMERICS_ENV).
    "CUBLAS_WORKSPACE_CONFIG",
)

#: Portable-numerics profile: every host takes the same kernel path, so a
#: step replays bit-for-bit on Intel and AMD alike instead of within a
#: rounding tolerance. Without it, AVX-512 and AVX2 kernels sum convolutions
#: in different orders, and near-tied max-pool or ReLU branches can resolve
#: differently on each host (ADR 0048), moving parameters by a
#: learning-rate-sized amount. The profile:
#:
#: * disables oneDNN, whose convolution kernels are chosen per CPU, so
#:   convolutions go through im2col + MKL GEMM;
#: * pins MKL to its AVX2 conditional-numerical-reproducibility branch, the
#:   mode MKL documents as bitwise reproducible across processors that
#:   support it;
#: * pins ATen's own vectorised kernels (pooling, activations, reductions)
#:   to AVX2.
#:
#: The environment must be set before torch loads, so the launcher sets it
#: and this module only verifies it. Every value is recorded in the runtime
#: fingerprint.
PORTABLE_NUMERICS_ENV = {
    "ATEN_CPU_CAPABILITY": "avx2",
    "MKL_CBWR": "AVX2,STRICT",
    "MKL_ENABLE_INSTRUCTIONS": "AVX2",
}


def portable_numerics_requested() -> bool:
    return os.environ.get("FLCHAIN_PORTABLE_NUMERICS", "0") == "1"


#: Devices a runtime profile can name. The device is chosen by deployment
#: configuration, never detected: a verifier that silently fell back to CPU
#: would fingerprint differently from its task's policy and abstain from
#: every audit, and a worker that silently picked up a GPU would train a
#: profile no auditor calibrated.
EXECUTION_DEVICES = ("cpu", "cuda")

#: Environment the CUDA profile needs before CUDA initialises. cuBLAS only
#: reduces in a fixed order with a pinned workspace; without it,
#: ``torch.use_deterministic_algorithms(True)`` raises on the first matmul.
CUDA_NUMERICS_ENV = {"CUBLAS_WORKSPACE_CONFIG": ":4096:8"}

#: Matmul precision every CUDA profile must run at. "high" or "medium" let
#: float32 matmuls run in TF32 or bf16, which drops mantissa bits and moves
#: results by ~1e-3, thousands of times the audit tolerance.
CUDA_MATMUL_PRECISION = "highest"

_COMPUTE_CAPABILITY_RE = re.compile(r"^sm_[0-9]{2,3}$")


def execution_device() -> str:
    """The device this process trains and replays on (``FLCHAIN_EXECUTION_DEVICE``).

    Defaults to ``cpu``. Anything outside `EXECUTION_DEVICES` is rejected
    rather than mapped to a default, so a typo cannot move a host onto a
    profile nobody configured.
    """
    device = os.environ.get("FLCHAIN_EXECUTION_DEVICE", "cpu").strip().lower()
    if device not in EXECUTION_DEVICES:
        raise RuntimeError(
            f"FLCHAIN_EXECUTION_DEVICE must be one of {list(EXECUTION_DEVICES)}, "
            f"got {device!r}"
        )
    return device


def torch_device() -> Any:
    """The torch device for `execution_device`; CUDA always means device 0.

    Hosts with several GPUs select one with ``CUDA_VISIBLE_DEVICES``.
    """
    import torch

    return torch.device("cuda", 0) if execution_device() == "cuda" else torch.device("cpu")


def _apply_cuda_numerics() -> None:
    """Put this process on the deterministic CUDA path, or refuse to run.

    Every setting here is also recorded in the runtime profile, and
    `validate_runtime_profile` rejects a CUDA profile in which any of them
    is off.
    """
    wrong = {
        key: os.environ.get(key)
        for key, value in CUDA_NUMERICS_ENV.items()
        if os.environ.get(key) != value
    }
    if wrong:
        raise RuntimeError(
            "FLCHAIN_EXECUTION_DEVICE=cuda requires "
            + ", ".join(f"{key}={value}" for key, value in CUDA_NUMERICS_ENV.items())
            + f" before CUDA initialises; got {wrong}"
        )
    import torch

    if not torch.cuda.is_available():
        raise RuntimeError(
            "FLCHAIN_EXECUTION_DEVICE=cuda but torch sees no CUDA device; "
            "refusing to fall back to CPU"
        )
    torch.use_deterministic_algorithms(True)
    torch.backends.cudnn.deterministic = True
    torch.backends.cudnn.benchmark = False
    # cuDNN defaults to TF32 on Ampere and later (the L4 is sm_89).
    torch.backends.cudnn.allow_tf32 = False
    torch.backends.cuda.matmul.allow_tf32 = False
    torch.set_float32_matmul_precision(CUDA_MATMUL_PRECISION)


def apply_numeric_profile() -> None:
    """Put this process on the portable-numerics kernel path when requested.

    Called before any model is built, by workers, verifiers and the
    calibration harness alike. Refuses to run a half-configured profile: a
    host that asked for portable numerics but loaded torch with a different
    dispatch level would fingerprint as portable while computing natively.
    """
    if execution_device() == "cuda":
        _apply_cuda_numerics()
    if not portable_numerics_requested():
        return
    wrong = {
        key: os.environ.get(key)
        for key, value in PORTABLE_NUMERICS_ENV.items()
        if os.environ.get(key) != value
    }
    if wrong:
        raise RuntimeError(
            "FLCHAIN_PORTABLE_NUMERICS=1 requires "
            + ", ".join(f"{key}={value}" for key, value in PORTABLE_NUMERICS_ENV.items())
            + f" before torch loads; got {wrong}"
        )
    import torch

    torch.backends.mkldnn.enabled = False


def place_on_execution_device(trainer: Any) -> Any:
    """Move a freshly built trainer's model to the configured device.

    Must run before the first optimizer step. ``Module.to`` moves parameters
    in place, so the optimizer keeps pointing at the same tensors; that is
    checked rather than assumed, because an optimizer left holding stale CPU
    copies would train nothing while the model reported progress.
    """
    device = torch_device()
    if device.type == "cpu":
        return trainer
    params = [param for group in trainer.optimizer.param_groups for param in group["params"]]
    if any(trainer.optimizer.state.get(param) for param in params):
        raise RuntimeError("place_on_execution_device needs an optimizer with no state yet")
    trainer.model.to(device)
    model_params = {id(param) for param in trainer.model.parameters()}
    if any(id(param) not in model_params for param in params):
        raise RuntimeError(
            "moving the model to the execution device replaced its parameters; "
            "the optimizer no longer trains this model"
        )
    if any(param.device != device for param in trainer.model.parameters()):
        raise RuntimeError(f"model did not move to {device}")
    return trainer


def _bit_exact(left: Any, right: Any) -> bool:
    """Same dtype, shape and bit pattern (so -0.0 != 0.0 and NaN == NaN)."""
    import torch

    if left.dtype != right.dtype or left.shape != right.shape:
        return False

    def raw(tensor: Any) -> Any:
        return tensor.detach().cpu().contiguous().reshape(-1).view(torch.uint8)

    return torch.equal(raw(left), raw(right))


def determinism_self_test(trainer: Any) -> None:
    """Run one training step twice from the same state; demand identical bits.

    Deterministic mode makes ops with no deterministic kernel raise, but it
    cannot see nondeterminism it does not know about: a kernel that only
    some torch builds implement deterministically, or a dropout layer left
    active (each replay draws a fresh mask). Either would make every audit
    of this host undecidable. Running the check at startup surfaces it
    before a round is trained instead of at audit time.

    Leaves the model, optimizer and random-number generators as it found
    them.
    """
    import copy

    import torch
    from torch import nn

    model, optimizer = trainer.model, trainer.optimizer
    first = next(model.parameters(), None)
    if first is None:
        raise ValueError("model must have at least one parameter")
    device = first.device

    cpu_rng = torch.get_rng_state()
    cuda_rng = torch.cuda.get_rng_state_all() if device.type == "cuda" else None
    model_state = copy.deepcopy(model.state_dict())
    optimizer_state = copy.deepcopy(optimizer.state_dict())
    was_training = model.training
    has_cursor = hasattr(trainer.data_loader, "cursor")
    saved_cursor = getattr(trainer.data_loader, "cursor", None)

    def _move_to_device(obj: Any) -> Any:
        if isinstance(obj, torch.Tensor):
            return obj.to(device)
        if isinstance(obj, dict):
            return {key: _move_to_device(value) for key, value in obj.items()}
        if isinstance(obj, list):
            return [_move_to_device(item) for item in obj]
        if isinstance(obj, tuple):
            moved = (_move_to_device(item) for item in obj)
            return type(obj)(*moved) if hasattr(obj, "_fields") else tuple(moved)
        return obj

    try:
        batch = _move_to_device(next(iter(trainer.data_loader)))
        max_grad_norm = getattr(trainer.config, "max_grad_norm", None)

        def one_step() -> list[Any]:
            model.load_state_dict(model_state)
            optimizer.load_state_dict(optimizer_state)
            model.train()
            optimizer.zero_grad(set_to_none=True)
            output = model(**batch) if isinstance(batch, dict) else model(batch)
            trainer.loss_fn(output, batch).backward()
            if max_grad_norm is not None:
                nn.utils.clip_grad_norm_(
                    model.parameters(), max_grad_norm, error_if_nonfinite=True
                )
            optimizer.step()
            result = [param.detach().clone() for param in model.parameters()]
            for param in model.parameters():
                for key in sorted(optimizer.state.get(param, {}), key=str):
                    value = optimizer.state[param][key]
                    if isinstance(value, torch.Tensor):
                        result.append(value.detach().clone())
            return result

        first_run = one_step()
        second_run = one_step()
    finally:
        if has_cursor:
            trainer.data_loader.cursor = saved_cursor
        model.load_state_dict(model_state)
        optimizer.load_state_dict(optimizer_state)
        optimizer.zero_grad(set_to_none=True)
        model.train(was_training)
        torch.set_rng_state(cpu_rng)
        if cuda_rng is not None:
            torch.cuda.set_rng_state_all(cuda_rng)
    if len(first_run) != len(second_run) or not all(
        _bit_exact(a, b) for a, b in zip(first_run, second_run)
    ):
        raise RuntimeError(
            f"determinism self-test failed on {device}: the same training step "
            "from the same state gave different results twice. Check for active "
            "dropout or an op without a deterministic kernel in this torch build"
        )

# torch.__config__.show() ends its build description with the SIMD level ATen
# detected on *this* CPU at startup ("CPU capability usage: AVX512" on an
# AVX-512 Intel host, "AVX2" on AMD or older Intel). That is a host property,
# not part of the build: hashing it made one image fingerprint differently on
# every CPU family, so no calibration, verifier or worker could ever match
# across a mixed fleet. The numeric effect of different dispatch levels is
# what fleet ε calibration measures, across machine families.
_HOST_DETECTED_CONFIG_LINE = re.compile(r"^[ \t-]*CPU capability usage:.*\n?", re.MULTILINE)

# Every source that can materially change model construction, one-step
# replay, policy resolution, or PASS/FAIL/INCONCLUSIVE classification belongs
# here.  Missing files fail closed instead of silently weakening the profile.
RUNTIME_SOURCE_FILES = (
    "fl/flchain_fl/_encoding.py",
    "fl/flchain_fl/audit_committee.py",
    "fl/flchain_fl/audit_object_store.py",
    "fl/flchain_fl/audit_object_store_gcs.py",
    "fl/flchain_fl/audit_reveal_state.py",
    "fl/flchain_fl/audit_reveal_v5.py",
    "fl/flchain_fl/audit_transport.py",
    "fl/flchain_fl/chain_client.py",
    "fl/flchain_fl/chain_openings.py",
    "fl/flchain_fl/compression.py",
    "fl/flchain_fl/config.py",
    "fl/flchain_fl/da_checkpoint.py",
    "fl/flchain_fl/da_manifest.py",
    "fl/flchain_fl/da_publisher.py",
    "fl/flchain_fl/data_loader.py",
    "fl/flchain_fl/dp.py",
    "fl/flchain_fl/dp_audit.py",
    "fl/flchain_fl/global_model.py",
    "fl/flchain_fl/gradient_quantizer.py",
    "fl/flchain_fl/loss_eval.py",
    "fl/flchain_fl/model_sharding.py",
    "fl/flchain_fl/model_vector.py",
    "fl/flchain_fl/runtime_profile.py",
    "fl/flchain_fl/model_zoo.py",
    "fl/flchain_fl/model_registry.py",
    "fl/flchain_fl/pretraining.py",
    "fl/flchain_fl/ops_report.py",
    "fl/flchain_fl/payload_manifest.py",
    "fl/flchain_fl/prepared_payload.py",
    "fl/flchain_fl/receipts.py",
    "fl/flchain_fl/round_commitment.py",
    "fl/flchain_fl/round_context.py",
    "fl/flchain_fl/round_watchdog.py",
    "fl/flchain_fl/secure_agg.py",
    "fl/flchain_fl/settlement.py",
    "fl/flchain_fl/sketch.py",
    "fl/flchain_fl/step_reexec.py",
    "fl/flchain_fl/threshold_unmask.py",
    "fl/flchain_fl/trainer.py",
    "fl/flchain_fl/update_binding.py",
    "fl/flchain_fl/pott.py",
    "fl/flchain_fl/worker.py",
    "fl/flchain_fl/transcript_audit.py",
    "fl/flchain_fl/pott_session.py",
    "fl/flchain_fl/verifier.py",
    "scripts/verifier_loop.py",
)

IMMUTABLE_IMAGE_REFERENCE_RE = re.compile(
    r"^[^\s@]+@sha256:[0-9a-f]{64}$"
)

RUNTIME_PACKAGE_DISTRIBUTIONS = (
    "flchain-fl",
    "numpy",
    "scalecodec",
    "substrate-interface",
    "torch",
)


def canonical_json_bytes(value: Any) -> bytes:
    """Stable finite JSON representation used by profile digests."""
    import json

    return json.dumps(
        value,
        allow_nan=False,
        ensure_ascii=False,
        separators=(",", ":"),
        sort_keys=True,
    ).encode("utf-8")


def torch_facts() -> dict[str, Any]:
    """Numerical-library facts that can affect CPU replay."""
    import torch

    config = _HOST_DETECTED_CONFIG_LINE.sub("", str(torch.__config__.show()))
    return {
        "version": str(torch.__version__),
        "git_version": str(getattr(torch.version, "git_version", "") or ""),
        "build_config_sha256": hashlib.sha256(config.encode()).hexdigest(),
        "threads": int(torch.get_num_threads()),
        "interop_threads": int(torch.get_num_interop_threads()),
        "deterministic_algorithms": bool(
            torch.are_deterministic_algorithms_enabled()
        ),
        "default_dtype": str(torch.get_default_dtype()),
        # oneDNN picks convolution kernels per CPU; portable numerics turns
        # it off (see PORTABLE_NUMERICS_ENV).
        "mkldnn_enabled": bool(torch.backends.mkldnn.enabled),
        "cuda_build": str(getattr(torch.version, "cuda", None) or ""),
    }


def _nvidia_driver_major() -> int:
    """Major version of the NVIDIA kernel driver (e.g. 550).

    torch reports only the CUDA runtime it was built against, not the
    driver, so ask NVML and fall back to ``nvidia-smi``. Fails closed: a
    CUDA profile without a driver version is not a complete fingerprint.
    """
    version = ""
    try:
        import pynvml  # type: ignore[import-not-found]

        pynvml.nvmlInit()
        try:
            raw = pynvml.nvmlSystemGetDriverVersion()
        finally:
            pynvml.nvmlShutdown()
        version = raw.decode() if isinstance(raw, bytes) else str(raw)
    except Exception:  # noqa: BLE001 - optional dependency, try nvidia-smi next
        import subprocess

        try:
            completed = subprocess.run(
                ["nvidia-smi", "--query-gpu=driver_version", "--format=csv,noheader"],
                capture_output=True,
                check=True,
                text=True,
                timeout=30,
            )
            version = completed.stdout.strip().splitlines()[0] if completed.stdout.strip() else ""
        except (OSError, subprocess.SubprocessError) as exc:
            raise RuntimeError(f"cannot read the NVIDIA driver version: {exc}") from exc
    match = re.match(r"^\s*([0-9]+)\.", version)
    if match is None:
        raise RuntimeError(f"unrecognised NVIDIA driver version {version!r}")
    return int(match.group(1))


def cuda_facts() -> dict[str, Any]:
    """Facts about the GPU that can change CUDA replay results.

    The exact device name is recorded, not just the compute capability: an
    L4 and an RTX 4090 are both sm_89 but have different SM counts, so
    cuBLAS can split reductions differently. Deterministic mode only
    promises identical results on the same device model, so a policy is
    scoped to one (e.g. "NVIDIA L4") until cross-model calibration shows
    otherwise.
    """
    import torch

    major, minor = torch.cuda.get_device_capability(0)
    return {
        "device_name": str(torch.cuda.get_device_name(0)),
        "compute_capability": f"sm_{int(major)}{int(minor)}",
        "cuda_runtime": str(getattr(torch.version, "cuda", None) or ""),
        "cudnn_version": int(torch.backends.cudnn.version() or 0),
        "driver_major": _nvidia_driver_major(),
        "cudnn_deterministic": bool(torch.backends.cudnn.deterministic),
        "cudnn_benchmark": bool(torch.backends.cudnn.benchmark),
    }


def package_versions() -> dict[str, str | None]:
    """Bind replay and policy-decoding dependencies from the running image."""
    versions: dict[str, str | None] = {}
    for distribution in RUNTIME_PACKAGE_DISTRIBUTIONS:
        if distribution == "substrate-interface":
            # Keep the profile key and bind the bundled client actually in use.
            root = Path(__file__).with_name("_substrate")
            files = sorted(root.rglob("*.py"))
            if not files:
                raise ValueError("missing bundled Substrate client")
            digest = hashlib.sha256()
            for path in files:
                digest.update(path.relative_to(root).as_posix().encode() + b"\0")
                digest.update(hashlib.sha256(path.read_bytes()).digest())
            versions[distribution] = "1.8.1+syngrad." + digest.hexdigest()
            continue
        try:
            versions[distribution] = metadata.version(distribution)
        except metadata.PackageNotFoundError:
            versions[distribution] = None
    return versions


def source_digests() -> dict[str, str]:
    """Hash the production replay implementation from a source checkout."""
    root = Path(__file__).resolve().parents[2]
    result: dict[str, str] = {}
    for relative in RUNTIME_SOURCE_FILES:
        source = root / relative
        try:
            payload = source.read_bytes()
        except OSError as exc:
            raise RuntimeError(
                f"cannot fingerprint required PoTT runtime source {relative}: {exc}"
            ) from exc
        result[relative] = hashlib.sha256(payload).hexdigest()
    return result


#: Optimizers whose step-to-step state the PoTT v3 audit can decide (ADR
#: 0049). AdamW's second moment sits below the state-hash grid, so an AdamW
#: audit is always INCONCLUSIVE and can never FAIL a forged optimizer state.
#: A runtime profile naming any other optimizer is rejected, so no
#: calibration policy can be issued for it.
AUDITABLE_OPTIMIZERS = frozenset({"SGD"})


def normalise_model_name(model_name: str) -> str:
    name = (model_name or "").strip().lower()
    return "mnist-cnn" if name == "mnist" else name


def build_runtime_profile(
    trainer: Any,
    *,
    model_name: str,
    batch_size: int,
    max_grad_norm: float,
    scale_log2: int,
) -> dict[str, Any]:
    """Describe the actual replay runtime (CPU or CUDA) used by a policy.

    Trajectory length ``k`` and sampled-step count ``m`` belong to the signed
    calibration evidence, not this static implementation fingerprint. The
    chain adapts ``k`` during a task, so folding it into the task's immutable
    runtime policy would make every later audit inconclusive after the first
    difficulty adjustment.
    """
    import torch

    if isinstance(batch_size, bool) or not isinstance(batch_size, int) or batch_size <= 0:
        raise ValueError("batch_size must be a positive integer")
    if (
        isinstance(max_grad_norm, bool)
        or not isinstance(max_grad_norm, (int, float))
        or not math.isfinite(float(max_grad_norm))
        or float(max_grad_norm) <= 0.0
    ):
        raise ValueError("max_grad_norm must be positive and finite")
    if (
        isinstance(scale_log2, bool)
        or not isinstance(scale_log2, int)
        or not 0 <= scale_log2 <= 63
    ):
        raise ValueError("scale_log2 must be an integer in 0..63")

    facts = torch_facts()
    optimizer_groups = []
    for group in trainer.optimizer.param_groups:
        optimizer_groups.append(
            {
                key: value
                for key, value in sorted(group.items())
                if key != "params" and isinstance(value, (bool, int, float, str))
            }
        )
    device = execution_device()
    profile: dict[str, Any] = {
        "schema_version": 2,
        "execution_device": device,
        "architecture": platform.machine(),
        "python": {
            "implementation": platform.python_implementation(),
            "version": platform.python_version(),
        },
        "torch": facts,
        "package_versions": package_versions(),
        "numeric_environment": {
            key: os.environ[key] for key in NUMERIC_ENV_KEYS if key in os.environ
        },
        "container_image": os.getenv("FLCHAIN_CAL_IMAGE", "").strip() or None,
        "model": normalise_model_name(model_name),
        "model_structure_sha256": hashlib.sha256(
            repr(trainer.model).encode("utf-8")
        ).hexdigest(),
        "optimizer": type(trainer.optimizer).__name__,
        "optimizer_groups": optimizer_groups,
        "dtype": str(next(trainer.model.parameters()).dtype),
        "batch_size": int(batch_size),
        "max_grad_norm": float(max_grad_norm),
        "scale_log2": int(scale_log2),
        "source_sha256": source_digests(),
        "floating_point": {
            "matmul_precision": str(torch.get_float32_matmul_precision()),
            "deterministic_algorithms": bool(
                torch.are_deterministic_algorithms_enabled()
            ),
        },
    }
    if device == "cuda":
        # CPU profiles keep exactly their previous shape, so adding CUDA
        # support leaves CPU fingerprints as they were (apart from the
        # source digests every code change moves).
        profile["cuda"] = cuda_facts()
        profile["floating_point"]["cuda_matmul_allow_tf32"] = bool(
            torch.backends.cuda.matmul.allow_tf32
        )
        profile["floating_point"]["cudnn_allow_tf32"] = bool(
            torch.backends.cudnn.allow_tf32
        )
    # Families whose weights do not come from the seeded zoo (LoRA's
    # downloaded base) bind them here; `repr(model)` alone cannot tell two
    # base snapshots of the same architecture apart.
    identity = getattr(trainer, "model_identity", None)
    if identity is not None:
        profile["model_identity"] = dict(identity)
    return profile


def runtime_profile_fingerprint(profile: dict[str, Any]) -> str:
    validate_runtime_profile(profile)
    return hashlib.sha256(canonical_json_bytes(profile)).hexdigest()


def _is_sha256(value: Any) -> bool:
    if not isinstance(value, str) or len(value) != 64:
        return False
    try:
        return len(bytes.fromhex(value)) == 32 and value == value.lower()
    except ValueError:
        return False


def _validate_model_identity(profile: dict[str, Any]) -> None:
    identity = profile.get("model_identity")
    if profile["model"] == "byte-lm":
        if (
            not isinstance(identity, dict)
            or identity.get("family") != "byte-lm-local-v1"
        ):
            raise ValueError(
                "byte-lm runtime profile must bind its byte-lm-local-v1 identity"
            )
        for field in ("context", "width", "heads", "layers"):
            if type(identity.get(field)) is not int or identity[field] <= 0:
                raise ValueError(
                    f"byte-lm model_identity {field} must be a positive int"
                )
        if identity["width"] % identity["heads"] != 0:
            raise ValueError(
                "byte-lm model_identity width must be divisible by heads"
            )
        seed = identity.get("seed")
        if type(seed) is not int or not 0 <= seed < 2**63:
            raise ValueError(
                "byte-lm model_identity seed must be an int in [0, 2**63)"
            )
        return
    if profile["model"] != "lora":
        if identity is not None:
            raise ValueError("only the lora family carries a model_identity")
        return
    if not isinstance(identity, dict) or identity.get("family") != "lora":
        raise ValueError("lora runtime profile must bind its base model identity")
    for field in ("base_weights_sha256", "base_config_sha256"):
        if not _is_sha256(identity.get(field)):
            raise ValueError(f"lora model_identity {field} must be SHA-256 hex")
    if not isinstance(identity.get("base_dtype"), str) or not identity["base_dtype"]:
        raise ValueError("lora model_identity base_dtype must be non-empty")
    for field in ("lora_r", "lora_alpha"):
        if type(identity.get(field)) is not int or identity[field] <= 0:
            raise ValueError(f"lora model_identity {field} must be a positive int")
    if identity.get("lora_dropout") != 0.0:
        raise ValueError("lora model_identity lora_dropout must be 0")
    targets = identity.get("target_modules")
    if (
        not isinstance(targets, list)
        or not targets
        or any(not isinstance(item, str) or not item for item in targets)
        or targets != sorted(targets)
    ):
        raise ValueError("lora model_identity target_modules must be sorted names")
    if type(identity.get("adapter_only")) is not bool:
        raise ValueError("lora model_identity adapter_only must be a bool")


def validate_runtime_profile(profile: Any) -> None:
    """Reject incomplete/self-invented profiles before they become evidence."""
    if not isinstance(profile, dict) or profile.get("schema_version") != 2:
        raise ValueError("runtime profile must use schema_version 2")
    if profile.get("execution_device") not in EXECUTION_DEVICES:
        raise ValueError(
            f"runtime profile execution_device must be one of {list(EXECUTION_DEVICES)}"
        )
    for field in ("architecture", "model", "optimizer", "dtype"):
        if not isinstance(profile.get(field), str) or not profile[field]:
            raise ValueError(f"runtime profile {field} must be non-empty")
    if profile["optimizer"] not in AUDITABLE_OPTIMIZERS:
        raise ValueError(
            f"runtime profile optimizer {profile['optimizer']!r} is not auditable; "
            f"allowed: {sorted(AUDITABLE_OPTIMIZERS)} (ADR 0049)"
        )
    for field in ("model_structure_sha256",):
        if not _is_sha256(profile.get(field)):
            raise ValueError(f"runtime profile {field} must be SHA-256 hex")
    _validate_model_identity(profile)
    raw_max_grad_norm = profile.get("max_grad_norm")
    try:
        max_grad_norm = float(raw_max_grad_norm)
    except (TypeError, ValueError, OverflowError):
        max_grad_norm = math.nan
    if (
        type(profile.get("batch_size")) is not int
        or profile["batch_size"] <= 0
        or isinstance(raw_max_grad_norm, bool)
        or not isinstance(raw_max_grad_norm, (int, float))
        or not math.isfinite(max_grad_norm)
        or max_grad_norm <= 0
        or type(profile.get("scale_log2")) is not int
        or not 0 <= profile["scale_log2"] <= 63
    ):
        raise ValueError("runtime profile numerical model fields are malformed")

    python = profile.get("python")
    if not isinstance(python, dict) or not all(
        isinstance(python.get(field), str) and python[field]
        for field in ("implementation", "version")
    ):
        raise ValueError("runtime profile Python facts are malformed")
    torch = profile.get("torch")
    if not isinstance(torch, dict) or not isinstance(torch.get("version"), str):
        raise ValueError("runtime profile Torch facts are malformed")
    if not _is_sha256(torch.get("build_config_sha256")):
        raise ValueError("runtime profile Torch build hash is malformed")
    if type(torch.get("threads")) is not int or torch["threads"] <= 0:
        raise ValueError("runtime profile Torch thread count is malformed")
    if type(torch.get("interop_threads")) is not int or torch["interop_threads"] <= 0:
        raise ValueError("runtime profile Torch interop thread count is malformed")

    numeric = profile.get("numeric_environment")
    if (
        not isinstance(numeric, dict)
        or not set(numeric).issubset(NUMERIC_ENV_KEYS)
        or any(not isinstance(value, str) for value in numeric.values())
    ):
        raise ValueError("runtime profile numerical environment is malformed")
    container_image = profile.get("container_image")
    if container_image is not None and (
        not isinstance(container_image, str)
        or IMMUTABLE_IMAGE_REFERENCE_RE.fullmatch(container_image) is None
    ):
        raise ValueError(
            "runtime profile container_image must be a digest-qualified OCI reference"
        )
    sources = profile.get("source_sha256")
    if (
        not isinstance(sources, dict)
        or set(sources) != set(RUNTIME_SOURCE_FILES)
        or any(not _is_sha256(value) for value in sources.values())
    ):
        raise ValueError("runtime profile source inventory is incomplete")
    packages = profile.get("package_versions")
    if (
        not isinstance(packages, dict)
        or set(packages) != set(RUNTIME_PACKAGE_DISTRIBUTIONS)
        or any(
            value is not None and (not isinstance(value, str) or not value)
            for value in packages.values()
        )
    ):
        raise ValueError("runtime profile package inventory is incomplete")
    if not isinstance(profile.get("optimizer_groups"), list):
        raise ValueError("runtime profile optimizer_groups must be a list")
    if not isinstance(profile.get("floating_point"), dict):
        raise ValueError("runtime profile floating-point facts are malformed")
    if profile["execution_device"] == "cuda":
        _validate_cuda_profile(profile)
    elif "cuda" in profile:
        raise ValueError("a cpu runtime profile must not carry CUDA facts")
    try:
        canonical_json_bytes(profile)
    except (TypeError, ValueError, OverflowError, RecursionError) as exc:
        raise ValueError("runtime profile must be finite canonical JSON") from exc


def _validate_cuda_profile(profile: dict[str, Any]) -> None:
    """A CUDA profile is only evidence if every determinism setting is on."""
    cuda = profile.get("cuda")
    if not isinstance(cuda, dict):
        raise ValueError("cuda runtime profile must carry CUDA facts")
    for field in ("device_name", "cuda_runtime"):
        if not isinstance(cuda.get(field), str) or not cuda[field].strip():
            raise ValueError(f"runtime profile cuda.{field} must be non-empty")
    capability = cuda.get("compute_capability")
    if not isinstance(capability, str) or _COMPUTE_CAPABILITY_RE.fullmatch(capability) is None:
        raise ValueError("runtime profile cuda.compute_capability must look like sm_89")
    for field in ("cudnn_version", "driver_major"):
        if type(cuda.get(field)) is not int or cuda[field] <= 0:
            raise ValueError(f"runtime profile cuda.{field} must be a positive integer")
    if cuda.get("cudnn_deterministic") is not True or cuda.get("cudnn_benchmark") is not False:
        raise ValueError(
            "cuda runtime profile needs cudnn.deterministic=True and cudnn.benchmark=False"
        )
    if not profile["torch"].get("cuda_build"):
        raise ValueError("cuda runtime profile needs a CUDA build of torch")
    floating = profile["floating_point"]
    if (
        floating.get("deterministic_algorithms") is not True
        or profile["torch"].get("deterministic_algorithms") is not True
    ):
        raise ValueError("cuda runtime profile needs torch deterministic algorithms on")
    if floating.get("matmul_precision") != CUDA_MATMUL_PRECISION:
        raise ValueError(
            f"cuda runtime profile needs float32 matmul precision {CUDA_MATMUL_PRECISION!r}"
        )
    if (
        floating.get("cuda_matmul_allow_tf32") is not False
        or floating.get("cudnn_allow_tf32") is not False
    ):
        raise ValueError("cuda runtime profile must have TF32 off for matmul and cuDNN")
    numeric = profile["numeric_environment"]
    for key, value in CUDA_NUMERICS_ENV.items():
        if numeric.get(key) != value:
            raise ValueError(f"cuda runtime profile needs {key}={value}")
