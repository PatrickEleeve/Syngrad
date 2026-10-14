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


def apply_numeric_profile() -> None:
    """Put this process on the portable-numerics kernel path when requested.

    Called before any model is built, by workers, verifiers and the
    calibration harness alike. Refuses to run a half-configured profile: a
    host that asked for portable numerics but loaded torch with a different
    dispatch level would fingerprint as portable while computing natively.
    """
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
    "fl/flchain_fl/audit_reveal_state.py",
    "fl/flchain_fl/audit_reveal_v5.py",
    "fl/flchain_fl/audit_transport.py",
    "fl/flchain_fl/ceremony.py",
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
    "fl/flchain_fl/ops_report.py",
    "fl/flchain_fl/payload_manifest.py",
    "fl/flchain_fl/prepared_payload.py",
    "fl/flchain_fl/receipts.py",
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
    "fl/flchain_fl/vss_prover.py",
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


def package_versions() -> dict[str, str | None]:
    """Bind replay and policy-decoding dependencies from the running image."""
    versions: dict[str, str | None] = {}
    for distribution in RUNTIME_PACKAGE_DISTRIBUTIONS:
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
    """Describe the actual CPU replay runtime used by a policy.

    Trajectory length ``k`` and sampled-step count ``m`` belong to the signed
    calibration evidence, not this static implementation fingerprint. The
    chain adapts ``k`` during a task, so folding it into the task's immutable
    runtime policy would make every later audit inconclusive after the first
    difficulty adjustment.
    """
    import torch

    if batch_size <= 0 or max_grad_norm <= 0:
        raise ValueError("batch_size and max_grad_norm must be positive")
    if not 0 <= scale_log2 <= 63:
        raise ValueError("scale_log2 must be in 0..63")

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
    return {
        "schema_version": 2,
        "execution_device": "cpu",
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


def validate_runtime_profile(profile: Any) -> None:
    """Reject incomplete/self-invented profiles before they become evidence."""
    if not isinstance(profile, dict) or profile.get("schema_version") != 2:
        raise ValueError("runtime profile must use schema_version 2")
    if profile.get("execution_device") != "cpu":
        raise ValueError("runtime profile execution_device must be cpu")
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
    try:
        canonical_json_bytes(profile)
    except (TypeError, ValueError, OverflowError, RecursionError) as exc:
        raise ValueError("runtime profile must be finite canonical JSON") from exc
