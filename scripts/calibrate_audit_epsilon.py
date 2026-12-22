#!/usr/bin/env python3
"""Build auditable, cross-machine PoTT epsilon calibration evidence.

Production calibration is a two-phase campaign:

1. ``calibration`` bundles select a candidate epsilon from honest deviations.
2. Disjoint ``validation`` bundles evaluate that frozen epsilon. A whole
   round is one trial: if any selected step exceeds epsilon, that honest audit
   is a false positive. The gate uses a one-sided exact Clopper-Pearson upper
   confidence bound, not an in-sample rate.

The current harness intentionally supports a narrow execution profile:
``demo``, ``demo-v2``, ``mnist-cnn`` and ``lora`` with the repository's
deterministic synthetic fixture. ``lora`` trains a PEFT adapter
over an explicitly named base model (``--lora-base``): a local snapshot
directory, or a hub name pinned to a 40-hex commit (``--lora-revision``).
Calibration hosts have no Hugging Face egress, so the base is baked into the
image or staged from object storage; ``--lora-base-sha256`` makes the run
refuse any copy whose weights do not hash to the expected digest.

Reveal bundles contain raw calibration records and full model/optimizer
states. They are written atomically with mode 0600, may be
gzip-compressed, must never contain private silo data, and must never be
committed or uploaded as public CI artifacts.
"""

from __future__ import annotations

import argparse
import copy
import gzip
import hashlib
import io
import json
import math
import os
import platform
import re
import sys
import tempfile
from collections import defaultdict
from dataclasses import dataclass
from decimal import Decimal, InvalidOperation, ROUND_CEILING
from pathlib import Path
from typing import Any, Sequence

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "fl"))

from flchain_fl.pott import (  # noqa: E402
    DEFAULT_SCALE_LOG2,
    POTT_VERSION_CURRENT,
    derive_audit_steps,
    derive_round_seed,
)
from flchain_fl.runtime_profile import (  # noqa: E402
    CUDA_NUMERICS_ENV,
    NUMERIC_ENV_KEYS,
    PORTABLE_NUMERICS_ENV,
    apply_numeric_profile,
    build_runtime_profile,
    execution_device,
    runtime_profile_fingerprint,
    source_digests,
    torch_facts,
    validate_runtime_profile,
)
from flchain_fl.transcript_audit import (  # noqa: E402
    MAX_AUDIT_RECORDS_PER_ROUND,
    default_epsilon,
    audit_rollout_windows,
    continuous_rollout_search,
)


BUNDLE_ARTIFACT = "flchain-pott-reveal-bundle"
REPORT_ARTIFACT = "flchain-pott-audit-report"
CANDIDATE_ARTIFACT = "flchain-pott-epsilon-candidate"
MANIFEST_ARTIFACT = "flchain-pott-calibration-manifest"
POLICY_ARTIFACT = "flchain-pott-audit-policy-candidate"
#: Schema 3 adds each audited step's successor optimizer state
#: (`optimizer_after`), so the measured deviation is the one the PoTT v3
#: auditor compares: `max(‖θ' − θ‖_∞, lr · ‖o' − o‖_∞)` (ADR 0049).
#: Schema 4 records rounds as PoTT v4 transcripts (ADR 0052): states hold
#: trainable parameters only, optimizer states use the typed lossless
#: layout, and each step's `hyper_params` carry `pott_version` and
#: `frozen_root`, so replay restores exactly what the production auditor does.
BUNDLE_SCHEMA_VERSION = 4
REPORT_SCHEMA_VERSION = 2
CANDIDATE_SCHEMA_VERSION = 2
MANIFEST_SCHEMA_VERSION = 2
POLICY_SCHEMA_VERSION = 1
MAX_EPSILON_SCALE = 18
DEFAULT_CONFIDENCE = 0.95
DEFAULT_MAX_FP = 0.001
DEFAULT_EPSILON_SCALE = 12
SAFE_DATA_CLASSIFICATIONS = {"synthetic", "public"}
HASH_HEX_LENGTH = 64
DEFAULT_MAX_ARTIFACT_BYTES = 8 * 1024**3
# Keep the environment knob useful for operators who want a lower bound while
# preventing a typo from turning one JSON read into an unbounded allocation.
ABSOLUTE_MAX_ARTIFACT_BYTES = DEFAULT_MAX_ARTIFACT_BYTES
MAX_CAMPAIGN_ROUNDS = 1_000_000
MAX_TRAINING_STEPS = 2**32 - 1


def _current_audited_steps_per_round() -> int:
    manifest_path = (
        Path(__file__).resolve().parents[1] / "protocol" / ("current-capabilities.json")
    )
    try:
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        value = manifest["audited_steps_per_round"]
    except (OSError, KeyError, TypeError, ValueError, json.JSONDecodeError) as exc:
        raise RuntimeError(
            "cannot read audited_steps_per_round from the generated protocol "
            f"manifest {manifest_path}: {exc}"
        ) from exc
    if isinstance(value, bool) or not isinstance(value, int) or value <= 0:
        raise RuntimeError("protocol audited_steps_per_round must be positive")
    return value


CURRENT_AUDITED_STEPS_PER_ROUND = _current_audited_steps_per_round()
SUPPORTED_TENSOR_DTYPES = {
    "torch.bool",
    "torch.float16",
    "torch.float32",
    "torch.float64",
    "torch.int8",
    "torch.int16",
    "torch.int32",
    "torch.int64",
    "torch.uint8",
}
_NUMERIC_ENV_KEYS = NUMERIC_ENV_KEYS
PRODUCTION_NUMERIC_ENVIRONMENT = {
    "OMP_NUM_THREADS": "1",
    "MKL_NUM_THREADS": "1",
    "OPENBLAS_NUM_THREADS": "1",
}
#: The same single-thread profile plus the opt-in portable-numerics settings
#: (runtime_profile.apply_numeric_profile). A report records exactly the
#: environment it ran under, so each supported profile is matched whole.
PORTABLE_PRODUCTION_NUMERIC_ENVIRONMENT = {
    **PRODUCTION_NUMERIC_ENVIRONMENT,
    **PORTABLE_NUMERICS_ENV,
    "FLCHAIN_PORTABLE_NUMERICS": "1",
}
#: Deterministic CUDA profile (runtime_profile.CUDA_NUMERICS_ENV).
CUDA_PRODUCTION_NUMERIC_ENVIRONMENT = {
    **PRODUCTION_NUMERIC_ENVIRONMENT,
    **CUDA_NUMERICS_ENV,
}
PORTABLE_CUDA_PRODUCTION_NUMERIC_ENVIRONMENT = {
    **PORTABLE_PRODUCTION_NUMERIC_ENVIRONMENT,
    **CUDA_NUMERICS_ENV,
}
PRODUCTION_NUMERIC_ENVIRONMENTS = (
    PRODUCTION_NUMERIC_ENVIRONMENT,
    PORTABLE_PRODUCTION_NUMERIC_ENVIRONMENT,
    CUDA_PRODUCTION_NUMERIC_ENVIRONMENT,
    PORTABLE_CUDA_PRODUCTION_NUMERIC_ENVIRONMENT,
)


class ArtifactError(ValueError):
    """A calibration artifact is malformed, corrupt, or unsafe to execute."""


def _artifact_size_limit() -> int:
    raw = os.getenv(
        "FLCHAIN_CALIBRATION_MAX_ARTIFACT_BYTES",
        str(DEFAULT_MAX_ARTIFACT_BYTES),
    )
    try:
        limit = int(raw, 10)
    except (TypeError, ValueError) as exc:
        raise ArtifactError(
            "FLCHAIN_CALIBRATION_MAX_ARTIFACT_BYTES must be a base-10 integer"
        ) from exc
    if not 0 < limit <= ABSOLUTE_MAX_ARTIFACT_BYTES:
        raise ArtifactError(
            "FLCHAIN_CALIBRATION_MAX_ARTIFACT_BYTES must be in "
            f"1..{ABSOLUTE_MAX_ARTIFACT_BYTES}"
        )
    return limit


def canonical_json_bytes(value: Any) -> bytes:
    """Canonical UTF-8 JSON used by every artifact hash in this harness."""
    return json.dumps(
        value,
        allow_nan=False,
        ensure_ascii=False,
        separators=(",", ":"),
        sort_keys=True,
    ).encode("utf-8")


def _digest_without(value: dict[str, Any], field: str) -> str:
    payload = {key: item for key, item in value.items() if key != field}
    return hashlib.sha256(canonical_json_bytes(payload)).hexdigest()


def _attach_digest(value: dict[str, Any], field: str) -> dict[str, Any]:
    value[field] = _digest_without(value, field)
    return value


def _verify_digest(value: dict[str, Any], field: str) -> None:
    claimed = value.get(field)
    if not isinstance(claimed, str) or len(claimed) != HASH_HEX_LENGTH:
        raise ArtifactError(f"missing or malformed {field}")
    if not _is_lower_hex(claimed):
        raise ArtifactError(f"{field} must be 64 lowercase hex characters")
    expected = _digest_without(value, field)
    if claimed != expected:
        raise ArtifactError(f"{field} mismatch: artifact content was modified")


def _is_lower_hex(value: str) -> bool:
    return all(char in "0123456789abcdef" for char in value)


def _reject_json_constant(value: str) -> None:
    raise ArtifactError(f"non-finite JSON constant {value!r} is forbidden")


def read_json_artifact(path: str | Path) -> dict[str, Any]:
    """Read plain/gzip JSON and reject NaN/Infinity before any execution."""
    artifact_path = Path(path)
    size_limit = _artifact_size_limit()
    if artifact_path.stat().st_size > size_limit:
        raise ArtifactError(f"artifact exceeds {size_limit} compressed/plain bytes")
    raw = artifact_path.read_bytes()
    try:
        if raw.startswith(b"\x1f\x8b"):
            expanded = bytearray()
            with gzip.GzipFile(fileobj=io.BytesIO(raw), mode="rb") as zipped:
                while chunk := zipped.read(
                    min(64 * 1024, size_limit + 1 - len(expanded))
                ):
                    expanded.extend(chunk)
                    if len(expanded) > size_limit:
                        raise ArtifactError(
                            f"artifact expands beyond {size_limit} bytes"
                        )
            raw = bytes(expanded)
        parsed = json.loads(raw.decode("utf-8"), parse_constant=_reject_json_constant)
    except (
        EOFError,
        OSError,
        UnicodeDecodeError,
        json.JSONDecodeError,
        RecursionError,
        TypeError,
        ValueError,
        OverflowError,
    ) as exc:
        raise ArtifactError(f"cannot decode {artifact_path}: {exc}") from exc
    if not isinstance(parsed, dict):
        raise ArtifactError("artifact root must be a JSON object")
    return parsed


def write_json_artifact(
    path: str | Path,
    value: dict[str, Any],
    *,
    private: bool,
    overwrite: bool = False,
) -> None:
    """Atomically write an artifact; reveal bundles are always mode 0600."""
    artifact_path = Path(path)
    artifact_path.parent.mkdir(parents=True, exist_ok=True)
    if artifact_path.is_symlink():
        raise ArtifactError(f"refusing to overwrite symlink {artifact_path}")
    if artifact_path.exists() and not overwrite:
        raise ArtifactError(
            f"refusing to overwrite existing artifact {artifact_path}; "
            "choose a new path or pass --overwrite"
        )
    encoded = canonical_json_bytes(value)
    temporary: str | None = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="wb",
            dir=artifact_path.parent,
            prefix=f".{artifact_path.name}.",
            delete=False,
        ) as handle:
            temporary = handle.name
            os.chmod(temporary, 0o600 if private else 0o644)
            if artifact_path.suffix == ".gz":
                with gzip.GzipFile(fileobj=handle, mode="wb", mtime=0) as zipped:
                    zipped.write(encoded)
            else:
                handle.write(encoded)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temporary, artifact_path)
        temporary = None
    finally:
        if temporary is not None:
            try:
                os.unlink(temporary)
            except FileNotFoundError:
                pass


def _preflight_output_paths(paths: Sequence[str | Path], *, overwrite: bool) -> None:
    """Validate a related output set before replacing any member."""
    resolved = [Path(path).resolve(strict=False) for path in paths]
    if len(set(resolved)) != len(resolved):
        raise ArtifactError("related output paths must be distinct")
    for path in map(Path, paths):
        if path.is_symlink():
            raise ArtifactError(f"refusing to overwrite symlink {path}")
        if path.exists() and not overwrite:
            raise ArtifactError(
                f"refusing to overwrite existing artifact {path}; choose a "
                "new path or pass --overwrite"
            )


def _ineligible_policy_tombstone(manifest: dict[str, Any]) -> dict[str, Any]:
    blockers = list(manifest.get("blockers") or [])
    if not blockers:
        blockers = [
            "eligible policy publication is incomplete; do not deploy this file"
        ]
    return _attach_digest(
        {
            "artifact": POLICY_ARTIFACT,
            "schema_version": POLICY_SCHEMA_VERSION,
            "production_eligible": False,
            "campaign_id": manifest.get("campaign_id"),
            "calibration_manifest_sha256": manifest["calibration_manifest_sha256"],
            "policy": None,
            "blockers": blockers,
        },
        "policy_candidate_sha256",
    )


def write_finalization_artifacts(
    *,
    manifest_path: str | Path,
    policy_path: str | Path,
    manifest: dict[str, Any],
    policy: dict[str, Any] | None,
    overwrite: bool,
) -> None:
    """Publish a related manifest/policy pair without leaving stale eligibility.

    Two filesystem renames cannot be a single transaction.  The safe ordering
    is therefore tombstone -> manifest -> eligible policy.  A crash or I/O
    error at either later step leaves a fail-closed policy, never an older
    eligible candidate paired with new evidence.
    """
    _preflight_output_paths([manifest_path, policy_path], overwrite=overwrite)
    write_json_artifact(
        policy_path,
        _ineligible_policy_tombstone(manifest),
        private=False,
        overwrite=overwrite,
    )
    write_json_artifact(
        manifest_path,
        manifest,
        private=False,
        overwrite=overwrite,
    )
    if policy is not None:
        # Replacing the tombstone created by this function is always intended,
        # even on a first-time publication where --overwrite was not needed.
        write_json_artifact(
            policy_path,
            policy,
            private=False,
            overwrite=True,
        )


CALIBRATION_MODELS = ("demo", "demo-v2", "mnist-cnn", "lora")
_COMMIT_HASH_RE = re.compile(r"[0-9a-f]{40}")


def _normalise_model_name(model_name: str) -> str:
    name = (model_name or "").strip().lower()
    if name == "mnist":
        name = "mnist-cnn"
    if name not in CALIBRATION_MODELS:
        raise ValueError(
            f"calibration supports {'|'.join(CALIBRATION_MODELS)}, "
            f"got {model_name!r}"
        )
    return name


@dataclass(frozen=True)
class LoraBase:
    """Where this host loads the LoRA base from, and what it must hash to.

    ``source`` is host-local (a staged directory) or a hub name; it never
    enters an artifact. Only the weight/config digests do, through the
    runtime profile, so hosts with different staging paths still match.
    """

    source: str
    revision: str | None = None
    expected_weights_sha256: str | None = None

    def validate(self) -> None:
        if not self.source or not self.source.strip():
            raise ValueError("--lora-base must name a local directory or hub model")
        if not Path(self.source).is_dir():
            # A hub name with a branch or tag can move under the campaign;
            # only a commit hash names fixed weights.
            if self.revision is None or not _COMMIT_HASH_RE.fullmatch(self.revision):
                raise ValueError(
                    "a hub --lora-base needs --lora-revision set to a 40-hex "
                    "commit hash; stage a local copy otherwise"
                )
        expected = self.expected_weights_sha256
        if expected is not None and not re.fullmatch(r"[0-9a-f]{64}", expected):
            raise ValueError("--lora-base-sha256 must be 64 lowercase hex digits")


#: One loaded base per spec: loading and hashing a 1B base takes seconds,
#: and the auditor builds a model for every replayed step. Each build gets
#: its own deep copy of the weights, so no build sees another's training.
_LORA_BASES: dict[LoraBase, Any] = {}


def _build_lora(lora_base: LoraBase, batch_size: int, max_grad_norm: float):
    from dataclasses import replace

    from flchain_fl.model_zoo import build_lora_trainer, load_lora_base

    loaded = _LORA_BASES.get(lora_base)
    if loaded is None:
        lora_base.validate()
        loaded = load_lora_base(lora_base.source, revision=lora_base.revision)
        expected = lora_base.expected_weights_sha256
        if expected is not None and loaded.weights_sha256 != expected:
            raise ValueError(
                f"LoRA base weights hash {loaded.weights_sha256} does not match "
                f"--lora-base-sha256 {expected}; the staged copy is not the "
                "calibrated base"
            )
        _LORA_BASES[lora_base] = loaded
    return build_lora_trainer(
        batch_size=batch_size,
        max_grad_norm=max_grad_norm,
        base=replace(loaded, model=copy.deepcopy(loaded.model)),
    )


def build(
    model_name: str,
    batch_size: int,
    max_grad_norm: float,
    *,
    lora_base: LoraBase | None = None,
):
    """Build the fixed synthetic calibration profile.

    ``MNIST_DATA_DIR`` is deliberately ignored. A reveal bundle is a raw-data
    export; silently following that variable could exfiltrate a local corpus.
    For the same reason ``lora`` ignores ``FLCHAIN_LORA_*``: the base must be
    named on the command line.

    Every model takes the same numeric profile and execution device as the
    workers and verifiers it calibrates (`model_zoo.build_trainer`): a
    harness that skipped `apply_numeric_profile` would measure a different
    kernel path (oneDNN left on) than production runs.
    """
    from flchain_fl.model_zoo import build_mnist_trainer, finish_trainer

    name = _normalise_model_name(model_name)
    if name != "lora" and lora_base is not None:
        raise ValueError(f"--lora-base does not apply to --model {name}")
    apply_numeric_profile()
    if name == "lora":
        if lora_base is None:
            raise ValueError("--model lora requires --lora-base")
        trainer = _build_lora(lora_base, batch_size, max_grad_norm)
        return finish_trainer(
            trainer, key=("calibration", name, batch_size, max_grad_norm, lora_base)
        )
    if name == "mnist-cnn":
        trainer = build_mnist_trainer(
            batch_size=batch_size,
            max_grad_norm=max_grad_norm,
            data_dir=None,
        )
    elif name == "demo-v2":
        from flchain_fl.model_zoo import build_trainer

        return build_trainer(
            name,
            batch_size=batch_size,
            max_grad_norm=max_grad_norm,
        )
    else:
        from flchain_fl.worker import build_demo_trainer

        trainer = build_demo_trainer(batch_size=batch_size, max_grad_norm=max_grad_norm)
    return finish_trainer(
        trainer, key=("calibration", name, batch_size, max_grad_norm)
    )


def _cpu_model() -> str:
    processor = platform.processor().strip()
    cpuinfo = Path("/proc/cpuinfo")
    if cpuinfo.exists():
        try:
            lines = cpuinfo.read_text(encoding="utf-8", errors="replace").splitlines()
            for line in lines:
                if line.lower().startswith("model name") and ":" in line:
                    return line.split(":", 1)[1].strip()
        except OSError:
            pass
    return processor or platform.machine()


def _torch_facts() -> dict[str, Any]:
    return torch_facts()


def _source_digests() -> dict[str, str]:
    return source_digests()


def _host_fingerprint(host_id: str | None = None) -> dict[str, Any]:
    """Execution environment plus an operator-chosen campaign identity."""
    fingerprint: dict[str, Any] = {
        "host_id": (host_id or "").strip() or None,
        "system": platform.system(),
        "release": platform.release(),
        "platform": platform.platform(),
        "machine": platform.machine(),
        "cpu_model": _cpu_model(),
        "python": platform.python_version(),
        "python_implementation": platform.python_implementation(),
        "execution_device": execution_device(),
        "numeric_environment": {
            key: os.environ[key] for key in _NUMERIC_ENV_KEYS if key in os.environ
        },
    }
    try:
        fingerprint["torch"] = _torch_facts()
    except Exception as exc:  # noqa: BLE001 - recorded as unavailable
        fingerprint["torch_error"] = type(exc).__name__
    environment = {key: value for key, value in fingerprint.items() if key != "host_id"}
    fingerprint["environment_sha256"] = hashlib.sha256(
        canonical_json_bytes(environment)
    ).hexdigest()
    return fingerprint


def _runtime_profile(
    trainer: Any,
    *,
    model_name: str,
    batch_size: int,
    max_grad_norm: float,
    scale_log2: int,
) -> dict[str, Any]:
    return build_runtime_profile(
        trainer,
        model_name=model_name,
        batch_size=batch_size,
        max_grad_norm=max_grad_norm,
        scale_log2=scale_log2,
    )


def _round_randomness(campaign_id: str, phase: str, round_index: int) -> bytes:
    if not campaign_id:
        raise ValueError("campaign_id must not be empty")
    if phase not in {"calibration", "validation"}:
        raise ValueError("phase must be calibration or validation")
    if round_index < 0:
        raise ValueError("round_index must be non-negative")
    encoded_campaign = campaign_id.encode("utf-8")
    encoded_phase = phase.encode("ascii")
    return hashlib.sha256(
        b"flchain.pott.calibration.seed.v2"
        + len(encoded_campaign).to_bytes(4, "big")
        + encoded_campaign
        + len(encoded_phase).to_bytes(1, "big")
        + encoded_phase
        + round_index.to_bytes(8, "big")
    ).digest()


def _selected_audit_steps(
    campaign_id: str,
    phase: str,
    round_index: int,
    *,
    training_steps: int,
    audited_steps: int,
) -> list[int]:
    beacon = hashlib.sha256(
        b"flchain.pott.calibration.audit-selection.v1"
        + _round_randomness(campaign_id, phase, round_index)
    ).digest()
    return derive_audit_steps(beacon, training_steps, audited_steps)


def _selected_round_indices(
    *,
    rounds: int,
    round_offset: int,
    shard_index: int,
    shard_count: int,
) -> list[int]:
    if not 0 < rounds <= MAX_CAMPAIGN_ROUNDS:
        raise ValueError(f"rounds must be in 1..{MAX_CAMPAIGN_ROUNDS}")
    if round_offset < 0 or round_offset + rounds > 2**64:
        raise ValueError("round range must fit unsigned 64-bit indices")
    if shard_count <= 0 or not 0 <= shard_index < shard_count:
        raise ValueError("shard_index must satisfy 0 <= index < shard_count")
    selected = [
        round_offset + index
        for index in range(rounds)
        if index % shard_count == shard_index
    ]
    if not selected:
        raise ValueError("this shard contains no rounds; reduce --shard-count")
    return selected


def _state_regime(artifact: dict[str, Any]) -> dict[str, Any]:
    """State-distribution scope, independent of the kernel fingerprint."""
    if not isinstance(artifact, dict):
        raise ArtifactError("calibration artifact must be an object")
    regime = artifact.get("state_regime", {"warmup_steps": 0, "parameter_scale": 1.0})
    if not isinstance(regime, dict) or set(regime) not in ({"warmup_steps", "parameter_scale"}, {"warmup_steps", "parameter_scale", "checkpoint_sha256"}):
        raise ArtifactError("invalid calibration state_regime")
    warmup, scale = regime["warmup_steps"], regime["parameter_scale"]
    if type(warmup) is not int or not 0 <= warmup <= 100_000:
        raise ArtifactError("warmup_steps must be in 0..100000")
    if type(scale) not in (int, float) or not math.isfinite(scale) or scale <= 0:
        raise ArtifactError("parameter_scale must be finite and positive")
    result = {"warmup_steps": warmup, "parameter_scale": float(scale)}
    if "checkpoint_sha256" in regime:
        digest = regime["checkpoint_sha256"]
        if not isinstance(digest, str) or not re.fullmatch(r"[0-9a-f]{64}", digest):
            raise ArtifactError("checkpoint_sha256 must be a SHA-256 digest")
        result["checkpoint_sha256"] = digest
    return result


def _canonical_state_regime(artifact: dict[str, Any]) -> bytes:
    return canonical_json_bytes(_state_regime(artifact))


def emit(
    *,
    model_name: str,
    rounds: int,
    steps: int,
    batch_size: int,
    max_grad_norm: float,
    scale_log2: int,
    campaign_id: str = "local-development",
    phase: str = "calibration",
    host_id: str | None = None,
    round_offset: int = 0,
    shard_index: int = 0,
    shard_count: int = 1,
    data_classification: str = "synthetic",
    warmup_steps: int = 0,
    parameter_scale: float = 1.0,
    checkpoint: Path | None = None,
    audited_steps: int | None = None,
    lora_base: LoraBase | None = None,
) -> dict[str, Any]:
    """Run honest rounds and return a hashed, self-contained reveal bundle."""
    from flchain_fl.data_loader import PrfIndexLoader
    from flchain_fl.pott import TranscriptRecorder, dataset_root, hyper_hash, state_hash
    from flchain_fl.trainer import LocalTrainer

    regime = _state_regime(
        {"state_regime": {"warmup_steps": warmup_steps, "parameter_scale": parameter_scale}}
    )
    checkpoint_bytes = None if checkpoint is None else Path(checkpoint).read_bytes()
    if checkpoint_bytes is not None:
        regime["checkpoint_sha256"] = hashlib.sha256(checkpoint_bytes).hexdigest()
    model_name = _normalise_model_name(model_name)
    if steps <= 0 or steps > MAX_TRAINING_STEPS or batch_size <= 0:
        raise ValueError(
            f"steps must be in 1..{MAX_TRAINING_STEPS} and batch_size positive"
        )
    audit_count = steps if audited_steps is None else int(audited_steps)
    if audit_count <= 0 or audit_count > steps:
        raise ValueError("audited_steps must be in 1..steps")
    if audit_count * batch_size > MAX_AUDIT_RECORDS_PER_ROUND:
        raise ValueError(
            "audited_steps * batch_size exceeds the transcript reveal limit "
            f"{MAX_AUDIT_RECORDS_PER_ROUND}"
        )
    if scale_log2 < 0 or scale_log2 > 63:
        raise ValueError("scale_log2 must be in 0..63")
    if data_classification not in SAFE_DATA_CLASSIFICATIONS:
        raise ValueError(
            "calibration bundles are restricted to synthetic/public fixtures"
        )
    round_indices = _selected_round_indices(
        rounds=rounds,
        round_offset=round_offset,
        shard_index=shard_index,
        shard_count=shard_count,
    )

    emitted: list[dict[str, Any]] = []
    audit_steps_by_round: dict[str, list[int]] = {}
    profile: dict[str, Any] | None = None
    for round_index in round_indices:
        trainer = build(model_name, batch_size, max_grad_norm, lora_base=lora_base)
        if checkpoint_bytes is not None:
            import torch
            saved = torch.load(io.BytesIO(checkpoint_bytes), map_location=next(trainer.model.parameters()).device, weights_only=True)
            if not isinstance(saved, dict) or set(saved) != {"model_state_dict", "optimizer_state_dict"}:
                raise ArtifactError("checkpoint requires model_state_dict and optimizer_state_dict")
            trainer.model.load_state_dict(saved["model_state_dict"], strict=True)
            trainer.optimizer.load_state_dict(saved["optimizer_state_dict"])
            # Check both states before recording even the first transition.
            LocalTrainer._ensure_finite_optimizer_state(trainer.optimizer)
            if any(not torch.isfinite(value).all() for value in trainer.model.state_dict().values()):
                raise ArtifactError("checkpoint model state is not finite")
        if regime["parameter_scale"] != 1.0:
            import torch
            with torch.no_grad():
                for parameter in trainer.model.parameters():
                    if parameter.requires_grad:
                        parameter.mul_(regime["parameter_scale"])
        if regime["warmup_steps"]:
            trainer.train_steps(regime["warmup_steps"])
        if profile is None:
            profile = _runtime_profile(
                trainer,
                model_name=model_name,
                batch_size=batch_size,
                max_grad_norm=max_grad_norm,
                scale_log2=scale_log2,
            )
        records = list(trainer.data_loader.records)
        randomness = _round_randomness(campaign_id, phase, round_index)
        seed = derive_round_seed(randomness, 0, round_index, 0)
        selected_steps = _selected_audit_steps(
            campaign_id,
            phase,
            round_index,
            training_steps=steps,
            audited_steps=audit_count,
        )
        selected_step_set = set(selected_steps)
        audit_steps_by_round[str(round_index)] = selected_steps
        trainer.data_loader = PrfIndexLoader(
            trainer.data_loader.dataset, seed=seed, batch_size=batch_size
        )

        hyper_params = {
            "learning_rate": trainer.optimizer.param_groups[0].get("lr", 0.0),
            "batch_size": batch_size,
            "num_steps": steps,
            "optimizer": type(trainer.optimizer).__name__,
            "clip_norm": float(getattr(trainer.config, "max_grad_norm", 0.0) or 0.0),
            "dp_sigma": 0.0,
            "dtype": str(next(trainer.model.parameters()).dtype),
            "scale_log2": scale_log2,
            # The production worker's format (ADR 0052), so the measured
            # deviation is the one a v4 auditor computes.
            "pott_version": POTT_VERSION_CURRENT,
            "frozen_root": LocalTrainer.frozen_parameters_root(trainer.model).hex(),
        }
        captured: list[dict[str, Any]] = []

        class _Sink:
            def record(
                self,
                index,
                *,
                captured=captured,
                selected_step_set=selected_step_set,
                state_before,
                optimizer_before,
                state_after,
            ):
                # Step i's optimizer state is step i+1's `optimizer_before`.
                if captured and captured[-1]["index"] == int(index) - 1:
                    captured[-1]["optimizer_after"] = list(optimizer_before)
                if int(index) not in selected_step_set:
                    return
                captured.append(
                    {
                        "index": int(index),
                        "state_before": list(state_before),
                        "optimizer_before": list(optimizer_before),
                        # The last step has no successor leaf (ADR 0049).
                        "optimizer_after": None,
                        "state_after": list(state_after),
                    }
                )

        recorder = TranscriptRecorder(
            task_id=0,
            epoch=round_index,
            shard_index=0,
            seed=seed,
            data_root=dataset_root(records, salt=b"\x00" * 32),
            model_root=state_hash(
                LocalTrainer.flatten_parameters(trainer.model, trainable_only=True),
                scale_log2=scale_log2,
                version=POTT_VERSION_CURRENT,
            ),
            hyper=hyper_hash(**hyper_params),
            scale_log2=scale_log2,
            state_sink=_Sink(),
            hyper_params=hyper_params,
        )
        trainer.transcript_recorder = recorder
        trainer.train_steps(steps)

        for entry in captured:
            indices = recorder.transcript.steps[entry["index"]]["batch_indices"]
            entry["batch"] = [_encode_record(records[index]) for index in indices]
            entry["hyper_params"] = hyper_params
            entry["round"] = round_index
        emitted.extend(captured)

    assert profile is not None
    host = _host_fingerprint(host_id)
    bundle: dict[str, Any] = {
        "artifact": BUNDLE_ARTIFACT,
        "state_regime": regime,
        "schema_version": BUNDLE_SCHEMA_VERSION,
        "campaign_id": campaign_id,
        "phase": phase,
        "model": model_name,
        "batch_size": batch_size,
        "max_grad_norm": max_grad_norm,
        "scale_log2": scale_log2,
        "rounds": len(round_indices),
        "total_rounds": rounds,
        "round_offset": round_offset,
        "round_indices": round_indices,
        "training_steps_per_round": steps,
        "steps_per_round": audit_count,
        "audit_steps": audit_steps_by_round,
        "shard": {"index": shard_index, "count": shard_count},
        "host": host,
        "runtime_profile": profile,
        "model_runtime_fingerprint": runtime_profile_fingerprint(profile),
        "data_handling": {
            "classification": data_classification,
            "fixture": "repository-synthetic",
            "contains_raw_records": True,
            "contains_model_and_optimizer_states": True,
            "commit_or_publish_bundle": False,
        },
        "steps": emitted,
    }
    return _attach_digest(bundle, "bundle_sha256")


def _encode_record(record: Any) -> dict[str, Any]:
    """Losslessly encode supported tensor/collection/scalar record values."""
    if isinstance(record, dict):
        return {
            "__kind__": "dict",
            "value": {str(key): _encode_record(value) for key, value in record.items()},
        }
    if hasattr(record, "tolist") and hasattr(record, "dtype"):
        return {
            "__kind__": "tensor",
            "value": record.tolist(),
            "dtype": str(record.dtype),
        }
    if isinstance(record, tuple):
        return {
            "__kind__": "tuple",
            "value": [_encode_record(value) for value in record],
        }
    if isinstance(record, list):
        return {
            "__kind__": "list",
            "value": [_encode_record(value) for value in record],
        }
    if record is None or isinstance(record, (bool, int, float, str)):
        if isinstance(record, float) and not math.isfinite(record):
            raise ArtifactError("non-finite record scalar is forbidden")
        return {"__kind__": "scalar", "value": record}
    raise ArtifactError(f"unsupported calibration record type {type(record).__name__}")


def _decode_record(encoded: Any) -> Any:
    import torch

    if not isinstance(encoded, dict):
        raise ArtifactError("encoded record must be an object")
    kind = encoded.get("__kind__")
    if kind == "dict":
        if set(encoded) != {"__kind__", "value"} or not isinstance(
            encoded["value"], dict
        ):
            raise ArtifactError("encoded dict record has an invalid shape")
        return {key: _decode_record(value) for key, value in encoded["value"].items()}
    if kind == "tensor":
        if set(encoded) != {"__kind__", "value", "dtype"}:
            raise ArtifactError("encoded tensor has an invalid shape")
        allowed_dtypes = {
            "torch.bool": torch.bool,
            "torch.float16": torch.float16,
            "torch.float32": torch.float32,
            "torch.float64": torch.float64,
            "torch.int8": torch.int8,
            "torch.int16": torch.int16,
            "torch.int32": torch.int32,
            "torch.int64": torch.int64,
            "torch.uint8": torch.uint8,
        }
        dtype_name = encoded.get("dtype")
        if dtype_name not in SUPPORTED_TENSOR_DTYPES:
            raise ArtifactError(f"unsupported tensor dtype {dtype_name!r}")
        try:
            return torch.tensor(encoded["value"], dtype=allowed_dtypes[dtype_name])
        except (TypeError, ValueError, RuntimeError) as exc:
            raise ArtifactError(f"invalid tensor record: {exc}") from exc
    if kind in {"tuple", "list"}:
        if set(encoded) != {"__kind__", "value"} or not isinstance(
            encoded["value"], list
        ):
            raise ArtifactError(f"encoded {kind} record has an invalid shape")
        decoded = [_decode_record(value) for value in encoded["value"]]
        return tuple(decoded) if kind == "tuple" else decoded
    if kind == "scalar":
        if set(encoded) != {"__kind__", "value"}:
            raise ArtifactError("encoded scalar has an invalid shape")
        value = encoded["value"]
        if not (value is None or isinstance(value, (bool, int, float, str))):
            raise ArtifactError("unsupported encoded scalar")
        if isinstance(value, float) and not math.isfinite(value):
            raise ArtifactError("non-finite encoded scalar")
        return value
    raise ArtifactError(f"unknown encoded record kind {kind!r}")


def _finite_number(value: Any, *, field: str) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ArtifactError(f"{field} must contain only numbers")
    try:
        converted = float(value)
    except (OverflowError, TypeError, ValueError) as exc:
        raise ArtifactError(f"{field} contains an invalid number") from exc
    if not math.isfinite(converted):
        raise ArtifactError(f"{field} contains a non-finite number")
    return converted


def validate_bundle(bundle: dict[str, Any]) -> None:
    _state_regime(bundle)
    if bundle.get("artifact") != BUNDLE_ARTIFACT:
        raise ArtifactError("not an FLChain PoTT reveal bundle")
    if bundle.get("schema_version") != BUNDLE_SCHEMA_VERSION:
        raise ArtifactError(
            f"unsupported bundle schema_version {bundle.get('schema_version')!r}"
        )
    _verify_digest(bundle, "bundle_sha256")
    if bundle.get("phase") not in {"calibration", "validation"}:
        raise ArtifactError("bundle phase must be calibration or validation")
    if not isinstance(bundle.get("campaign_id"), str) or not bundle["campaign_id"]:
        raise ArtifactError("bundle campaign_id must be a non-empty string")
    model_name = _normalise_model_name(str(bundle.get("model", "")))
    for field in (
        "batch_size",
        "steps_per_round",
        "training_steps_per_round",
        "total_rounds",
    ):
        value = bundle.get(field)
        if isinstance(value, bool) or not isinstance(value, int) or value <= 0:
            raise ArtifactError(f"bundle {field} must be a positive integer")
    if bundle["training_steps_per_round"] > MAX_TRAINING_STEPS:
        raise ArtifactError("bundle training trajectory does not fit u32")
    if bundle["steps_per_round"] * bundle["batch_size"] > MAX_AUDIT_RECORDS_PER_ROUND:
        raise ArtifactError(
            "bundle audited steps * batch_size exceeds the transcript reveal limit"
        )
    if (
        isinstance(bundle.get("scale_log2"), bool)
        or not isinstance(bundle.get("scale_log2"), int)
        or not 0 <= bundle["scale_log2"] <= 63
    ):
        raise ArtifactError("bundle scale_log2 must be in 0..63")
    _finite_number(bundle.get("max_grad_norm"), field="max_grad_norm")
    if float(bundle["max_grad_norm"]) <= 0:
        raise ArtifactError("bundle max_grad_norm must be positive")
    if not isinstance(bundle.get("runtime_profile"), dict):
        raise ArtifactError("bundle runtime_profile must be an object")
    host = bundle.get("host")
    if not isinstance(host, dict) or not isinstance(
        host.get("environment_sha256"), str
    ):
        raise ArtifactError("bundle host environment fingerprint is malformed")
    host_environment = {
        key: value
        for key, value in host.items()
        if key not in {"host_id", "environment_sha256"}
    }
    if (
        host["environment_sha256"]
        != hashlib.sha256(canonical_json_bytes(host_environment)).hexdigest()
    ):
        raise ArtifactError("bundle host environment fingerprint does not match")
    try:
        validate_runtime_profile(bundle.get("runtime_profile"))
        profile_fingerprint = runtime_profile_fingerprint(
            bundle.get("runtime_profile") or {}
        )
    except ValueError as exc:
        raise ArtifactError(f"bundle runtime profile is invalid: {exc}") from exc
    profile = bundle["runtime_profile"]
    if (
        profile.get("model") != model_name
        or profile.get("batch_size") != bundle["batch_size"]
        or float(profile.get("max_grad_norm")) != float(bundle["max_grad_norm"])
        or profile.get("scale_log2") != bundle["scale_log2"]
    ):
        raise ArtifactError(
            "bundle execution metadata does not match its runtime profile"
        )
    if bundle.get("model_runtime_fingerprint") != profile_fingerprint:
        raise ArtifactError("model_runtime_fingerprint does not match runtime_profile")
    data = bundle.get("data_handling") or {}
    if data.get("classification") not in SAFE_DATA_CLASSIFICATIONS:
        raise ArtifactError("bundle data classification is not synthetic/public")
    if (
        data.get("fixture") != "repository-synthetic"
        or data.get("contains_raw_records") is not True
        or data.get("contains_model_and_optimizer_states") is not True
        or data.get("commit_or_publish_bundle") is not False
    ):
        raise ArtifactError("bundle data-handling declaration is incomplete")

    round_indices = bundle.get("round_indices")
    steps = bundle.get("steps")
    steps_per_round = bundle.get("steps_per_round")
    if (
        not isinstance(round_indices, list)
        or not round_indices
        or any(
            isinstance(index, bool) or not isinstance(index, int) or index < 0
            for index in round_indices
        )
        or len(set(round_indices)) != len(round_indices)
    ):
        raise ArtifactError("round_indices must be unique non-negative integers")
    if not isinstance(steps_per_round, int) or steps_per_round <= 0:
        raise ArtifactError("steps_per_round must be positive")
    training_steps = bundle["training_steps_per_round"]
    if steps_per_round > training_steps:
        raise ArtifactError("audited steps cannot exceed training steps")
    if bundle.get("rounds") != len(round_indices):
        raise ArtifactError("bundle rounds does not match round_indices")
    round_offset = bundle.get("round_offset")
    if (
        isinstance(round_offset, bool)
        or not isinstance(round_offset, int)
        or round_offset < 0
    ):
        raise ArtifactError("bundle round_offset must be a non-negative integer")
    shard = bundle.get("shard") or {}
    shard_index = shard.get("index")
    shard_count = shard.get("count")
    if (
        isinstance(shard_index, bool)
        or not isinstance(shard_index, int)
        or isinstance(shard_count, bool)
        or not isinstance(shard_count, int)
    ):
        raise ArtifactError("bundle shard index/count must be integers")
    expected_round_indices = _selected_round_indices(
        rounds=bundle["total_rounds"],
        round_offset=round_offset,
        shard_index=shard_index,
        shard_count=shard_count,
    )
    if round_indices != expected_round_indices:
        raise ArtifactError("round_indices do not match shard assignment")
    if (
        not isinstance(steps, list)
        or len(steps) != len(round_indices) * steps_per_round
    ):
        raise ArtifactError("bundle step count does not match rounds x steps_per_round")

    audit_steps = bundle.get("audit_steps")
    if not isinstance(audit_steps, dict) or set(audit_steps) != {
        str(round_index) for round_index in round_indices
    }:
        raise ArtifactError("bundle audit_steps does not cover every round")
    expected: set[tuple[int, int]] = set()
    for round_index in round_indices:
        selected = audit_steps[str(round_index)]
        derived = _selected_audit_steps(
            bundle["campaign_id"],
            bundle["phase"],
            round_index,
            training_steps=training_steps,
            audited_steps=steps_per_round,
        )
        if selected != derived:
            raise ArtifactError(
                f"round {round_index} audit steps do not match campaign selection"
            )
        expected.update((round_index, step_index) for step_index in selected)
    observed: set[tuple[int, int]] = set()
    state_length: int | None = None
    common_hyper: dict[str, Any] | None = None
    for position, entry in enumerate(steps):
        if not isinstance(entry, dict):
            raise ArtifactError(f"steps[{position}] must be an object")
        key = (entry.get("round"), entry.get("index"))
        if key not in expected or key in observed:
            raise ArtifactError(f"duplicate or unexpected step identity {key!r}")
        observed.add(key)
        for field in ("state_before", "optimizer_before", "state_after"):
            values = entry.get(field)
            if not isinstance(values, list):
                raise ArtifactError(f"steps[{position}].{field} must be a list")
            for item in values:
                _finite_number(item, field=f"steps[{position}].{field}")
        successor = entry.get("optimizer_after", "missing")
        is_last = entry.get("index") == training_steps - 1
        if is_last != (successor is None) or not (
            successor is None or isinstance(successor, list)
        ):
            raise ArtifactError(
                f"steps[{position}].optimizer_after must be a list, and null "
                "only for the last training step"
            )
        for item in successor or []:
            _finite_number(item, field=f"steps[{position}].optimizer_after")
        if not entry["state_before"] or len(entry["state_before"]) != len(
            entry["state_after"]
        ):
            raise ArtifactError(
                "state_before/state_after must be non-empty and equal length"
            )
        if state_length is None:
            state_length = len(entry["state_before"])
        elif state_length != len(entry["state_before"]):
            raise ArtifactError("model state length changes inside one bundle")
        if (
            not isinstance(entry.get("batch"), list)
            or len(entry["batch"]) != bundle["batch_size"]
        ):
            raise ArtifactError(
                "every calibration step must contain exactly batch_size records"
            )
        for record in entry["batch"]:
            _validate_encoded_record(record)
        if not isinstance(entry.get("hyper_params"), dict):
            raise ArtifactError("every calibration step must contain hyper_params")
        if common_hyper is None:
            common_hyper = entry["hyper_params"]
        elif entry["hyper_params"] != common_hyper:
            raise ArtifactError("hyper_params change inside one bundle")
        if (
            entry["hyper_params"].get("batch_size") != bundle["batch_size"]
            or entry["hyper_params"].get("num_steps") != training_steps
            or entry["hyper_params"].get("scale_log2") != bundle["scale_log2"]
        ):
            raise ArtifactError("step hyper_params disagree with bundle metadata")
        if entry["hyper_params"].get("pott_version") != POTT_VERSION_CURRENT:
            raise ArtifactError(
                f"step hyper_params must record PoTT v{POTT_VERSION_CURRENT}"
            )
    if observed != expected:
        raise ArtifactError("bundle is missing one or more round/step identities")


def _validate_encoded_record(encoded: Any, *, depth: int = 0) -> None:
    if depth > 32:
        raise ArtifactError("encoded record nesting exceeds 32 levels")
    if not isinstance(encoded, dict):
        raise ArtifactError("encoded record must be an object")
    kind = encoded.get("__kind__")
    if kind == "dict":
        value = encoded.get("value")
        if set(encoded) != {"__kind__", "value"} or not isinstance(value, dict):
            raise ArtifactError("encoded dict value must be an object")
        for item in value.values():
            _validate_encoded_record(item, depth=depth + 1)
    elif kind in {"tuple", "list"}:
        value = encoded.get("value")
        if set(encoded) != {"__kind__", "value"} or not isinstance(value, list):
            raise ArtifactError(f"encoded {kind} value must be a list")
        for item in value:
            _validate_encoded_record(item, depth=depth + 1)
    elif kind == "tensor":
        if set(encoded) != {"__kind__", "value", "dtype"}:
            raise ArtifactError("encoded tensor has unexpected fields")
        if encoded.get("dtype") not in SUPPORTED_TENSOR_DTYPES:
            raise ArtifactError(f"unsupported tensor dtype {encoded.get('dtype')!r}")
        _validate_nested_tensor_values(encoded["value"], depth=depth + 1)
    elif kind == "scalar":
        if set(encoded) != {"__kind__", "value"}:
            raise ArtifactError("encoded scalar has unexpected fields")
        value = encoded["value"]
        if not (value is None or isinstance(value, (bool, int, float, str))):
            raise ArtifactError("unsupported scalar record value")
        if isinstance(value, float) and not math.isfinite(value):
            raise ArtifactError("non-finite scalar record value")
    else:
        raise ArtifactError(f"unknown encoded record kind {kind!r}")


def _validate_nested_tensor_values(value: Any, *, depth: int) -> None:
    if depth > 64:
        raise ArtifactError("tensor nesting exceeds 64 levels")
    if isinstance(value, list):
        for item in value:
            _validate_nested_tensor_values(item, depth=depth + 1)
        return
    _finite_number(value, field="tensor record")


def _audit_with_context(
    bundle: dict[str, Any],
    *,
    audit_host_id: str | None,
    lora_base: LoraBase | None = None,
) -> tuple[list[dict[str, Any]], dict[str, Any], dict[str, Any], str]:
    """Validate and re-execute each step, preserving inconclusive outcomes."""
    from flchain_fl.step_reexec import TieOverflowError, TorchStepReexecutor
    from flchain_fl.transcript_audit import (
        overflow_candidates,
        recompute_candidates,
        recompute_candidates_with_optimizer,
    )

    validate_bundle(bundle)
    model_name = str(bundle["model"])
    batch_size = int(bundle["batch_size"])
    max_grad_norm = float(bundle["max_grad_norm"])
    probe = build(model_name, batch_size, max_grad_norm, lora_base=lora_base)
    local_profile = _runtime_profile(
        probe,
        model_name=model_name,
        batch_size=batch_size,
        max_grad_norm=max_grad_norm,
        scale_log2=int(bundle["scale_log2"]),
    )
    local_fingerprint = runtime_profile_fingerprint(local_profile)
    audit_host = _host_fingerprint(audit_host_id)

    reexecutor = TorchStepReexecutor(
        lambda: (lambda trainer: (trainer.model, trainer.optimizer, trainer.loss_fn))(
            build(model_name, batch_size, max_grad_norm, lora_base=lora_base)
        )
    )
    #: PoTT v4 replays on this host's own frozen parameters (ADR 0052).
    own_frozen_root = reexecutor.frozen_root().hex()
    observations: list[dict[str, Any]] = []
    for entry in bundle["steps"]:
        observation: dict[str, Any] = {
            "round": int(entry["round"]),
            "step": int(entry["index"]),
            "status": "inconclusive",
            "deviation": None,
        }
        if entry["hyper_params"].get("frozen_root") != own_frozen_root:
            observation["reason"] = (
                "verifier frozen parameters differ from the committed frozen_root"
            )
            observations.append(observation)
            continue
        try:
            batch = [_decode_record(record) for record in entry["batch"]]
            step_inputs = {
                "state_before": entry["state_before"],
                "optimizer_before": entry["optimizer_before"],
                "batch": batch,
                "hyper_params": entry["hyper_params"],
                "claimed": entry["state_after"],
            }
            successor = entry.get("optimizer_after")
            # Same weight as the production auditor: an optimizer-state
            # error `d` moves the next step by at most `lr · d` (ADR 0049).
            weight = (
                float(entry["hyper_params"].get("learning_rate", 0.0))
                if successor
                else 0.0
            )
            try:
                if successor is None:
                    candidates = [
                        (candidate, None, ())
                        for candidate in recompute_candidates(reexecutor, **step_inputs)
                    ]
                else:
                    candidates = recompute_candidates_with_optimizer(
                        reexecutor, **step_inputs
                    )
            except TieOverflowError as overflow:
                # Past the exhaustive cap: measure against the guided search's
                # replays. A search miss shows up as a tail the fit rejects,
                # never as a silently dropped step.
                if not overflow.candidates:
                    raise
                candidates = overflow_candidates(overflow)
                observation["tie_search"] = "guided"
            if not candidates or any(
                len(theta) != len(entry["state_after"])
                or (optimizer is not None and len(optimizer) != len(successor))
                or any(optimizer[i] != successor[i] for i in markers)
                for theta, optimizer, markers in candidates
            ):
                observation["reason"] = "reexecutor returned an incompatible state"
            elif successor and str(entry["hyper_params"].get("optimizer")) != "SGD":
                observation["reason"] = (
                    "optimizer-state continuity is calibrated for SGD only"
                )
            else:
                # Same rule as the production auditor: the closest genuine
                # execution (near-tied max-pool branches enumerated), with
                # parameters and optimizer state taken from the same one.
                deviation = min(
                    max(
                        _linf(theta, entry["state_after"]),
                        weight * _linf(optimizer or [], successor or []),
                    )
                    for theta, optimizer, _markers in candidates
                )
                observation["tie_candidates"] = len(candidates)
                if math.isfinite(deviation):
                    observation["status"] = "measured"
                    observation["deviation"] = deviation
                else:
                    observation["reason"] = "reexecutor produced a non-finite value"
        except Exception as exc:  # noqa: BLE001 - infrastructure -> inconclusive
            observation["reason"] = f"{type(exc).__name__}: {str(exc)[:120]}"
        observations.append(observation)
    if int(bundle["steps_per_round"]) >= 5:
        by_round: dict[int, dict[int, dict[str, Any]]] = {}
        for entry in bundle["steps"]:
            by_round.setdefault(int(entry["round"]), {})[int(entry["index"])] = entry
        observed = {(int(item["round"]), int(item["step"])): item for item in observations}
        for round_index, entries in by_round.items():
            windows = audit_rollout_windows(list(entries))
            if not windows:
                raise ArtifactError("calibration selection lacks a continuous window")
            for window in windows:
                target = observed[(round_index, window[-1])]
                if any(observed[(round_index, step)]["status"] != "measured" for step in window):
                    target["status"] = "inconclusive"
                    target["deviation"] = None
                    target["reason"] = "a rollout step could not be replayed"
                    continue
                try:
                    decoded = [dict(entries[step], batch=[
                        _decode_record(record) for record in entries[step]["batch"]
                    ]) for step in window]
                    rollout = continuous_rollout_search(reexecutor, decoded, decoded[0]["hyper_params"])
                    rollout_deviation = float(rollout.deviation)
                    if not math.isfinite(rollout_deviation) or rollout_deviation < 0:
                        target["status"] = "inconclusive"
                        target["deviation"] = None
                        target["reason"] = "continuous rollout produced a non-finite deviation"
                        continue
                    target["deviation"] = max(float(target["deviation"]), rollout_deviation)
                    target["rollout_deviation"] = rollout_deviation
                    target["rollout_guided"] = rollout.guided
                    target["rollout_expansions"] = rollout.expansions
                    target["rollout_replays"] = rollout.replays
                except Exception as exc:
                    target["status"] = "inconclusive"
                    target["deviation"] = None
                    target["reason"] = f"continuous rollout unavailable: {str(exc)[:100]}"
    return observations, local_profile, audit_host, local_fingerprint


def _linf(actual: Sequence[float], claimed: Sequence[float]) -> float:
    return max(
        (
            abs(float(left) - float(right))
            for left, right in zip(actual, claimed, strict=True)
        ),
        default=0.0,
    )


def audit(
    bundle: dict[str, Any], *, lora_base: LoraBase | None = None
) -> list[float]:
    """Compatibility API: return step deviations; inconclusive is ``inf``."""
    observations, _profile, _host, _fingerprint = _audit_with_context(
        bundle, audit_host_id=None, lora_base=lora_base
    )
    return [
        float(observation["deviation"])
        if observation["status"] == "measured"
        else float("inf")
        for observation in observations
    ]


def measure(**kwargs: Any) -> list[float]:
    """Single-machine development path; never production fleet evidence."""
    return audit(emit(**kwargs), lora_base=kwargs.get("lora_base"))


def summarise(
    deviations: Sequence[float], *, scale_log2: int, margin: float
) -> dict[str, Any]:
    """Select epsilon from a calibration sample without claiming validation."""
    if margin < 1 or not math.isfinite(margin):
        raise ValueError("margin must be finite and >= 1")
    finite = [float(value) for value in deviations if math.isfinite(float(value))]
    ordered = sorted(finite)
    count = len(ordered)
    floor = 2.0**-scale_log2
    observed_max = ordered[-1] if ordered else 0.0
    recommended = max(observed_max * margin, floor * margin)
    return {
        "samples": len(deviations),
        "measured": count,
        "inconclusive": len(deviations) - count,
        "non_finite": len(deviations) - count,
        "max": observed_max,
        "p50": ordered[count // 2] if count else 0.0,
        "p99": ordered[min(count - 1, int(count * 0.99))] if count else 0.0,
        "quantization_unit": floor,
        "margin": margin,
        "recommended_epsilon": recommended,
        "current_default_epsilon": default_epsilon(scale_log2),
        "selection_only": True,
        "fp_rate_at_recommended": None,
        "fp_rate_at_current_default": (
            sum(value > default_epsilon(scale_log2) for value in finite) / count
            if count
            else None
        ),
    }


def exact_binomial_upper_bound(
    failures: int, trials: int, *, confidence: float
) -> float:
    """One-sided exact Clopper-Pearson upper bound for a binomial rate."""
    if trials <= 0:
        raise ValueError("trials must be positive")
    if not 0 <= failures <= trials:
        raise ValueError("failures must be in 0..trials")
    if not 0 < confidence < 1:
        raise ValueError("confidence must be in (0, 1)")
    if failures == trials:
        return 1.0
    alpha = 1.0 - confidence
    if failures == 0:
        return 1.0 - alpha ** (1.0 / trials)

    low = failures / trials
    high = 1.0
    for _ in range(80):
        midpoint = (low + high) / 2.0
        cdf = _binomial_cdf(failures, trials, midpoint)
        if cdf > alpha:
            low = midpoint
        else:
            high = midpoint
    return high


def _binomial_cdf(failures: int, trials: int, probability: float) -> float:
    if probability <= 0:
        return 1.0
    if probability >= 1:
        return 0.0 if failures < trials else 1.0
    log_probability = math.log(probability)
    log_complement = math.log1p(-probability)
    logs = [
        math.lgamma(trials + 1)
        - math.lgamma(index + 1)
        - math.lgamma(trials - index + 1)
        + index * log_probability
        + (trials - index) * log_complement
        for index in range(failures + 1)
    ]
    maximum = max(logs)
    return min(
        1.0,
        math.exp(maximum) * math.fsum(math.exp(value - maximum) for value in logs),
    )


def _round_results(
    observations: Sequence[dict[str, Any]], *, epsilon: float | None
) -> list[dict[str, Any]]:
    grouped: dict[int, list[dict[str, Any]]] = defaultdict(list)
    for observation in observations:
        grouped[int(observation["round"])].append(observation)
    results: list[dict[str, Any]] = []
    for round_index in sorted(grouped):
        entries = grouped[round_index]
        inconclusive = [entry for entry in entries if entry["status"] != "measured"]
        if inconclusive:
            results.append(
                {
                    "round": round_index,
                    "status": "inconclusive",
                    "max_deviation": None,
                    "false_positive": None,
                    "reason": str(inconclusive[0].get("reason", "re-execution failed")),
                }
            )
            continue
        maximum = max(float(entry["deviation"]) for entry in entries)
        results.append(
            {
                "round": round_index,
                "status": "measured",
                "max_deviation": maximum,
                "false_positive": maximum > epsilon if epsilon is not None else None,
            }
        )
    return results


def _positive_int(value: Any, *, field: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value <= 0:
        raise ArtifactError(f"{field} must be a positive integer")
    return value


def _nonnegative_round(value: Any, *, field: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or not 0 <= value < 2**64:
        raise ArtifactError(f"{field} must be an integer in 0..2^64-1")
    return value


def _host_environment(report_host: Any, *, field: str) -> tuple[str, str]:
    if not isinstance(report_host, dict):
        raise ArtifactError(f"{field} must be an object")
    host_id = report_host.get("host_id")
    fingerprint = report_host.get("environment_sha256")
    if not isinstance(host_id, str) or not host_id.strip():
        raise ArtifactError(f"{field}.host_id must be a non-empty anonymous label")
    if (
        not isinstance(fingerprint, str)
        or len(fingerprint) != HASH_HEX_LENGTH
        or not _is_lower_hex(fingerprint)
    ):
        raise ArtifactError(f"{field}.environment_sha256 is malformed")
    environment = {
        key: value
        for key, value in report_host.items()
        if key not in {"host_id", "environment_sha256"}
    }
    expected = hashlib.sha256(canonical_json_bytes(environment)).hexdigest()
    if fingerprint != expected:
        raise ArtifactError(f"{field}.environment_sha256 does not match its fields")
    return host_id, fingerprint


def _validation_plan(
    *,
    round_count: int,
    round_offset: int,
    environment_strata: Sequence[tuple[str, str]],
    confidence: float,
    max_fp: float,
) -> dict[str, Any]:
    if not 0 < round_count <= MAX_CAMPAIGN_ROUNDS:
        raise ValueError(f"validation round count must be in 1..{MAX_CAMPAIGN_ROUNDS}")
    if round_offset < 0 or round_offset + round_count > 2**64:
        raise ValueError("validation round range must fit unsigned 64-bit indices")
    if confidence < DEFAULT_CONFIDENCE or confidence >= 1:
        raise ValueError(f"validation confidence must be in [{DEFAULT_CONFIDENCE}, 1)")
    if max_fp <= 0 or max_fp > DEFAULT_MAX_FP:
        raise ValueError(f"validation max_fp must be in (0, {DEFAULT_MAX_FP}]")
    strata = [
        {
            "emit_environment_sha256": emit_environment,
            "audit_environment_sha256": audit_environment,
        }
        for emit_environment, audit_environment in sorted(set(environment_strata))
    ]
    indices = list(range(round_offset, round_offset + round_count))
    return {
        "phase": "validation",
        "round_offset": round_offset,
        "round_count": round_count,
        "round_indices_sha256": hashlib.sha256(
            canonical_json_bytes(indices)
        ).hexdigest(),
        "family_wise_confidence": confidence,
        "max_fp": max_fp,
        "environment_strata": strata,
    }


def _validate_candidate_plan(candidate: dict[str, Any]) -> dict[str, Any]:
    plan = candidate.get("validation_plan")
    if not isinstance(plan, dict) or plan.get("phase") != "validation":
        raise ArtifactError("epsilon candidate validation_plan is malformed")
    round_count = _positive_int(
        plan.get("round_count"), field="validation_plan.round_count"
    )
    if round_count > MAX_CAMPAIGN_ROUNDS:
        raise ArtifactError(
            f"validation_plan.round_count exceeds {MAX_CAMPAIGN_ROUNDS}"
        )
    round_offset = _nonnegative_round(
        plan.get("round_offset"), field="validation_plan.round_offset"
    )
    if round_offset + round_count > 2**64:
        raise ArtifactError("epsilon candidate validation round range overflows u64")
    expected_indices_hash = hashlib.sha256(
        canonical_json_bytes(list(range(round_offset, round_offset + round_count)))
    ).hexdigest()
    if plan.get("round_indices_sha256") != expected_indices_hash:
        raise ArtifactError("epsilon candidate validation round-plan hash mismatch")
    confidence = plan.get("family_wise_confidence")
    max_fp = plan.get("max_fp")
    if (
        isinstance(confidence, bool)
        or not isinstance(confidence, (int, float))
        or not DEFAULT_CONFIDENCE <= float(confidence) < 1
    ):
        raise ArtifactError(
            f"validation plan confidence must be >= {DEFAULT_CONFIDENCE}"
        )
    if (
        isinstance(max_fp, bool)
        or not isinstance(max_fp, (int, float))
        or not 0 < float(max_fp) <= DEFAULT_MAX_FP
    ):
        raise ArtifactError(f"validation plan max_fp must be <= {DEFAULT_MAX_FP}")
    strata = plan.get("environment_strata")
    if not isinstance(strata, list) or not strata:
        raise ArtifactError("epsilon candidate must precommit environment strata")
    identities: list[tuple[str, str]] = []
    for position, stratum in enumerate(strata):
        if not isinstance(stratum, dict) or set(stratum) != {
            "emit_environment_sha256",
            "audit_environment_sha256",
        }:
            raise ArtifactError(
                f"validation_plan.environment_strata[{position}] is malformed"
            )
        identity = (
            stratum["emit_environment_sha256"],
            stratum["audit_environment_sha256"],
        )
        if any(
            not isinstance(value, str)
            or len(value) != HASH_HEX_LENGTH
            or not _is_lower_hex(value)
            for value in identity
        ):
            raise ArtifactError(
                f"validation_plan.environment_strata[{position}] has bad hashes"
            )
        identities.append(identity)
    if identities != sorted(set(identities)):
        raise ArtifactError("epsilon candidate environment strata are not canonical")
    return plan


def validate_report(report: dict[str, Any]) -> None:
    """Deeply validate an audit report and every derived claim.

    Artifact hashes are content addressing, not signatures.  This validator
    therefore recomputes round outcomes and statistics from step observations
    instead of trusting editable booleans such as ``false_positive``.
    """
    _state_regime(report)
    if report.get("artifact") != REPORT_ARTIFACT:
        raise ArtifactError("not an FLChain audit report")
    if report.get("schema_version") != REPORT_SCHEMA_VERSION:
        raise ArtifactError("unsupported audit-report schema")
    _verify_digest(report, "report_sha256")
    bundle_sha256 = report.get("bundle_sha256")
    if (
        not isinstance(bundle_sha256, str)
        or len(bundle_sha256) != HASH_HEX_LENGTH
        or not _is_lower_hex(bundle_sha256)
    ):
        raise ArtifactError("report bundle_sha256 is malformed")
    if report.get("bundle_schema_version") != BUNDLE_SCHEMA_VERSION:
        raise ArtifactError("report bundle_schema_version is unsupported")
    phase = report.get("phase")
    if phase not in {"calibration", "validation"}:
        raise ArtifactError("report phase must be calibration or validation")
    campaign_id = report.get("campaign_id")
    if not isinstance(campaign_id, str) or not campaign_id:
        raise ArtifactError("report campaign_id must be non-empty")
    training_steps = _positive_int(
        report.get("training_steps_per_round"),
        field="training_steps_per_round",
    )
    if training_steps > MAX_TRAINING_STEPS:
        raise ArtifactError("report training trajectory does not fit u32")
    audited_steps = _positive_int(
        report.get("steps_per_round"), field="steps_per_round"
    )
    if audited_steps > training_steps:
        raise ArtifactError("report audited steps exceed its training trajectory")
    scale_log2 = report.get("scale_log2")
    if (
        isinstance(scale_log2, bool)
        or not isinstance(scale_log2, int)
        or not 0 <= scale_log2 <= 63
    ):
        raise ArtifactError("report scale_log2 must be in 0..63")

    runtime_profile = report.get("runtime_profile")
    audit_runtime_profile = report.get("audit_runtime_profile")
    if not isinstance(runtime_profile, dict) or not isinstance(
        audit_runtime_profile, dict
    ):
        raise ArtifactError("report runtime profiles must be objects")
    try:
        validate_runtime_profile(runtime_profile)
        validate_runtime_profile(audit_runtime_profile)
        runtime_fingerprint = runtime_profile_fingerprint(runtime_profile)
        audit_fingerprint = runtime_profile_fingerprint(audit_runtime_profile)
    except ValueError as exc:
        raise ArtifactError(f"report runtime profile is invalid: {exc}") from exc
    if audited_steps * runtime_profile["batch_size"] > MAX_AUDIT_RECORDS_PER_ROUND:
        raise ArtifactError(
            "report audited steps * batch_size exceeds the transcript reveal limit"
        )
    try:
        report_model = _normalise_model_name(str(report.get("model", "")))
    except ValueError as exc:
        raise ArtifactError(f"report model is invalid: {exc}") from exc
    for label, profile in (
        ("emitter", runtime_profile),
        ("auditor", audit_runtime_profile),
    ):
        if (
            profile.get("model") != report_model
            or profile.get("scale_log2") != scale_log2
        ):
            raise ArtifactError(
                f"report {label} runtime profile disagrees with report metadata"
            )
    for field in ("model", "batch_size", "max_grad_norm", "scale_log2"):
        if runtime_profile.get(field) != audit_runtime_profile.get(field):
            raise ArtifactError(
                "report emitter/auditor execution-profile metadata disagree"
            )
    if report.get("model_runtime_fingerprint") != runtime_fingerprint:
        raise ArtifactError("report model runtime fingerprint mismatch")
    if report.get("audit_runtime_fingerprint") != audit_fingerprint:
        raise ArtifactError("report audit runtime fingerprint mismatch")
    runtime_compatible = runtime_fingerprint == audit_fingerprint
    if report.get("runtime_compatible") is not runtime_compatible:
        raise ArtifactError("report runtime_compatible claim is inconsistent")

    emit_id, _emit_environment = _host_environment(
        report.get("emit_host"), field="emit_host"
    )
    audit_id, _audit_environment = _host_environment(
        report.get("audit_host"), field="audit_host"
    )
    distinct_hosts = emit_id != audit_id
    if report.get("distinct_host_ids") is not distinct_hosts:
        raise ArtifactError("report distinct_host_ids claim is inconsistent")

    data = report.get("data_handling")
    if (
        not isinstance(data, dict)
        or data.get("classification") not in SAFE_DATA_CLASSIFICATIONS
        or data.get("fixture") != "repository-synthetic"
        or data.get("contains_raw_records") is not True
        or data.get("contains_model_and_optimizer_states") is not True
        or data.get("commit_or_publish_bundle") is not False
    ):
        raise ArtifactError("report data-handling declaration is unsupported")

    round_indices = report.get("round_indices")
    if (
        not isinstance(round_indices, list)
        or not round_indices
        or round_indices != sorted(round_indices)
        or len(set(round_indices)) != len(round_indices)
    ):
        raise ArtifactError("report round_indices must be sorted and unique")
    for position, round_index in enumerate(round_indices):
        _nonnegative_round(round_index, field=f"round_indices[{position}]")
    total_rounds = _positive_int(report.get("total_rounds"), field="total_rounds")
    round_offset = _nonnegative_round(report.get("round_offset"), field="round_offset")
    shard = report.get("shard")
    if not isinstance(shard, dict):
        raise ArtifactError("report shard must be an object")
    shard_index = shard.get("index")
    shard_count = shard.get("count")
    if (
        isinstance(shard_index, bool)
        or not isinstance(shard_index, int)
        or isinstance(shard_count, bool)
        or not isinstance(shard_count, int)
    ):
        raise ArtifactError("report shard index/count must be integers")
    try:
        expected_round_indices = _selected_round_indices(
            rounds=total_rounds,
            round_offset=round_offset,
            shard_index=shard_index,
            shard_count=shard_count,
        )
    except ValueError as exc:
        raise ArtifactError(f"invalid report shard: {exc}") from exc
    if round_indices != expected_round_indices:
        raise ArtifactError("report round_indices do not match shard metadata")

    observations = report.get("step_observations")
    if (
        not isinstance(observations, list)
        or len(observations) != len(round_indices) * audited_steps
    ):
        raise ArtifactError("report step observations do not cover every audit step")
    expected_steps = {
        (round_index, step)
        for round_index in round_indices
        for step in _selected_audit_steps(
            campaign_id,
            phase,
            round_index,
            training_steps=training_steps,
            audited_steps=audited_steps,
        )
    }
    observed_steps: set[tuple[int, int]] = set()
    clean_observations: list[dict[str, Any]] = []
    for position, observation in enumerate(observations):
        if not isinstance(observation, dict):
            raise ArtifactError(f"step_observations[{position}] must be an object")
        identity = (observation.get("round"), observation.get("step"))
        if identity not in expected_steps or identity in observed_steps:
            raise ArtifactError(
                f"unexpected or duplicate step observation {identity!r}"
            )
        observed_steps.add(identity)
        status = observation.get("status")
        if status == "measured":
            deviation = _finite_number(
                observation.get("deviation"),
                field=f"step_observations[{position}].deviation",
            )
            if deviation < 0:
                raise ArtifactError("step deviations must be non-negative")
            clean_observations.append(
                {
                    "round": identity[0],
                    "step": identity[1],
                    "status": "measured",
                    "deviation": deviation,
                }
            )
        elif status == "inconclusive":
            if observation.get("deviation") is not None or not isinstance(
                observation.get("reason"), str
            ):
                raise ArtifactError(
                    "inconclusive observations need a reason and no value"
                )
            clean_observations.append(dict(observation))
        else:
            raise ArtifactError(f"step_observations[{position}] has invalid status")
    if observed_steps != expected_steps:
        raise ArtifactError("report is missing selected step observations")

    validation = report.get("validation")
    epsilon: float | None = None
    epsilon_text: str | None = None
    if phase == "validation":
        if not isinstance(validation, dict):
            raise ArtifactError("validation report needs a validation summary")
        try:
            epsilon_decimal = Decimal(str(validation.get("epsilon")))
        except InvalidOperation as exc:
            raise ArtifactError("validation epsilon is not decimal") from exc
        if not epsilon_decimal.is_finite() or epsilon_decimal <= 0:
            raise ArtifactError("validation epsilon must be finite and positive")
        epsilon = float(epsilon_decimal)
        epsilon_text = format(epsilon_decimal, "f")
        candidate_hash = validation.get("candidate_sha256")
        if candidate_hash is not None and (
            not isinstance(candidate_hash, str)
            or len(candidate_hash) != HASH_HEX_LENGTH
            or not _is_lower_hex(candidate_hash)
        ):
            raise ArtifactError("validation candidate_sha256 is malformed")
    elif validation is not None:
        raise ArtifactError("calibration report must not contain validation data")

    expected_round_results = _round_results(clean_observations, epsilon=epsilon)
    if report.get("round_results") != expected_round_results:
        raise ArtifactError("report round_results disagree with step observations")
    inconclusive = sum(item["status"] != "measured" for item in expected_round_results)
    if report.get("inconclusive_rounds") != inconclusive:
        raise ArtifactError("report inconclusive_rounds is inconsistent")

    if phase == "calibration":
        selection = report.get("calibration_selection")
        if not isinstance(selection, dict):
            raise ArtifactError("calibration report needs a selection summary")
        margin = selection.get("margin")
        if isinstance(margin, bool) or not isinstance(margin, (int, float)):
            raise ArtifactError("calibration selection margin is invalid")
        deviations = [
            float(item["deviation"]) if item["status"] == "measured" else float("inf")
            for item in clean_observations
        ]
        if selection != summarise(
            deviations, scale_log2=scale_log2, margin=float(margin)
        ):
            raise ArtifactError("calibration selection summary is inconsistent")
    else:
        if report.get("calibration_selection") is not None:
            raise ArtifactError("validation report contains calibration selection")
        measured = [
            item for item in expected_round_results if item["status"] == "measured"
        ]
        failures = sum(bool(item["false_positive"]) for item in measured)
        confidence = validation.get("confidence")
        max_fp = validation.get("max_fp")
        if (
            isinstance(confidence, bool)
            or not isinstance(confidence, (int, float))
            or not 0 < float(confidence) < 1
            or isinstance(max_fp, bool)
            or not isinstance(max_fp, (int, float))
            or not 0 < float(max_fp) < 1
        ):
            raise ArtifactError("validation confidence/max_fp must be in (0, 1)")
        upper = (
            exact_binomial_upper_bound(
                failures, len(measured), confidence=float(confidence)
            )
            if measured
            else None
        )
        expected_validation = {
            "epsilon": epsilon_text,
            "candidate_sha256": validation.get("candidate_sha256"),
            "round_trials": len(measured),
            "false_positives": failures,
            "observed_fp_rate": failures / len(measured) if measured else None,
            "confidence": confidence,
            "fp_upper_bound": upper,
            "max_fp": max_fp,
            "statistical_gate_passed": bool(
                upper is not None and upper < float(max_fp) and inconclusive == 0
            ),
        }
        if validation != expected_validation:
            raise ArtifactError("validation summary is inconsistent")

    expected_ready = bool(
        distinct_hosts
        and runtime_compatible
        and inconclusive == 0
        and (
            phase == "calibration"
            or bool(
                validation.get("candidate_sha256")
                and validation["statistical_gate_passed"]
            )
        )
    )
    if report.get("production_evidence_ready") is not expected_ready:
        raise ArtifactError("report production_evidence_ready is inconsistent")


def build_audit_report(
    bundle: dict[str, Any],
    *,
    audit_host_id: str | None,
    margin: float,
    evaluation_epsilon: float | None,
    confidence: float,
    max_fp: float,
    candidate: dict[str, Any] | None = None,
    lora_base: LoraBase | None = None,
) -> dict[str, Any]:
    observations, local_profile, audit_host, local_fingerprint = _audit_with_context(
        bundle, audit_host_id=audit_host_id, lora_base=lora_base
    )
    phase = str(bundle["phase"])
    candidate_sha256: str | None = None
    validation_epsilon_text: str | None = None
    if phase == "validation" and candidate is not None:
        validate_candidate(candidate)
        if _state_regime(candidate) != _state_regime(bundle):
            raise ArtifactError("epsilon candidate calibration state regime mismatch")
        if not candidate.get("selection_ready"):
            raise ArtifactError("epsilon candidate did not pass calibration selection")
        if candidate.get("campaign_id") != bundle.get("campaign_id"):
            raise ArtifactError("epsilon candidate belongs to a different campaign")
        if candidate.get("model_runtime_fingerprint") != bundle.get(
            "model_runtime_fingerprint"
        ):
            raise ArtifactError("epsilon candidate runtime fingerprint mismatch")
        if candidate.get("training_steps_per_round") != bundle.get(
            "training_steps_per_round"
        ):
            raise ArtifactError("epsilon candidate training trajectory mismatch")
        if candidate.get("audited_steps_per_round") != bundle.get("steps_per_round"):
            raise ArtifactError("epsilon candidate audited-step count mismatch")
        plan = _validate_candidate_plan(candidate)
        if confidence != plan["family_wise_confidence"]:
            raise ArtifactError(
                "validation confidence does not match the frozen candidate"
            )
        if max_fp != plan["max_fp"]:
            raise ArtifactError("validation max_fp does not match the frozen candidate")
        plan_start = int(plan["round_offset"])
        plan_stop = plan_start + int(plan["round_count"])
        if any(
            not plan_start <= int(round_index) < plan_stop
            for round_index in bundle["round_indices"]
        ):
            raise ArtifactError("validation bundle is outside the frozen round plan")
        emit_environment = str(
            (bundle.get("host") or {}).get("environment_sha256") or ""
        )
        audit_environment = str(audit_host.get("environment_sha256") or "")
        planned_strata = {
            (
                item["emit_environment_sha256"],
                item["audit_environment_sha256"],
            )
            for item in plan["environment_strata"]
        }
        if (emit_environment, audit_environment) not in planned_strata:
            raise ArtifactError(
                "validation bundle/auditor environment stratum was not precommitted"
            )
        frozen = float(Decimal(str(candidate["epsilon"])))
        if evaluation_epsilon is not None and Decimal(
            str(evaluation_epsilon)
        ) != Decimal(str(candidate["epsilon"])):
            raise ValueError("--epsilon does not match the frozen candidate")
        evaluation_epsilon = frozen
        # Preserve the candidate's canonical fixed-point identity. The float
        # above is only for numerical comparisons; round-tripping it through
        # binary64 can change an 18-decimal policy value and make otherwise
        # valid held-out reports impossible to finalize.
        validation_epsilon_text = str(candidate["epsilon"])
        candidate_sha256 = str(candidate["candidate_sha256"])
    if phase == "validation" and (
        evaluation_epsilon is None
        or not math.isfinite(evaluation_epsilon)
        or evaluation_epsilon <= 0
    ):
        raise ValueError(
            "validation bundles require --candidate (or development-only --epsilon)"
        )
    if phase == "calibration" and evaluation_epsilon is not None:
        raise ValueError("--epsilon is only valid for held-out validation bundles")

    deviations = [
        float(observation["deviation"])
        if observation["status"] == "measured"
        else float("inf")
        for observation in observations
    ]
    calibration_summary = summarise(
        deviations,
        scale_log2=int(bundle["scale_log2"]),
        margin=margin,
    )
    round_results = _round_results(observations, epsilon=evaluation_epsilon)
    measured_rounds = [item for item in round_results if item["status"] == "measured"]
    inconclusive_rounds = len(round_results) - len(measured_rounds)

    validation: dict[str, Any] | None = None
    if phase == "validation":
        if validation_epsilon_text is None:
            validation_epsilon_text = format(Decimal(str(evaluation_epsilon)), "f")
        failures = sum(bool(item["false_positive"]) for item in measured_rounds)
        upper = (
            exact_binomial_upper_bound(
                failures, len(measured_rounds), confidence=confidence
            )
            if measured_rounds
            else None
        )
        validation = {
            "epsilon": validation_epsilon_text,
            "candidate_sha256": candidate_sha256,
            "round_trials": len(measured_rounds),
            "false_positives": failures,
            "observed_fp_rate": (
                failures / len(measured_rounds) if measured_rounds else None
            ),
            "confidence": confidence,
            "fp_upper_bound": upper,
            "max_fp": max_fp,
            "statistical_gate_passed": bool(
                upper is not None and upper < max_fp and inconclusive_rounds == 0
            ),
        }

    emit_host = bundle.get("host") or {}
    emit_host_id = emit_host.get("host_id")
    verifier_host_id = audit_host.get("host_id")
    cross_host = bool(
        emit_host_id and verifier_host_id and emit_host_id != verifier_host_id
    )
    runtime_compatible = bundle["model_runtime_fingerprint"] == local_fingerprint
    report: dict[str, Any] = {
        "artifact": REPORT_ARTIFACT,
        "state_regime": _state_regime(bundle),
        "schema_version": REPORT_SCHEMA_VERSION,
        "campaign_id": bundle["campaign_id"],
        "phase": phase,
        "bundle_sha256": bundle["bundle_sha256"],
        "bundle_schema_version": bundle["schema_version"],
        "model": bundle["model"],
        "scale_log2": bundle["scale_log2"],
        "training_steps_per_round": bundle["training_steps_per_round"],
        "steps_per_round": bundle["steps_per_round"],
        "total_rounds": bundle["total_rounds"],
        "round_offset": bundle["round_offset"],
        "shard": bundle["shard"],
        "round_indices": bundle["round_indices"],
        "emit_host": emit_host,
        "audit_host": audit_host,
        "distinct_host_ids": cross_host,
        "runtime_profile": bundle["runtime_profile"],
        "audit_runtime_profile": local_profile,
        "model_runtime_fingerprint": bundle["model_runtime_fingerprint"],
        "audit_runtime_fingerprint": local_fingerprint,
        "runtime_compatible": runtime_compatible,
        "data_handling": bundle["data_handling"],
        "step_observations": observations,
        "round_results": round_results,
        "inconclusive_rounds": inconclusive_rounds,
        "calibration_selection": (
            calibration_summary if phase == "calibration" else None
        ),
        "validation": validation,
        "production_evidence_ready": bool(
            cross_host
            and runtime_compatible
            and inconclusive_rounds == 0
            and (
                phase == "calibration"
                or bool(
                    candidate_sha256
                    and validation
                    and validation["statistical_gate_passed"]
                )
            )
        ),
        "note": (
            "operator host labels differ under one locked CPU runtime profile; "
            "physical separation is attested only at campaign finalization"
            if cross_host
            else "host IDs do not prove physical separation; not fleet evidence"
        ),
    }
    return _attach_digest(report, "report_sha256")


def quantize_epsilon(epsilon: float | str | Decimal, *, scale: int) -> tuple[int, str]:
    """Ceiling-quantize epsilon so the on-chain value never rounds down."""
    if not 0 <= scale <= MAX_EPSILON_SCALE:
        raise ValueError(f"epsilon scale must be in 0..{MAX_EPSILON_SCALE}")
    try:
        decimal_epsilon = Decimal(str(epsilon))
    except InvalidOperation as exc:
        raise ValueError("epsilon must be a decimal number") from exc
    if not decimal_epsilon.is_finite() or decimal_epsilon <= 0:
        raise ValueError("epsilon must be finite and positive")
    factor = Decimal(10) ** scale
    quantized = int(
        (decimal_epsilon * factor).to_integral_value(rounding=ROUND_CEILING)
    )
    if not 0 < quantized <= 2**64 - 1:
        raise ValueError("quantized epsilon does not fit u64")
    represented = Decimal(quantized) / factor
    return quantized, format(represented, "f")


def _load_verified_report(path: str | Path) -> dict[str, Any]:
    report = read_json_artifact(path)
    try:
        validate_report(report)
    except ArtifactError as exc:
        raise ArtifactError(f"invalid report {path}: {exc}") from exc
    return report


def validate_candidate(candidate: dict[str, Any]) -> None:
    _state_regime(candidate)
    if candidate.get("artifact") != CANDIDATE_ARTIFACT:
        raise ArtifactError("not an FLChain epsilon candidate")
    if candidate.get("schema_version") != CANDIDATE_SCHEMA_VERSION:
        raise ArtifactError("unsupported epsilon-candidate schema")
    _verify_digest(candidate, "candidate_sha256")
    for field in ("campaign_id", "model"):
        value = candidate.get(field)
        if not isinstance(value, str) or not value.strip():
            raise ArtifactError(f"epsilon candidate {field} must be non-empty")
    try:
        _normalise_model_name(candidate["model"])
    except ValueError as exc:
        raise ArtifactError(f"epsilon candidate model is invalid: {exc}") from exc
    epsilon_scale = candidate.get("epsilon_scale")
    if isinstance(epsilon_scale, bool) or not isinstance(epsilon_scale, int):
        raise ArtifactError("epsilon candidate scale must be an integer")
    try:
        quantized, represented = quantize_epsilon(
            candidate.get("epsilon", ""), scale=epsilon_scale
        )
    except ValueError as exc:
        raise ArtifactError(f"invalid epsilon candidate: {exc}") from exc
    if quantized != candidate.get("epsilon_quantized") or represented != str(
        candidate.get("epsilon")
    ):
        raise ArtifactError("epsilon candidate quantization fields disagree")
    try:
        ceiling = Decimal(str(candidate.get("epsilon_ceiling")))
    except (InvalidOperation, ValueError) as exc:
        raise ArtifactError("epsilon candidate ceiling must be decimal") from exc
    if not ceiling.is_finite() or ceiling <= 0:
        raise ArtifactError("epsilon candidate ceiling must be finite and positive")
    if Decimal(represented) > ceiling:
        raise ArtifactError("epsilon candidate exceeds its safety ceiling")
    fingerprint = candidate.get("model_runtime_fingerprint")
    if (
        not isinstance(fingerprint, str)
        or len(fingerprint) != HASH_HEX_LENGTH
        or not _is_lower_hex(fingerprint)
    ):
        raise ArtifactError("epsilon candidate runtime fingerprint is malformed")
    training_steps = _positive_int(
        candidate.get("training_steps_per_round"),
        field="epsilon candidate training_steps_per_round",
    )
    if training_steps > MAX_TRAINING_STEPS:
        raise ArtifactError("epsilon candidate training trajectory does not fit u32")
    audited_steps = _positive_int(
        candidate.get("audited_steps_per_round"),
        field="epsilon candidate audited_steps_per_round",
    )
    if audited_steps > training_steps:
        raise ArtifactError("epsilon candidate audited steps exceed training steps")
    if audited_steps != CURRENT_AUDITED_STEPS_PER_ROUND:
        raise ArtifactError(
            "epsilon candidate audited steps do not match current runtime "
            f"AuditedStepsPerRound={CURRENT_AUDITED_STEPS_PER_ROUND}"
        )
    report_hashes = candidate.get("calibration_reports")
    if not isinstance(report_hashes, list) or not report_hashes:
        raise ArtifactError("epsilon candidate needs calibration report hashes")
    for position, report_hash in enumerate(report_hashes):
        if (
            not isinstance(report_hash, str)
            or len(report_hash) != HASH_HEX_LENGTH
            or not _is_lower_hex(report_hash)
        ):
            raise ArtifactError(
                f"epsilon candidate calibration_reports[{position}] is malformed"
            )
    if report_hashes != sorted(set(report_hashes)):
        raise ArtifactError(
            "epsilon candidate calibration report hashes are not canonical"
        )
    blockers = candidate.get("blockers")
    if not isinstance(blockers, list) or any(
        not isinstance(blocker, str) or not blocker.strip() for blocker in blockers
    ):
        raise ArtifactError("epsilon candidate blockers must be non-empty strings")
    if len(blockers) != len(set(blockers)):
        raise ArtifactError("epsilon candidate blockers must be unique")
    selection_ready = candidate.get("selection_ready")
    if not isinstance(selection_ready, bool):
        raise ArtifactError("epsilon candidate selection_ready must be boolean")
    if selection_ready is not (not blockers):
        raise ArtifactError("epsilon candidate selection_ready disagrees with blockers")
    _validate_candidate_plan(candidate)


def _calibration_corpus_blockers(
    calibration_reports: Sequence[dict[str, Any]],
) -> list[str]:
    """Validate uniform selection margin and shard completeness across calibration reports."""
    blockers: list[str] = []
    if not calibration_reports:
        return blockers

    margins: set[float] = set()
    series_counts: dict[tuple[str, str, str, str, int, int], set[int]] = defaultdict(set)
    series_shards: dict[tuple[str, str, str, str, int, int, int], set[int]] = defaultdict(
        set
    )
    for report in calibration_reports:
        selection = report.get("calibration_selection")
        if isinstance(selection, dict):
            margin = selection.get("margin")
            if not isinstance(margin, bool) and isinstance(margin, (int, float)):
                margins.add(float(margin))
        emit_id, emit_env = _host_environment(report.get("emit_host"), field="emit_host")
        audit_id, audit_env = _host_environment(
            report.get("audit_host"), field="audit_host"
        )
        round_offset = int(report["round_offset"])
        total_rounds = int(report["total_rounds"])
        shard = report["shard"]
        shard_index = int(shard["index"])
        shard_count = int(shard["count"])
        base_key = (emit_id, audit_id, emit_env, audit_env, round_offset, total_rounds)
        series_counts[base_key].add(shard_count)
        full_key = (*base_key, shard_count)
        if shard_index in series_shards[full_key]:
            blockers.append(
                f"duplicate calibration shard {shard_index}/{shard_count} for "
                f"{emit_id}->{audit_id} (offset={round_offset}, rounds={total_rounds})"
            )
        series_shards[full_key].add(shard_index)

    if len(margins) > 1:
        blockers.append("calibration reports use inconsistent selection margins")

    for base_key, counts in sorted(series_counts.items()):
        if len(counts) > 1:
            emit_id, audit_id, _emit_env, _audit_env, round_offset, total_rounds = (
                base_key
            )
            blockers.append(
                f"calibration shard series {emit_id}->{audit_id} "
                f"(offset={round_offset}, rounds={total_rounds}) mixes shard counts "
                f"{sorted(counts)}"
            )

    for full_key, seen_shards in sorted(series_shards.items()):
        (
            emit_id,
            audit_id,
            _emit_env,
            _audit_env,
            round_offset,
            total_rounds,
            shard_count,
        ) = full_key
        expected_shards = set(range(min(shard_count, total_rounds)))
        missing_shards = sorted(expected_shards - seen_shards)
        if missing_shards:
            blockers.append(
                f"calibration shard series {emit_id}->{audit_id} "
                f"(offset={round_offset}, rounds={total_rounds}, count={shard_count}) "
                f"is missing shard(s): {missing_shards}"
            )

    return blockers


def fit_calibration_candidate(
    reports: Sequence[dict[str, Any]],
    *,
    epsilon_scale: int,
    epsilon_ceiling: float | str | Decimal | None,
    validation_rounds: int,
    validation_round_offset: int,
    validation_confidence: float,
    validation_max_fp: float,
) -> dict[str, Any]:
    """Freeze a candidate using calibration reports only.

    The detection-sensitivity ceiling is selected before held-out validation;
    otherwise an arbitrarily large epsilon could make honest false positives
    disappear while also making the detector useless.
    """
    blockers: list[str] = []
    if not reports:
        blockers.append("no calibration reports")
    for report in reports:
        validate_report(report)
        if report.get("phase") != "calibration":
            blockers.append(
                f"report {report.get('report_sha256')} is not calibration data"
            )
        if not report.get("distinct_host_ids"):
            blockers.append(
                f"report {report.get('report_sha256')} does not have distinct host IDs"
            )
        if not report.get("runtime_compatible"):
            blockers.append(f"report {report.get('report_sha256')} runtime mismatch")
        if int(report.get("inconclusive_rounds", 0) or 0) > 0:
            blockers.append(f"report {report.get('report_sha256')} is inconclusive")
        if (report.get("runtime_profile") or {}).get(
            "numeric_environment"
        ) not in PRODUCTION_NUMERIC_ENVIRONMENTS:
            blockers.append(
                "calibration runtime profile does not use the supported "
                "production numerical environment"
            )

    regimes = {_canonical_state_regime(report) for report in reports}
    if len(regimes) > 1:
        blockers.append("calibration state regimes differ; use separate campaigns")
    report_hashes = [report["report_sha256"] for report in reports]
    if len(report_hashes) != len(set(report_hashes)):
        blockers.append("duplicate calibration report hash")
    blockers.extend(
        _calibration_corpus_blockers(
            [report for report in reports if report.get("phase") == "calibration"]
        )
    )

    campaigns = {report.get("campaign_id") for report in reports}
    models = {report.get("model") for report in reports}
    fingerprints = {report.get("model_runtime_fingerprint") for report in reports}
    training_steps = {report.get("training_steps_per_round") for report in reports}
    audited_steps = {report.get("steps_per_round") for report in reports}
    scale_log2_values = {report.get("scale_log2") for report in reports}
    container_images = {
        (report.get("runtime_profile") or {}).get("container_image")
        for report in reports
    }
    if len(campaigns) != 1:
        blockers.append("calibration reports span multiple campaign IDs")
    if len(models) != 1:
        blockers.append("calibration reports span multiple models")
    if len(fingerprints) != 1:
        blockers.append("calibration reports span incompatible runtime profiles")
    if len(training_steps) != 1:
        blockers.append("calibration reports span different training trajectories")
    if len(audited_steps) != 1:
        blockers.append("calibration reports span different audited-step counts")
    elif next(iter(audited_steps)) != CURRENT_AUDITED_STEPS_PER_ROUND:
        blockers.append(
            "calibration audited-step count does not match runtime "
            f"AuditedStepsPerRound={CURRENT_AUDITED_STEPS_PER_ROUND}"
        )
    if scale_log2_values != {DEFAULT_SCALE_LOG2}:
        blockers.append(
            "calibration scale_log2 does not match the production worker "
            f"DEFAULT_SCALE_LOG2={DEFAULT_SCALE_LOG2}"
        )
    if len(container_images) != 1 or next(iter(container_images), None) is None:
        blockers.append(
            "calibration runtime profile is not bound to one immutable OCI image"
        )

    environment_strata: list[tuple[str, str]] = []
    for report in reports:
        try:
            _emit_id, emit_environment = _host_environment(
                report.get("emit_host"), field="emit_host"
            )
            _audit_id, audit_environment = _host_environment(
                report.get("audit_host"), field="audit_host"
            )
        except ArtifactError:
            # validate_report above already gives the precise failure.
            raise
        environment_strata.append((emit_environment, audit_environment))
    try:
        validation_plan = _validation_plan(
            round_count=validation_rounds,
            round_offset=validation_round_offset,
            environment_strata=environment_strata,
            confidence=validation_confidence,
            max_fp=validation_max_fp,
        )
    except ValueError as exc:
        blockers.append(str(exc))
        validation_plan = {
            "phase": "validation",
            "round_offset": validation_round_offset,
            "round_count": validation_rounds,
            "round_indices_sha256": None,
            "family_wise_confidence": validation_confidence,
            "max_fp": validation_max_fp,
            "environment_strata": [],
        }

    recommendations = [
        Decimal(str(report["calibration_selection"]["recommended_epsilon"]))
        for report in reports
        if report.get("phase") == "calibration" and report.get("calibration_selection")
    ]
    epsilon_quantized: int | None = None
    epsilon: str | None = None
    if recommendations:
        epsilon_quantized, epsilon = quantize_epsilon(
            max(recommendations), scale=epsilon_scale
        )
    else:
        blockers.append("calibration reports contain no epsilon selection")

    ceiling_text: str | None = None
    if epsilon_ceiling is None:
        blockers.append("no pre-committed detection-sensitivity epsilon ceiling")
    else:
        try:
            ceiling = Decimal(str(epsilon_ceiling))
        except InvalidOperation as exc:
            raise ValueError("epsilon ceiling must be decimal") from exc
        if not ceiling.is_finite() or ceiling <= 0:
            raise ValueError("epsilon ceiling must be finite and positive")
        ceiling_text = format(ceiling, "f")
        if epsilon is not None and Decimal(epsilon) > ceiling:
            blockers.append(
                f"candidate epsilon {epsilon} exceeds safety ceiling {ceiling_text}"
            )

    blockers = list(dict.fromkeys(blockers))
    candidate: dict[str, Any] = {
        "artifact": CANDIDATE_ARTIFACT,
        "state_regime": _state_regime(reports[0]) if reports else _state_regime({}),
        "schema_version": CANDIDATE_SCHEMA_VERSION,
        "campaign_id": next(iter(campaigns)) if len(campaigns) == 1 else None,
        "model": next(iter(models)) if len(models) == 1 else None,
        "model_runtime_fingerprint": (
            next(iter(fingerprints)) if len(fingerprints) == 1 else None
        ),
        "training_steps_per_round": (
            next(iter(training_steps)) if len(training_steps) == 1 else None
        ),
        "audited_steps_per_round": (
            next(iter(audited_steps)) if len(audited_steps) == 1 else None
        ),
        "validation_plan": validation_plan,
        "epsilon": epsilon,
        "epsilon_quantized": epsilon_quantized,
        "epsilon_scale": epsilon_scale,
        "epsilon_ceiling": ceiling_text,
        "calibration_reports": sorted(set(report_hashes)),
        "selection_ready": not blockers,
        "blockers": blockers,
    }
    return _attach_digest(candidate, "candidate_sha256")


def finalize_reports(
    reports: Sequence[dict[str, Any]],
    *,
    candidate: dict[str, Any],
    epsilon_scale: int,
    min_reexecuted_steps: int,
    confidence: float,
    max_fp: float,
    independent_validation_attested: bool,
    production_profile_scope_attested: bool,
    epsilon_ceiling: float | str | Decimal | None,
) -> tuple[dict[str, Any], dict[str, Any] | None]:
    """Combine calibration/validation reports into a manifest and policy."""
    if not reports:
        raise ValueError("at least one report is required")
    for report in reports:
        validate_report(report)
    validate_candidate(candidate)
    if not candidate.get("selection_ready"):
        raise ArtifactError("epsilon candidate did not pass calibration selection")
    if not 0 < min_reexecuted_steps <= CURRENT_AUDITED_STEPS_PER_ROUND:
        raise ValueError(
            "min_reexecuted_steps must be in 1..runtime "
            f"AuditedStepsPerRound ({CURRENT_AUDITED_STEPS_PER_ROUND})"
        )
    if not DEFAULT_CONFIDENCE <= confidence < 1:
        raise ValueError(f"confidence must be in [{DEFAULT_CONFIDENCE}, 1)")
    if not 0 < max_fp <= DEFAULT_MAX_FP:
        raise ValueError(f"max_fp must be in (0, {DEFAULT_MAX_FP}]")

    calibration = [report for report in reports if report.get("phase") == "calibration"]
    validation = [report for report in reports if report.get("phase") == "validation"]
    blockers: list[str] = []
    if not calibration:
        blockers.append("no calibration reports")
    if not validation:
        blockers.append("no held-out validation reports")
    blockers.extend(_calibration_corpus_blockers(calibration))

    campaigns = {report.get("campaign_id") for report in reports}
    models = {report.get("model") for report in reports}
    fingerprints = {report.get("model_runtime_fingerprint") for report in reports}
    training_steps = {report.get("training_steps_per_round") for report in reports}
    audited_steps = {report.get("steps_per_round") for report in reports}
    scale_log2_values = {report.get("scale_log2") for report in reports}
    container_images = {
        (report.get("runtime_profile") or {}).get("container_image")
        for report in reports
    }
    if len(campaigns) != 1:
        blockers.append("reports span multiple campaign IDs")
    if len(models) != 1:
        blockers.append("reports span multiple models")
    if len(fingerprints) != 1:
        blockers.append("reports span incompatible runtime profiles")
    if len(training_steps) != 1:
        blockers.append("reports span different training trajectories")
    if len(audited_steps) != 1:
        blockers.append("reports span different audited-step counts")
    elif next(iter(audited_steps)) != CURRENT_AUDITED_STEPS_PER_ROUND:
        blockers.append(
            "reports do not use runtime AuditedStepsPerRound="
            f"{CURRENT_AUDITED_STEPS_PER_ROUND}"
        )
    if scale_log2_values != {DEFAULT_SCALE_LOG2}:
        blockers.append(
            "reports do not use the production worker "
            f"DEFAULT_SCALE_LOG2={DEFAULT_SCALE_LOG2}"
        )
    if len(container_images) != 1 or next(iter(container_images), None) is None:
        blockers.append("reports are not bound to one immutable OCI calibration image")
    for report in reports:
        if not report.get("distinct_host_ids"):
            blockers.append(
                f"report {report.get('report_sha256')} does not have distinct host IDs"
            )
        if not report.get("runtime_compatible"):
            blockers.append(f"report {report.get('report_sha256')} runtime mismatch")
        if int(report.get("inconclusive_rounds", 0) or 0) > 0:
            blockers.append(f"report {report.get('report_sha256')} is inconclusive")
        if (report.get("runtime_profile") or {}).get(
            "numeric_environment"
        ) not in PRODUCTION_NUMERIC_ENVIRONMENTS:
            blockers.append(
                "reports do not use the supported production numerical environment"
            )
    if not independent_validation_attested:
        blockers.append("independent held-out round trials were not operator-attested")
    if not production_profile_scope_attested:
        blockers.append(
            "launch restriction to the calibrated model, data pipeline, "
            "checkpoint lifecycle, difficulty range, and host inventory was "
            "not operator-attested"
        )

    if any(_state_regime(report) != _state_regime(candidate) for report in reports):
        blockers.append("report state regime does not match the frozen candidate")
    frozen_candidate = candidate
    calibration_hashes = sorted(report["report_sha256"] for report in calibration)
    if candidate.get("calibration_reports") != calibration_hashes:
        blockers.append(
            "finalization calibration reports do not match the frozen candidate"
        )
    if candidate.get("campaign_id") not in campaigns or len(campaigns) != 1:
        blockers.append("epsilon candidate campaign does not match reports")
    if candidate.get("model") not in models or len(models) != 1:
        blockers.append("epsilon candidate model does not match reports")
    if (
        candidate.get("model_runtime_fingerprint") not in fingerprints
        or len(fingerprints) != 1
    ):
        blockers.append("epsilon candidate runtime profile does not match reports")
    if (
        candidate.get("training_steps_per_round") not in training_steps
        or len(training_steps) != 1
    ):
        blockers.append("epsilon candidate training trajectory does not match reports")
    if (
        candidate.get("audited_steps_per_round") not in audited_steps
        or len(audited_steps) != 1
    ):
        blockers.append("epsilon candidate audited-step count does not match reports")
    if min_reexecuted_steps != candidate.get("audited_steps_per_round"):
        blockers.append(
            "min_reexecuted_steps must equal the calibrated audited-step count"
        )
    if epsilon_scale != candidate.get("epsilon_scale"):
        blockers.append("epsilon scale does not match the frozen candidate")
    try:
        requested_ceiling = Decimal(str(epsilon_ceiling))
        candidate_ceiling = Decimal(str(candidate.get("epsilon_ceiling")))
    except InvalidOperation:
        requested_ceiling = candidate_ceiling = Decimal("NaN")
    if not requested_ceiling.is_finite() or requested_ceiling != candidate_ceiling:
        blockers.append("epsilon ceiling does not match the frozen candidate")
    quantized = frozen_candidate.get("epsilon_quantized")
    represented = frozen_candidate.get("epsilon")

    recommendations = [
        Decimal(str(report["calibration_selection"]["recommended_epsilon"]))
        for report in calibration
        if isinstance(report.get("calibration_selection"), dict)
    ]
    if recommendations:
        expected_quantized, expected_represented = quantize_epsilon(
            max(recommendations), scale=int(candidate["epsilon_scale"])
        )
        if quantized != expected_quantized or represented != expected_represented:
            blockers.append(
                "epsilon candidate was not derived from the finalized "
                "calibration recommendations"
            )
    else:
        blockers.append("calibration reports contain no epsilon recommendation")

    plan = _validate_candidate_plan(frozen_candidate)
    if confidence != plan["family_wise_confidence"]:
        blockers.append("confidence does not match the frozen validation plan")
    if max_fp != plan["max_fp"]:
        blockers.append("max_fp does not match the frozen validation plan")
    calibration_strata = {
        (
            _host_environment(report.get("emit_host"), field="emit_host")[1],
            _host_environment(report.get("audit_host"), field="audit_host")[1],
        )
        for report in calibration
    }
    plan_strata = {
        (
            item["emit_environment_sha256"],
            item["audit_environment_sha256"],
        )
        for item in plan["environment_strata"]
    }
    if calibration_strata != plan_strata:
        blockers.append(
            "epsilon candidate validation strata were not derived from the "
            "finalized calibration environments"
        )
    expected_rounds = set(
        range(
            int(plan["round_offset"]),
            int(plan["round_offset"]) + int(plan["round_count"]),
        )
    )
    planned_strata = {
        (
            item["emit_environment_sha256"],
            item["audit_environment_sha256"],
        )
        for item in plan["environment_strata"]
    }
    seen_trials: dict[tuple[str, str], set[int]] = defaultdict(set)
    observed_strata: set[tuple[str, str]] = set()
    strata: dict[tuple[str, str], list[dict[str, Any]]] = defaultdict(list)
    if represented is not None:
        expected_epsilon = Decimal(represented)
        for report in validation:
            validation_data = report.get("validation") or {}
            try:
                actual = Decimal(str(validation_data.get("epsilon")))
            except InvalidOperation:
                blockers.append(
                    f"validation report {report.get('report_sha256')} has no "
                    "valid frozen epsilon"
                )
                continue
            if actual != expected_epsilon:
                blockers.append(
                    f"validation report {report.get('report_sha256')} used epsilon "
                    f"{actual}, expected frozen {expected_epsilon}"
                )
            if validation_data.get("candidate_sha256") != frozen_candidate.get(
                "candidate_sha256"
            ):
                blockers.append(
                    f"validation report {report.get('report_sha256')} is not "
                    "bound to the frozen calibration candidate"
                )
            emit_environment = str(
                (report.get("emit_host") or {}).get("environment_sha256") or ""
            )
            audit_environment = str(
                (report.get("audit_host") or {}).get("environment_sha256") or ""
            )
            if not emit_environment or not audit_environment:
                blockers.append(
                    f"validation report {report.get('report_sha256')} has no "
                    "environment stratum fingerprints"
                )
                continue
            stratum_identity = (emit_environment, audit_environment)
            observed_strata.add(stratum_identity)
            if stratum_identity not in planned_strata:
                blockers.append(
                    "validation report uses an environment stratum absent from "
                    f"the frozen plan: {emit_environment[:12]}->"
                    f"{audit_environment[:12]}"
                )
            if validation_data.get("confidence") != confidence:
                blockers.append(
                    f"validation report {report.get('report_sha256')} confidence "
                    "does not match finalization"
                )
            if validation_data.get("max_fp") != max_fp:
                blockers.append(
                    f"validation report {report.get('report_sha256')} max_fp "
                    "does not match finalization"
                )
            for trial in report.get("round_results") or []:
                round_index = int(trial["round"])
                if round_index in seen_trials[stratum_identity]:
                    blockers.append(
                        "duplicate validation trial for environment stratum "
                        f"{emit_environment[:12]}->{audit_environment[:12]}, "
                        f"campaign round {round_index}"
                    )
                    continue
                seen_trials[stratum_identity].add(round_index)
                strata[stratum_identity].append(trial)

    for stratum_identity in sorted(planned_strata):
        stratum_rounds = seen_trials.get(stratum_identity, set())
        missing_rounds = expected_rounds - stratum_rounds
        extra_rounds = stratum_rounds - expected_rounds
        label = f"{stratum_identity[0][:12]}->{stratum_identity[1][:12]}"
        if missing_rounds:
            blockers.append(
                f"validation stratum {label} is missing precommitted rounds: "
                f"count={len(missing_rounds)}, first={min(missing_rounds)}"
            )
        if extra_rounds:
            blockers.append(
                f"validation stratum {label} contains rounds outside the "
                f"frozen plan: count={len(extra_rounds)}, "
                f"first={min(extra_rounds)}"
            )
    if observed_strata != planned_strata:
        blockers.append(
            "validation environment strata do not exactly match the frozen plan"
        )

    if validation and not strata:
        blockers.append("no valid held-out validation round trials")

    stratum_results: list[dict[str, Any]] = []
    stratum_count = max(1, len(strata))
    per_stratum_confidence = 1.0 - (1.0 - confidence) / stratum_count
    for (emit_environment, audit_environment), trials in sorted(strata.items()):
        determinate = [trial for trial in trials if trial.get("status") == "measured"]
        inconclusive = len(trials) - len(determinate)
        failures = sum(bool(trial.get("false_positive")) for trial in determinate)
        upper = (
            exact_binomial_upper_bound(
                failures, len(determinate), confidence=per_stratum_confidence
            )
            if determinate
            else None
        )
        passed = bool(upper is not None and upper < max_fp and inconclusive == 0)
        if not passed:
            blockers.append(
                "validation stratum does not establish the false-positive bound: "
                f"{emit_environment[:12]}->{audit_environment[:12]}"
            )
        stratum_results.append(
            {
                "emit_environment_sha256": emit_environment,
                "audit_environment_sha256": audit_environment,
                "round_trials": len(determinate),
                "false_positives": failures,
                "inconclusive_rounds": inconclusive,
                "observed_fp_rate": (
                    failures / len(determinate) if determinate else None
                ),
                "confidence": per_stratum_confidence,
                "fp_upper_bound": upper,
                "max_fp": max_fp,
                "passed": passed,
            }
        )

    blockers = list(dict.fromkeys(blockers))
    eligible = not blockers
    report_refs = [
        {
            "report_sha256": report["report_sha256"],
            "bundle_sha256": report["bundle_sha256"],
            "phase": report["phase"],
            "emit_host_id": (report.get("emit_host") or {}).get("host_id"),
            "audit_host_id": (report.get("audit_host") or {}).get("host_id"),
            "emit_environment_sha256": (report.get("emit_host") or {}).get(
                "environment_sha256"
            ),
            "audit_environment_sha256": (report.get("audit_host") or {}).get(
                "environment_sha256"
            ),
            "round_indices": report.get("round_indices") or [],
            "total_rounds": report.get("total_rounds"),
            "round_offset": report.get("round_offset"),
            "shard": report.get("shard"),
        }
        for report in sorted(reports, key=lambda item: item["report_sha256"])
    ]
    manifest: dict[str, Any] = {
        "artifact": MANIFEST_ARTIFACT,
        "schema_version": MANIFEST_SCHEMA_VERSION,
        "campaign_id": next(iter(campaigns)) if len(campaigns) == 1 else None,
        "model": next(iter(models)) if len(models) == 1 else None,
        "model_runtime_fingerprint": (
            next(iter(fingerprints)) if len(fingerprints) == 1 else None
        ),
        "runtime_profile": reports[0].get("runtime_profile"),
        "state_regime": _state_regime(candidate),
        "training_steps_per_round": frozen_candidate.get("training_steps_per_round"),
        "audited_steps_per_round": frozen_candidate.get("audited_steps_per_round"),
        "validation_plan": plan,
        "epsilon": represented,
        "epsilon_quantized": quantized,
        "epsilon_scale": epsilon_scale,
        "min_reexecuted_steps": min_reexecuted_steps,
        "epsilon_ceiling": frozen_candidate.get("epsilon_ceiling"),
        "epsilon_candidate_sha256": frozen_candidate.get("candidate_sha256"),
        "validation": {
            "family_wise_confidence": confidence,
            "max_fp": max_fp,
            "bonferroni_strata": len(strata),
            "independent_round_trials_attested": (independent_validation_attested),
            "complete_validation_corpus_attested": (independent_validation_attested),
            "distinct_physical_hosts_attested": (independent_validation_attested),
            "production_profile_scope_attested": (production_profile_scope_attested),
            "strata": stratum_results,
        },
        "data_policy": {
            "allowed_classifications": sorted(SAFE_DATA_CLASSIFICATIONS),
            "raw_bundles_must_not_be_published": True,
        },
        "reports": report_refs,
        "production_eligible": eligible,
        "blockers": blockers,
    }
    _attach_digest(manifest, "calibration_manifest_sha256")

    policy_candidate: dict[str, Any] | None = None
    fingerprint = manifest.get("model_runtime_fingerprint")
    if eligible and quantized is not None and isinstance(fingerprint, str):
        policy = {
            "epsilonQuantized": quantized,
            "epsilonScale": epsilon_scale,
            "minReexecutedSteps": min_reexecuted_steps,
            "modelRuntimeFingerprint": list(bytes.fromhex(fingerprint)),
            "calibrationManifestHash": list(
                bytes.fromhex(manifest["calibration_manifest_sha256"])
            ),
        }
        policy_candidate = {
            "artifact": POLICY_ARTIFACT,
            "schema_version": POLICY_SCHEMA_VERSION,
            "production_eligible": True,
            "campaign_id": manifest["campaign_id"],
            "calibration_manifest_sha256": manifest["calibration_manifest_sha256"],
            "epsilon_candidate_sha256": frozen_candidate["candidate_sha256"],
            "training_steps_per_round": frozen_candidate["training_steps_per_round"],
            "audited_steps_per_round": frozen_candidate["audited_steps_per_round"],
            "validation_plan": plan,
            "policy": policy,
            "verifier_runtime_profile": manifest["runtime_profile"],
        }
        _attach_digest(policy_candidate, "policy_candidate_sha256")
    return manifest, policy_candidate


def _print_json(value: dict[str, Any]) -> None:
    print(json.dumps(value, indent=2, sort_keys=True, allow_nan=False))


def _positive_float(value: str) -> float:
    parsed = float(value)
    if not math.isfinite(parsed) or parsed <= 0:
        raise argparse.ArgumentTypeError("must be finite and positive")
    return parsed


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    actions = parser.add_mutually_exclusive_group()
    actions.add_argument(
        "--emit-reveals",
        metavar="PATH",
        help="worker half: write a private reveal bundle (.gz supported)",
    )
    actions.add_argument(
        "--audit-reveals",
        metavar="PATH",
        help="verifier half: validate and re-execute one reveal bundle",
    )
    actions.add_argument(
        "--fit-calibration-reports",
        metavar="REPORT",
        nargs="+",
        help="freeze a quantized epsilon candidate from calibration reports",
    )
    actions.add_argument(
        "--finalize-reports",
        metavar="REPORT",
        nargs="+",
        help="combine calibration and held-out validation reports",
    )
    parser.add_argument(
        "--model", default="demo-v2", help=" | ".join(CALIBRATION_MODELS)
    )
    parser.add_argument(
        "--lora-base",
        metavar="DIR_OR_HUB_NAME",
        help="lora only: staged base-model directory, or a hub name with "
        "--lora-revision",
    )
    parser.add_argument(
        "--lora-revision",
        metavar="COMMIT",
        help="lora only: 40-hex hub commit hash of the base model",
    )
    parser.add_argument(
        "--lora-base-sha256",
        metavar="HEX",
        help="lora only: refuse a base whose weights do not hash to this "
        "(model_identity.base_weights_sha256)",
    )
    parser.add_argument("--rounds", type=int, default=10)
    parser.add_argument(
        "--steps",
        type=int,
        default=10,
        help="training trajectory length per round (use the production value)",
    )
    parser.add_argument(
        "--audited-steps",
        type=int,
        default=CURRENT_AUDITED_STEPS_PER_ROUND,
        help="production-equivalent sampled steps persisted per round",
    )
    parser.add_argument(
        "--warmup-steps", type=int, default=0,
        help="synthetic training steps before the measured trajectory",
    )
    parser.add_argument(
        "--parameter-scale", type=float, default=1.0,
        help="scale trainable initial parameters to stress state magnitude",
    )
    parser.add_argument("--checkpoint", type=Path,
                        help="public/synthetic model + optimizer checkpoint; exact SHA-256 binds the campaign")
    parser.add_argument("--batch-size", type=int, default=8)
    parser.add_argument("--max-grad-norm", type=float, default=10.0)
    parser.add_argument("--scale-log2", type=int, default=DEFAULT_SCALE_LOG2)
    parser.add_argument("--campaign-id", default="local-development")
    parser.add_argument(
        "--phase",
        choices=("calibration", "validation"),
        default="calibration",
    )
    parser.add_argument(
        "--host-id",
        default=os.getenv("FLCHAIN_CALIBRATION_HOST_ID"),
        help="anonymous physical-host label, unique within the campaign",
    )
    parser.add_argument("--round-offset", type=int, default=0)
    parser.add_argument("--shard-index", type=int, default=0)
    parser.add_argument("--shard-count", type=int, default=1)
    parser.add_argument(
        "--data-classification",
        choices=tuple(sorted(SAFE_DATA_CLASSIFICATIONS)),
        default="synthetic",
    )
    parser.add_argument(
        "--margin",
        type=_positive_float,
        default=8.0,
        help="calibration-only multiplier over observed max (>=1)",
    )
    parser.add_argument(
        "--epsilon",
        type=_positive_float,
        help="frozen candidate used ONLY by held-out validation",
    )
    parser.add_argument(
        "--candidate",
        metavar="PATH",
        help="frozen epsilon candidate required for production validation",
    )
    parser.add_argument(
        "--validation-rounds",
        type=int,
        help=(
            "precommitted total held-out round corpus; required when freezing "
            "the epsilon candidate"
        ),
    )
    parser.add_argument(
        "--validation-round-offset",
        type=int,
        default=0,
        help="first round index in the frozen held-out corpus",
    )
    parser.add_argument(
        "--confidence", type=_positive_float, default=DEFAULT_CONFIDENCE
    )
    parser.add_argument("--max-fp", type=_positive_float, default=DEFAULT_MAX_FP)
    parser.add_argument("--epsilon-scale", type=int, default=DEFAULT_EPSILON_SCALE)
    parser.add_argument(
        "--epsilon-ceiling",
        type=_positive_float,
        help="pre-committed maximum epsilon that preserves detection sensitivity",
    )
    parser.add_argument("--min-reexecuted-steps", type=int, default=CURRENT_AUDITED_STEPS_PER_ROUND)
    parser.add_argument("--report-out", metavar="PATH")
    parser.add_argument("--candidate-out", metavar="PATH")
    parser.add_argument("--manifest-out", metavar="PATH")
    parser.add_argument("--policy-out", metavar="PATH")
    parser.add_argument(
        "--attest-independent-validation",
        action="store_true",
        help=(
            "attest distinct physical hosts plus an independent, complete "
            "held-out corpus with no omitted trials"
        ),
    )
    parser.add_argument(
        "--attest-production-profile-scope",
        action="store_true",
        help=(
            "attest that launch is restricted to the calibrated model/data "
            "pipeline, checkpoint lifecycle, difficulty range, and permissioned "
            "host inventory"
        ),
    )
    parser.add_argument(
        "--overwrite",
        action="store_true",
        help="replace an existing non-symlink output artifact",
    )
    args = parser.parse_args()
    lora_base = (
        LoraBase(
            source=args.lora_base,
            revision=args.lora_revision,
            expected_weights_sha256=args.lora_base_sha256,
        )
        if args.lora_base
        else None
    )

    try:
        if not DEFAULT_CONFIDENCE <= args.confidence < 1:
            raise ValueError(f"--confidence must be in [{DEFAULT_CONFIDENCE}, 1)")
        if not 0 < args.max_fp <= DEFAULT_MAX_FP:
            raise ValueError(f"--max-fp must be in (0, {DEFAULT_MAX_FP}]")
        if args.margin < 1:
            raise ValueError("--margin must be >= 1")

        if args.emit_reveals:
            bundle = emit(
                model_name=args.model,
                rounds=args.rounds,
                steps=args.steps,
                batch_size=args.batch_size,
                max_grad_norm=args.max_grad_norm,
                scale_log2=args.scale_log2,
                campaign_id=args.campaign_id,
                phase=args.phase,
                host_id=args.host_id,
                round_offset=args.round_offset,
                shard_index=args.shard_index,
                shard_count=args.shard_count,
                data_classification=args.data_classification,
                warmup_steps=args.warmup_steps,
            checkpoint=args.checkpoint,
                parameter_scale=args.parameter_scale,
                audited_steps=args.audited_steps,
                lora_base=lora_base,
            )
            write_json_artifact(
                args.emit_reveals,
                bundle,
                private=True,
                overwrite=args.overwrite,
            )
            _print_json(
                {
                    "emitted": args.emit_reveals,
                    "bundle_sha256": bundle["bundle_sha256"],
                    "phase": bundle["phase"],
                    "round_indices": bundle["round_indices"],
                    "steps": len(bundle["steps"]),
                    "host": bundle["host"],
                    "warning": (
                        "PRIVATE replay artifact: raw records/model states; "
                        "do not commit or publish"
                    ),
                }
            )
            return 0

        if args.audit_reveals:
            bundle = read_json_artifact(args.audit_reveals)
            candidate = read_json_artifact(args.candidate) if args.candidate else None
            report = build_audit_report(
                bundle,
                audit_host_id=args.host_id,
                margin=args.margin,
                evaluation_epsilon=args.epsilon,
                confidence=args.confidence,
                max_fp=args.max_fp,
                lora_base=lora_base,
                candidate=candidate,
            )
            if args.report_out:
                write_json_artifact(
                    args.report_out,
                    report,
                    private=False,
                    overwrite=args.overwrite,
                )
            _print_json(report)
            # A determinate, cross-host, runtime-compatible shard is useful
            # partial evidence even when it cannot by itself establish the
            # campaign-wide statistical bound. Finalization owns that bound;
            # same-host/runtime-mismatch/inconclusive reports return 1.
            shard_ready = bool(
                report["distinct_host_ids"]
                and report["runtime_compatible"]
                and report["inconclusive_rounds"] == 0
                and (
                    report["phase"] == "calibration"
                    or (report.get("validation") or {}).get("candidate_sha256")
                )
            )
            return 0 if shard_ready else 1

        if args.fit_calibration_reports:
            if not args.candidate_out:
                raise ValueError("--fit-calibration-reports requires --candidate-out")
            if args.validation_rounds is None:
                raise ValueError(
                    "--fit-calibration-reports requires --validation-rounds"
                )
            reports = [
                _load_verified_report(path) for path in args.fit_calibration_reports
            ]
            candidate = fit_calibration_candidate(
                reports,
                epsilon_scale=args.epsilon_scale,
                epsilon_ceiling=args.epsilon_ceiling,
                validation_rounds=args.validation_rounds,
                validation_round_offset=args.validation_round_offset,
                validation_confidence=args.confidence,
                validation_max_fp=args.max_fp,
            )
            write_json_artifact(
                args.candidate_out,
                candidate,
                private=False,
                overwrite=args.overwrite,
            )
            _print_json(candidate)
            return 0 if candidate["selection_ready"] else 1

        if args.finalize_reports:
            if not args.manifest_out:
                raise ValueError("--finalize-reports requires --manifest-out")
            if not args.policy_out:
                raise ValueError("--finalize-reports requires --policy-out")
            if not args.candidate:
                raise ValueError("--finalize-reports requires --candidate")
            reports = [_load_verified_report(path) for path in args.finalize_reports]
            manifest, policy = finalize_reports(
                reports,
                candidate=read_json_artifact(args.candidate),
                epsilon_scale=args.epsilon_scale,
                min_reexecuted_steps=args.min_reexecuted_steps,
                confidence=args.confidence,
                max_fp=args.max_fp,
                independent_validation_attested=(args.attest_independent_validation),
                production_profile_scope_attested=(
                    args.attest_production_profile_scope
                ),
                epsilon_ceiling=args.epsilon_ceiling,
            )
            write_finalization_artifacts(
                manifest_path=args.manifest_out,
                policy_path=args.policy_out,
                manifest=manifest,
                policy=policy,
                overwrite=args.overwrite,
            )
            _print_json(manifest)
            return 0 if manifest["production_eligible"] else 1

        measured_bundle = emit(
            model_name=args.model,
            rounds=args.rounds,
            steps=args.steps,
            batch_size=args.batch_size,
            max_grad_norm=args.max_grad_norm,
            scale_log2=args.scale_log2,
            campaign_id=args.campaign_id,
            phase="calibration",
            host_id=args.host_id,
            audited_steps=args.audited_steps,
            lora_base=lora_base,
            warmup_steps=args.warmup_steps,
            checkpoint=args.checkpoint,
            parameter_scale=args.parameter_scale,
        )
        deviations = audit(measured_bundle, lora_base=lora_base)
        report = summarise(deviations, scale_log2=args.scale_log2, margin=args.margin)
        report.update(
            {
                "model": _normalise_model_name(args.model),
                "rounds": args.rounds,
                "training_steps_per_round": args.steps,
                "steps_per_round": args.audited_steps,
                "single_machine": True,
                "state_regime": _state_regime(measured_bundle),
                "note": (
                    "development-only selection sample; production requires "
                    "cross-host calibration plus disjoint held-out validation"
                ),
            }
        )
        _print_json(report)
        return 0
    except (
        ArtifactError,
        OSError,
        TypeError,
        ValueError,
        OverflowError,
    ) as exc:
        print(f"calibrate_audit_epsilon: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
