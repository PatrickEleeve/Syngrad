#!/usr/bin/env python3
"""Validate FLChain deployment env files before leaving local-dev mode."""

from __future__ import annotations

import argparse
import hashlib
import json
import math
import re
import sys
from pathlib import Path
from urllib.parse import urlsplit

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "fl"))

from flchain_fl.audit_object_store_gcs import (  # noqa: E402
    _validate_gcs_bucket,
    _validate_gcs_kms_key_name,
)
from flchain_fl.runtime_profile import (  # noqa: E402
    NUMERIC_ENV_KEYS,
    runtime_profile_fingerprint,
    validate_runtime_profile,
)
from flchain_fl.transcript_audit import MAX_AUDIT_RECORDS_PER_ROUND  # noqa: E402

try:
    from scripts.check_prod_spec import (  # noqa: E402
        AUDIT_POLICY_FIELDS,
        _manifest_policy_fields,
        _strict_spec_audit_policy,
        check_spec,
    )
except ImportError:  # pragma: no cover - direct script execution
    from check_prod_spec import (  # type: ignore[no-redef]
        AUDIT_POLICY_FIELDS,
        _manifest_policy_fields,
        _strict_spec_audit_policy,
        check_spec,
    )

try:
    from scripts.calibrate_audit_epsilon import (
        CURRENT_AUDITED_STEPS_PER_ROUND,
        MANIFEST_ARTIFACT,
        MANIFEST_SCHEMA_VERSION,
    )
    from scripts.calibrate_audit_epsilon import (
        ArtifactError as CalibrationArtifactError,
    )
    from scripts.calibrate_audit_epsilon import (
        canonical_json_bytes as calibration_canonical_json_bytes,
    )
    from scripts.calibrate_audit_epsilon import (
        read_json_artifact as read_calibration_artifact,
    )
except ImportError:  # pragma: no cover - direct script execution
    from calibrate_audit_epsilon import (
        CURRENT_AUDITED_STEPS_PER_ROUND,
        MANIFEST_ARTIFACT,
        MANIFEST_SCHEMA_VERSION,
    )
    from calibrate_audit_epsilon import (
        ArtifactError as CalibrationArtifactError,
    )
    from calibrate_audit_epsilon import (
        canonical_json_bytes as calibration_canonical_json_bytes,
    )
    from calibrate_audit_epsilon import (
        read_json_artifact as read_calibration_artifact,
    )


PUBLIC_DEV_KEYS = {"//Alice", "//Bob", "//Charlie", "//Dave", "//Eve", "//Ferdie"}
DEV_SEED_NAMES = frozenset(
    {
        "alice",
        "bob",
        "charlie",
        "dave",
        "eve",
        "ferdie",
        "one",
        "two",
        "three",
        "four",
        "five",
        "six",
        "seven",
        "eight",
        "nine",
        "ten",
    }
)
DEV_PHRASE = (
    "bottom drive obey lake curtain smoke basket hold race lonely fit walk"
)
WELL_KNOWN_BIP39 = frozenset(
    {
        "test test test test test test test test test test test junk",
        "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about",
        "legal winner thank year wave sausage worth useful legal winner thank yellow",
        "letter advice cage absurd amount doctor acoustic avoid letter advice cage above",
        "zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo wrong",
    }
)
DEV_NODE_FLAGS = {
    "--alice",
    "--bob",
    "--charlie",
    "--dave",
    "--eve",
    "--ferdie",
    "--dev",
    "--unsafe-rpc-external",
    "--unsafe-force-node-key-generation",
}
#: Settings that configured the VSS proof path removed in FL protocol 9 /
#: runtime spec 44 (ADR 0055). A production env file that still sets one was
#: written for an older release, so the gate names it instead of ignoring it.
RETIRED_VSS_VARS = frozenset(
    {
        "USE_RUST_VSS",
        "FLCHAIN_ALLOW_LEGACY_VSS",
        "FLCHAIN_ALLOW_PYTHON_VSS_FALLBACK",
        "FLCHAIN_PARAMS_FILE",
        "FLCHAIN_PARAMS_HOST_PATH",
        "RSA_SETUP_TRANSCRIPT_PATH",
        "FLCHAIN_RSA_SETUP_TRANSCRIPT_PATH",
        "RSA_PARAMS_ID",
    }
)

PUBLIC_BIND_VARS = {
    "FLCHAIN_RPC_BIND_HOST",
    "FLCHAIN_P2P_BIND_HOST",
    "FLCHAIN_NODE_PROMETHEUS_BIND_HOST",
    "FLCHAIN_AGGREGATOR_BIND_HOST",
    "FLCHAIN_MONITOR_BIND_HOST",
    "FLCHAIN_PROMETHEUS_BIND_HOST",
    "FLCHAIN_GRAFANA_BIND_HOST",
}
# Admin/RPC/metrics endpoints that must stay loopback-bound in production even
# when FLCHAIN_ALLOW_PUBLIC_BIND=1 is set for P2P or TLS-protected aggregator.
INTERNAL_ONLY_BIND_VARS = {
    "FLCHAIN_RPC_BIND_HOST",
    "FLCHAIN_NODE_PROMETHEUS_BIND_HOST",
    "FLCHAIN_MONITOR_BIND_HOST",
    "FLCHAIN_PROMETHEUS_BIND_HOST",
    "FLCHAIN_GRAFANA_BIND_HOST",
}
WILDCARD_BIND_HOSTS = frozenset({"0.0.0.0", "::", "::0", "0:0:0:0:0:0:0:0", "*"})
CALIBRATED_IMAGE_RE = re.compile(r"^[^\s@]+@sha256:[0-9a-f]{64}$")
CALIBRATED_MODEL_FAMILIES = {"demo", "demo-v2", "mnist-cnn"}
MAX_DEPLOYMENT_MANIFEST_BYTES = 16 * 1024 * 1024
CALIBRATED_THREAD_VARS = (
    "OMP_NUM_THREADS",
    "MKL_NUM_THREADS",
    "OPENBLAS_NUM_THREADS",
)
AUDIT_REVEAL_ROLES = {"worker", "verifier", "operator"}
AUDIT_REVEAL_S3_REQUIRED = (
    "FLCHAIN_AUDIT_REVEAL_S3_BUCKET",
    "FLCHAIN_AUDIT_REVEAL_S3_EXPECTED_BUCKET_OWNER",
    "FLCHAIN_AUDIT_REVEAL_S3_KMS_KEY_ID",
    "FLCHAIN_AUDIT_REVEAL_S3_REGION",
    "FLCHAIN_AUDIT_REVEAL_S3_MIN_RETENTION_DAYS",
)
AUDIT_REVEAL_GCS_REQUIRED = (
    "FLCHAIN_AUDIT_REVEAL_GCS_BUCKET",
    "FLCHAIN_AUDIT_REVEAL_GCS_PROJECT_NUMBER",
    "FLCHAIN_AUDIT_REVEAL_GCS_KMS_KEY_NAME",
    "FLCHAIN_AUDIT_REVEAL_GCS_LOCATION",
    "FLCHAIN_AUDIT_REVEAL_GCS_MIN_RETENTION_DAYS",
)
AWS_ACCOUNT_ID_RE = re.compile(r"^[0-9]{12}$")
AWS_REGION_RE = re.compile(r"^[a-z]{2}(?:-gov)?-[a-z0-9-]+-[0-9]+$")
S3_BUCKET_RE = re.compile(
    r"^(?![0-9]+(?:\.[0-9]+){3}$)(?!.*\.\.)(?!.*\.-)(?!.*-\.)"
    r"[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$"
)
KMS_KEY_ARN_RE = re.compile(
    r"^arn:(?P<partition>aws(?:-[a-z0-9-]+)?):kms:"
    r"(?P<region>[a-z]{2}(?:-gov)?-[a-z0-9-]+-[0-9]+):"
    r"(?P<account>[0-9]{12}):key/(?P<key>[A-Za-z0-9-]+)$"
)
AUDIT_REVEAL_PREFIX_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._/-]*$")
THRESHOLD_UNMASK_ROLES = {"aggregator", "worker"}


def threshold_unmask_state_findings(
    env: dict[str, str],
    *,
    mode: str,
    enabled_roles: set[str] | None = None,
) -> list[str]:
    """Validate protocol-v6 activation and its distinct durable stores."""

    roles = (enabled_roles or set()) & THRESHOLD_UNMASK_ROLES
    if mode != "production" or not roles:
        return []

    findings: list[str] = []
    if env.get("FLCHAIN_THRESHOLD_UNMASK", "").strip() != "1":
        findings.append(
            "production aggregator/worker roles require FLCHAIN_THRESHOLD_UNMASK=1"
        )

    def require_absolute_private_path(key: str, *, directory: bool) -> str:
        raw = env.get(key, "").strip()
        if not raw:
            findings.append(f"production threshold unmasking requires {key}")
            return ""
        path = Path(raw)
        if not path.is_absolute() or path == Path("/") or ".." in path.parts:
            kind = "directory" if directory else "file"
            findings.append(
                f"production threshold unmasking requires {key} to be an "
                f"absolute private state {kind} path"
            )
        elif not directory and not path.name:
            findings.append(
                f"production threshold unmasking requires {key} to name a state file"
            )
        return raw

    if "worker" in roles:
        threshold_state = require_absolute_private_path(
            "FLCHAIN_THRESHOLD_UNMASK_STATE_DIR", directory=True
        )
        receipt_state = require_absolute_private_path(
            "FLCHAIN_RECEIPT_DIR", directory=True
        )
        if threshold_state and receipt_state and threshold_state == receipt_state:
            findings.append(
                "FLCHAIN_THRESHOLD_UNMASK_STATE_DIR and FLCHAIN_RECEIPT_DIR "
                "must name distinct durable directories"
            )
    if "aggregator" in roles:
        relay_state = require_absolute_private_path(
            "FLCHAIN_UNMASK_RELAY_STATE_FILE", directory=False
        )
        round_state = require_absolute_private_path(
            "FLCHAIN_AGGREGATOR_ROUND_STATE_FILE", directory=False
        )
        model_state = require_absolute_private_path(
            "AGGREGATOR_STATE_FILE", directory=False
        )
        configured = {
            key: value
            for key, value in (
                ("FLCHAIN_UNMASK_RELAY_STATE_FILE", relay_state),
                ("FLCHAIN_AGGREGATOR_ROUND_STATE_FILE", round_state),
                ("AGGREGATOR_STATE_FILE", model_state),
            )
            if value
        }
        if len(set(configured.values())) != len(configured):
            findings.append(
                "FLCHAIN_UNMASK_RELAY_STATE_FILE, "
                "FLCHAIN_AGGREGATOR_ROUND_STATE_FILE, and AGGREGATOR_STATE_FILE "
                "must name distinct durable files"
            )
    return findings


def calibrated_profile_findings(
    env: dict[str, str], *, base_dir: Path | None = None
) -> list[str]:
    """Validate the production worker/verifier runtime frozen by calibration.

    Node-only production envs remain valid. Any enabled worker or verifier is
    unconditionally gated: letting the role's own PoTT flag activate this
    check would let a deployment bypass the check by setting that flag to 0.
    """

    declared_profiles = "COMPOSE_PROFILES" in env
    profiles = {
        profile.strip()
        for profile in env.get("COMPOSE_PROFILES", "").split(",")
        if profile.strip()
    }
    worker_enabled = not declared_profiles or "worker" in profiles
    verifier_enabled = not declared_profiles or "verifier" in profiles
    if not worker_enabled and not verifier_enabled:
        return []

    image = env.get("FLCHAIN_CAL_IMAGE", "").strip()
    findings: list[str] = []
    manifest_runtime_profile: dict[str, object] | None = None
    manifest_for_policy: dict[str, object] | None = None
    if not CALIBRATED_IMAGE_RE.fullmatch(image):
        findings.append(
            "FLCHAIN_CAL_IMAGE must be an immutable image reference ending in "
            "@sha256:<64 lowercase hex characters>"
        )

    manifest_value = env.get("FLCHAIN_CALIBRATION_MANIFEST", "").strip()
    if not manifest_value:
        findings.append("calibrated production requires FLCHAIN_CALIBRATION_MANIFEST")
    else:
        manifest_path = Path(manifest_value)
        if not manifest_path.is_absolute():
            manifest_path = (base_dir or Path.cwd()) / manifest_path
        try:
            manifest_size = manifest_path.stat().st_size
            if manifest_size > MAX_DEPLOYMENT_MANIFEST_BYTES:
                raise ValueError(
                    "manifest exceeds the 16 MiB deployment-validation limit"
                )
            with manifest_path.open("rb") as handle:
                if handle.read(2) == b"\x1f\x8b":
                    raise ValueError(
                        "compressed calibration manifests are not accepted by "
                        "the deployment gate"
                    )
            manifest = read_calibration_artifact(manifest_path)
        except (CalibrationArtifactError, OSError, ValueError) as exc:
            findings.append(f"calibration manifest could not be validated: {exc}")
        else:
            manifest_for_policy = manifest
            try:
                canonical_manifest = calibration_canonical_json_bytes(manifest)
                if manifest_path.read_bytes() != canonical_manifest:
                    findings.append(
                        "calibration manifest must use canonical JSON serialization"
                    )
            except (
                OSError,
                TypeError,
                ValueError,
                RecursionError,
                OverflowError,
            ) as exc:
                findings.append(
                    f"calibration manifest is not finite canonical JSON: {exc}"
                )
            if manifest.get("artifact") != MANIFEST_ARTIFACT:
                findings.append("calibration manifest artifact type is invalid")
            if manifest.get("schema_version") != MANIFEST_SCHEMA_VERSION:
                findings.append("calibration manifest schema_version is unsupported")
            if manifest.get("production_eligible") is not True:
                findings.append(
                    "calibration manifest must set production_eligible=true"
                )
            if manifest.get("blockers") != []:
                findings.append("calibration manifest blockers must be empty")

            claimed_hash = manifest.get("calibration_manifest_sha256")
            payload = {
                key: value
                for key, value in manifest.items()
                if key != "calibration_manifest_sha256"
            }
            try:
                expected_hash = hashlib.sha256(
                    calibration_canonical_json_bytes(payload)
                ).hexdigest()
            except (TypeError, ValueError, RecursionError, OverflowError) as exc:
                findings.append(
                    f"calibration manifest is not finite canonical JSON: {exc}"
                )
                expected_hash = None
            if (
                not isinstance(claimed_hash, str)
                or not re.fullmatch(r"[0-9a-f]{64}", claimed_hash)
                or claimed_hash != expected_hash
            ):
                findings.append(
                    "calibration_manifest_sha256 does not match canonical manifest"
                )

            runtime_profile = manifest.get("runtime_profile")
            if not isinstance(runtime_profile, dict):
                findings.append(
                    "calibration manifest runtime_profile must be an object"
                )
            else:
                try:
                    validate_runtime_profile(runtime_profile)
                except (TypeError, ValueError, OverflowError, RecursionError) as exc:
                    findings.append(
                        f"calibration manifest runtime_profile is invalid: {exc}"
                    )
                else:
                    manifest_runtime_profile = runtime_profile
                if runtime_profile.get("container_image") != image:
                    findings.append(
                        "calibration manifest runtime_profile.container_image must equal "
                        "FLCHAIN_CAL_IMAGE"
                    )
                if runtime_profile.get("scale_log2") != 16:
                    findings.append(
                        "calibration manifest runtime_profile.scale_log2 must "
                        "equal the production worker default 16"
                    )

                numeric_environment = runtime_profile.get("numeric_environment")
                expected_numeric_environment = {
                    key: "1" for key in CALIBRATED_THREAD_VARS
                }
                if numeric_environment != expected_numeric_environment:
                    findings.append(
                        "calibration manifest runtime_profile numerical environment "
                        "must contain exactly OMP_NUM_THREADS=1, "
                        "MKL_NUM_THREADS=1, and OPENBLAS_NUM_THREADS=1"
                    )

                try:
                    expected_runtime_fingerprint = runtime_profile_fingerprint(
                        runtime_profile
                    )
                except (
                    TypeError,
                    ValueError,
                    OverflowError,
                    RecursionError,
                ) as exc:
                    findings.append(
                        "calibration manifest runtime fingerprint could not be "
                        f"derived: {exc}"
                    )
                else:
                    if (
                        manifest.get("model_runtime_fingerprint")
                        != expected_runtime_fingerprint
                    ):
                        findings.append(
                            "calibration manifest model_runtime_fingerprint must "
                            "match runtime_profile"
                        )

            training_steps = manifest.get("training_steps_per_round")
            if type(training_steps) is not int or not 0 < training_steps <= 0xFFFFFFFF:
                findings.append(
                    "calibration manifest training_steps_per_round must be a "
                    "positive u32 integer"
                )
            audited_steps = manifest.get("audited_steps_per_round")
            if audited_steps != CURRENT_AUDITED_STEPS_PER_ROUND:
                findings.append(
                    "calibration manifest audited_steps_per_round must equal "
                    f"the current runtime value {CURRENT_AUDITED_STEPS_PER_ROUND}"
                )

    spec_value = env.get("FLCHAIN_CHAIN_SPEC_HOST_PATH", "").strip()
    if manifest_for_policy is not None and spec_value:
        spec_path = Path(spec_value)
        if not spec_path.is_absolute():
            spec_path = (base_dir or Path.cwd()) / spec_path
        try:
            if spec_path.stat().st_size > 64 * 1024 * 1024:
                raise ValueError("chain spec exceeds the 64 MiB preflight limit")
            spec = json.loads(spec_path.read_text(encoding="utf-8"))
            if not isinstance(spec, dict):
                raise ValueError("chain spec root must be an object")
        except (OSError, ValueError, json.JSONDecodeError) as exc:
            findings.append(f"chain spec audit policy could not be read: {exc}")
        else:
            policy_violations: list[str] = []
            expected_policy = _manifest_policy_fields(
                manifest_for_policy, policy_violations
            )
            actual_policy = _strict_spec_audit_policy(spec, policy_violations)
            claimed_hash = manifest_for_policy.get("calibration_manifest_sha256")
            if (
                expected_policy is not None
                and isinstance(claimed_hash, str)
                and re.fullmatch(r"[0-9a-f]{64}", claimed_hash)
            ):
                expected_policy["calibrationManifestHash"] = list(
                    bytes.fromhex(claimed_hash)
                )
            for violation in policy_violations:
                findings.append(f"chain spec/calibration mismatch: {violation}")
            if expected_policy is not None and actual_policy is not None:
                for field in AUDIT_POLICY_FIELDS:
                    if actual_policy.get(field) != expected_policy.get(field):
                        findings.append(
                            "chain spec genesis audit policy "
                            f"{field} does not match the calibration manifest"
                        )

    required_pott_flags = []
    if worker_enabled:
        required_pott_flags.append("FLCHAIN_POTT")
    if verifier_enabled:
        required_pott_flags.append("VERIFIER_POTT")
    for key in required_pott_flags:
        if env.get(key) != "1":
            findings.append(f"calibrated production mode requires {key}=1")
    if worker_enabled:
        # ADR 0046: an audit FAILs a round that did not start from the
        # chain-anchored global model, so the worker must be able to verify it.
        if not (
            env.get("FLCHAIN_GLOBAL_DA_URL", "").strip()
            or env.get("FLCHAIN_GLOBAL_DA_DIR", "").strip()
        ):
            findings.append(
                "calibrated production worker requires FLCHAIN_GLOBAL_DA_URL or "
                "FLCHAIN_GLOBAL_DA_DIR (global-model checkpoint replica)"
            )
        if env.get("FLCHAIN_PULL_GLOBAL", "1").strip().lower() in {
            "0",
            "false",
            "no",
            "off",
        }:
            findings.append(
                "calibrated production worker cannot disable FLCHAIN_PULL_GLOBAL"
            )

    worker_model = env.get("WORKER_MODEL", "").strip()
    verifier_model = env.get("VERIFIER_EVAL_MODEL", "").strip()
    if worker_enabled and worker_model not in CALIBRATED_MODEL_FAMILIES:
        findings.append(
            "calibrated production WORKER_MODEL must be one of: "
            + ", ".join(sorted(CALIBRATED_MODEL_FAMILIES))
        )
    if verifier_enabled and verifier_model not in CALIBRATED_MODEL_FAMILIES:
        findings.append(
            "calibrated production VERIFIER_EVAL_MODEL must be one of: "
            + ", ".join(sorted(CALIBRATED_MODEL_FAMILIES))
        )
    if (
        worker_enabled
        and verifier_enabled
        and worker_model
        and verifier_model
        and worker_model != verifier_model
    ):
        findings.append("WORKER_MODEL and VERIFIER_EVAL_MODEL must match exactly")

    for key in CALIBRATED_THREAD_VARS:
        if env.get(key) != "1":
            findings.append(f"calibrated CPU profile requires {key}=1")

    required_integers = []
    if worker_enabled:
        required_integers.extend(("LOCAL_STEPS", "BATCH_SIZE"))
    if verifier_enabled:
        required_integers.append("VERIFIER_EVAL_BATCH_SIZE")
    for key in required_integers:
        raw = env.get(key, "")
        try:
            value = int(raw)
        except ValueError:
            value = 0
        if not raw or value <= 0 or str(value) != raw:
            findings.append(f"calibrated production requires positive integer {key}")

    if (
        worker_enabled
        and verifier_enabled
        and env.get("BATCH_SIZE")
        and env.get("VERIFIER_EVAL_BATCH_SIZE")
        and env["BATCH_SIZE"] != env["VERIFIER_EVAL_BATCH_SIZE"]
    ):
        findings.append("BATCH_SIZE and VERIFIER_EVAL_BATCH_SIZE must match exactly")

    max_grad_norm = env.get("MAX_GRADIENT_NORM", "")
    try:
        parsed_max_grad_norm = float(max_grad_norm)
    except ValueError:
        parsed_max_grad_norm = math.nan
    if (
        not max_grad_norm
        or not math.isfinite(parsed_max_grad_norm)
        or parsed_max_grad_norm <= 0
    ):
        findings.append(
            "calibrated production requires finite positive MAX_GRADIENT_NORM"
        )

    if manifest_runtime_profile is not None:
        active_models = [
            model
            for enabled, model in (
                (worker_enabled, worker_model),
                (verifier_enabled, verifier_model),
            )
            if enabled
        ]
        if any(
            manifest_runtime_profile.get("model") != model for model in active_models
        ):
            findings.append(
                "WORKER_MODEL/VERIFIER_EVAL_MODEL must equal the calibration "
                "manifest runtime profile model"
            )
        active_batch_sizes: list[int] = []
        for enabled, key in (
            (worker_enabled, "BATCH_SIZE"),
            (verifier_enabled, "VERIFIER_EVAL_BATCH_SIZE"),
        ):
            if enabled:
                try:
                    active_batch_sizes.append(int(env.get(key, "")))
                except ValueError:
                    active_batch_sizes.append(0)
        if any(
            manifest_runtime_profile.get("batch_size") != batch_size
            for batch_size in active_batch_sizes
        ):
            findings.append(
                "BATCH_SIZE/VERIFIER_EVAL_BATCH_SIZE must equal the calibration "
                "manifest runtime profile batch_size"
            )
        audited_steps = manifest.get("audited_steps_per_round")
        if (
            type(audited_steps) is int
            and type(manifest_runtime_profile.get("batch_size")) is int
            and audited_steps * manifest_runtime_profile["batch_size"]
            > MAX_AUDIT_RECORDS_PER_ROUND
        ):
            findings.append(
                "calibrated audited steps * batch_size exceeds the transcript "
                f"reveal limit {MAX_AUDIT_RECORDS_PER_ROUND}"
            )
        try:
            profile_max_grad_norm = float(
                manifest_runtime_profile.get("max_grad_norm", math.nan)
            )
        except (TypeError, ValueError, OverflowError):
            profile_max_grad_norm = math.nan
        if (
            math.isfinite(parsed_max_grad_norm)
            and profile_max_grad_norm != parsed_max_grad_norm
        ):
            findings.append(
                "MAX_GRADIENT_NORM must equal the calibration manifest runtime "
                "profile max_grad_norm"
            )
        numeric_environment = {key: env[key] for key in NUMERIC_ENV_KEYS if key in env}
        if manifest_runtime_profile.get("numeric_environment") != numeric_environment:
            findings.append(
                "numerical environment must exactly match the calibration manifest "
                "runtime profile"
            )
        if worker_enabled:
            try:
                local_steps = int(env.get("LOCAL_STEPS", ""))
            except ValueError:
                local_steps = 0
            if manifest.get("training_steps_per_round") != local_steps:
                findings.append(
                    "LOCAL_STEPS must equal the calibration manifest "
                    "training_steps_per_round"
                )

    for key in (
        "VERIFIER_POTT_EPSILON",
        "FLCHAIN_DEV_ALLOW_LOCAL_EPSILON",
    ):
        if env.get(key, "").strip():
            findings.append(
                f"calibrated production forbids local epsilon override {key}"
            )

    return findings


def _is_truthy(value: str | None) -> bool:
    return (value or "").strip().lower() in {"1", "true", "yes", "on"}


def _normalized_mnemonic_prefix(uri: str) -> str:
    idx = uri.find("//")
    if idx != -1:
        stem = uri[:idx]
    elif " " in uri:
        stem = uri.split("/", 1)[0]
    else:
        stem = uri
    return " ".join(stem.split()).lower()


def _is_degenerate_hex_seed(uri: str) -> bool:
    stem = uri.strip().split("/", 1)[0].strip()
    if not stem.lower().startswith("0x"):
        return False
    hex_body = stem[2:]
    if len(hex_body) != 64:
        return False
    try:
        raw = bytes.fromhex(hex_body)
    except ValueError:
        return False
    if len(raw) != 32:
        return False
    # All identical bytes (0x00..00, 0x11..11, ...) or the well-known dev
    # node key 0x00..01.
    return all(b == raw[0] for b in raw) or raw == (b"\x00" * 31 + b"\x01")


def _dev_seed_reason(uri: str) -> str | None:
    """Return a reason if *uri* is a public dev key, BIP39 vector, or degenerate hex seed."""
    trimmed = uri.strip()
    if not trimmed:
        return None
    if trimmed.startswith("//") or trimmed.lower() in {k.lower() for k in PUBLIC_DEV_KEYS}:
        return "public_dev_key"
    if trimmed.lower() in DEV_SEED_NAMES:
        return "public_dev_seed_name"
    mnemonic = _normalized_mnemonic_prefix(trimmed)
    if mnemonic == DEV_PHRASE:
        return "dev_phrase"
    if mnemonic in WELL_KNOWN_BIP39:
        return "bip39_test_vector"
    if _is_degenerate_hex_seed(trimmed):
        return "degenerate_hex_seed"
    return None


def _parse_env_value(raw_value: str, *, path: Path, line_no: int, key: str) -> str:
    val = raw_value.strip()
    if not val:
        return ""
    if val[0] in {'"', "'"}:
        quote = val[0]
        if quote == "'":
            end_idx = val.find("'", 1)
            if end_idx == -1:
                raise SystemExit(
                    f"{path}:{line_no}: unterminated or mixed quotes for {key}"
                )
            content = val[1:end_idx]
            rest = val[end_idx + 1 :].strip()
        else:
            chars: list[str] = []
            idx = 1
            end_idx = -1
            while idx < len(val):
                ch = val[idx]
                if ch == "\\" and idx + 1 < len(val) and val[idx + 1] in {'"', "\\"}:
                    chars.append(val[idx + 1])
                    idx += 2
                    continue
                if ch == '"':
                    end_idx = idx
                    break
                chars.append(ch)
                idx += 1
            if end_idx == -1:
                raise SystemExit(
                    f"{path}:{line_no}: unterminated or mixed quotes for {key}"
                )
            content = "".join(chars)
            rest = val[end_idx + 1 :].strip()
        if rest and not rest.startswith("#"):
            raise SystemExit(
                f"{path}:{line_no}: trailing characters or mixed quotes for {key}"
            )
        return content

    if val.startswith("#"):
        return ""
    # Strip unquoted inline comments preceded by whitespace (docker-compose/.env semantics).
    unquoted = re.split(r"\s+#", val, maxsplit=1)[0].rstrip()
    if unquoted.endswith('"') or unquoted.endswith("'"):
        raise SystemExit(f"{path}:{line_no}: mixed or unbalanced quotes for {key}")
    return unquoted


def _load_env_with_duplicates(path: Path) -> tuple[dict[str, str], list[tuple[int, str]]]:
    values: dict[str, str] = {}
    identical_duplicates: list[tuple[int, str]] = []
    for line_no, raw_line in enumerate(
        path.read_text(encoding="utf-8").splitlines(), start=1
    ):
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        if not re.match(r"^[A-Za-z_][A-Za-z0-9_]*=", line):
            raise SystemExit(f"{path}:{line_no}: expected KEY=value")
        key, raw_value = line.split("=", 1)
        parsed = _parse_env_value(raw_value, path=path, line_no=line_no, key=key)
        if key in values:
            if values[key] != parsed:
                raise SystemExit(
                    f"{path}:{line_no}: duplicate key {key} shadows previous value"
                )
            identical_duplicates.append((line_no, key))
            continue
        values[key] = parsed
    return values, identical_duplicates


def load_env(path: Path) -> dict[str, str]:
    values, _duplicates = _load_env_with_duplicates(path)
    return values


def production_chain_spec_findings(env: dict[str, str]) -> list[str]:
    """Structurally validate the exact host file mounted into the node.

    Compose mounts ``FLCHAIN_CHAIN_SPEC_HOST_PATH`` at the fixed container
    path checked separately in ``main``.  Validating that host file closes the
    gap where a production env could point the container at an unchecked spec
    while the calibration-only audit-policy check remained inactive.
    """

    raw_path = env.get("FLCHAIN_CHAIN_SPEC_HOST_PATH", "").strip()
    if not raw_path:
        return []
    path = Path(raw_path)
    if not path.is_absolute() or not path.is_file():
        # The mount validation emits the actionable path finding.
        return []
    try:
        if path.stat().st_size > 64 * 1024 * 1024:
            raise ValueError("chain spec exceeds the 64 MiB preflight limit")
        spec = json.loads(path.read_text(encoding="utf-8"))
        if not isinstance(spec, dict):
            raise ValueError("chain spec root must be an object")
        violations, _warnings = check_spec(spec)
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        return [f"production chain spec could not be validated: {exc}"]
    return [f"production chain spec violation: {item}" for item in violations]


def _gcs_audit_reveal_findings(env: dict[str, str]) -> list[str]:
    findings: list[str] = []
    for key in AUDIT_REVEAL_GCS_REQUIRED:
        if not env.get(key, "").strip():
            findings.append(f"production GCS audit reveals require {key}")

    bucket = env.get("FLCHAIN_AUDIT_REVEAL_GCS_BUCKET", "").strip()
    if bucket:
        try:
            _validate_gcs_bucket(bucket)
        except ValueError as exc:
            findings.append(f"FLCHAIN_AUDIT_REVEAL_GCS_BUCKET: {exc}")
    project = env.get("FLCHAIN_AUDIT_REVEAL_GCS_PROJECT_NUMBER", "").strip()
    if project and not re.fullmatch(r"[0-9]+", project):
        findings.append("FLCHAIN_AUDIT_REVEAL_GCS_PROJECT_NUMBER must be numeric")
    kms = env.get("FLCHAIN_AUDIT_REVEAL_GCS_KMS_KEY_NAME", "").strip()
    location = env.get("FLCHAIN_AUDIT_REVEAL_GCS_LOCATION", "").strip()
    if location and not re.fullmatch(r"[a-z][a-z0-9-]*", location):
        findings.append("FLCHAIN_AUDIT_REVEAL_GCS_LOCATION must be an explicit GCS location")
    if kms:
        try:
            match = _validate_gcs_kms_key_name(kms)
        except ValueError as exc:
            findings.append(f"FLCHAIN_AUDIT_REVEAL_GCS_KMS_KEY_NAME: {exc}")
        else:
            if location and match.group("location") != location:
                findings.append(
                    "audit reveal KMS key location must equal FLCHAIN_AUDIT_REVEAL_GCS_LOCATION"
                )
    retention = env.get("FLCHAIN_AUDIT_REVEAL_GCS_MIN_RETENTION_DAYS", "").strip()
    if retention and (
        not re.fullmatch(r"[1-9][0-9]{0,3}", retention) or int(retention) > 3650
    ):
        findings.append(
            "FLCHAIN_AUDIT_REVEAL_GCS_MIN_RETENTION_DAYS must be a canonical integer in 1..3650"
        )
    prefix = env.get("FLCHAIN_AUDIT_REVEAL_GCS_PREFIX", "audit-reveals").strip().strip("/")
    if (
        not prefix
        or not AUDIT_REVEAL_PREFIX_RE.fullmatch(prefix)
        or "//" in prefix
        or any(part in {"", ".", ".."} for part in prefix.split("/"))
    ):
        findings.append("FLCHAIN_AUDIT_REVEAL_GCS_PREFIX is unsafe")
    for key, value in env.items():
        if key.startswith("FLCHAIN_AUDIT_REVEAL_S3_") and value.strip():
            findings.append(f"GCS audit reveals must not configure inactive S3 variable {key}")
    return findings


def _audit_reveal_auth_findings(env: dict[str, str], backend: str) -> list[str]:
    findings: list[str] = []
    require_auth = env.get("FLCHAIN_AUDIT_REVEAL_REQUIRE_AUTH", "").strip()
    if require_auth and require_auth != "1":
        findings.append(
            f"production {backend.upper()} audit reveals require "
            "FLCHAIN_AUDIT_REVEAL_REQUIRE_AUTH=1 when explicitly configured"
        )
    configured_genesis = (
        env.get("FLCHAIN_AUDIT_REVEAL_GENESIS_HASH", "").strip().removeprefix("0x")
    )
    if configured_genesis and not re.fullmatch(r"[0-9a-fA-F]{64}", configured_genesis):
        findings.append("FLCHAIN_AUDIT_REVEAL_GENESIS_HASH must be 32-byte hex when set")
    return findings


def audit_reveal_store_findings(
    env: dict[str, str],
    *,
    mode: str,
    enabled_roles: set[str] | None = None,
) -> list[str]:
    """Validate the remote audit-reveal trust boundary.

    A POSIX mailbox is only a single-host rehearsal. Production worker,
    verifier and janitor roles must instead select the authenticated s3 or gcs
    adapter explicitly and pin its owner, location and customer-managed KMS
    key. Live S3 bucket controls are checked separately by
    ``scripts/check_audit_reveal_s3.py``; this preflight rejects incomplete or
    internally inconsistent configuration before a process starts.
    """

    findings: list[str] = []
    backend = env.get("FLCHAIN_AUDIT_REVEAL_STORE", "").strip().lower()
    local_directory = env.get("FLCHAIN_DP_AUDIT_REVEAL_DIR", "").strip()
    local_selected = backend == "local" or (not backend and bool(local_directory))

    if backend and backend not in {"local", "s3", "gcs"}:
        findings.append("FLCHAIN_AUDIT_REVEAL_STORE must be exactly local, s3 or gcs")

    if local_selected:
        if env.get("FLCHAIN_SINGLE_HOST_REHEARSAL") != "1":
            findings.append(
                "local audit reveals require FLCHAIN_SINGLE_HOST_REHEARSAL=1"
            )
        if not local_directory:
            findings.append(
                "FLCHAIN_AUDIT_REVEAL_STORE=local requires FLCHAIN_DP_AUDIT_REVEAL_DIR"
            )

    production_reveal_roles = bool(
        mode == "production" and (enabled_roles or set()) & AUDIT_REVEAL_ROLES
    )
    if not production_reveal_roles:
        return findings

    if backend not in {"s3", "gcs"}:
        findings.append(
            "production worker/verifier/operator roles require "
            "FLCHAIN_AUDIT_REVEAL_STORE=s3 or gcs; a local mailbox is rehearsal-only "
            "and cannot be claimed as production"
        )
        return findings
    if env.get("FLCHAIN_SINGLE_HOST_REHEARSAL") == "1":
        findings.append(
            f"production {backend.upper()} audit reveals must not set FLCHAIN_SINGLE_HOST_REHEARSAL=1"
        )

    if backend == "gcs":
        return (
            findings
            + _gcs_audit_reveal_findings(env)
            + _audit_reveal_auth_findings(env, backend)
        )

    for key in AUDIT_REVEAL_S3_REQUIRED:
        if not env.get(key, "").strip():
            findings.append(f"production S3 audit reveals require {key}")

    bucket = env.get("FLCHAIN_AUDIT_REVEAL_S3_BUCKET", "").strip()
    if bucket and not S3_BUCKET_RE.fullmatch(bucket):
        findings.append(
            "FLCHAIN_AUDIT_REVEAL_S3_BUCKET must be a lowercase DNS-compatible "
            "S3 bucket name"
        )

    owner = env.get("FLCHAIN_AUDIT_REVEAL_S3_EXPECTED_BUCKET_OWNER", "").strip()
    if owner and not AWS_ACCOUNT_ID_RE.fullmatch(owner):
        findings.append(
            "FLCHAIN_AUDIT_REVEAL_S3_EXPECTED_BUCKET_OWNER must be a 12-digit "
            "AWS account ID"
        )

    region = env.get("FLCHAIN_AUDIT_REVEAL_S3_REGION", "").strip()
    if region and not AWS_REGION_RE.fullmatch(region):
        findings.append("FLCHAIN_AUDIT_REVEAL_S3_REGION must be an explicit AWS region")

    kms_key_id = env.get("FLCHAIN_AUDIT_REVEAL_S3_KMS_KEY_ID", "").strip()
    kms_match = KMS_KEY_ARN_RE.fullmatch(kms_key_id) if kms_key_id else None
    if kms_key_id and kms_match is None:
        findings.append(
            "FLCHAIN_AUDIT_REVEAL_S3_KMS_KEY_ID must be a customer-managed KMS key ARN"
        )
    elif kms_match is not None:
        if owner and kms_match.group("account") != owner:
            findings.append(
                "audit reveal KMS key account must equal the expected bucket owner"
            )
        if region and kms_match.group("region") != region:
            findings.append(
                "audit reveal KMS key region must equal FLCHAIN_AUDIT_REVEAL_S3_REGION"
            )

    raw_retention = env.get("FLCHAIN_AUDIT_REVEAL_S3_MIN_RETENTION_DAYS", "").strip()
    if raw_retention:
        try:
            retention_days = int(raw_retention)
        except ValueError:
            retention_days = 0
        if (
            retention_days < 1
            or retention_days > 3650
            or str(retention_days) != raw_retention
        ):
            findings.append(
                "FLCHAIN_AUDIT_REVEAL_S3_MIN_RETENTION_DAYS must be a canonical "
                "integer in 1..3650"
            )

    prefix = (
        env.get("FLCHAIN_AUDIT_REVEAL_S3_PREFIX", "audit-reveals").strip().strip("/")
    )
    if (
        not prefix
        or not AUDIT_REVEAL_PREFIX_RE.fullmatch(prefix)
        or "//" in prefix
        or any(part in {"", ".", ".."} for part in prefix.split("/"))
    ):
        findings.append("FLCHAIN_AUDIT_REVEAL_S3_PREFIX is unsafe")

    endpoint = env.get("FLCHAIN_AUDIT_REVEAL_S3_ENDPOINT", "").strip()
    if endpoint:
        parsed = urlsplit(endpoint)
        if (
            parsed.scheme.lower() != "https"
            or not parsed.hostname
            or parsed.path not in {"", "/"}
            or any((parsed.username, parsed.password, parsed.query, parsed.fragment))
        ):
            findings.append(
                "FLCHAIN_AUDIT_REVEAL_S3_ENDPOINT must be an HTTPS origin "
                "without credentials, query or fragment"
            )
        ca_bundle = env.get("FLCHAIN_AUDIT_REVEAL_S3_CA_BUNDLE", "").strip()
        if not ca_bundle:
            findings.append(
                "a custom audit reveal S3 endpoint requires "
                "FLCHAIN_AUDIT_REVEAL_S3_CA_BUNDLE"
            )
        else:
            ca_path = Path(ca_bundle)
            if not ca_path.is_absolute():
                findings.append(
                    "FLCHAIN_AUDIT_REVEAL_S3_CA_BUNDLE must be an absolute path"
                )
            elif not ca_path.is_file():
                findings.append("FLCHAIN_AUDIT_REVEAL_S3_CA_BUNDLE file does not exist")
        findings.append(
            "production validation does not certify custom S3-compatible "
            "endpoint conditional-write/current-version policy semantics; "
            "independent acceptance is required and fake/MinIO tests are not "
            "production equivalence evidence"
        )

    return findings + _audit_reveal_auth_findings(env, backend)


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Validate FLChain deployment env files"
    )
    parser.add_argument("env_file", type=Path)
    parser.add_argument(
        "--mode",
        choices=("local", "devnet", "production"),
        default=None,
        help="Override FLCHAIN_DEPLOYMENT_MODE from the env file",
    )
    args = parser.parse_args()

    env, identical_duplicates = _load_env_with_duplicates(args.env_file)
    findings: list[str] = []
    declared_mode = env.get("FLCHAIN_DEPLOYMENT_MODE")
    if declared_mode is not None and declared_mode not in {
        "local",
        "devnet",
        "production",
    }:
        findings.append(
            "FLCHAIN_DEPLOYMENT_MODE must be exactly local, devnet, or production"
        )
    if args.mode == "production" and declared_mode != "production":
        findings.append(
            "--mode production requires the env file to declare "
            "FLCHAIN_DEPLOYMENT_MODE=production"
        )
    elif (
        args.mode is not None
        and declared_mode is not None
        and declared_mode != args.mode
    ):
        findings.append(
            "--mode must not contradict FLCHAIN_DEPLOYMENT_MODE in the env file"
        )
    mode = args.mode or declared_mode or "local"

    if env.get("DEBIAN_MIRROR", "").strip().lower().startswith("http://"):
        findings.append("DEBIAN_MIRROR must use HTTPS")
    if env.get("DEBIAN_SECURITY_MIRROR", "").strip().lower().startswith("http://"):
        findings.append("DEBIAN_SECURITY_MIRROR must use HTTPS")

    if mode != "production":
        findings.extend(audit_reveal_store_findings(env, mode=mode, enabled_roles=None))

    if mode == "production":
        for line_no, dup_key in identical_duplicates:
            findings.append(
                f"production env file must not repeat key {dup_key} (line {line_no})"
            )
        profiles_declared = "COMPOSE_PROFILES" in env
        compose_profiles = {
            profile.strip()
            for profile in env.get("COMPOSE_PROFILES", "").split(",")
            if profile.strip()
        }
        # Backward-compatible direct use (no COMPOSE_PROFILES key) validates
        # the complete stack. An explicitly empty value is a node-only host.
        enabled_roles = (
            compose_profiles
            if profiles_declared
            else {"aggregator", "worker", "verifier", "leader", "operator"}
        )
        findings.extend(
            audit_reveal_store_findings(
                env,
                mode=mode,
                enabled_roles=enabled_roles,
            )
        )
        findings.extend(
            threshold_unmask_state_findings(
                env,
                mode=mode,
                enabled_roles=enabled_roles,
            )
        )
        raw_node_args = env.get("FLCHAIN_NODE_EXTRA_ARGS", "").split()
        node_args_lower = {arg.lower() for arg in raw_node_args}
        bad_flags = sorted(node_args_lower & DEV_NODE_FLAGS)
        if bad_flags:
            findings.append(
                f"production mode rejects local node flags: {', '.join(bad_flags)}"
            )
        for idx, token in enumerate(raw_node_args):
            lower_tok = token.lower()
            if lower_tok in {"--rpc-cors=all", "--rpc-cors=*"} or (
                lower_tok == "--rpc-cors"
                and idx + 1 < len(raw_node_args)
                and raw_node_args[idx + 1].lower() in {"all", "*"}
            ):
                findings.append(
                    "production mode rejects permissive --rpc-cors in FLCHAIN_NODE_EXTRA_ARGS"
                )
        if env.get("FLCHAIN_CHAIN_SPEC", "").strip() != "/spec/chain-raw.json":
            findings.append(
                "production mode requires "
                "FLCHAIN_CHAIN_SPEC=/spec/chain-raw.json exactly"
            )
        if env.get("FLCHAIN_RPC_METHODS", "Safe").strip().lower() == "unsafe":
            findings.append("production mode rejects FLCHAIN_RPC_METHODS=Unsafe")
        rpc_cors = env.get("FLCHAIN_RPC_CORS", "").strip()
        cors_parts = {part.strip().lower() for part in rpc_cors.split(",") if part.strip()}
        if not rpc_cors:
            findings.append(
                "production mode requires an explicit trusted FLCHAIN_RPC_CORS origin"
            )
        elif rpc_cors.lower() == "all" or "all" in cors_parts or "*" in cors_parts:
            findings.append("production mode rejects FLCHAIN_RPC_CORS=all")
        if _is_truthy(env.get("CHAIN_ALLOW_DEV_KEYS")):
            findings.append("production mode rejects CHAIN_ALLOW_DEV_KEYS=1")
        if _is_truthy(env.get("FLCHAIN_ALLOW_INSECURE_GRPC")):
            findings.append("production mode rejects plaintext gRPC opt-in")
        if _is_truthy(env.get("FLCHAIN_ALLOW_INSECURE_UNMASK")):
            findings.append("production mode rejects insecure DH unmask shares")
        if _is_truthy(env.get("FLCHAIN_TRUST_WORKER_SHARD")):
            findings.append(
                "production mode rejects worker-declared shard override "
                "(FLCHAIN_TRUST_WORKER_SHARD)"
            )
        for key in sorted(RETIRED_VSS_VARS & env.keys()):
            findings.append(
                f"{key} was retired with VSS in FL protocol 9 (ADR 0055); remove it"
            )
        worker_state_keys = []
        if "worker" in enabled_roles:
            worker_state_keys.extend(("FLCHAIN_DP_STATE_FILE", "FLCHAIN_VRF_SEED_FILE"))
        if "operator" in enabled_roles:
            worker_state_keys.append("OPERATOR_AUDIT_CLEANUP_STATE")
        for key in worker_state_keys:
            if not env.get(key):
                findings.append(f"production mode requires {key}")
        for key in (
            "CHAIN_SIGNER_URI",
            "CHAIN_SUDO_URI",
            "VERIFIER_SIGNER_URI",
            "AGGREGATOR_SIGNER_URI",
            "OPERATOR_SIGNER_URI",
            "FAUCET_SIGNER_URI",
        ):
            uri = env.get(key)
            if not uri:
                continue
            reason = _dev_seed_reason(uri)
            if reason == "public_dev_key":
                findings.append(f"production mode rejects public dev key {key}={uri}")
            elif reason is not None:
                findings.append(
                    f"production mode rejects public/degenerate seed ({reason}) for {key} "
                    "(value redacted)"
                )

        if compose_profiles & {"multi-worker", "multiworker"}:
            findings.append(
                "production mode rejects the dev-only multi-worker profile; "
                "deploy one production worker service per generated host"
            )
        if _is_truthy(env.get("OPERATOR_RESOLVE_AUDITS")):
            findings.append(
                "production operator must not consume the verifier committee reveal"
            )
        data_plane_profiles = enabled_roles & {"aggregator", "worker", "leader"}
        if data_plane_profiles and len(env.get("AGGREGATOR_AUTH_TOKEN", "")) < 32:
            findings.append(
                "production aggregator/worker roles require an "
                "AGGREGATOR_AUTH_TOKEN of at least 32 characters"
            )

        def require_absolute_host_file(key: str) -> None:
            raw_path = env.get(key, "").strip()
            if not raw_path:
                findings.append(f"production role requires {key}")
                return
            path = Path(raw_path)
            if not path.is_absolute():
                findings.append(f"production role requires absolute {key}")
            elif not path.is_file():
                findings.append(f"production role file does not exist: {key}")

        # The node is unprofiled in both Compose topologies, so a
        # validator-only host legitimately has an empty COMPOSE_PROFILES.
        # These mounts are therefore unconditional in production.
        require_absolute_host_file("FLCHAIN_CHAIN_SPEC_HOST_PATH")
        require_absolute_host_file("FLCHAIN_NODE_KEY_HOST_PATH")
        findings.extend(production_chain_spec_findings(env))

        if "worker" in enabled_roles and not env.get("CHAIN_SIGNER_URI", "").strip():
            findings.append("production worker role requires CHAIN_SIGNER_URI")
        if "worker" in enabled_roles and not env.get("AGGREGATOR_URL", "").strip():
            findings.append("production worker role requires AGGREGATOR_URL")
        if (
            "verifier" in enabled_roles
            and not env.get("VERIFIER_SIGNER_URI", "").strip()
        ):
            findings.append("production verifier role requires VERIFIER_SIGNER_URI")
        if enabled_roles & {"worker", "leader"}:
            require_absolute_host_file("FLCHAIN_AGGREGATOR_CA_CERT_HOST_PATH")
        if (
            "leader" in enabled_roles
            and not env.get("AGGREGATOR_SIGNER_URI", "").strip()
        ):
            findings.append("production leader role requires AGGREGATOR_SIGNER_URI")
        if "leader" in enabled_roles:
            object_store = env.get("FLCHAIN_OBJECT_STORE", "").strip().lower()
            if object_store != "s3":
                findings.append(
                    "production leader requires FLCHAIN_OBJECT_STORE=s3; "
                    "local/disabled DA is only a rehearsal topology"
                )
            if not env.get("FLCHAIN_S3_BUCKET", "").strip():
                findings.append("production leader requires FLCHAIN_S3_BUCKET")
        if "verifier" in enabled_roles and not (
            env.get("VERIFIER_DA_URL", "").strip()
            or env.get("VERIFIER_DA_DIR", "").strip()
        ):
            findings.append(
                "production verifier requires independent VERIFIER_DA_URL or "
                "VERIFIER_DA_DIR"
            )
        if (
            "operator" in enabled_roles
            and not env.get("OPERATOR_SIGNER_URI", "").strip()
        ):
            findings.append("production operator role requires OPERATOR_SIGNER_URI")
        if "aggregator" in enabled_roles:
            if not env.get("AGGREGATOR_SIGNER_URI", "").strip():
                findings.append(
                    "production aggregator role requires AGGREGATOR_SIGNER_URI"
                )
            if env.get("AGGREGATOR_ENFORCE_EXCLUSION", "").strip() not in ("", "1"):
                findings.append(
                    "production aggregator role requires S6b exclusion "
                    "enforcement (AGGREGATOR_ENFORCE_EXCLUSION unset or 1)"
                )
            if env.get("AGGREGATOR_RECEIPT_CONTEXT", "").strip() == "0":
                findings.append(
                    "production aggregator role requires "
                    "AGGREGATOR_RECEIPT_CONTEXT=1 for S6b exclusion verdicts"
                )
            try:
                abort_seconds = float(
                    env.get("AGGREGATOR_ROUND_ABORT_SECONDS", "").strip() or "600"
                )
            except ValueError:
                abort_seconds = -1.0
            if not math.isfinite(abort_seconds) or abort_seconds <= 0:
                findings.append(
                    "production aggregator role requires a positive, finite "
                    "AGGREGATOR_ROUND_ABORT_SECONDS for fail-closed exclusion"
                )
            for key in (
                "FLCHAIN_AGGREGATOR_TLS_CERT_HOST_PATH",
                "FLCHAIN_AGGREGATOR_TLS_KEY_HOST_PATH",
            ):
                require_absolute_host_file(key)
        findings.extend(calibrated_profile_findings(env, base_dir=args.env_file.parent))
        # FLCHAIN_ALLOW_PUBLIC_BIND=1 only permits multi-host P2P and TLS-protected
        # aggregator binds; internal RPC, Prometheus, monitor, and Grafana ports
        # must remain loopback-bound in production.
        allow_public_bind = env.get("FLCHAIN_ALLOW_PUBLIC_BIND", "").strip() == "1"
        checked_bind_vars = INTERNAL_ONLY_BIND_VARS if allow_public_bind else PUBLIC_BIND_VARS
        for key in sorted(checked_bind_vars):
            bind_val = env.get(key, "").strip().strip("[]").lower()
            if bind_val in WILDCARD_BIND_HOSTS:
                findings.append(
                    f"production mode rejects public bind {key}={env[key]}"
                )
        if env.get("FLCHAIN_GRAFANA_ADMIN_PASSWORD"):
            findings.append(
                "do not store FLCHAIN_GRAFANA_ADMIN_PASSWORD in a tracked production env file"
            )

    if findings:
        print("Deployment env validation failed:", file=sys.stderr)
        for finding in findings:
            print(f"  - {finding}", file=sys.stderr)
        return 1

    print(f"Deployment env validation passed for mode={mode}.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
