"""M7 (spec 16): scripts/check_prod_spec.py — production chain-spec flags."""

from __future__ import annotations

import hashlib
import json
import sys
from copy import deepcopy
from decimal import Decimal
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "fl"))

from flchain_fl.runtime_profile import (  # noqa: E402
    RUNTIME_PACKAGE_DISTRIBUTIONS,
    RUNTIME_SOURCE_FILES,
)

from scripts.check_prod_spec import (  # noqa: E402
    _audit_policy_map_storage_key,
    _encode_scale_audit_policy,
    _exact_binomial_upper_bound,
    check_epsilon_candidate,
    check_calibration_report_corpus,
    check_calibration_provenance,
    check_spec,
    storage_key,
    twox128,
    xxh64,
)
from scripts import calibrate_audit_epsilon as cal  # noqa: E402


# --- hasher vectors ---------------------------------------------------------


def test_xxh64_reference_vectors():
    # Reference vectors from the xxHash spec.
    assert xxh64(b"", 0) == 0xEF46DB3751D8E999
    assert xxh64(b"a", 0) == 0xD24EC4F1A98C6E5B


def test_twox128_matches_known_substrate_prefixes():
    # Well-known Substrate storage prefixes.
    assert twox128(b"System").hex() == "26aa394eea5630e07c48ae0c9558cef7"
    assert (
        storage_key("System", "Account")
        == "26aa394eea5630e07c48ae0c9558cef7b99d880ec681799c0cf30e8886371da9"
    )


# --- patch-style specs ------------------------------------------------------


def _patch_spec(
    fl_pow: dict, aggregation: dict, task_registry: dict | None = None
) -> dict:
    fl_pow = {"requirePayloadRoot": True, **fl_pow}
    if task_registry is None:
        task_registry = {"unbondingDelayBlocks": 201_600, "allowUnpricedTasks": False}
    return {
        "name": "FLChain",
        "genesis": {
            "runtimeGenesis": {
                "patch": {
                    "flPow": fl_pow,
                    "aggregation": aggregation,
                    "taskRegistry": task_registry,
                    "computeGovernance": {"rewardsHalted": True},
                }
            }
        },
    }


def _valid_audit_policy() -> dict:
    return {
        "epsilonQuantized": 8_000_000,
        "epsilonScale": 6,
        "minReexecutedSteps": 5,
        "modelRuntimeFingerprint": [3] * 32,
        "calibrationManifestHash": [4] * 32,
    }


def _canonical_digest_without(value: dict, field: str) -> str:
    payload = {key: item for key, item in value.items() if key != field}
    encoded = json.dumps(
        payload,
        allow_nan=False,
        ensure_ascii=False,
        separators=(",", ":"),
        sort_keys=True,
    ).encode()
    return hashlib.sha256(encoded).hexdigest()


def _valid_runtime_profile(
    *,
    batch_size: int = 8,
    numeric_environment: dict[str, str] | None = None,
) -> dict:
    if numeric_environment is None:
        numeric_environment = {
            "OMP_NUM_THREADS": "1",
            "MKL_NUM_THREADS": "1",
            "OPENBLAS_NUM_THREADS": "1",
        }
    return {
        "schema_version": 2,
        "execution_device": "cpu",
        "architecture": "test-arch",
        "python": {"implementation": "CPython", "version": "3.test"},
        "torch": {
            "version": "test",
            "build_config_sha256": "10" * 32,
            "threads": 1,
            "interop_threads": 1,
        },
        "package_versions": {
            package: "test" for package in RUNTIME_PACKAGE_DISTRIBUTIONS
        },
        "numeric_environment": numeric_environment,
        "container_image": "registry.example/flchain@sha256:" + "ab" * 32,
        "model": "demo",
        "model_structure_sha256": "20" * 32,
        "optimizer": "SGD",
        "optimizer_groups": [],
        "dtype": "torch.float32",
        "batch_size": batch_size,
        "max_grad_norm": 10.0,
        "scale_log2": 16,
        "source_sha256": {source: "30" * 32 for source in RUNTIME_SOURCE_FILES},
        "floating_point": {},
    }


def _valid_provenance(
    *,
    batch_size: int = 8,
    numeric_environment: dict[str, str] | None = None,
) -> tuple[dict, dict, dict]:
    runtime_profile = _valid_runtime_profile(
        batch_size=batch_size,
        numeric_environment=numeric_environment,
    )
    runtime_fingerprint = hashlib.sha256(
        json.dumps(
            runtime_profile,
            allow_nan=False,
            ensure_ascii=False,
            separators=(",", ":"),
            sort_keys=True,
        ).encode()
    ).hexdigest()
    round_count = 2995
    round_offset = 0
    emit_environment = "22" * 32
    audit_environment = "33" * 32
    validation_plan = {
        "phase": "validation",
        "round_offset": round_offset,
        "round_count": round_count,
        "round_indices_sha256": hashlib.sha256(
            json.dumps(
                list(range(round_offset, round_offset + round_count)),
                allow_nan=False,
                ensure_ascii=False,
                separators=(",", ":"),
                sort_keys=True,
            ).encode()
        ).hexdigest(),
        "family_wise_confidence": 0.95,
        "max_fp": 0.001,
        "environment_strata": [
            {
                "emit_environment_sha256": emit_environment,
                "audit_environment_sha256": audit_environment,
            }
        ],
    }
    policy = {
        "epsilonQuantized": 123,
        "epsilonScale": 6,
        "minReexecutedSteps": 5,
        "modelRuntimeFingerprint": list(bytes.fromhex(runtime_fingerprint)),
        "calibrationManifestHash": [0] * 32,
    }
    manifest = {
        "artifact": "flchain-pott-calibration-manifest",
        "schema_version": 2,
        "campaign_id": "campaign-1",
        "model": "demo",
        "model_runtime_fingerprint": runtime_fingerprint,
        "runtime_profile": runtime_profile,
        "training_steps_per_round": 50,
        "audited_steps_per_round": 5,
        "validation_plan": validation_plan,
        "epsilon": "0.000123",
        "epsilon_quantized": policy["epsilonQuantized"],
        "epsilon_scale": policy["epsilonScale"],
        "min_reexecuted_steps": policy["minReexecutedSteps"],
        "epsilon_ceiling": "0.001",
        "epsilon_candidate_sha256": "55" * 32,
        "validation": {
            "family_wise_confidence": 0.95,
            "max_fp": 0.001,
            "bonferroni_strata": 1,
            "independent_round_trials_attested": True,
            "complete_validation_corpus_attested": True,
            "distinct_physical_hosts_attested": True,
            "production_profile_scope_attested": True,
            "strata": [
                {
                    "emit_environment_sha256": emit_environment,
                    "audit_environment_sha256": audit_environment,
                    "round_trials": 2995,
                    "false_positives": 0,
                    "inconclusive_rounds": 0,
                    "observed_fp_rate": 0.0,
                    "confidence": 0.95,
                    "fp_upper_bound": _exact_binomial_upper_bound(
                        0, 2995, confidence=0.95
                    ),
                    "max_fp": 0.001,
                    "passed": True,
                }
            ],
        },
        "reports": [
            {
                "phase": "calibration",
                "report_sha256": "66" * 32,
                "bundle_sha256": "88" * 32,
            },
            {
                "phase": "validation",
                "report_sha256": "77" * 32,
                "bundle_sha256": "99" * 32,
                "emit_environment_sha256": emit_environment,
                "audit_environment_sha256": audit_environment,
                "round_indices": list(range(round_count)),
            },
        ],
        "production_eligible": True,
        "blockers": [],
    }
    manifest["calibration_manifest_sha256"] = _canonical_digest_without(
        manifest, "calibration_manifest_sha256"
    )
    policy["calibrationManifestHash"] = list(
        bytes.fromhex(manifest["calibration_manifest_sha256"])
    )
    candidate = {
        "artifact": "flchain-pott-audit-policy-candidate",
        "schema_version": 1,
        "production_eligible": True,
        "campaign_id": manifest["campaign_id"],
        "calibration_manifest_sha256": manifest[
            "calibration_manifest_sha256"
        ],
        "epsilon_candidate_sha256": manifest["epsilon_candidate_sha256"],
        "training_steps_per_round": manifest["training_steps_per_round"],
        "audited_steps_per_round": manifest["audited_steps_per_round"],
        "validation_plan": manifest["validation_plan"],
        "verifier_runtime_profile": manifest["runtime_profile"],
        "policy": policy,
    }
    candidate["policy_candidate_sha256"] = _canonical_digest_without(
        candidate, "policy_candidate_sha256"
    )
    return manifest, candidate, policy


def _report_host(host_id: str, environment: str) -> dict:
    facts = {"test_environment": environment}
    return {
        "host_id": host_id,
        **facts,
        "environment_sha256": hashlib.sha256(
            cal.canonical_json_bytes(facts)
        ).hexdigest(),
    }


def _archived_report(
    manifest: dict,
    *,
    phase: str,
    rounds: int,
    emit_host: dict,
    audit_host: dict,
) -> dict:
    campaign = manifest["campaign_id"]
    training_steps = manifest["training_steps_per_round"]
    audited_steps = manifest["audited_steps_per_round"]
    scale_log2 = manifest["runtime_profile"]["scale_log2"]
    round_indices = list(range(rounds))
    observations = [
        {
            "round": round_index,
            "step": step,
            "status": "measured",
            "deviation": 0.0,
        }
        for round_index in round_indices
        for step in cal._selected_audit_steps(
            campaign,
            phase,
            round_index,
            training_steps=training_steps,
            audited_steps=audited_steps,
        )
    ]
    epsilon = (
        float(Decimal(manifest["epsilon"])) if phase == "validation" else None
    )
    round_results = cal._round_results(observations, epsilon=epsilon)
    upper = cal.exact_binomial_upper_bound(0, rounds, confidence=0.95)
    validation = (
        {
            "epsilon": manifest["epsilon"],
            "candidate_sha256": manifest["epsilon_candidate_sha256"],
            "round_trials": rounds,
            "false_positives": 0,
            "observed_fp_rate": 0.0,
            "confidence": 0.95,
            "fp_upper_bound": upper,
            "max_fp": 0.001,
            "statistical_gate_passed": upper < 0.001,
        }
        if phase == "validation"
        else None
    )
    report = {
        "artifact": cal.REPORT_ARTIFACT,
        "schema_version": cal.REPORT_SCHEMA_VERSION,
        "campaign_id": campaign,
        "phase": phase,
        "bundle_sha256": hashlib.sha256(f"bundle:{phase}".encode()).hexdigest(),
        "bundle_schema_version": cal.BUNDLE_SCHEMA_VERSION,
        "model": manifest["model"],
        "scale_log2": scale_log2,
        "training_steps_per_round": training_steps,
        "steps_per_round": audited_steps,
        "total_rounds": rounds,
        "round_offset": 0,
        "shard": {"index": 0, "count": 1},
        "model_runtime_fingerprint": manifest["model_runtime_fingerprint"],
        "audit_runtime_fingerprint": manifest["model_runtime_fingerprint"],
        "runtime_profile": manifest["runtime_profile"],
        "audit_runtime_profile": manifest["runtime_profile"],
        "data_handling": {
            "classification": "synthetic",
            "fixture": "repository-synthetic",
            "contains_raw_records": True,
            "contains_model_and_optimizer_states": True,
            "commit_or_publish_bundle": False,
        },
        "round_indices": round_indices,
        "emit_host": emit_host,
        "audit_host": audit_host,
        "distinct_host_ids": True,
        "runtime_compatible": True,
        "inconclusive_rounds": 0,
        "step_observations": observations,
        "calibration_selection": (
            cal.summarise(
                [0.0] * len(observations),
                scale_log2=scale_log2,
                margin=8.0,
            )
            if phase == "calibration"
            else None
        ),
        "validation": validation,
        "round_results": round_results,
        "production_evidence_ready": bool(
            phase == "calibration"
            or (validation and validation["statistical_gate_passed"])
        ),
    }
    return cal._attach_digest(report, "report_sha256")


def _valid_provenance_with_reports() -> tuple[
    dict, dict, dict, list[dict], dict
]:
    manifest, candidate, policy = _valid_provenance()
    emit_host = _report_host("host-a", "environment-a")
    audit_host = _report_host("host-b", "environment-b")
    identity = {
        "emit_environment_sha256": emit_host["environment_sha256"],
        "audit_environment_sha256": audit_host["environment_sha256"],
    }
    manifest["validation_plan"]["environment_strata"] = [identity]
    manifest["validation"]["strata"][0].update(identity)
    calibration_report = _archived_report(
        manifest,
        phase="calibration",
        rounds=1,
        emit_host=emit_host,
        audit_host=audit_host,
    )
    epsilon_candidate = {
        "artifact": cal.CANDIDATE_ARTIFACT,
        "schema_version": cal.CANDIDATE_SCHEMA_VERSION,
        "campaign_id": manifest["campaign_id"],
        "model": manifest["model"],
        "model_runtime_fingerprint": manifest["model_runtime_fingerprint"],
        "training_steps_per_round": manifest["training_steps_per_round"],
        "audited_steps_per_round": manifest["audited_steps_per_round"],
        "validation_plan": manifest["validation_plan"],
        "epsilon": manifest["epsilon"],
        "epsilon_quantized": manifest["epsilon_quantized"],
        "epsilon_scale": manifest["epsilon_scale"],
        "epsilon_ceiling": manifest["epsilon_ceiling"],
        "calibration_reports": [calibration_report["report_sha256"]],
        "selection_ready": True,
        "blockers": [],
    }
    cal._attach_digest(epsilon_candidate, "candidate_sha256")
    manifest["epsilon_candidate_sha256"] = epsilon_candidate[
        "candidate_sha256"
    ]
    reports = [
        calibration_report,
        _archived_report(
            manifest,
            phase="validation",
            rounds=manifest["validation_plan"]["round_count"],
            emit_host=emit_host,
            audit_host=audit_host,
        ),
    ]
    manifest["reports"] = [
        {
            "report_sha256": report["report_sha256"],
            "bundle_sha256": report["bundle_sha256"],
            "phase": report["phase"],
            "emit_host_id": report["emit_host"]["host_id"],
            "audit_host_id": report["audit_host"]["host_id"],
            "emit_environment_sha256": report["emit_host"][
                "environment_sha256"
            ],
            "audit_environment_sha256": report["audit_host"][
                "environment_sha256"
            ],
            "round_indices": report["round_indices"],
            "total_rounds": report["total_rounds"],
            "round_offset": report["round_offset"],
            "shard": report["shard"],
        }
        for report in sorted(reports, key=lambda item: item["report_sha256"])
    ]
    manifest["calibration_manifest_sha256"] = _canonical_digest_without(
        manifest, "calibration_manifest_sha256"
    )
    policy["calibrationManifestHash"] = list(
        bytes.fromhex(manifest["calibration_manifest_sha256"])
    )
    candidate["calibration_manifest_sha256"] = manifest[
        "calibration_manifest_sha256"
    ]
    candidate["validation_plan"] = manifest["validation_plan"]
    candidate["epsilon_candidate_sha256"] = epsilon_candidate[
        "candidate_sha256"
    ]
    candidate["policy"] = policy
    candidate["policy_candidate_sha256"] = _canonical_digest_without(
        candidate, "policy_candidate_sha256"
    )
    return manifest, candidate, policy, reports, epsilon_candidate


def test_patch_spec_production_ok():
    spec = _patch_spec(
        {
            "dpBudgetLimitMilli": 100_000,
            "requireTranscript": True,
            "defaultAuditPolicy": _valid_audit_policy(),
        },
        {"allowUnattestedFinalize": False},
    )
    violations, warnings = check_spec(spec)
    assert violations == []
    assert warnings == []


@pytest.mark.parametrize("halted", [False, None, 1, "true"])
def test_patch_spec_requires_explicit_reward_halt(halted):
    spec = _patch_spec(
        {
            "dpBudgetLimitMilli": 100_000,
            "requireTranscript": True,
            "defaultAuditPolicy": _valid_audit_policy(),
        },
        {"allowUnattestedFinalize": False},
    )
    governance = spec["genesis"]["runtimeGenesis"]["patch"]["computeGovernance"]
    if halted is None:
        del governance["rewardsHalted"]
    else:
        governance["rewardsHalted"] = halted
    violations, _ = check_spec(spec)
    assert any("computeGovernance.rewardsHalted" in error for error in violations)


@pytest.mark.parametrize(
    ("section", "field", "value"),
    [
        ("aggregation", "allowUnattestedFinalize", "false"),
        ("flPow", "requireTranscript", 1),
        ("flPow", "requirePayloadRoot", 1),
        ("taskRegistry", "allowUnpricedTasks", ""),
    ],
)
def test_patch_spec_security_flags_require_json_booleans(
    section, field, value
):
    spec = _patch_spec(
        {
            "dpBudgetLimitMilli": 100_000,
            "requireTranscript": True,
            "defaultAuditPolicy": _valid_audit_policy(),
        },
        {"allowUnattestedFinalize": False},
    )
    patch = spec["genesis"]["runtimeGenesis"]["patch"]
    patch.setdefault(section, {})[field] = value

    violations, _ = check_spec(spec)

    assert any(field in item and "JSON boolean" in item for item in violations)


@pytest.mark.parametrize(
    ("section", "field", "value"),
    [
        ("flPow", "dpBudgetLimitMilli", True),
        ("flPow", "dpBudgetLimitMilli", "1"),
        ("flPow", "dpBudgetLimitMilli", 2**64),
        ("taskRegistry", "unbondingDelayBlocks", True),
        ("taskRegistry", "unbondingDelayBlocks", "1"),
        ("taskRegistry", "unbondingDelayBlocks", 2**64),
    ],
)
def test_patch_spec_u64_security_values_require_positive_json_integers(
    section, field, value
):
    spec = _patch_spec(
        {
            "dpBudgetLimitMilli": 100_000,
            "requireTranscript": True,
            "defaultAuditPolicy": _valid_audit_policy(),
        },
        {"allowUnattestedFinalize": False},
    )
    patch = spec["genesis"]["runtimeGenesis"]["patch"]
    patch[section][field] = value

    violations, _ = check_spec(spec)

    assert any(
        field in item and "positive JSON integer" in item for item in violations
    )


def _seed_policy_patch_spec():
    policy = _valid_audit_policy()
    policy["modelRuntimeFingerprint"] = [1] * 32
    policy["calibrationManifestHash"] = [2] * 32
    return _patch_spec(
        {
            "dpBudgetLimitMilli": 100_000,
            "requireTranscript": True,
            "defaultAuditPolicy": policy,
        },
        {"allowUnattestedFinalize": False},
    )


def test_patch_spec_seed_provenance_is_a_default_violation():
    # Spec 42 (ADR 0050): no verifier declares the seed fingerprint, so a
    # chain launched with it cannot draw a single audit committee.
    violations, warnings = check_spec(_seed_policy_patch_spec())

    assert len(violations) == 1
    assert "public-testnet seed" in violations[0]
    assert "modelRuntimeFingerprint=[1;32]" in violations[0]
    assert "calibrationManifestHash=[2;32]" in violations[0]
    assert "--require-calibration-provenance" in violations[0]
    assert warnings == []


def test_patch_spec_seed_provenance_can_be_explicitly_allowed():
    violations, warnings = check_spec(
        _seed_policy_patch_spec(), allow_seed_audit_policy=True
    )

    assert violations == []
    assert len(warnings) == 1
    assert "public-testnet seed" in warnings[0]
    assert "--allow-seed-audit-policy" in warnings[0]


def test_one_seed_field_alone_is_a_violation():
    spec = _seed_policy_patch_spec()
    spec_policy = spec["genesis"]["runtimeGenesis"]["patch"]["flPow"][
        "defaultAuditPolicy"
    ]
    spec_policy["calibrationManifestHash"] = [7] * 32

    violations, _ = check_spec(spec)

    assert len(violations) == 1
    assert "modelRuntimeFingerprint=[1;32]" in violations[0]
    assert "calibrationManifestHash" not in violations[0]


def _run_cli(*args: str):
    import subprocess

    script = ROOT / "scripts" / "check_prod_spec.py"
    return subprocess.run(
        [sys.executable, str(script), *args], capture_output=True, text=True
    )


def test_cli_rejects_seed_policy_unless_allowed(tmp_path):
    path = tmp_path / "spec.json"
    path.write_text(json.dumps(_seed_policy_patch_spec()), encoding="utf-8")

    strict = _run_cli(str(path))
    allowed = _run_cli(str(path), "--allow-seed-audit-policy")
    contradictory = _run_cli(
        str(path), "--allow-seed-audit-policy", "--require-calibration-provenance"
    )

    assert strict.returncode == 1
    assert "VIOLATION: audit policy uses public-testnet seed" in strict.stderr
    assert allowed.returncode == 0, allowed.stderr
    assert "no-reward genesis structure OK" in allowed.stdout
    assert "calibration provenance is not verified" in allowed.stdout
    assert "WARNING: audit policy uses public-testnet seed" in allowed.stderr
    assert contradictory.returncode == 2
    assert "contradicts" in contradictory.stderr


def test_seed_exception_cannot_authorize_rewards():
    spec = _seed_policy_patch_spec()
    spec["genesis"]["runtimeGenesis"]["patch"]["computeGovernance"]["rewardsHalted"] = False
    violations, warnings = check_spec(spec, allow_seed_audit_policy=True)
    assert any("rewardsHalted" in error for error in violations)
    assert any("public-testnet seed" in warning for warning in warnings)


def test_patch_spec_dev_flags_flagged():
    spec = _patch_spec(
        {
            "allowInsecureDemoParams": True,
            "dpBudgetLimitMilli": 0,
            "requirePayloadRoot": False,
        },
        {"allowUnattestedFinalize": True},
        task_registry={},  # absent delay = instant unbonding = violation
    )
    violations, warnings = check_spec(spec)
    assert len(violations) == 8
    assert any("allowInsecureDemoParams" in v for v in violations)
    assert any("allowUnattestedFinalize" in v for v in violations)
    assert any("dpBudgetLimitMilli" in v for v in violations)
    assert any("unbondingDelayBlocks" in v for v in violations)
    # P2a: the runtime default is the permissive rollout value, so an absent
    # flag is a violation — a chain without it accepts unauditable rounds.
    assert any("requireTranscript" in v for v in violations)
    assert any("requirePayloadRoot" in v for v in violations)
    # S8: an unpriced task is one whose bond cannot be shown to deter it.
    assert any("allowUnpricedTasks" in v for v in violations)
    # FL-002: production verifiers need an on-chain ε policy.
    assert any("defaultAuditPolicy" in v for v in violations)
    assert warnings == []


def test_patch_spec_rejects_malformed_policy_fingerprints():
    policy = _valid_audit_policy()
    policy["modelRuntimeFingerprint"] = [1] * 31
    spec = _patch_spec(
        {
            "dpBudgetLimitMilli": 100_000,
            "requireTranscript": True,
            "defaultAuditPolicy": policy,
        },
        {"allowUnattestedFinalize": False},
    )
    violations, _ = check_spec(spec)
    assert any("defaultAuditPolicy" in violation for violation in violations)


def test_patch_spec_missing_aggregation_flag_fails():
    # Runtime default for the bridge is the permissive dev value, so an
    # absent flag is a violation.
    violations, _ = check_spec(
        _patch_spec({"dpBudgetLimitMilli": 100_000, "requireTranscript": True}, {})
    )
    assert any("absent" in v for v in violations)


def test_patch_spec_missing_payload_root_flag_fails():
    spec = _patch_spec(
        {
            "dpBudgetLimitMilli": 100_000,
            "requireTranscript": True,
            "defaultAuditPolicy": _valid_audit_policy(),
        },
        {"allowUnattestedFinalize": False},
    )
    del spec["genesis"]["runtimeGenesis"]["patch"]["flPow"][
        "requirePayloadRoot"
    ]

    violations, _ = check_spec(spec)

    assert any("requirePayloadRoot" in item for item in violations)


# --- raw specs ---------------------------------------------------------------


def _raw_spec(
    demo: str | None,  # retired FlPow.AllowDemoParams: present = stale spec
    unattested: str | None,
    budget: str | None = None,
    delay: str | None = "0x8013030000000000",  # SCALE u64 LE: 201_600
    require_transcript: str | None = "0x01",
    require_payload_root: str | None = "0x01",
    allow_unpriced: str | None = "0x00",
    audit_policy: str | None = "0x00000000",  # SCALE u32 policy id 0
    audit_policy_count: str | None = "0x01000000",  # SCALE u32 count 1
) -> dict:
    top: dict[str, str] = {
        "0xdeadbeef": "0x00",
        "0x" + storage_key("ComputeGovernance", "RewardsHalted"): "0x01",
    }
    if demo is not None:
        top["0x" + storage_key("FlPow", "AllowDemoParams")] = demo
    if unattested is not None:
        top["0x" + storage_key("Aggregation", "AllowUnattested")] = unattested
    if budget is not None:
        top["0x" + storage_key("FlPow", "DpBudgetLimit")] = budget
    if delay is not None:
        top["0x" + storage_key("TaskRegistry", "UnbondingDelay")] = delay
    if require_transcript is not None:
        top["0x" + storage_key("FlPow", "RequireTranscript")] = require_transcript
    if require_payload_root is not None:
        top["0x" + storage_key("FlPow", "RequirePayloadRoot")] = (
            require_payload_root
        )
    if allow_unpriced is not None:
        top["0x" + storage_key("TaskRegistry", "AllowUnpriced")] = allow_unpriced
    if audit_policy_count is not None:
        top["0x" + storage_key("FlPow", "AuditPolicyCount")] = audit_policy_count
    if audit_policy is not None:
        top["0x" + storage_key("FlPow", "DefaultAuditPolicy")] = audit_policy
        top["0x" + _audit_policy_map_storage_key(0)] = (
            "0x" + _encode_scale_audit_policy(_valid_audit_policy()).hex()
        )
    return {"genesis": {"raw": {"top": top}}}


def test_raw_spec_production_ok():
    # SCALE u64 little-endian: 100_000.
    violations, warnings = check_spec(
        _raw_spec(None, "0x00", budget="0xa086010000000000")
    )
    assert violations == []
    assert warnings == []


@pytest.mark.parametrize("encoded", ["0x00", None, "0x02", "0x0100", "invalid"])
@pytest.mark.parametrize("allow_seed", [False, True])
def test_raw_spec_requires_explicit_reward_halt(encoded, allow_seed):
    spec = _raw_spec(None, "0x00", budget="0xa086010000000000")
    top = spec["genesis"]["raw"]["top"]
    key = "0x" + storage_key("ComputeGovernance", "RewardsHalted")
    if encoded is None:
        del top[key]
    else:
        top[key] = encoded
    violations, _ = check_spec(spec, allow_seed_audit_policy=allow_seed)
    assert any("ComputeGovernance.RewardsHalted" in error for error in violations)


@pytest.mark.parametrize(
    ("pallet", "item", "encoded"),
    [
        ("Aggregation", "AllowUnattested", "0x02"),
        ("FlPow", "RequireTranscript", "0x0100"),
        ("FlPow", "RequirePayloadRoot", "0x02"),
        ("TaskRegistry", "AllowUnpriced", "0x"),
    ],
)
def test_raw_spec_rejects_malformed_scale_bool(pallet, item, encoded):
    spec = _raw_spec(None, "0x00", budget="0xa086010000000000")
    spec["genesis"]["raw"]["top"]["0x" + storage_key(pallet, item)] = encoded

    violations, _ = check_spec(spec)

    assert any(
        f"{pallet}.{item}" in violation and "SCALE bool" in violation
        for violation in violations
    )


@pytest.mark.parametrize("encoded", [None, "0x00000000", "0x01", "0x02000000"])
def test_raw_spec_requires_exact_audit_policy_count_one(encoded):
    spec = _raw_spec(
        None,
        "0x00",
        budget="0xa086010000000000",
        audit_policy_count=encoded,
    )

    violations, _ = check_spec(spec)

    assert any("AuditPolicyCount" in item and "u32 value 1" in item for item in violations)


def test_raw_spec_rejects_extra_audit_policy_entry_structural_and_strict():
    manifest, candidate, policy = _valid_provenance()
    spec = _raw_spec(None, "0x00", budget="0xa086010000000000")
    top = spec["genesis"]["raw"]["top"]
    top["0x" + _audit_policy_map_storage_key(0)] = (
        "0x" + _encode_scale_audit_policy(policy).hex()
    )
    top["0x" + _audit_policy_map_storage_key(1)] = (
        "0x" + _encode_scale_audit_policy(policy).hex()
    )

    structural, _ = check_spec(spec)
    strict = check_calibration_provenance(spec, manifest, candidate)

    assert any("unexpected storage entries" in item for item in structural)
    assert any("unexpected storage entries" in item for item in strict)


def test_raw_spec_requires_exact_policy_zero_key_and_default_id():
    spec = _raw_spec(None, "0x00", budget="0xa086010000000000")
    top = spec["genesis"]["raw"]["top"]
    exact_key = "0x" + _audit_policy_map_storage_key(0)
    encoded = top.pop(exact_key)
    top["0x" + storage_key("FlPow", "AuditPolicies") + "00"] = encoded

    violations, _ = check_spec(spec)
    assert any("exact FlPow.AuditPolicies[0]" in item for item in violations)

    spec = _raw_spec(None, "0x00", budget="0xa086010000000000")
    spec["genesis"]["raw"]["top"][
        "0x" + storage_key("FlPow", "DefaultAuditPolicy")
    ] = "0x01000000"
    violations, _ = check_spec(spec)
    assert any("policy id 0" in item for item in violations)


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("epsilonQuantized", 0),
        ("epsilonScale", 19),
        ("minReexecutedSteps", 6),
        ("modelRuntimeFingerprint", [0] * 32),
        ("calibrationManifestHash", [0] * 32),
    ],
)
def test_raw_spec_rejects_every_degenerate_policy_field(field, value):
    spec = _raw_spec(None, "0x00", budget="0xa086010000000000")
    policy = _valid_audit_policy()
    policy[field] = value
    spec["genesis"]["raw"]["top"][
        "0x" + _audit_policy_map_storage_key(0)
    ] = "0x" + _encode_scale_audit_policy(policy).hex()

    violations, _ = check_spec(spec)
    assert any("AuditPolicies[0] is degenerate" in item for item in violations)


def test_raw_spec_rejects_malformed_policy_payload():
    spec = _raw_spec(None, "0x00", budget="0xa086010000000000")
    spec["genesis"]["raw"]["top"][
        "0x" + _audit_policy_map_storage_key(0)
    ] = "0x01"
    violations, _ = check_spec(spec)
    assert any("fixed 78-byte SCALE" in item for item in violations)


def test_raw_spec_dev_flags_flagged():
    violations, warnings = check_spec(
        _raw_spec(
            "0x01",
            "0x01",
            budget="0x0000000000000000",
            delay="0x0000000000000000",
            require_transcript="0x00",
            require_payload_root="0x00",
            allow_unpriced="0x01",
            audit_policy="0x00",  # malformed: stored policy id is SCALE u32
        )
    )
    assert len(violations) == 8
    assert any("AllowDemoParams" in v for v in violations)
    assert any("AllowUnattested" in v for v in violations)
    assert any("DpBudgetLimit" in v for v in violations)
    assert any("UnbondingDelay" in v for v in violations)
    assert any("RequireTranscript" in v for v in violations)
    assert any("RequirePayloadRoot" in v for v in violations)
    assert any("AllowUnpriced" in v for v in violations)
    assert any("DefaultAuditPolicy" in v for v in violations)
    assert warnings == []


def test_raw_spec_missing_keys_fail():
    violations, _ = check_spec(
        _raw_spec(
            None,
            None,
            delay=None,
            require_transcript=None,
            require_payload_root=None,
            allow_unpriced=None,
            audit_policy=None,
        )
    )
    assert len(violations) == 8


def test_unrecognized_spec_raises():
    with pytest.raises(ValueError):
        check_spec({"genesis": {}})


# --- strict calibration provenance -----------------------------------------


def _provenance_patch_spec(policy: dict) -> dict:
    return _patch_spec(
        {
            "dpBudgetLimitMilli": 100_000,
            "requireTranscript": True,
            "defaultAuditPolicy": policy,
        },
        {"allowUnattestedFinalize": False},
    )


def test_strict_provenance_accepts_matching_patch_policy():
    manifest, candidate, policy = _valid_provenance()

    assert (
        check_calibration_provenance(
            _provenance_patch_spec(policy), manifest, candidate
        )
        == []
    )


def test_strict_provenance_recomputes_manifest_self_hash():
    manifest, candidate, policy = _valid_provenance()
    manifest["campaign_id"] = "tampered-after-finalization"

    violations = check_calibration_provenance(
        _provenance_patch_spec(policy), manifest, candidate
    )

    assert any("does not match canonical manifest" in item for item in violations)
    assert any("recomputed manifest hash" in item for item in violations)


def test_strict_provenance_requires_production_profile_scope_attestation():
    manifest, candidate, _policy = _valid_provenance()
    manifest["validation"]["production_profile_scope_attested"] = False
    manifest["calibration_manifest_sha256"] = _canonical_digest_without(
        manifest, "calibration_manifest_sha256"
    )
    candidate["calibration_manifest_sha256"] = manifest[
        "calibration_manifest_sha256"
    ]
    candidate["policy"]["calibrationManifestHash"] = list(
        bytes.fromhex(manifest["calibration_manifest_sha256"])
    )
    candidate["policy_candidate_sha256"] = _canonical_digest_without(
        candidate, "policy_candidate_sha256"
    )

    violations = check_calibration_provenance(
        _provenance_patch_spec(candidate["policy"]), manifest, candidate
    )

    assert any("production profile scope" in item for item in violations)


@pytest.mark.parametrize(
    ("field", "value", "message"),
    [
        ("production_eligible", False, "production_eligible=true"),
        ("blockers", ["insufficient trials"], "blockers must be an empty list"),
        ("schema_version", 1, "schema_version must be 2"),
    ],
)
def test_strict_provenance_rejects_ineligible_or_wrong_schema(
    field, value, message
):
    manifest, candidate, policy = _valid_provenance()
    manifest[field] = value
    # Keep the self-hash valid: these failures are semantic, not corruption.
    manifest["calibration_manifest_sha256"] = _canonical_digest_without(
        manifest, "calibration_manifest_sha256"
    )
    candidate["calibration_manifest_sha256"] = manifest[
        "calibration_manifest_sha256"
    ]
    candidate["policy"]["calibrationManifestHash"] = list(
        bytes.fromhex(manifest["calibration_manifest_sha256"])
    )

    violations = check_calibration_provenance(
        _provenance_patch_spec(candidate["policy"]), manifest, candidate
    )

    assert any(message in item for item in violations)


def test_strict_provenance_rejects_manifest_candidate_and_genesis_drift():
    manifest, candidate, policy = _valid_provenance()
    candidate["policy"]["epsilonQuantized"] += 1
    mismatched_genesis = dict(policy)
    mismatched_genesis["minReexecutedSteps"] += 1

    violations = check_calibration_provenance(
        _provenance_patch_spec(mismatched_genesis), manifest, candidate
    )

    assert any(
        "candidate epsilonQuantized does not match" in item for item in violations
    )
    assert any(
        "genesis audit policy minReexecutedSteps does not match" in item
        for item in violations
    )


def test_strict_provenance_rejects_seed_runtime_fingerprint():
    manifest, candidate, _policy = _valid_provenance()
    manifest["model_runtime_fingerprint"] = bytes([1] * 32).hex()
    manifest["calibration_manifest_sha256"] = _canonical_digest_without(
        manifest, "calibration_manifest_sha256"
    )
    candidate["calibration_manifest_sha256"] = manifest[
        "calibration_manifest_sha256"
    ]
    candidate["policy"]["modelRuntimeFingerprint"] = [1] * 32
    candidate["policy"]["calibrationManifestHash"] = list(
        bytes.fromhex(manifest["calibration_manifest_sha256"])
    )

    violations = check_calibration_provenance(
        _provenance_patch_spec(candidate["policy"]), manifest, candidate
    )

    assert any("public-testnet seed" in item for item in violations)


def test_strict_provenance_rechecks_statistical_gate_and_candidate_hash():
    manifest, candidate, policy = _valid_provenance()
    manifest["validation"]["strata"][0]["fp_upper_bound"] = 0.001
    manifest["calibration_manifest_sha256"] = _canonical_digest_without(
        manifest, "calibration_manifest_sha256"
    )
    candidate["calibration_manifest_sha256"] = manifest[
        "calibration_manifest_sha256"
    ]
    candidate["policy"]["calibrationManifestHash"] = list(
        bytes.fromhex(manifest["calibration_manifest_sha256"])
    )
    candidate["policy_candidate_sha256"] = "00" * 32

    violations = check_calibration_provenance(
        _provenance_patch_spec(candidate["policy"]), manifest, candidate
    )

    assert any("fp_upper_bound < max_fp" in item for item in violations)
    assert any("does not match canonical candidate" in item for item in violations)


def test_strict_provenance_recomputes_one_trial_spoof_and_policy_floor():
    manifest, candidate, _policy = _valid_provenance()
    stratum = manifest["validation"]["strata"][0]
    stratum.update(
        {
            "round_trials": 1,
            "false_positives": 0,
            "observed_fp_rate": 0.0,
            "fp_upper_bound": 0.0,
            "passed": True,
        }
    )
    manifest["validation"]["family_wise_confidence"] = 0.01
    manifest["validation"]["max_fp"] = 0.99
    manifest["validation_plan"]["family_wise_confidence"] = 0.01
    manifest["validation_plan"]["max_fp"] = 0.99
    manifest["calibration_manifest_sha256"] = _canonical_digest_without(
        manifest, "calibration_manifest_sha256"
    )
    candidate["calibration_manifest_sha256"] = manifest[
        "calibration_manifest_sha256"
    ]
    candidate["validation_plan"] = manifest["validation_plan"]
    candidate["policy"]["calibrationManifestHash"] = list(
        bytes.fromhex(manifest["calibration_manifest_sha256"])
    )
    candidate["policy_candidate_sha256"] = _canonical_digest_without(
        candidate, "policy_candidate_sha256"
    )

    violations = check_calibration_provenance(
        _provenance_patch_spec(candidate["policy"]), manifest, candidate
    )

    assert any("confidence must be at least 0.95" in item for item in violations)
    assert any("max_fp must be at most 0.001" in item for item in violations)
    assert any("fp_upper_bound was not exactly recomputed" in item for item in violations)


def test_structural_checker_rejects_policy_above_runtime_audited_steps():
    policy = _valid_audit_policy()
    policy["minReexecutedSteps"] = 6
    violations, _warnings = check_spec(
        _patch_spec(
            {
                "dpBudgetLimitMilli": 100_000,
                "requireTranscript": True,
                "defaultAuditPolicy": policy,
            },
            {"allowUnattestedFinalize": False},
        )
    )

    assert any("defaultAuditPolicy" in item for item in violations)


def test_strict_provenance_decodes_exact_raw_audit_policy_zero():
    manifest, candidate, policy = _valid_provenance()
    spec = _raw_spec(None, "0x00", budget="0xa086010000000000")
    top = spec["genesis"]["raw"]["top"]
    # Remove the structural test's prefix-only stand-in and install the real
    # Blake2_128Concat key + fixed-width SCALE value.
    for key in list(top):
        if key.startswith("0x" + storage_key("FlPow", "AuditPolicies")):
            del top[key]
    top["0x" + _audit_policy_map_storage_key(0)] = (
        "0x" + _encode_scale_audit_policy(policy).hex()
    )

    assert check_calibration_provenance(spec, manifest, candidate) == []

    top["0x" + _audit_policy_map_storage_key(0)] = "0x01"
    violations = check_calibration_provenance(spec, manifest, candidate)
    assert any("fixed 78-byte SCALE" in item for item in violations)


@pytest.mark.parametrize("scale_log2", [24, 63])
def test_strict_provenance_rejects_nonproduction_scale_log2(scale_log2):
    manifest, candidate, policy = _valid_provenance()
    manifest["runtime_profile"]["scale_log2"] = scale_log2
    candidate["verifier_runtime_profile"]["scale_log2"] = scale_log2

    violations = check_calibration_provenance(
        _provenance_patch_spec(policy), manifest, candidate
    )

    assert any(
        "runtime_profile.scale_log2" in item and "DEFAULT_SCALE_LOG2=16" in item
        for item in violations
    )


@pytest.mark.parametrize(
    ("batch_size", "expected_violation"),
    [(51, False), (52, True), (100, True)],
)
def test_strict_provenance_bounds_disclosed_records_per_round(
    batch_size, expected_violation
):
    manifest, candidate, policy = _valid_provenance(batch_size=batch_size)

    violations = check_calibration_provenance(
        _provenance_patch_spec(policy), manifest, candidate
    )

    capacity_violations = [
        item
        for item in violations
        if "MAX_AUDIT_RECORDS_PER_ROUND=256" in item
    ]
    assert bool(capacity_violations) is expected_violation
    if not expected_violation:
        assert violations == []


@pytest.mark.parametrize(
    "numeric_environment",
    [
        {},
        {
            "OMP_NUM_THREADS": "1",
            "MKL_NUM_THREADS": "1",
            "OPENBLAS_NUM_THREADS": "1",
            "MKL_CBWR": "COMPATIBLE",
        },
        # Portable ISA settings without FLCHAIN_PORTABLE_NUMERICS=1.
        {
            "OMP_NUM_THREADS": "1",
            "MKL_NUM_THREADS": "1",
            "OPENBLAS_NUM_THREADS": "1",
            "ATEN_CPU_CAPABILITY": "avx2",
            "MKL_CBWR": "AVX2,STRICT",
            "MKL_ENABLE_INSTRUCTIONS": "AVX2",
        },
    ],
)
def test_strict_provenance_requires_exact_numeric_environment(
    numeric_environment
):
    manifest, candidate, policy = _valid_provenance(
        numeric_environment=numeric_environment
    )

    violations = check_calibration_provenance(
        _provenance_patch_spec(policy), manifest, candidate
    )

    assert any(
        "runtime_profile.numeric_environment" in item
        and "exactly equal" in item
        for item in violations
    )


def test_strict_provenance_accepts_the_portable_numerics_profile():
    manifest, candidate, policy = _valid_provenance(
        numeric_environment={
            "OMP_NUM_THREADS": "1",
            "MKL_NUM_THREADS": "1",
            "OPENBLAS_NUM_THREADS": "1",
            "ATEN_CPU_CAPABILITY": "avx2",
            "MKL_CBWR": "AVX2,STRICT",
            "MKL_ENABLE_INSTRUCTIONS": "AVX2",
            "FLCHAIN_PORTABLE_NUMERICS": "1",
        }
    )
    violations = check_calibration_provenance(
        _provenance_patch_spec(policy), manifest, candidate
    )
    assert not any("numeric_environment" in item for item in violations)


def test_archived_report_corpus_is_deep_validated_and_exactly_bound():
    manifest, _candidate, _policy, reports, epsilon_candidate = (
        _valid_provenance_with_reports()
    )
    assert check_calibration_report_corpus(manifest, reports) == []
    assert check_epsilon_candidate(epsilon_candidate, manifest, reports) == []

    tampered = deepcopy(reports)
    validation = next(item for item in tampered if item["phase"] == "validation")
    validation["step_observations"][0]["deviation"] = 1.0
    validation["report_sha256"] = cal._digest_without(
        validation, "report_sha256"
    )
    violations = check_calibration_report_corpus(manifest, tampered)
    assert any("round_results disagree" in item for item in violations)

    violations = check_calibration_report_corpus(manifest, reports[:-1])
    assert any("do not exactly match" in item for item in violations)
    assert any("no validation report" in item for item in violations)

    above_ceiling = deepcopy(epsilon_candidate)
    above_ceiling["epsilon_ceiling"] = "0.0001"
    above_ceiling["candidate_sha256"] = cal._digest_without(
        above_ceiling, "candidate_sha256"
    )
    violations = check_epsilon_candidate(above_ceiling, manifest, reports)
    assert any("safety ceiling" in item for item in violations)

    duplicate_reports = [reports[0], reports[0], reports[1]]
    violations = check_epsilon_candidate(
        epsilon_candidate, manifest, duplicate_reports
    )
    assert any("archived calibration corpus" in item for item in violations)


# --- fixture file round-trip (CLI contract) ----------------------------------


def test_cli_fixture_roundtrip(tmp_path):
    import subprocess

    good = tmp_path / "prod.json"
    good.write_text(
        json.dumps(
            _patch_spec(
                {
                    "dpBudgetLimitMilli": 100_000,
                    "requireTranscript": True,
                    "defaultAuditPolicy": _valid_audit_policy(),
                },
                {"allowUnattestedFinalize": False},
            )
        )
    )
    bad = tmp_path / "dev.json"
    bad.write_text(
        json.dumps(
            _patch_spec(
                {"allowInsecureDemoParams": True, "dpBudgetLimitMilli": 0},
                {},
            )
        )
    )
    script = ROOT / "scripts" / "check_prod_spec.py"
    ok = subprocess.run(
        [sys.executable, str(script), str(good)], capture_output=True, text=True
    )
    assert ok.returncode == 0, ok.stderr
    fail = subprocess.run(
        [sys.executable, str(script), str(bad)], capture_output=True, text=True
    )
    assert fail.returncode == 1
    assert "VIOLATION" in fail.stderr


def test_cli_strict_provenance_success_mismatch_and_required_files(tmp_path):
    import subprocess

    manifest, candidate, policy, reports, epsilon_candidate = (
        _valid_provenance_with_reports()
    )
    spec_path = tmp_path / "prod.json"
    manifest_path = tmp_path / "manifest.json"
    candidate_path = tmp_path / "candidate.json"
    epsilon_candidate_path = tmp_path / "epsilon-candidate.json"
    report_paths = [tmp_path / f"report-{index}.json" for index in range(2)]
    spec_path.write_text(json.dumps(_provenance_patch_spec(policy)))
    manifest_path.write_text(json.dumps(manifest))
    candidate_path.write_text(json.dumps(candidate))
    epsilon_candidate_path.write_text(json.dumps(epsilon_candidate))
    for path, report in zip(report_paths, reports, strict=True):
        path.write_text(json.dumps(report))
    script = ROOT / "scripts" / "check_prod_spec.py"
    command = [
        sys.executable,
        str(script),
        str(spec_path),
        "--calibration-manifest",
        str(manifest_path),
        "--epsilon-candidate",
        str(epsilon_candidate_path),
        "--audit-policy-candidate",
        str(candidate_path),
        "--calibration-reports",
        *(str(path) for path in report_paths),
        "--require-calibration-provenance",
    ]

    ok = subprocess.run(command, capture_output=True, text=True)
    assert ok.returncode == 0, ok.stderr
    assert "calibration provenance OK" in ok.stdout

    candidate["policy"]["epsilonQuantized"] += 1
    candidate_path.write_text(json.dumps(candidate))
    mismatch = subprocess.run(command, capture_output=True, text=True)
    assert mismatch.returncode == 1
    assert "VIOLATION" in mismatch.stderr
    assert "epsilonQuantized" in mismatch.stderr

    # A malformed report host is an ordinary provenance violation, never an
    # uncaught exception from the dependent epsilon-candidate recomputation.
    candidate["policy"]["epsilonQuantized"] -= 1
    candidate_path.write_text(json.dumps(candidate))
    malformed_report = deepcopy(reports[0])
    malformed_report["emit_host"] = "not-an-object"
    malformed_report["report_sha256"] = cal._digest_without(
        malformed_report, "report_sha256"
    )
    report_paths[0].write_text(json.dumps(malformed_report))
    malformed = subprocess.run(command, capture_output=True, text=True)
    assert malformed.returncode == 1
    assert "emit_host must be an object" in malformed.stderr
    assert "Traceback" not in malformed.stderr

    missing = subprocess.run(
        [
            sys.executable,
            str(script),
            str(spec_path),
            "--require-calibration-provenance",
        ],
        capture_output=True,
        text=True,
    )
    assert missing.returncode == 2
    assert "requires --calibration-manifest" in missing.stderr


# --- well-known dev account identities --------------------------------------

# //Alice's sr25519 pubkey — the same bytes ``account_id_from_seed("//Alice")``
# derives on the Rust side. The checker must catch it under every JSON
# encoding an AccountId32 takes: hex, a byte array, or SS58 under any prefix.
_ALICE_PUBKEY = (
    "d43593c715fdd31c61141abd04a99fd6822c8558854ccde39a5684e7a56da27d"
)
_ALICE_SS58_42 = "5GrwvaEF5zXb26Fz9rcQpDWS57CtERHpNehXCPcNoHGKutQY"
_ALICE_SS58_POLKADOT = "15oF4uVJwmo4TdGW7VfQxNLavjCXviqxT9S1MgbjMNHr6Sp5"
_BOB_SS58_42 = "5FHneW46xGXgs5mUiveU4sbTyGBzmstUspZC92UhjJM694ty"
# A valid SS58 address whose 0xab.. account is not a known dev identity.
_NON_DEV_SS58 = "5Fwo3QRR77JrxbjWi12sbWdZvJgM9ETUBM8imfFk1wAKouXw"
_NON_DEV_PUBKEY = "ab" * 32


def _identity_patch_spec(patch_extra: dict) -> dict:
    spec = _patch_spec(
        {
            "dpBudgetLimitMilli": 100_000,
            "requireTranscript": True,
            "defaultAuditPolicy": _valid_audit_policy(),
        },
        {"allowUnattestedFinalize": False},
    )
    spec["genesis"]["runtimeGenesis"]["patch"].update(patch_extra)
    return spec


@pytest.mark.parametrize(
    "encoded",
    [
        "0x" + _ALICE_PUBKEY,
        _ALICE_SS58_42,
        _ALICE_SS58_POLKADOT,
        list(bytes.fromhex(_ALICE_PUBKEY)),
    ],
    ids=["hex", "ss58-42", "ss58-0-polkadot", "byte-array"],
)
def test_patch_spec_rejects_dev_sudo_key(encoded):
    spec = _identity_patch_spec({"sudo": {"key": encoded}})

    violations, _ = check_spec(spec)

    assert any("sudo.key" in item and "//Alice" in item for item in violations)


@pytest.mark.parametrize("position", [0, 1], ids=["stash", "controller"])
def test_patch_spec_rejects_dev_session_keys(position):
    entry = [_NON_DEV_SS58, _NON_DEV_SS58, {"aura": "0x" + "00" * 32}]
    entry[position] = _ALICE_SS58_42
    spec = _identity_patch_spec({"session": {"keys": [entry]}})

    violations, _ = check_spec(spec)

    assert any(
        "session.keys[0]" in item and "//Alice" in item for item in violations
    )


def test_patch_spec_rejects_dev_endowed_balance():
    spec = _identity_patch_spec(
        {
            "balances": {
                "balances": [
                    [_NON_DEV_PUBKEY, 1_000_000],
                    ["0x" + _ALICE_PUBKEY, 1_000_000],
                ]
            }
        }
    )

    violations, _ = check_spec(spec)

    assert any(
        "balances.balances[1]" in item and "//Alice" in item
        for item in violations
    )


def test_patch_spec_operator_identities_pass():
    spec = _identity_patch_spec(
        {
            "sudo": {"key": _NON_DEV_SS58},
            "session": {
                "keys": [
                    [
                        _NON_DEV_PUBKEY,
                        _NON_DEV_PUBKEY,
                        {"aura": "0x" + "00" * 32},
                    ]
                ]
            },
            "balances": {"balances": [[_NON_DEV_PUBKEY, 1_000_000]]},
        }
    )

    violations, warnings = check_spec(spec)

    assert violations == []
    assert warnings == []


def test_raw_spec_rejects_dev_sudo_key():
    spec = _raw_spec(None, "0x00", budget="0xa086010000000000")
    spec["genesis"]["raw"]["top"]["0x" + storage_key("Sudo", "Key")] = (
        "0x" + _ALICE_PUBKEY
    )

    violations, _ = check_spec(spec)

    assert any(
        "Sudo.Key" in item and "//Alice" in item for item in violations
    )


@pytest.mark.parametrize(
    ("pallet", "item"),
    [
        ("System", "Account"),
        ("Session", "NextKeys"),
        ("Session", "KeyOwner"),
    ],
)
def test_raw_spec_rejects_dev_keyed_storage(pallet, item):
    # Map storage keys are <twox128(pallet)><twox128(item)><hasher output
    # ending in the account bytes>, so a key whose trailing 32 bytes are a
    # dev pubkey is the dev account's map entry.
    spec = _raw_spec(None, "0x00", budget="0xa086010000000000")
    map_key = "0x" + storage_key(pallet, item) + "11" * 16 + _ALICE_PUBKEY
    spec["genesis"]["raw"]["top"][map_key] = "0x01"

    violations, _ = check_spec(spec)

    assert any("//Alice" in item for item in violations)


def test_raw_spec_operator_sudo_key_passes():
    spec = _raw_spec(None, "0x00", budget="0xa086010000000000")
    spec["genesis"]["raw"]["top"]["0x" + storage_key("Sudo", "Key")] = (
        "0x" + _NON_DEV_PUBKEY
    )
    map_key = (
        "0x" + storage_key("System", "Account") + "11" * 16 + _NON_DEV_PUBKEY
    )
    spec["genesis"]["raw"]["top"][map_key] = "0x01"

    violations, warnings = check_spec(spec)

    assert violations == []
    assert warnings == []


def test_compute_production_admission_remains_disabled():
    source = json.loads((ROOT / "chain/specs/production-genesis-patch.json").read_text())
    source["computeSettlement"] = {"enabled": True}
    errors, _ = check_spec(source, allow_seed_audit_policy=True)
    assert any("computeSettlement.enabled" in e for e in errors)
    raw = {"genesis": {"raw": {"top": {
        "0x" + storage_key("ComputeSettlement", "Enabled"): "0x01"
    }}}}
    errors, _ = check_spec(raw, allow_seed_audit_policy=True)
    assert any("ComputeSettlement.Enabled" in e for e in errors)


def test_compute_governance_and_supply_are_not_implicitly_adopted_in_production():
    source = json.loads((ROOT / 'chain/specs/production-genesis-patch.json').read_text())
    for key in ('councilMembers', 'safetyMembers', 'trackPolicies'):
        candidate = json.loads(json.dumps(source))
        candidate['computeGovernance'][key] = ['unapproved']
        errors, _ = check_spec(candidate, allow_seed_audit_policy=True)
        assert any('computeGovernance' in error for error in errors)
    cases = [
        (storage_key('ComputeGovernance', 'GovernanceAuthorityActive'), '0x01', 'ComputeGovernance'),
        (storage_key('ComputeGovernance', 'CouncilMembers'), '0x04' + 'ab' * 32, 'CouncilMembers'),
        (storage_key('ComputeGovernance', 'AdoptedTrackPolicies') + 'ab' * 17, '0x01', 'track policies'),
        (storage_key('ComputeSupply', 'FixedSupplyAdoptionV1'), '0x00', 'ComputeSupply'),
        (storage_key('ComputeSupply', 'FreshGovernedGenesisV1'), '0x00', 'genesis provenance'),
    ]
    for key, value, expected in cases:
        raw = {'genesis': {'raw': {'top': {'0x' + key: value}}}}
        errors, _ = check_spec(raw, allow_seed_audit_policy=True)
        assert any(expected in error for error in errors)
