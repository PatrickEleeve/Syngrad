"""M7 (spec 16): scripts/check_prod_spec.py — production chain-spec flags."""

from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from scripts.check_prod_spec import (  # noqa: E402
    check_spec,
    storage_key,
    twox128,
    xxh64,
)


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
                }
            }
        },
    }


def _valid_audit_policy() -> dict:
    return {
        "epsilonQuantized": 8_000_000,
        "epsilonScale": 6,
        "minReexecutedSteps": 3,
        "modelRuntimeFingerprint": [1] * 32,
        "calibrationManifestHash": [2] * 32,
    }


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


def test_patch_spec_dev_flags_flagged():
    spec = _patch_spec(
        {"allowInsecureDemoParams": True, "dpBudgetLimitMilli": 0},
        {"allowUnattestedFinalize": True},
        task_registry={},  # absent delay = instant unbonding = violation
    )
    violations, warnings = check_spec(spec)
    assert len(violations) == 7
    assert any("allowInsecureDemoParams" in v for v in violations)
    assert any("allowUnattestedFinalize" in v for v in violations)
    assert any("dpBudgetLimitMilli" in v for v in violations)
    assert any("unbondingDelayBlocks" in v for v in violations)
    # P2a: the runtime default is the permissive rollout value, so an absent
    # flag is a violation — a chain without it accepts unauditable rounds.
    assert any("requireTranscript" in v for v in violations)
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


# --- raw specs ---------------------------------------------------------------


def _raw_spec(
    demo: str | None,
    unattested: str | None,
    budget: str | None = None,
    delay: str | None = "0x8013030000000000",  # SCALE u64 LE: 201_600
    require_transcript: str | None = "0x01",
    allow_unpriced: str | None = "0x00",
    audit_policy: str | None = "0x0100000000",  # SCALE Option<u32>: Some(0)
) -> dict:
    top: dict[str, str] = {"0xdeadbeef": "0x00"}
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
    if allow_unpriced is not None:
        top["0x" + storage_key("TaskRegistry", "AllowUnpriced")] = allow_unpriced
    if audit_policy is not None:
        top["0x" + storage_key("FlPow", "DefaultAuditPolicy")] = audit_policy
        # A raw map key begins with the pallet/item Twox128 prefix; the
        # Blake2_128Concat-encoded u32 key follows it.
        top["0x" + storage_key("FlPow", "AuditPolicies") + "00"] = "0x01"
    return {"genesis": {"raw": {"top": top}}}


def test_raw_spec_production_ok():
    # SCALE u64 little-endian: 100_000.
    violations, warnings = check_spec(
        _raw_spec("0x00", "0x00", budget="0xa086010000000000")
    )
    assert violations == []
    assert warnings == []


def test_raw_spec_dev_flags_flagged():
    violations, warnings = check_spec(
        _raw_spec(
            "0x01",
            "0x01",
            budget="0x0000000000000000",
            delay="0x0000000000000000",
            require_transcript="0x00",
            allow_unpriced="0x01",
            audit_policy="0x00",  # SCALE Option<u32>: None
        )
    )
    assert len(violations) == 7
    assert any("AllowDemoParams" in v for v in violations)
    assert any("AllowUnattested" in v for v in violations)
    assert any("DpBudgetLimit" in v for v in violations)
    assert any("UnbondingDelay" in v for v in violations)
    assert any("RequireTranscript" in v for v in violations)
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
            allow_unpriced=None,
            audit_policy=None,
        )
    )
    assert len(violations) == 8


def test_unrecognized_spec_raises():
    with pytest.raises(ValueError):
        check_spec({"genesis": {}})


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
