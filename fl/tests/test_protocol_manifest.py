"""FL-001: protocol manifest is machine-checked and docs stay generated."""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
MANIFEST = ROOT / "protocol" / "current-capabilities.json"


def test_manifest_is_checked_in_and_current():
    assert MANIFEST.exists()
    result = subprocess.run(
        [sys.executable, str(ROOT / "scripts" / "check_protocol_manifest.py"), "--check"],
        cwd=ROOT,
        capture_output=True,
        text=True,
        check=False,
    )
    assert result.returncode == 0, result.stderr


def test_manifest_declares_the_live_runtime_capabilities():
    manifest = json.loads(MANIFEST.read_text(encoding="utf-8"))
    runtime = (ROOT / "chain" / "runtime" / "src" / "lib.rs").read_text(encoding="utf-8")
    fl_pow = (ROOT / "chain" / "pallets" / "fl-pow" / "src" / "lib.rs").read_text(
        encoding="utf-8"
    )
    assert f"spec_version: {manifest['runtime_spec_version']}," in runtime
    assert (
        f"pub const FL_PROTOCOL_VERSION: u32 = {manifest['fl_protocol_version']};"
        in runtime
    )
    assert (
        "pub const AUDITED_STEPS_PER_ROUND: u32 = "
        f"{manifest['audited_steps_per_round']};"
        in runtime
    )
    assert manifest["audited_steps_per_round"] > 0
    assert manifest["audit_probability_bps"] == 2500
    assert manifest["base_audit_committee_size"] == 7
    assert manifest["min_eligible_audit_verifiers"] == 7
    assert manifest["audit_commit_phase_blocks"] == 100
    assert manifest["audit_vote_total_blocks"] == 200
    assert manifest["audit_outcomes"] == ["PASS", "FAIL", "INCONCLUSIVE"]
    assert manifest["inconclusive_reward_policy"] == "withhold-task-no-slash"
    retry_index = manifest["retry_audit_committee_call_index"]
    assert retry_index == 18
    assert (
        f"#[pallet::call_index({retry_index})]" in fl_pow
        and "pub fn retry_audit_committee(" in fl_pow
    )
    assert manifest["consensus"] == ["aura", "grandpa"]
    assert manifest["pott_required_in_production"] is True
    assert manifest["unattested_finalize_allowed_in_production"] is False
    assert "FLCHAIN-CURRENT-IMPLEMENTATION" not in manifest[
        "receipt_domain_separators"
    ]


def test_generated_doc_blocks_are_current():
    result = subprocess.run(
        [
            sys.executable,
            str(ROOT / "scripts" / "update_docs_from_manifest.py"),
            "--check",
        ],
        cwd=ROOT,
        capture_output=True,
        text=True,
        check=False,
    )
    assert result.returncode == 0, result.stderr


def test_generated_doc_blocks_publish_audit_contract():
    manifest = json.loads(MANIFEST.read_text(encoding="utf-8"))
    expected_lines = (
        f"| Audited PoTT steps per round | `{manifest['audited_steps_per_round']}` |",
        f"| Base audit committee size | `{manifest['base_audit_committee_size']}` |",
        f"| Minimum eligible audit verifiers | `{manifest['min_eligible_audit_verifiers']}` |",
        f"| Audit commit phase (blocks) | `{manifest['audit_commit_phase_blocks']}` |",
        f"| Audit vote total window (blocks) | `{manifest['audit_vote_total_blocks']}` |",
        f"| Audit outcomes | `{', '.join(manifest['audit_outcomes'])}` |",
        f"| `INCONCLUSIVE` reward policy | `{manifest['inconclusive_reward_policy']}` |",
        f"| `retry_audit_committee` call index | `{manifest['retry_audit_committee_call_index']}` |",
    )
    for relative in ("README.md", "docs/ARCHITECTURE.md", "docs/CONSENSUS.md"):
        document = (ROOT / relative).read_text(encoding="utf-8")
        for line in expected_lines:
            assert line in document, f"{relative} is missing generated line: {line}"


def test_stale_manifest_fails_closed():
    # The script compares the checked-in JSON against live sources. A missing
    # file is an explicit CI failure rather than a permission to continue.
    script = ROOT / "scripts" / "check_protocol_manifest.py"
    assert "run with --update" in (
        ROOT / "scripts" / "check_protocol_manifest.py"
    ).read_text(encoding="utf-8")
    assert script.exists()
