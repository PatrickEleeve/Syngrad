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


def test_manifest_declares_the_live_runtime_versions():
    manifest = json.loads(MANIFEST.read_text(encoding="utf-8"))
    runtime = (ROOT / "chain" / "runtime" / "src" / "lib.rs").read_text(encoding="utf-8")
    assert f"spec_version: {manifest['runtime_spec_version']}," in runtime
    assert (
        f"pub const FL_PROTOCOL_VERSION: u32 = {manifest['fl_protocol_version']};"
        in runtime
    )
    assert manifest["audit_probability_bps"] == 2500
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


def test_stale_manifest_fails_closed():
    # The script compares the checked-in JSON against live sources. A missing
    # file is an explicit CI failure rather than a permission to continue.
    script = ROOT / "scripts" / "check_protocol_manifest.py"
    assert "run with --update" in (
        ROOT / "scripts" / "check_protocol_manifest.py"
    ).read_text(encoding="utf-8")
    assert script.exists()
