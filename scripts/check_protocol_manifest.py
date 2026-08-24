#!/usr/bin/env python3
"""Machine-checkable protocol-capability manifest (FL-001).

The checked-in file ``protocol/current-capabilities.json`` is GENERATED from
the sources listed below. CI runs this script in ``--check`` mode so any PR
that changes a runtime constant, a pallet list, a production genesis flag, a
protobuf package, a Python client floor, or a receipt/domain separator without
regenerating the manifest fails.

Run ``python scripts/check_protocol_manifest.py --update`` after an
intentional protocol change, review the diff, and commit it together with the
code and docs changes.
"""

from __future__ import annotations

import json
import hashlib
import re
import subprocess
import sys
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
MANIFEST_PATH = ROOT / "protocol" / "current-capabilities.json"
RUNTIME_PATH = ROOT / "chain" / "runtime" / "src" / "lib.rs"
PROD_SPEC_PATH = ROOT / "chain" / "specs" / "production-genesis-patch.json"
PROTO_PATH = ROOT / "proto" / "flchain.proto"
PY_CLIENT_PATH = ROOT / "fl" / "flchain_fl" / "chain_client.py"

DOMAIN_PATTERN = re.compile(rb"FLCHAIN-[A-Z0-9-]+")
# Repository/document markers may share the FLCHAIN prefix but are not
# cryptographic domain separators. Keeping this denylist beside the scanner
# prevents newly tracked tooling from silently becoming part of the public
# protocol inventory (the bootstrap bug caught by PR #73's Linux CI).
NON_PROTOCOL_TOKENS = frozenset({"FLCHAIN-CURRENT-IMPLEMENTATION"})


def _fail(message: str) -> int:
    print(f"check_protocol_manifest: VIOLATION: {message}", file=sys.stderr)
    return 1


def _regex_one(pattern: str, text: str, path: Path) -> str:
    match = re.search(pattern, text, re.MULTILINE)
    if not match:
        raise ValueError(f"cannot find pattern {pattern!r} in {path}")
    return match.group(1)


def extract_runtime() -> dict[str, Any]:
    text = RUNTIME_PATH.read_text(encoding="utf-8")
    spec_version = int(_regex_one(r"^\s*spec_version:\s*(\d+),", text, RUNTIME_PATH))
    fl_protocol_version = int(
        _regex_one(
            r"pub const FL_PROTOCOL_VERSION:\s*u32\s*=\s*(\d+);",
            text,
            RUNTIME_PATH,
        )
    )
    audit_percent = int(
        _regex_one(
            r"pub const AuditProbability:\s*Perbill\s*=\s*"
            r"Perbill::from_percent\((\d+)\);",
            text,
            RUNTIME_PATH,
        )
    )

    # Line-based extraction of the construct_runtime! pallet list. Avoid a
    # lazy dotall regex here: the runtime file is large and the surrounding
    # macro body has many balanced braces, which is both fragile and
    # pathologically slow for a general regex.
    start = text.find("construct_runtime!(")
    if start < 0:
        raise ValueError(f"cannot find construct_runtime! in {RUNTIME_PATH}")
    pallets: list[str] = []
    for line in text[start:].splitlines()[2:]:
        stripped = line.strip()
        if stripped == ")" or stripped.startswith(");"):
            break
        if not stripped or stripped.startswith("//"):
            continue
        if ":" in stripped:
            pallet_name = stripped.split(":", 1)[0].strip()
            if pallet_name:
                pallets.append(pallet_name)

    return {
        "runtime_spec_version": spec_version,
        "fl_protocol_version": fl_protocol_version,
        "audit_probability_bps": audit_percent * 100,
        "runtime_pallets": pallets,
        "consensus": [
            consensus
            for consensus in ("aura", "grandpa")
            if any(pallet.lower() == consensus for pallet in pallets)
        ],
        "validator_source": "dpos-session",
        "per_shard_rounds": "Aggregation" in pallets,
    }


def extract_production_flags() -> dict[str, Any]:
    spec = json.loads(PROD_SPEC_PATH.read_text(encoding="utf-8"))
    fl_pow = spec.get("flPow") or {}
    aggregation = spec.get("aggregation") or {}
    task_registry = spec.get("taskRegistry") or {}
    audit_policy = fl_pow.get("defaultAuditPolicy") or {}
    model_fingerprint = audit_policy.get("modelRuntimeFingerprint") or []
    calibration_hash = audit_policy.get("calibrationManifestHash") or []
    policy_configured = (
        int(audit_policy.get("epsilonQuantized", 0) or 0) > 0
        and 0 <= int(audit_policy.get("epsilonScale", 0) or 0) <= 18
        and int(audit_policy.get("minReexecutedSteps", 0) or 0) > 0
        and len(model_fingerprint) == 32
        and any(model_fingerprint)
        and len(calibration_hash) == 32
        and any(calibration_hash)
    )
    return {
        "pott_required_in_production": bool(fl_pow.get("requireTranscript", False)),
        "default_audit_policy_configured_in_production": policy_configured,
        "production_default_audit_policy": {
            "epsilon_quantized": int(audit_policy.get("epsilonQuantized", 0) or 0),
            "epsilon_scale": int(audit_policy.get("epsilonScale", 0) or 0),
            "min_reexecuted_steps": int(audit_policy.get("minReexecutedSteps", 0) or 0),
            "model_runtime_fingerprint": bytes(model_fingerprint).hex()
            if len(model_fingerprint) == 32
            else None,
            "calibration_manifest_hash": bytes(calibration_hash).hex()
            if len(calibration_hash) == 32
            else None,
        },
        "unattested_finalize_allowed_in_production": bool(
            aggregation.get("allowUnattestedFinalize", False)
        ),
        "insecure_demo_params_allowed_in_production": bool(
            fl_pow.get("allowInsecureDemoParams", False)
        ),
        "unpriced_tasks_allowed_in_production": bool(
            task_registry.get("allowUnpricedTasks", False)
        ),
    }


def extract_protobuf() -> dict[str, Any]:
    text = PROTO_PATH.read_text(encoding="utf-8")
    package = re.search(r"^\s*package\s+([A-Za-z0-9_.]+)\s*;", text, re.MULTILINE)
    if not package:
        raise ValueError(f"cannot find protobuf package in {PROTO_PATH}")
    schema_hasher = hashlib.sha256()
    proto_paths = sorted((ROOT / "proto").glob("*.proto"))
    for path in proto_paths:
        relative = path.relative_to(ROOT).as_posix().encode("utf-8")
        payload = path.read_bytes()
        schema_hasher.update(len(relative).to_bytes(4, "little"))
        schema_hasher.update(relative)
        schema_hasher.update(len(payload).to_bytes(8, "little"))
        schema_hasher.update(payload)
    return {
        "protobuf_package": package.group(1),
        "protobuf_protocol_version_fields": len(re.findall(r"protocol_version", text)),
        # Stable source-schema fingerprint. CI does not depend on a host
        # protoc binary, while any checked-in .proto byte change still forces
        # an intentional manifest review/version decision.
        "protobuf_schema_sha256": schema_hasher.hexdigest(),
    }


def extract_python_floor() -> dict[str, Any]:
    text = PY_CLIENT_PATH.read_text(encoding="utf-8")
    match = re.search(r"MIN_SUPPORTED_SPEC_VERSION\s*=\s*(\d+)", text)
    if not match:
        raise ValueError(f"cannot find MIN_SUPPORTED_SPEC_VERSION in {PY_CLIENT_PATH}")
    return {"python_min_supported_runtime_spec": int(match.group(1))}


def extract_domain_separators() -> list[str]:
    """Only git-tracked sources participate; build trees are never scanned."""
    try:
        output = subprocess.check_output(
            ["git", "-C", str(ROOT), "ls-files", "--", "*.py", "*.rs"],
            stderr=subprocess.DEVNULL,
            text=True,
        )
    except (OSError, subprocess.CalledProcessError):
        output = ""
    paths = [line.strip() for line in output.splitlines() if line.strip()]
    if not paths:
        for pattern in ("*.py", "*.rs"):
            paths.extend(
                str(path)
                for path in ROOT.rglob(pattern)
                if all(
                    part
                    not in {".git", "target", ".venv", "node_modules", "__pycache__"}
                    for part in path.parts
                )
            )
    domains: set[str] = set()
    for relative in paths:
        path = ROOT / relative if not Path(relative).is_absolute() else Path(relative)
        try:
            data = path.read_bytes()
        except OSError:
            continue
        for match in DOMAIN_PATTERN.findall(data):
            token = match.decode("ascii")
            if token not in NON_PROTOCOL_TOKENS:
                domains.add(token)
    return sorted(domains)


def build_manifest() -> dict[str, Any]:
    manifest = {
        "$comment": (
            "Generated by scripts/check_protocol_manifest.py. Do not edit by "
            "hand. After a deliberate protocol change run `python "
            "scripts/check_protocol_manifest.py --update` and commit the diff."
        ),
    }
    manifest.update(extract_runtime())
    manifest.update(extract_production_flags())
    manifest.update(extract_protobuf())
    manifest.update(extract_python_floor())
    manifest["receipt_domain_separators"] = extract_domain_separators()
    manifest["commitment_profiles"] = ["v1-dev", "v2-legacy", "v2.1"]
    return manifest


def _sorted(value: Any) -> Any:
    if isinstance(value, dict):
        return {key: _sorted(item) for key, item in sorted(value.items())}
    if isinstance(value, list):
        return [_sorted(item) for item in value]
    return value


def main() -> int:
    if len(sys.argv) > 2 or (
        len(sys.argv) == 2 and sys.argv[1] not in {"--check", "--update"}
    ):
        print(__doc__, file=sys.stderr)
        return 2

    try:
        generated = build_manifest()
    except (OSError, ValueError) as exc:
        return _fail(str(exc))

    mode = sys.argv[1] if len(sys.argv) == 2 else "--check"
    if mode == "--update":
        MANIFEST_PATH.parent.mkdir(parents=True, exist_ok=True)
        MANIFEST_PATH.write_text(
            json.dumps(generated, indent=2) + "\n", encoding="utf-8"
        )
        print(f"{MANIFEST_PATH}: updated")
        return 0

    if not MANIFEST_PATH.exists():
        return _fail(f"{MANIFEST_PATH} is missing; run with --update")

    try:
        checked_in = json.loads(MANIFEST_PATH.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        return _fail(f"{MANIFEST_PATH} is not valid JSON: {exc}")

    checked_in.pop("$comment", None)
    generated.pop("$comment", None)
    if _sorted(checked_in) != _sorted(generated):
        return _fail(
            "manifest is stale. Run `python scripts/check_protocol_manifest.py "
            "--update` after the protocol change and commit the manifest."
        )
    print(f"{MANIFEST_PATH}: OK")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
