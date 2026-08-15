#!/usr/bin/env python3
"""Validate FLChain deployment env files before leaving local-dev mode."""

from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path

try:
    from scripts.verify_rsa_ceremony import validate_transcript
except ImportError:  # pragma: no cover - direct script execution
    from verify_rsa_ceremony import validate_transcript


PUBLIC_DEV_KEYS = {"//Alice", "//Bob", "//Charlie", "//Dave", "//Eve", "//Ferdie"}
DEV_NODE_FLAGS = {
    "--alice",
    "--bob",
    "--charlie",
    "--dave",
    "--eve",
    "--ferdie",
    "--unsafe-force-node-key-generation",
}
PUBLIC_BIND_VARS = {
    "FLCHAIN_RPC_BIND_HOST",
    "FLCHAIN_P2P_BIND_HOST",
    "FLCHAIN_NODE_PROMETHEUS_BIND_HOST",
    "FLCHAIN_AGGREGATOR_BIND_HOST",
    "FLCHAIN_MONITOR_BIND_HOST",
    "FLCHAIN_PROMETHEUS_BIND_HOST",
    "FLCHAIN_GRAFANA_BIND_HOST",
}


def load_env(path: Path) -> dict[str, str]:
    values: dict[str, str] = {}
    for line_no, raw_line in enumerate(path.read_text(encoding="utf-8").splitlines(), start=1):
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        if not re.match(r"^[A-Za-z_][A-Za-z0-9_]*=", line):
            raise SystemExit(f"{path}:{line_no}: expected KEY=value")
        key, value = line.split("=", 1)
        values[key] = value.strip().strip('"').strip("'")
    return values


def main() -> int:
    parser = argparse.ArgumentParser(description="Validate FLChain deployment env files")
    parser.add_argument("env_file", type=Path)
    parser.add_argument(
        "--mode",
        choices=("local", "production"),
        default=None,
        help="Override FLCHAIN_DEPLOYMENT_MODE from the env file",
    )
    args = parser.parse_args()

    env = load_env(args.env_file)
    mode = args.mode or env.get("FLCHAIN_DEPLOYMENT_MODE", "local")
    findings: list[str] = []

    if env.get("DEBIAN_MIRROR", "").startswith("http://"):
        findings.append("DEBIAN_MIRROR must use HTTPS")
    if env.get("DEBIAN_SECURITY_MIRROR", "").startswith("http://"):
        findings.append("DEBIAN_SECURITY_MIRROR must use HTTPS")

    if mode == "production":
        node_args = set(env.get("FLCHAIN_NODE_EXTRA_ARGS", "").split())
        bad_flags = sorted(node_args & DEV_NODE_FLAGS)
        if bad_flags:
            findings.append(f"production mode rejects local node flags: {', '.join(bad_flags)}")
        if env.get("FLCHAIN_CHAIN_SPEC") in {"dev", "local"}:
            findings.append("production mode requires a non-dev chain spec")
        if env.get("FLCHAIN_RPC_METHODS", "Safe") == "Unsafe":
            findings.append("production mode rejects FLCHAIN_RPC_METHODS=Unsafe")
        if env.get("FLCHAIN_RPC_CORS") == "all":
            findings.append("production mode rejects FLCHAIN_RPC_CORS=all")
        if env.get("CHAIN_ALLOW_DEV_KEYS") == "1":
            findings.append("production mode rejects CHAIN_ALLOW_DEV_KEYS=1")
        if env.get("FLCHAIN_ALLOW_INSECURE_GRPC") == "1":
            findings.append("production mode rejects plaintext gRPC opt-in")
        if env.get("FLCHAIN_ALLOW_INSECURE_UNMASK") == "1":
            findings.append("production mode rejects insecure DH unmask shares")
        if env.get("FLCHAIN_ALLOW_LEGACY_VSS") == "1":
            findings.append("production mode rejects legacy VSS proof admission")
        if env.get("FLCHAIN_ALLOW_PYTHON_VSS_FALLBACK") == "1":
            findings.append("production mode rejects the pure Python VSS fallback")
        if env.get("USE_RUST_VSS") != "1":
            findings.append("production mode requires USE_RUST_VSS=1")
        for key in (
            "FLCHAIN_DP_STATE_FILE",
            "FLCHAIN_VRF_SEED_FILE",
            "FLCHAIN_DP_AUDIT_REVEAL_DIR",
        ):
            if not env.get(key):
                findings.append(f"production mode requires {key}")
        # Production is fail-closed (Codex P1): the dev-key escape hatch itself
        # must not be set — CHAIN_ALLOW_DEV_KEYS=1 would disable every
        # `//`-derived-key finding below. Mirror chain_client._validate_signer_uri:
        # ANY bare `//path` URI is derived from the well-known public substrate
        # dev phrase, not just the six named accounts (`//Alice//stash`,
        # `//prod-signer`, ...).
        if env.get("CHAIN_ALLOW_DEV_KEYS") == "1":
            findings.append("production mode must not set CHAIN_ALLOW_DEV_KEYS=1")
        for key in ("CHAIN_SIGNER_URI", "CHAIN_SUDO_URI"):
            uri = env.get(key)
            if uri and (uri.startswith("//") or uri in PUBLIC_DEV_KEYS):
                findings.append(f"production mode rejects public dev key {key}={uri}")
        if env.get("FLCHAIN_ALLOW_PUBLIC_BIND") != "1":
            for key in sorted(PUBLIC_BIND_VARS):
                if env.get(key) in {"0.0.0.0", "::"}:
                    findings.append(f"production mode rejects public bind {key}={env[key]}")
        if env.get("FLCHAIN_GRAFANA_ADMIN_PASSWORD"):
            findings.append("do not store FLCHAIN_GRAFANA_ADMIN_PASSWORD in a tracked production env file")
        transcript_path = env.get("RSA_SETUP_TRANSCRIPT_PATH") or env.get(
            "FLCHAIN_RSA_SETUP_TRANSCRIPT_PATH"
        )
        if not transcript_path:
            findings.append("production mode requires RSA_SETUP_TRANSCRIPT_PATH")
        else:
            try:
                transcript_file = Path(transcript_path)
                if not transcript_file.is_absolute():
                    transcript_file = args.env_file.parent / transcript_file
                ceremony = validate_transcript(transcript_file)
                expected_params_id = env.get("RSA_PARAMS_ID", "").lower().removeprefix("0x")
                if expected_params_id and expected_params_id != ceremony.params_id:
                    findings.append("RSA_PARAMS_ID does not match the setup transcript")
            except (ValueError, OSError) as exc:
                # A missing/unreadable transcript file raises OSError
                # (FileNotFoundError), not ValueError — turn it into a clean
                # finding rather than crashing the deployment gate.
                findings.append(f"RSA setup transcript could not be validated: {exc}")

    if findings:
        print("Deployment env validation failed:", file=sys.stderr)
        for finding in findings:
            print(f"  - {finding}", file=sys.stderr)
        return 1

    print(f"Deployment env validation passed for mode={mode}.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
