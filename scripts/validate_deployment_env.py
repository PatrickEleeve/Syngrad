#!/usr/bin/env python3
"""Validate FLChain deployment env files before leaving local-dev mode."""

from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path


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
        for key in ("CHAIN_SIGNER_URI", "CHAIN_SUDO_URI"):
            if env.get(key) in PUBLIC_DEV_KEYS:
                findings.append(f"production mode rejects public dev key {key}={env[key]}")
        if env.get("FLCHAIN_ALLOW_PUBLIC_BIND") != "1":
            for key in sorted(PUBLIC_BIND_VARS):
                if env.get(key) in {"0.0.0.0", "::"}:
                    findings.append(f"production mode rejects public bind {key}={env[key]}")
        if env.get("FLCHAIN_GRAFANA_ADMIN_PASSWORD"):
            findings.append("do not store FLCHAIN_GRAFANA_ADMIN_PASSWORD in a tracked production env file")

    if findings:
        print("Deployment env validation failed:", file=sys.stderr)
        for finding in findings:
            print(f"  - {finding}", file=sys.stderr)
        return 1

    print(f"Deployment env validation passed for mode={mode}.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
