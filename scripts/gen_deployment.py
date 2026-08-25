#!/usr/bin/env python3
"""Generate per-host deployment bundles for a private multi-machine devnet.

Each host gets a directory with its unique libp2p node key and a ``.env``
wired for ``docker/docker-compose.host.yml``: authority flag, bootnode
multiaddrs of every *other* host (peer ids are derived locally, so no
start-once bootstrap dance), role profiles, and the shared aggregator token.

Examples:
  # 3 machines: each validates, works, and verifies; A also aggregates
  python scripts/gen_deployment.py --out deploy \
      --host machine-a=10.0.0.1:vawr \
      --host machine-b=10.0.0.2:vwr \
      --host machine-c=devnet-c.example.com:vwr

Roles: v = validator, a = aggregator (exactly one host), w = worker,
r = verifier (requires v in generated devnet bundles).
Then copy deploy/<host>/ to each machine and run:
  docker compose -f docker/docker-compose.host.yml --env-file .env up -d
See docs/DEPLOYMENT.md for the full procedure and the 72h soak gate.
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

ROOT_DIR = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT_DIR / "fl"))

from flchain_fl.deployment import build_deployment, parse_host_arg, write_deployment  # noqa: E402


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument(
        "--host",
        action="append",
        required=True,
        metavar="NAME=ADDRESS[:ROLES]",
        help="a machine: name=address:roles with roles from {v,a,w,r} (default v)",
    )
    parser.add_argument("--out", default="deploy", help="output directory (default: deploy)")
    parser.add_argument("--chain", default="local", help="chain spec (default: local)")
    parser.add_argument("--task-id", type=int, default=0, help="on-chain task id workers drive")
    parser.add_argument(
        "--aggregator-port", type=int, default=8080, help="aggregator gRPC port (default: 8080)"
    )
    args = parser.parse_args()

    try:
        hosts = [parse_host_arg(raw) for raw in args.host]
        bundles = build_deployment(
            hosts,
            chain_spec=args.chain,
            aggregator_port=args.aggregator_port,
            task_id=args.task_id,
        )
        out = write_deployment(bundles, args.out)
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1

    print(f"wrote {len(bundles)} host bundle(s) under {out}/")
    for bundle in bundles:
        roles = "".join(
            flag
            for flag, enabled in (
                ("v", bundle.spec.validator),
                ("a", bundle.spec.aggregator),
                ("w", bundle.spec.worker),
                ("r", bundle.spec.verifier),
            )
            if enabled
        )
        authority = f" {bundle.authority_flag}" if bundle.authority_flag else ""
        print(f"  {bundle.spec.name} ({roles}){authority}  peer id {bundle.peer_id}")
    print("next: copy each deploy/<host>/ directory to its machine; see docs/DEPLOYMENT.md")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
