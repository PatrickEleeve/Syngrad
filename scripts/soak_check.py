#!/usr/bin/env python3
"""72-hour soak collector + acceptance gate for the multi-machine devnet (M1).

Collector (run on any machine that can reach a node's RPC, for the whole run):
  python scripts/soak_check.py collect --rpc ws://127.0.0.1:9944 \
      --task-id 0 --workers //Alice //Bob //Charlie \
      --interval 60 --out soak.jsonl

Gate (after — or during — the run; exit code 0 means the gate passes):
  python scripts/soak_check.py gate --file soak.jsonl --min-hours 72

The gate criteria (evaluate_soak): 72h continuous samples, no sampling gap,
no block stall, peers always connected, task epoch advanced, and total
rewards grew (the economics actually ran). Slashes are reported but never
fail the gate — churn testing legitimately produces them.
"""

from __future__ import annotations

import argparse
import json
import sys
import time
from pathlib import Path

ROOT_DIR = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT_DIR / "fl"))

from flchain_fl.soak import collect_sample, evaluate_soak, load_samples  # noqa: E402


def _cmd_collect(args: argparse.Namespace) -> int:
    from flchain_fl.chain_client import SubstrateRPCClient

    def build_client():
        client = SubstrateRPCClient(
            args.rpc,
            signer_uri=args.signer,
            sudo_uri=args.signer,
            auto_seal=False,
        )
        client.wait_until_ready(timeout=60)
        return client

    client = build_client()
    out = Path(args.out)
    print(f"collecting every {args.interval}s -> {out} (Ctrl-C to stop)", flush=True)
    while True:
        started = time.monotonic()
        try:
            sample = collect_sample(client, task_id=args.task_id, workers=args.workers)
            with out.open("a") as handle:
                handle.write(json.dumps(sample) + "\n")
            print(
                f"block {sample['block_number']} peers {sample['peers']} "
                f"epoch {sample['task_epoch']} rewards {sample['reward_total']}",
                flush=True,
            )
        except KeyboardInterrupt:
            return 0
        except Exception as exc:  # noqa: BLE001 — a flaky poll must not end a 72h run
            print(f"sample failed (will retry): {exc}", file=sys.stderr, flush=True)
            # A dead websocket never heals by retrying the same client (a
            # node/aggregator restart leaves it broken-piped forever); rebuild
            # the connection so the next sample has a chance.
            try:
                client = build_client()
                print("rpc client reconnected", flush=True)
            except Exception as reconnect_exc:  # noqa: BLE001
                print(
                    f"reconnect failed (will retry next tick): {reconnect_exc}",
                    file=sys.stderr,
                    flush=True,
                )
        try:
            time.sleep(max(0.0, args.interval - (time.monotonic() - started)))
        except KeyboardInterrupt:
            return 0


def _cmd_gate(args: argparse.Namespace) -> int:
    samples = load_samples(args.file)
    report = evaluate_soak(
        samples,
        min_hours=args.min_hours,
        max_sample_gap_seconds=args.max_gap,
        max_block_stall_seconds=args.max_stall,
        min_peers=args.min_peers,
        max_peer_outage_seconds=args.max_peer_outage,
        max_finality_lag_blocks=args.max_finality_lag,
        require_epoch_advance=not args.no_epoch_check,
        require_rewards=not args.no_rewards_check,
        require_finality=not args.no_finality_check,
    )
    print(json.dumps(report.to_dict(), indent=2))
    return 0 if report.passed else 1


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = parser.add_subparsers(dest="command", required=True)

    collect = sub.add_parser("collect", help="append periodic soak samples to a JSONL file")
    collect.add_argument("--rpc", default="ws://127.0.0.1:9944")
    collect.add_argument("--signer", default="//Alice", help="read-only key for RPC access")
    collect.add_argument("--task-id", type=int, default=0)
    collect.add_argument("--workers", nargs="*", default=[], help="worker URIs/addresses to sum rewards over")
    collect.add_argument("--interval", type=float, default=60.0)
    collect.add_argument("--out", default="soak.jsonl")
    collect.set_defaults(func=_cmd_collect)

    gate = sub.add_parser("gate", help="evaluate the M1 soak acceptance criteria")
    gate.add_argument("--file", default="soak.jsonl")
    gate.add_argument("--min-hours", type=float, default=72.0)
    gate.add_argument("--max-gap", type=float, default=600.0, help="max sampling gap seconds")
    gate.add_argument("--max-stall", type=float, default=300.0, help="max block stall seconds")
    gate.add_argument("--min-peers", type=int, default=1)
    gate.add_argument(
        "--max-peer-outage",
        type=float,
        default=300.0,
        help="max contiguous seconds with peers below --min-peers "
        "(catches sustained partition without voiding a run on a reconnect blip)",
    )
    gate.add_argument("--max-finality-lag", type=int, default=120, help="max best-to-finalized lag in blocks")
    gate.add_argument("--no-finality-check", action="store_true")
    gate.add_argument("--no-epoch-check", action="store_true")
    gate.add_argument("--no-rewards-check", action="store_true")
    gate.set_defaults(func=_cmd_gate)

    args = parser.parse_args()
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
