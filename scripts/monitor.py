#!/usr/bin/env python3
"""
Live monitoring dashboard for FLChain testnet.

Queries chain state and FL metrics, prints a summary table.
Designed for terminal use during development and testing.

Usage:
    python scripts/monitor.py                        # One-shot status
    python scripts/monitor.py --watch --interval 5   # Refresh every 5s
    python scripts/monitor.py --rpc ws://localhost:9944
"""

import argparse
import json
import os
import sys
import time
from dataclasses import dataclass
from datetime import datetime, timezone

sys.path.insert(0, "fl")
from flchain_fl import FLConfig, InMemoryChainClient


@dataclass(slots=True)
class NetworkStatus:
    timestamp: str
    chain_connected: bool
    block_height: int
    active_tasks: int
    registered_workers: int
    verified_commitments: int
    total_rewards_distributed: int
    active_delegates: int
    current_epoch: int


def query_chain_status(rpc_url: str | None) -> NetworkStatus:
    """Query chain state for monitoring dashboard."""
    now = datetime.now(timezone.utc).isoformat(timespec="seconds")

    if rpc_url:
        # Placeholder for real Substrate RPC queries
        # substrate = SubstrateInterface(url=rpc_url)
        # block = substrate.get_block()
        # ...
        return NetworkStatus(
            timestamp=now,
            chain_connected=False,
            block_height=0,
            active_tasks=0,
            registered_workers=0,
            verified_commitments=0,
            total_rewards_distributed=0,
            active_delegates=0,
            current_epoch=0,
        )

    # Local mock status for development
    return NetworkStatus(
        timestamp=now,
        chain_connected=True,
        block_height=42,
        active_tasks=1,
        registered_workers=4,
        verified_commitments=12,
        total_rewards_distributed=4800,
        active_delegates=3,
        current_epoch=2,
    )


def format_status(status: NetworkStatus) -> str:
    """Format network status as a readable table."""
    conn = "connected" if status.chain_connected else "disconnected"
    lines = [
        "",
        "=" * 52,
        f"  FLChain Network Monitor  |  {status.timestamp}",
        "=" * 52,
        f"  Chain Status:          {conn}",
        f"  Block Height:          {status.block_height}",
        f"  Current Epoch:         {status.current_epoch}",
        "-" * 52,
        f"  Active Tasks:          {status.active_tasks}",
        f"  Registered Workers:    {status.registered_workers}",
        f"  Active Delegates:      {status.active_delegates}",
        f"  Verified Commitments:  {status.verified_commitments}",
        f"  Rewards Distributed:   {status.total_rewards_distributed} CMP",
        "=" * 52,
        "",
    ]
    return "\n".join(lines)


def run_fl_smoke_test() -> dict:
    """Run a quick FL protocol smoke test and return metrics."""
    from flchain_fl import FLWorker, SecureAggregator

    client = InMemoryChainClient()
    config = FLConfig()

    # Simulate 3 workers
    workers = [FLWorker(config, client) for _ in range(3)]
    for i, worker in enumerate(workers):
        worker.process_round(
            gradient_norm=1.0 + i * 0.5,
            shard_index=0,
            num_samples=32 * (i + 1),
            epoch=1,
        )

    submissions = client.list_commitments(config.chain.task_id)
    result = SecureAggregator().aggregate(task_id=config.chain.task_id, submissions=submissions)

    return {
        "workers": len(workers),
        "submissions": len(submissions),
        "weighted_avg_norm": round(result.weighted_average_quantized_norm, 2),
        "total_samples": result.total_samples,
        "all_have_commitment": all("commitment" in s for s in submissions),
    }


def main():
    parser = argparse.ArgumentParser(description="FLChain network monitor")
    parser.add_argument("--rpc", default=None, help="Substrate RPC URL")
    parser.add_argument("--watch", action="store_true", help="Continuously refresh")
    parser.add_argument("--interval", type=int, default=10, help="Refresh interval (seconds)")
    parser.add_argument("--smoke-test", action="store_true", help="Run FL protocol smoke test")
    args = parser.parse_args()

    if args.smoke_test:
        print("Running FL protocol smoke test...")
        metrics = run_fl_smoke_test()
        print(f"Result: {json.dumps(metrics, indent=2)}")
        return

    if args.watch:
        try:
            while True:
                os.system("clear" if os.name != "nt" else "cls")
                status = query_chain_status(args.rpc)
                print(format_status(status))
                time.sleep(args.interval)
        except KeyboardInterrupt:
            print("\nMonitor stopped.")
    else:
        status = query_chain_status(args.rpc)
        print(format_status(status))


if __name__ == "__main__":
    main()
