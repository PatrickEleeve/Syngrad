#!/usr/bin/env python3
"""
Deploy a training task to a running FLChain dev node.

Examples:
  python scripts/deploy_task.py --rpc ws://127.0.0.1:9944
  python scripts/deploy_task.py --rpc ws://127.0.0.1:9944 --task-id 0 --model gpt-7b
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path

ROOT_DIR = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT_DIR / "fl"))

from flchain_fl import PublicParams, SubstrateRPCClient


DEFAULT_CRT_PRIMES: dict[int, tuple[int, ...]] = {
    2: (59, 61),
    4: (59, 61, 67, 71),
    8: (59, 61, 67, 71, 73, 79, 83, 89),
}


def generate_crt_primes(num_shards: int) -> tuple[int, ...]:
    if num_shards in DEFAULT_CRT_PRIMES:
        return DEFAULT_CRT_PRIMES[num_shards]

    primes = []
    candidate = 59
    while len(primes) < num_shards:
        if all(candidate % divisor != 0 for divisor in range(2, int(candidate**0.5) + 1)):
            primes.append(candidate)
        candidate += 2
    return tuple(primes)


def main() -> int:
    parser = argparse.ArgumentParser(description="Deploy an FLChain training task")
    parser.add_argument("--rpc", default="ws://127.0.0.1:9944", help="Substrate RPC URL")
    parser.add_argument("--task-id", type=int, default=0, help="Expected task id on chain")
    parser.add_argument("--model", default="demo-gpt-7b", help="Model name / model hash seed")
    parser.add_argument("--num-shards", type=int, default=4, help="Number of shards / workers")
    parser.add_argument("--min-steps", type=int, default=50, help="Minimum train steps")
    parser.add_argument("--epoch", type=int, default=1, help="Initial task epoch")
    parser.add_argument("--threshold", type=int, default=2, help="CRT reconstruction threshold")
    parser.add_argument("--signer", default="//Alice", help="Worker signer URI")
    parser.add_argument("--sudo", default="//Alice", help="Sudo signer URI")
    args = parser.parse_args()

    crt_primes = generate_crt_primes(args.num_shards)
    params = PublicParams.demo(crt_primes, threshold=args.threshold)

    client = SubstrateRPCClient(
        args.rpc,
        signer_uri=args.signer,
        sudo_uri=args.sudo,
        auto_seal=os.getenv("CHAIN_AUTO_SEAL", "0") != "0",
    )
    client.wait_until_ready()

    client.create_task(
        args.task_id,
        args.model,
        model_name=args.model,
        crt_primes=crt_primes,
        threshold=args.threshold,
        min_train_steps=args.min_steps,
        epoch=args.epoch,
    )

    if client._query_value("FlPow", "TaskPublicParams", [args.task_id]) is None:
        client.set_public_params(args.task_id, params)

    task = client._query_value("TaskRegistry", "Tasks", [args.task_id])
    result = {
        "task_id": args.task_id,
        "model": args.model,
        "normalized_model_hash": client._query_value("TaskRegistry", "Tasks", [args.task_id])["model_hash"],
        "crt_primes": list(crt_primes),
        "threshold": args.threshold,
        "min_train_steps": args.min_steps,
        "rpc": args.rpc,
        "task": task,
    }
    print(json.dumps(result, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
