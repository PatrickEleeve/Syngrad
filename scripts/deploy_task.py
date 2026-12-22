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

from flchain_fl import SubstrateRPCClient
from flchain_fl.chain_client import default_task_params_id


DEFAULT_CRT_PRIMES: dict[int, tuple[int, ...]] = {
    2: (59, 61),
    4: (59, 61, 67, 71),
    8: (59, 61, 67, 71, 73, 79, 83, 89),
}


def _decoded_hash32(value: object, field: str) -> bytes:
    if isinstance(value, str):
        encoded = value.removeprefix("0x")
        try:
            raw = bytes.fromhex(encoded)
        except ValueError as exc:
            raise ValueError(f"{field} is not 32-byte hex") from exc
    else:
        try:
            raw = bytes(value)  # type: ignore[arg-type]
        except (TypeError, ValueError) as exc:
            raise ValueError(f"{field} is not 32 bytes") from exc
    if len(raw) != 32:
        raise ValueError(f"{field} is not 32 bytes")
    return raw


PUBLIC_DEV_KEY_URIS = frozenset({"//Alice", "//Bob", "//Charlie", "//Dave", "//Eve", "//Ferdie"})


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


def resolve_signer_uri(value: str | None, env_name: str) -> str:
    mode = os.getenv("FLCHAIN_DEPLOYMENT_MODE", "").strip().lower()
    allow_dev = os.getenv("CHAIN_ALLOW_DEV_KEYS", "0").strip().lower() in {
        "1",
        "true",
        "yes",
        "on",
    }
    if mode == "production" and allow_dev:
        raise SystemExit(
            "CHAIN_ALLOW_DEV_KEYS=1 is forbidden when FLCHAIN_DEPLOYMENT_MODE=production"
        )
    uri = value or os.getenv(env_name)
    if not uri:
        raise SystemExit(
            f"{env_name} is required. Pass the corresponding CLI flag or set {env_name}; "
            "for local dev keys, also set CHAIN_ALLOW_DEV_KEYS=1 explicitly."
        )
    is_dev_key = uri.startswith("//") or uri in PUBLIC_DEV_KEY_URIS
    if is_dev_key and not allow_dev:
        raise SystemExit(
            f"{env_name} uses a public dev key; set CHAIN_ALLOW_DEV_KEYS=1 only for local tests"
        )
    return uri


def main() -> int:
    parser = argparse.ArgumentParser(description="Deploy an FLChain training task")
    parser.add_argument("--rpc", default="ws://127.0.0.1:9944", help="Substrate RPC URL")
    parser.add_argument("--task-id", type=int, default=0, help="Expected task id on chain")
    parser.add_argument("--model", default="demo-gpt-7b", help="Model name / model hash seed")
    parser.add_argument("--num-shards", type=int, default=4, help="Number of shards / workers")
    parser.add_argument("--min-steps", type=int, default=50, help="Minimum train steps")
    parser.add_argument("--epoch", type=int, default=1, help="Initial task epoch")
    parser.add_argument("--reward-budget", type=int, default=10_000,
                        help="Task reward escrow (use 0 while rewards are halted)")
    parser.add_argument("--threshold", type=int, default=2, help="Legacy shard threshold field")
    parser.add_argument("--signer", default=None, help="Worker signer URI, or CHAIN_SIGNER_URI")
    parser.add_argument(
        "--sudo",
        default=None,
        help="Optional sudo signer URI, or CHAIN_SUDO_URI (not defaulted to signer)",
    )
    parser.add_argument(
        "--params-id",
        default=None,
        help="32-byte hex task parameter-set tag; defaults to a value derived "
        "from the task id and model hash",
    )
    args = parser.parse_args()
    if args.reward_budget < 0:
        parser.error("--reward-budget must be non-negative")

    # Since FL protocol 9 / spec 44 (ADR 0055) a task carries no RSA public
    # parameters: the CRT primes are a legacy field that only fixes the shard
    # count, and params_id is an opaque tag.
    crt_primes = generate_crt_primes(args.num_shards)
    threshold = args.threshold
    signer_uri = resolve_signer_uri(args.signer, "CHAIN_SIGNER_URI")
    raw_sudo_uri = args.sudo or os.getenv("CHAIN_SUDO_URI") or None
    sudo_uri = (
        resolve_signer_uri(raw_sudo_uri, "CHAIN_SUDO_URI")
        if raw_sudo_uri is not None
        else None
    )

    client = SubstrateRPCClient(
        args.rpc,
        signer_uri=signer_uri,
        sudo_uri=sudo_uri,
        auto_seal=os.getenv("CHAIN_AUTO_SEAL", "0") != "0",
    )
    client.wait_until_ready()

    if args.params_id is not None:
        try:
            expected_params_id = _decoded_hash32(args.params_id, "--params-id")
        except ValueError as exc:
            raise SystemExit(str(exc)) from exc
        if not any(expected_params_id):
            raise SystemExit("--params-id must be non-zero")
    else:
        expected_params_id = default_task_params_id(args.task_id, args.model)
    client.create_task(
        args.task_id,
        args.model,
        model_name=args.model,
        crt_primes=crt_primes,
        threshold=threshold,
        min_train_steps=args.min_steps,
        epoch=args.epoch,
        reward_budget=args.reward_budget,
        params_id=expected_params_id,
    )

    task = client._query_value("TaskRegistry", "Tasks", [args.task_id])
    if task is None:
        raise SystemExit(f"task {args.task_id} does not exist on chain")
    sketch = task.get("sketch_config") if isinstance(task, dict) else None
    if isinstance(sketch, dict) and "Some" in sketch:
        sketch = sketch["Some"]
    # Read back the authoritative state even when a prior deployment already
    # created the task: workers must bind the id the chain holds.
    if not isinstance(sketch, dict) or sketch.get("params_id") is None:
        raise SystemExit("on-chain V2 task is missing its sketch params_id")
    try:
        task_params_id = _decoded_hash32(sketch["params_id"], "task sketch params_id")
    except ValueError as exc:
        raise SystemExit(str(exc)) from exc
    if task_params_id != expected_params_id:
        raise SystemExit(
            "on-chain task sketch params_id does not match the requested params_id "
            "(the task already exists with a different tag)"
        )
    result = {
        "task_id": args.task_id,
        "model": args.model,
        "normalized_model_hash": (
            task["model_hash"] if isinstance(task, dict) else None
        ),
        "crt_primes": list(crt_primes),
        "threshold": threshold,
        "params_id": task_params_id.hex(),
        "min_train_steps": args.min_steps,
        "rpc": args.rpc,
        "task": task,
    }
    print(json.dumps(result, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
