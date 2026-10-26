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
sys.path.insert(0, str(ROOT_DIR))

from flchain_fl import PublicParams, SubstrateRPCClient
from flchain_fl.config import normalize_deployment_mode
from flchain_fl.vss_prover import load_public_params_with_ceremony
from scripts.verify_rsa_ceremony import validate_transcript


DEFAULT_CRT_PRIMES: dict[int, tuple[int, ...]] = {
    2: (59, 61),
    4: (59, 61, 67, 71),
    8: (59, 61, 67, 71, 73, 79, 83, 89),
}


def validate_production_ceremony(
    params_file: str,
    ceremony: dict | None,
) -> None:
    """Fail closed unless the embedded binding has a real, valid transcript."""
    if not ceremony:
        raise ValueError("production deployment requires an embedded ceremony binding")
    transcript_name = str(ceremony.get("transcript_path") or "")
    if not transcript_name:
        raise ValueError("production ceremony binding is missing transcript_path")
    # The transcript path is resolved relative to the params file's directory;
    # only accept a plain filename so an embedded binding cannot point outside
    # that directory (path traversal).
    if (
        transcript_name.startswith("/")
        or "/" in transcript_name
        or "\\" in transcript_name
        or "\x00" in transcript_name
    ):
        raise ValueError(
            "production ceremony transcript_path must be a plain filename, "
            "not a path (refusing path traversal)"
        )
    transcript_path = Path(params_file).resolve().parent / transcript_name
    validation = validate_transcript(transcript_path, allow_single_party=False)
    if validation.transcript_hash != str(ceremony.get("transcript_hash", "")).lower():
        raise ValueError("referenced transcript hash does not match the params ceremony block")
    if validation.params_id != str(ceremony.get("params_id", "")).lower():
        raise ValueError("referenced transcript params_id does not match the params ceremony block")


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
    uri = value or os.getenv(env_name)
    if not uri:
        raise SystemExit(
            f"{env_name} is required. Pass the corresponding CLI flag or set {env_name}; "
            "for local dev keys, also set CHAIN_ALLOW_DEV_KEYS=1 explicitly."
        )
    if uri in PUBLIC_DEV_KEY_URIS and os.getenv("CHAIN_ALLOW_DEV_KEYS", "0") != "1":
        raise SystemExit(f"{env_name} uses a public dev key; set CHAIN_ALLOW_DEV_KEYS=1 only for local tests")
    return uri


def main() -> int:
    parser = argparse.ArgumentParser(description="Deploy an FLChain training task")
    parser.add_argument("--rpc", default="ws://127.0.0.1:9944", help="Substrate RPC URL")
    parser.add_argument("--task-id", type=int, default=0, help="Expected task id on chain")
    parser.add_argument("--model", default="demo-gpt-7b", help="Model name / model hash seed")
    parser.add_argument("--num-shards", type=int, default=4, help="Number of shards / workers")
    parser.add_argument("--min-steps", type=int, default=50, help="Minimum train steps")
    parser.add_argument("--epoch", type=int, default=1, help="Initial task epoch")
    parser.add_argument("--threshold", type=int, default=2, help="CRT reconstruction threshold")
    parser.add_argument("--signer", default=None, help="Worker signer URI, or CHAIN_SIGNER_URI")
    parser.add_argument("--sudo", default=None, help="Sudo signer URI, or CHAIN_SUDO_URI; defaults to signer")
    parser.add_argument(
        "--params-file",
        default=os.getenv("FLCHAIN_PARAMS_FILE"),
        help="Public-params JSON from scripts/gen_params.py (or FLCHAIN_PARAMS_FILE). "
        "Required unless --insecure-demo is passed.",
    )
    parser.add_argument(
        "--insecure-demo",
        action="store_true",
        help="Use the small insecure demo group instead of a params file "
        "(rejected when FLCHAIN_DEPLOYMENT_MODE=production).",
    )
    args = parser.parse_args()

    deployment_mode = normalize_deployment_mode(os.getenv("FLCHAIN_DEPLOYMENT_MODE", "local"))
    if args.params_file and args.insecure_demo:
        raise SystemExit("--params-file and --insecure-demo are mutually exclusive")
    ceremony = None
    if args.params_file:
        params, ceremony = load_public_params_with_ceremony(args.params_file)
        crt_primes = tuple(params.crt_primes)
        threshold = params.threshold
        params.validate(allow_insecure_demo=params.is_demo())
        if params.is_demo() and deployment_mode == "production":
            raise SystemExit("refusing to deploy demo params in production mode")
        if deployment_mode == "production":
            try:
                validate_production_ceremony(args.params_file, ceremony)
            except (OSError, ValueError) as exc:
                raise SystemExit(f"invalid production ceremony: {exc}") from exc
    elif args.insecure_demo:
        if deployment_mode == "production":
            raise SystemExit("--insecure-demo is not allowed when FLCHAIN_DEPLOYMENT_MODE=production")
        crt_primes = generate_crt_primes(args.num_shards)
        params = PublicParams.demo(crt_primes, threshold=args.threshold)
        threshold = args.threshold
    else:
        raise SystemExit(
            "no parameters provided: pass --params-file <json> (see scripts/gen_params.py) "
            "or --insecure-demo for local testing"
        )
    signer_uri = resolve_signer_uri(args.signer, "CHAIN_SIGNER_URI")
    sudo_uri = resolve_signer_uri(args.sudo or os.getenv("CHAIN_SUDO_URI") or signer_uri, "CHAIN_SUDO_URI")

    client = SubstrateRPCClient(
        args.rpc,
        signer_uri=signer_uri,
        sudo_uri=sudo_uri,
        auto_seal=os.getenv("CHAIN_AUTO_SEAL", "0") != "0",
    )
    client.wait_until_ready()

    ceremony_params_id = (
        bytes.fromhex(str(ceremony["params_id"])) if ceremony else None
    )
    ceremony_transcript_hash = (
        bytes.fromhex(str(ceremony["transcript_hash"])) if ceremony else None
    )
    client.create_task(
        args.task_id,
        args.model,
        model_name=args.model,
        crt_primes=crt_primes,
        threshold=threshold,
        min_train_steps=args.min_steps,
        epoch=args.epoch,
        public_params=params,
        **({"params_id": ceremony_params_id} if ceremony_params_id else {}),
    )

    if client._query_value("FlPow", "TaskPublicParams", [args.task_id]) is None:
        client.set_public_params(
            args.task_id,
            params,
            params_id=ceremony_params_id,
            transcript_hash=ceremony_transcript_hash,
        )

    # Read back the authoritative state even when a prior deployment already
    # populated it; silently accepting a different ceremony/group would make
    # workers prove against the wrong parameters.
    stored_params = client.get_public_params(args.task_id)
    stored_params_id = client.get_task_params_id(args.task_id)
    expected_params_id = ceremony_params_id or params.params_id()
    if stored_params != params or stored_params_id != expected_params_id:
        raise SystemExit(
            "on-chain public parameters do not match the validated local ceremony/params file"
        )

    task = client._query_value("TaskRegistry", "Tasks", [args.task_id])
    if task is None:
        raise SystemExit(f"task {args.task_id} does not exist on chain")
    sketch = task.get("sketch_config") if isinstance(task, dict) else None
    if isinstance(sketch, dict) and "Some" in sketch:
        sketch = sketch["Some"]
    if expected_params_id is not None:
        if not isinstance(sketch, dict) or sketch.get("params_id") is None:
            raise SystemExit("on-chain V2 task is missing its ceremony-bound sketch params_id")
        try:
            task_params_id = _decoded_hash32(sketch["params_id"], "task sketch params_id")
        except ValueError as exc:
            raise SystemExit(str(exc)) from exc
        if task_params_id != expected_params_id:
            raise SystemExit(
                "on-chain task sketch params_id does not match the validated ceremony"
            )
    result = {
        "task_id": args.task_id,
        "model": args.model,
        "normalized_model_hash": (
            task["model_hash"] if isinstance(task, dict) else None
        ),
        "crt_primes": list(crt_primes),
        "threshold": threshold,
        "params_id": (
            ceremony["params_id"] if ceremony else params.params_id().hex()
        ),
        "ceremony_transcript_hash": ceremony["transcript_hash"] if ceremony else None,
        "is_demo_params": params.is_demo(),
        "min_train_steps": args.min_steps,
        "rpc": args.rpc,
        "task": task,
    }
    print(json.dumps(result, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
