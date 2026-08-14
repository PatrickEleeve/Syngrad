#!/usr/bin/env python3
"""Run Phase 4 local chaos checks for secure aggregation dropout recovery."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import sys
import time
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "fl"))


def _model_hash_bytes(value: str) -> bytes:
    return hashlib.sha256(value.encode()).digest()


def _proof_context(worker_id: str, task_id: int, epoch: int, shard_index: int):
    from flchain_fl.vss_prover import ProofContext

    return ProofContext(
        task_id=task_id,
        epoch=epoch,
        shard_index=shard_index,
        worker=worker_id.encode(),
        model_hash=_model_hash_bytes("demo-model"),
    )


def run_chaos(args: argparse.Namespace) -> dict[str, Any]:
    os.environ.setdefault("FLCHAIN_ALLOW_LEGACY_VSS", "1")
    os.environ.setdefault("FLCHAIN_ALLOW_PYTHON_VSS_FALLBACK", "1")

    import grpc
    from flchain_fl.aggregator import AggregatorGrpcServer
    from flchain_fl.vss_prover import PublicParams, VSSConfig, VSSProver
    from flchain_fl.worker import AggregatorClient

    if args.dropouts < 1:
        raise ValueError("dropouts must be at least 1")
    if args.workers < 3:
        raise ValueError("workers must be at least 3")
    survivors_count = args.workers - args.dropouts
    minimum_survivors = max(1, (2 * args.workers + 2) // 3)
    if survivors_count < minimum_survivors:
        raise ValueError(
            f"survivors below threshold: {survivors_count}/{args.workers}, "
            f"need {minimum_survivors}"
        )

    start = time.monotonic()
    task_id = args.task_id
    epoch = args.epoch
    server = AggregatorGrpcServer(port=0, min_steps=1)
    port = server.start()
    clients: dict[str, AggregatorClient] = {}

    tamper_rejected = False
    aggregate_error = None
    try:
        worker_ids = [f"worker-{index}" for index in range(args.workers)]
        dropped = set(worker_ids[-args.dropouts :])
        survivors = [worker_id for worker_id in worker_ids if worker_id not in dropped]
        clients = {
            worker_id: AggregatorClient(f"127.0.0.1:{port}", secure_agg_protocol="dh")
            for worker_id in worker_ids
        }

        registrations = {
            worker_id: clients[worker_id].register_worker(worker_id, epoch)
            for worker_id in worker_ids
        }

        params = PublicParams.demo((59, 61, 67, 71))
        prover = VSSProver(params=params, config=VSSConfig())
        expected_weighted_sum = 0
        total_samples = 0

        for index, worker_id in enumerate(survivors):
            shard_index = int(registrations[worker_id].assignment.shard_index)
            bundle = prover.commit_and_prove(
                gradient_norm=1.0 + index * 0.25,
                shard_index=shard_index,
                dp_noise_seed=hashlib.sha256(f"chaos-{worker_id}".encode()).digest(),
                dp_sigma=0.8,
                proof_context=_proof_context(worker_id, task_id, epoch, shard_index),
            )
            num_samples = 10 + index * 5
            clients[worker_id].submit_masked_gradient(
                worker_id=worker_id,
                task_id=task_id,
                epoch=epoch,
                peer_worker_ids=list(registrations[worker_id].peer_worker_ids),
                shard_index=shard_index,
                bundle=bundle,
                num_samples=num_samples,
                num_steps=10,
                model_hash="demo-model",
            )
            expected_weighted_sum += bundle.quantized_norm * num_samples
            total_samples += num_samples

        try:
            server.service.aggregate_round(task_id, epoch)
        except RuntimeError:
            pass
        else:
            raise RuntimeError("aggregate unexpectedly succeeded before dropout shares were revealed")

        first_survivor = survivors[0]
        first_dropped = sorted(dropped)[0]
        round_key = (task_id, epoch)
        original_opening = clients[first_survivor]._unmask_openings_by_round[round_key][first_dropped]
        tampered = bytearray(original_opening)
        tampered[-1] ^= 0x01
        clients[first_survivor]._unmask_openings_by_round[round_key][first_dropped] = bytes(tampered)
        try:
            clients[first_survivor].reveal_unmask_shares(
                worker_id=first_survivor,
                task_id=task_id,
                epoch=epoch,
                dropped_peer_ids=[first_dropped],
            )
        except grpc.RpcError:
            tamper_rejected = True
        finally:
            clients[first_survivor]._unmask_openings_by_round[round_key][first_dropped] = original_opening

        for worker_id in survivors:
            clients[worker_id].reveal_unmask_shares(
                worker_id=worker_id,
                task_id=task_id,
                epoch=epoch,
                dropped_peer_ids=sorted(dropped),
            )

        result = server.service.aggregate_round(task_id, epoch)
        expected_average = expected_weighted_sum / total_samples
        aggregate_error = abs(result.weighted_average_quantized_norm - expected_average)
        success = tamper_rejected and aggregate_error <= args.tolerance
        summary = {
            "success": success,
            "workers": args.workers,
            "dropouts": args.dropouts,
            "dropout_rate": args.dropouts / args.workers,
            "minimum_survivors": minimum_survivors,
            "survivors": len(survivors),
            "tamper_rejected": tamper_rejected,
            "aggregate_error": aggregate_error,
            "duration_seconds": round(time.monotonic() - start, 6),
        }
        return {
            "summary": summary,
            "task_id": task_id,
            "epoch": epoch,
            "dropped_workers": sorted(dropped),
            "survivor_workers": survivors,
        }
    finally:
        for client in clients.values():
            client.close()
        server.stop(0)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--workers", type=int, default=4)
    parser.add_argument("--dropouts", type=int, default=1)
    parser.add_argument("--task-id", type=int, default=404)
    parser.add_argument("--epoch", type=int, default=4)
    parser.add_argument("--tolerance", type=float, default=1e-9)
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()

    try:
        report = run_chaos(args)
    except Exception as exc:
        print(f"Phase 4 chaos check failed: {exc}", file=sys.stderr)
        return 1

    payload = json.dumps(report, indent=2, sort_keys=True)
    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(payload + "\n", encoding="utf-8")
    print(payload)
    return 0 if report["summary"]["success"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
