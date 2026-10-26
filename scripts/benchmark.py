#!/usr/bin/env python3
"""
Throughput & latency benchmarks for FLChain components.

Measures:
  - Gradient quantization throughput
  - Secure aggregation overhead
  - End-to-end worker round latency

Usage:
    python scripts/benchmark.py                       # All benchmarks
    python scripts/benchmark.py --mode quantization   # Quantization only
    python scripts/benchmark.py --mode aggregation    # Aggregation only
    python scripts/benchmark.py --mode e2e            # End-to-end
    python scripts/benchmark.py --workers 50          # Scale test
    python scripts/benchmark.py --csv out.csv         # Also write CSV

The VSS proof benchmarks (``--mode vss`` / ``breakdown`` / ``--params-file``)
left with VSS itself in FL protocol 9 (ADR 0055).
"""

import argparse
import csv
import json
import statistics
import sys
import time
from dataclasses import dataclass
from pathlib import Path

ROOT_DIR = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT_DIR / "fl"))
from dataclasses import replace

from flchain_fl import (
    FLConfig,
    FLWorker,
    InMemoryChainClient,
    SecureAggregator,
)
from flchain_fl.gradient_quantizer import GradientQuantizer
from flchain_fl.secure_agg import PairwiseMaskingProtocol

@dataclass(slots=True)
class BenchmarkResult:
    name: str
    iterations: int
    mean_ms: float
    median_ms: float
    std_ms: float
    min_ms: float
    max_ms: float
    ops_per_sec: float
    params: str = "n/a"


def time_iterations(func, n: int, params_label: str = "n/a") -> BenchmarkResult:
    """Run a function n times and collect timing statistics."""
    times = []
    for _ in range(n):
        start = time.perf_counter()
        func()
        elapsed = (time.perf_counter() - start) * 1000  # ms
        times.append(elapsed)

    mean = statistics.mean(times)
    return BenchmarkResult(
        name="",
        iterations=n,
        mean_ms=round(mean, 3),
        median_ms=round(statistics.median(times), 3),
        std_ms=round(statistics.stdev(times), 3) if len(times) > 1 else 0.0,
        min_ms=round(min(times), 3),
        max_ms=round(max(times), 3),
        ops_per_sec=round(1000.0 / mean, 1) if mean > 0 else float("inf"),
        params=params_label,
    )


def bench_quantization(iterations: int = 1000) -> BenchmarkResult:
    """Benchmark gradient norm quantization."""
    quantizer = GradientQuantizer(quantization_bits=32)

    def run():
        q = quantizer.quantize_norm(3.14159)
        quantizer.dequantize_norm(q)

    result = time_iterations(run, iterations)
    result.name = "Gradient Quantization (quantize + dequantize)"
    return result


def bench_secure_agg(num_workers: int = 10, iterations: int = 50) -> BenchmarkResult:
    """Benchmark secure aggregation masking overhead."""
    protocol = PairwiseMaskingProtocol()
    worker_ids = [f"worker-{i}" for i in range(num_workers)]

    def run():
        for i, wid in enumerate(worker_ids):
            peers = [w for w in worker_ids if w != wid]
            protocol.mask_value(wid, peers, round_id=1, value=1000 + i)

    result = time_iterations(run, iterations)
    result.name = f"Secure Aggregation Masking ({num_workers} workers)"
    return result


def bench_e2e_round(
    label: str, num_workers: int = 10, iterations: int = 20
) -> BenchmarkResult:
    """Benchmark end-to-end FL round (workers + aggregation).

    Each worker gets its own ``FLConfig`` with a distinct ``worker_id``; sharing
    the default id makes every worker submit for the same (worker, task, epoch,
    shard) key and the in-memory chain client rejects the duplicates.
    """
    base = FLConfig()
    configs = [
        replace(base, worker=replace(base.worker, worker_id=f"bench-worker-{i}"))
        for i in range(num_workers)
    ]

    def run():
        client = InMemoryChainClient()
        workers = [FLWorker(configs[i], client) for i in range(num_workers)]

        for i, worker in enumerate(workers):
            worker.process_round(
                gradient_norm=1.0 + i * 0.1,
                shard_index=i % 4,
                num_samples=32,
                epoch=1,
            )

        submissions = client.list_commitments(base.chain.task_id)
        SecureAggregator().aggregate(task_id=base.chain.task_id, submissions=submissions)

    result = time_iterations(run, iterations, label)
    result.name = f"E2E Round ({num_workers} workers: commit + submit + aggregate)"
    return result


def format_result(result: BenchmarkResult) -> str:
    return (
        f"  {result.name}  [params={result.params}]\n"
        f"    iterations: {result.iterations}\n"
        f"    mean:   {result.mean_ms:>10.3f} ms\n"
        f"    median: {result.median_ms:>10.3f} ms\n"
        f"    std:    {result.std_ms:>10.3f} ms\n"
        f"    min:    {result.min_ms:>10.3f} ms\n"
        f"    max:    {result.max_ms:>10.3f} ms\n"
        f"    ops/s:  {result.ops_per_sec:>10.1f}\n"
    )


def write_csv(path: str, results: list[BenchmarkResult]) -> None:
    with open(path, "w", newline="", encoding="utf-8") as handle:
        writer = csv.writer(handle)
        writer.writerow(
            ["name", "params", "iterations", "mean_ms", "median_ms", "std_ms",
             "min_ms", "max_ms", "ops_per_sec"]
        )
        for r in results:
            writer.writerow(
                [r.name.strip(), r.params, r.iterations, r.mean_ms, r.median_ms,
                 r.std_ms, r.min_ms, r.max_ms, r.ops_per_sec]
            )


def main():
    parser = argparse.ArgumentParser(description="FLChain benchmarks")
    parser.add_argument(
        "--mode",
        choices=["all", "quantization", "aggregation", "e2e", "integration"],
        default="all",
        help="Benchmark mode",
    )
    parser.add_argument("--workers", type=int, default=10, help="Number of workers for scale tests")
    parser.add_argument("--iterations", type=int, default=50, help="Iterations per benchmark")
    parser.add_argument("--csv", default=None, help="Also write results to this CSV path")
    args = parser.parse_args()

    label = "n/a"

    print("=" * 60)
    print("  FLChain Benchmark Suite")
    print("=" * 60)
    print()

    results = []

    if args.mode in ("all", "quantization"):
        print("Running quantization benchmarks...")
        results.append(bench_quantization(args.iterations * 10))

    if args.mode in ("all", "aggregation"):
        print("Running aggregation benchmarks...")
        results.append(bench_secure_agg(args.workers, args.iterations))

    if args.mode in ("all", "e2e", "integration"):
        print("Running end-to-end benchmarks...")
        results.append(bench_e2e_round(label, args.workers, max(args.iterations // 5, 5)))

    print()
    print("-" * 60)
    print("  Results")
    print("-" * 60)
    print()

    for r in results:
        print(format_result(r))

    # JSON output for CI
    json_results = [
        {
            "name": r.name.strip(),
            "params": r.params,
            "mean_ms": r.mean_ms,
            "median_ms": r.median_ms,
            "ops_per_sec": r.ops_per_sec,
        }
        for r in results
    ]
    print("-" * 60)
    print(f"  JSON: {json.dumps(json_results)}")

    if args.csv:
        write_csv(args.csv, results)
        print(f"  CSV written to {args.csv}")


if __name__ == "__main__":
    main()
