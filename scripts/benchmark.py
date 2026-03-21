#!/usr/bin/env python3
"""
Throughput & latency benchmarks for FLChain components.

Measures:
  - VSS proof generation time
  - VSS proof verification time
  - Gradient quantization throughput
  - Secure aggregation overhead
  - End-to-end worker round latency

Usage:
    python scripts/benchmark.py                    # All benchmarks
    python scripts/benchmark.py --mode vss         # VSS only
    python scripts/benchmark.py --mode aggregation # Aggregation only
    python scripts/benchmark.py --mode e2e         # End-to-end
    python scripts/benchmark.py --workers 50       # Scale test
"""

import argparse
import json
import statistics
import sys
import time
from dataclasses import dataclass

sys.path.insert(0, "fl")
from flchain_fl import FLConfig, FLWorker, InMemoryChainClient, SecureAggregator
from flchain_fl.gradient_quantizer import GradientQuantizer
from flchain_fl.secure_agg import PairwiseMaskingProtocol
from flchain_fl.vss_prover import CommitmentBundle, PublicParams, VSSConfig, VSSProver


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


def time_iterations(func, n: int) -> BenchmarkResult:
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
    )


def bench_vss_prove(iterations: int = 100) -> BenchmarkResult:
    """Benchmark VSS commitment + NIZK proof generation."""
    crt_primes = (59, 61, 67, 71)
    pp = PublicParams.demo(crt_primes)
    config = VSSConfig(quantization_bits=16, crt_primes=crt_primes)
    prover = VSSProver(pp, config)

    def run():
        prover.commit_and_prove(
            gradient_norm=2.5,
            shard_index=0,
            dp_noise_seed=b"bench_seed_1234",
            dp_sigma=1.1,
        )

    result = time_iterations(run, iterations)
    result.name = "VSS Prove (commit + range_proof + mod_proof)"
    return result


def bench_vss_verify(iterations: int = 100) -> BenchmarkResult:
    """Benchmark VSS NIZK proof verification."""
    crt_primes = (59, 61, 67, 71)
    pp = PublicParams.demo(crt_primes)
    config = VSSConfig(quantization_bits=16, crt_primes=crt_primes)
    prover = VSSProver(pp, config)

    bundle = prover.commit_and_prove(
        gradient_norm=2.5,
        shard_index=0,
        dp_noise_seed=b"bench_seed_1234",
        dp_sigma=1.1,
    )

    def run():
        bundle.verify(pp)

    result = time_iterations(run, iterations)
    result.name = "VSS Verify (range_proof + mod_proof)"
    return result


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


def bench_e2e_round(num_workers: int = 10, iterations: int = 20) -> BenchmarkResult:
    """Benchmark end-to-end FL round (workers + aggregation)."""
    config = FLConfig()

    def run():
        client = InMemoryChainClient()
        workers = [FLWorker(config, client) for _ in range(num_workers)]

        for i, worker in enumerate(workers):
            worker.process_round(
                gradient_norm=1.0 + i * 0.1,
                shard_index=i % 4,
                num_samples=32,
                epoch=1,
            )

        submissions = client.list_commitments(config.chain.task_id)
        SecureAggregator().aggregate(task_id=config.chain.task_id, submissions=submissions)

    result = time_iterations(run, iterations)
    result.name = f"E2E Round ({num_workers} workers: prove + submit + aggregate)"
    return result


def format_result(result: BenchmarkResult) -> str:
    return (
        f"  {result.name}\n"
        f"    iterations: {result.iterations}\n"
        f"    mean:   {result.mean_ms:>10.3f} ms\n"
        f"    median: {result.median_ms:>10.3f} ms\n"
        f"    std:    {result.std_ms:>10.3f} ms\n"
        f"    min:    {result.min_ms:>10.3f} ms\n"
        f"    max:    {result.max_ms:>10.3f} ms\n"
        f"    ops/s:  {result.ops_per_sec:>10.1f}\n"
    )


def main():
    parser = argparse.ArgumentParser(description="FLChain benchmarks")
    parser.add_argument(
        "--mode",
        choices=["all", "vss", "aggregation", "e2e", "integration"],
        default="all",
        help="Benchmark mode",
    )
    parser.add_argument("--workers", type=int, default=10, help="Number of workers for scale tests")
    parser.add_argument("--iterations", type=int, default=50, help="Iterations per benchmark")
    args = parser.parse_args()

    print("=" * 60)
    print("  FLChain Benchmark Suite")
    print("=" * 60)
    print()

    results = []

    if args.mode in ("all", "vss"):
        print("Running VSS benchmarks...")
        results.append(bench_vss_prove(args.iterations))
        results.append(bench_vss_verify(args.iterations))
        results.append(bench_quantization(args.iterations * 10))

    if args.mode in ("all", "aggregation"):
        print("Running aggregation benchmarks...")
        results.append(bench_secure_agg(args.workers, args.iterations))

    if args.mode in ("all", "e2e", "integration"):
        print("Running end-to-end benchmarks...")
        results.append(bench_e2e_round(args.workers, max(args.iterations // 5, 5)))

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
            "name": r.name,
            "mean_ms": r.mean_ms,
            "median_ms": r.median_ms,
            "ops_per_sec": r.ops_per_sec,
        }
        for r in results
    ]
    print("-" * 60)
    print(f"  JSON: {json.dumps(json_results)}")


if __name__ == "__main__":
    main()
