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
    python scripts/benchmark.py                    # All benchmarks (demo params)
    python scripts/benchmark.py --mode vss         # VSS only
    python scripts/benchmark.py --mode breakdown   # Per-component proof timing
    python scripts/benchmark.py --mode aggregation # Aggregation only
    python scripts/benchmark.py --mode e2e         # End-to-end
    python scripts/benchmark.py --workers 50       # Scale test
    python scripts/benchmark.py --params-file params.json   # Real 2048-bit params
    python scripts/benchmark.py --csv out.csv      # Also write CSV

Params: without --params-file the small INSECURE demo group is used and every
result is labelled ``params=demo``. Those numbers are meaningless as production
proof timings (tiny modulus); generate real parameters with
``scripts/gen_params.py`` and pass ``--params-file`` for headline figures.
"""

import argparse
import csv
import hashlib
import json
import os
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
    load_public_params,
)
from flchain_fl.gradient_quantizer import GradientQuantizer
from flchain_fl.secure_agg import PairwiseMaskingProtocol
from flchain_fl.vss_prover import PublicParams, VSSConfig, VSSProver

try:
    import flchain_privacy as _rust_privacy
except ImportError:  # pragma: no cover - exercised when the wheel is not installed
    _rust_privacy = None


def _load_params(params_file: str | None) -> tuple[PublicParams, str, bool]:
    """Return (params, label, use_rust_backend).

    ``label`` is ``2048-bit`` (or the actual modulus width) for real parameters,
    else ``demo``; it is attached to every emitted result so demo numbers can
    never be mistaken for production figures.
    """
    if params_file:
        params = load_public_params(params_file)
        params.validate(allow_insecure_demo=params.is_demo())
        label = "demo" if params.is_demo() else f"{params.rsa_modulus.bit_length()}-bit"
        # Real params require the Rust backend (pure-Python VSS is dev-only).
        return params, label, not params.is_demo()
    return PublicParams.demo((59, 61, 67, 71)), "demo", False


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
    params: str = "demo"


def time_iterations(func, n: int, params_label: str = "demo") -> BenchmarkResult:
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


def bench_vss_prove(
    pp: PublicParams, label: str, use_rust: bool, iterations: int = 100
) -> BenchmarkResult:
    """Benchmark VSS commitment + NIZK proof generation."""
    config = VSSConfig(
        quantization_bits=16, crt_primes=pp.crt_primes, use_rust_backend=use_rust
    )
    prover = VSSProver(pp, config)

    def run():
        prover.commit_and_prove(
            gradient_norm=2.5,
            shard_index=0,
            dp_noise_seed=hashlib.sha256(b"bench_seed_1234").digest(),
            dp_sigma=1.1,
        )

    result = time_iterations(run, iterations, label)
    result.name = "VSS Prove (commit + range_proof + mod_proof)"
    return result


def bench_vss_verify(
    pp: PublicParams, label: str, use_rust: bool, iterations: int = 100
) -> BenchmarkResult:
    """Benchmark VSS NIZK proof verification."""
    config = VSSConfig(
        quantization_bits=16, crt_primes=pp.crt_primes, use_rust_backend=use_rust
    )
    prover = VSSProver(pp, config)

    bundle = prover.commit_and_prove(
        gradient_norm=2.5,
        shard_index=0,
        dp_noise_seed=hashlib.sha256(b"bench_seed_1234").digest(),
        dp_sigma=1.1,
    )

    def run():
        bundle.verify(pp)

    result = time_iterations(run, iterations, label)
    result.name = "VSS Verify (range_proof + mod_proof)"
    return result


def bench_vss_breakdown(
    pp: PublicParams, label: str, iterations: int = 50
) -> list[BenchmarkResult]:
    """Per-component proof timing (commit / range proof / mod proof).

    Drives the Rust PyO3 primitives directly so each stage is timed in
    isolation. Requires the ``flchain_privacy`` wheel; returns an empty list
    (with a note) otherwise, since the pure-Python fallback does not expose the
    Boudot square-decomposition components.
    """
    if _rust_privacy is None or not hasattr(_rust_privacy, "py_commit_integer"):
        print("  (breakdown skipped: flchain_privacy wheel with component APIs not installed)")
        return []

    rust_pp = _rust_privacy.PublicParams.from_components(
        pp.rsa_modulus.to_bytes((pp.rsa_modulus.bit_length() + 7) // 8, "big"),
        pp.generator_g.to_bytes((pp.generator_g.bit_length() + 7) // 8, "big"),
        pp.generator_h.to_bytes((pp.generator_h.bit_length() + 7) // 8, "big"),
        pp.lift_prime,
        list(pp.crt_primes),
        pp.threshold,
        pp.randomness_bound_l,
        pp.is_demo(),
    )
    secret = 12345
    shard_prime = int(pp.crt_primes[0])
    sv = secret.to_bytes((secret.bit_length() + 7) // 8 or 1, "big")

    def rand_bytes(bits: int) -> bytes:
        v = int.from_bytes(os.urandom(bits // 8), "big") + 2
        return v.to_bytes((v.bit_length() + 7) // 8, "big")

    randomness = rand_bytes(pp.rsa_modulus.bit_length() + 128)

    results: list[BenchmarkResult] = []

    def do_commit():
        _rust_privacy.py_commit_integer(rust_pp, sv, randomness)

    commitment = _rust_privacy.py_commit_integer(rust_pp, sv, randomness)
    r = time_iterations(do_commit, iterations, label)
    r.name = "  ├─ commit (C_S = g^S h^r mod N)"
    results.append(r)

    def do_range():
        _rust_privacy.py_generate_range_proof(rust_pp, commitment, sv, randomness, rand_bytes(320))

    r = time_iterations(do_range, iterations, label)
    r.name = "  ├─ range proof (Boudot 4+4 square decomposition)"
    results.append(r)

    def do_mod():
        _rust_privacy.py_generate_mod_proof(
            rust_pp, commitment, sv, randomness, shard_prime, rand_bytes(320), rand_bytes(320)
        )

    r = time_iterations(do_mod, iterations, label)
    r.name = "  └─ mod proof (shifted-base Σ-protocol)"
    results.append(r)
    return results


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
    result.name = f"E2E Round ({num_workers} workers: prove + submit + aggregate)"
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
        choices=["all", "vss", "breakdown", "aggregation", "e2e", "integration"],
        default="all",
        help="Benchmark mode",
    )
    parser.add_argument("--workers", type=int, default=10, help="Number of workers for scale tests")
    parser.add_argument("--iterations", type=int, default=50, help="Iterations per benchmark")
    parser.add_argument(
        "--params-file",
        default=None,
        help="Public-params JSON from scripts/gen_params.py (real 2048-bit params). "
        "Without it, the insecure demo group is used and results are labelled params=demo.",
    )
    parser.add_argument("--csv", default=None, help="Also write results to this CSV path")
    args = parser.parse_args()

    pp, label, use_rust = _load_params(args.params_file)

    print("=" * 60)
    print("  FLChain Benchmark Suite")
    print(f"  params: {label}  (rust_backend={use_rust})")
    if label == "demo":
        print("  NOTE: demo params — proof timings are NOT production-representative.")
    print("=" * 60)
    print()

    results = []

    if args.mode in ("all", "vss"):
        print("Running VSS benchmarks...")
        results.append(bench_vss_prove(pp, label, use_rust, args.iterations))
        results.append(bench_vss_verify(pp, label, use_rust, args.iterations))
        results.append(bench_quantization(args.iterations * 10))

    if args.mode == "breakdown":
        print("Running VSS component breakdown...")
        results.extend(bench_vss_breakdown(pp, label, args.iterations))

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
