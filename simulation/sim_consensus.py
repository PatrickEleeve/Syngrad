#!/usr/bin/env python3
"""
Simulate FL-PoW round completion times under various network conditions.

Models:
  - Worker training time as log-normal distribution (GPU heterogeneity)
  - Network latency as exponential distribution
  - Dropout as Bernoulli process
  - Adaptive difficulty adjustment (k steps)

Outputs round completion time distributions and adaptive k convergence.

Usage:
    python simulation/sim_consensus.py
    python simulation/sim_consensus.py --workers 50 --epochs 100
"""

import argparse
import os
import random
import statistics
import sys
from dataclasses import dataclass

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from sim_csv import write_rows


@dataclass(slots=True)
class ConsensusConfig:
    num_workers: int = 20
    num_epochs: int = 50
    target_round_time_s: float = 30.0
    initial_k: int = 50
    min_k: int = 50
    max_k: int = 500
    dropout_rate: float = 0.05
    min_workers_per_epoch: int = 10
    audit_probability: float = 0.25
    # Worker training time params (log-normal), ms per step.
    # Defaults are sized so a ~20-worker round crosses the 30s target inside
    # k ∈ [50, 500]: the slowest of ~19 workers is ~exp(mu + sigma·sqrt(2·ln n))
    # ≈ 67ms/step, so k≈450 lands near 30s and the adaptive controller can
    # actually settle. (The old mu=1.0 gave ~3s rounds at any k — far below the
    # target — so difficulty constantly saturated at MAX_TRAIN_STEPS.)
    train_time_mu: float = 3.0
    train_time_sigma: float = 0.5
    # Network latency params (exponential)
    network_latency_mean_ms: float = 50.0


@dataclass
class EpochResult:
    epoch: int
    k: int
    round_time_s: float | None
    active_workers: int
    dropped_workers: int
    audited_workers: int
    slowest_worker_ms: float | None
    fastest_worker_ms: float | None
    failed: bool = False


def simulate_worker_training(k: int, config: ConsensusConfig) -> float:
    """Simulate training time for one worker (k steps). Returns time in ms."""
    per_step_time = random.lognormvariate(config.train_time_mu, config.train_time_sigma)
    training_time = per_step_time * k
    latency = random.expovariate(1.0 / config.network_latency_mean_ms)
    return training_time + latency


def adjust_difficulty(current_k: int, actual_time_s: float, target_time_s: float, min_k: int, max_k: int) -> int:
    """Adaptive difficulty: adjust k toward the target round time, clamped ±25%.

    Mirrors the on-chain law in ``chain/pallets/fl-pow/src/difficulty.rs``: when
    rounds finish *faster* than target (actual < target) the ratio target/actual
    is > 1, so ``k`` (training steps = work per round) *increases*; when rounds
    are too slow, ``k`` decreases. (An earlier version used the inverse ratio,
    which drove ``k`` the wrong way.)
    """
    if actual_time_s <= 0 or target_time_s <= 0:
        return max(min_k, min(max_k, current_k))
    ratio = target_time_s / actual_time_s
    clamped = max(0.75, min(1.25, ratio))
    new_k = int(current_k * clamped)
    return max(min_k, min(max_k, new_k))


def simulate_epoch(epoch: int, k: int, config: ConsensusConfig) -> EpochResult:
    """Simulate one FL-PoW epoch."""
    # Determine active workers (dropout)
    active = [i for i in range(config.num_workers) if random.random() > config.dropout_rate]
    dropped = config.num_workers - len(active)

    if len(active) < config.min_workers_per_epoch:
        # Not enough workers for aggregation — the round does not complete.
        # Mark it failed with no round time so run_simulation skips the
        # difficulty adjustment (feeding 2×target here biased k downward even
        # when the network was healthy).
        return EpochResult(
            epoch=epoch,
            k=k,
            round_time_s=None,
            active_workers=len(active),
            dropped_workers=dropped,
            audited_workers=0,
            slowest_worker_ms=None,
            fastest_worker_ms=None,
            failed=True,
        )

    # Simulate training for each active worker
    worker_times = [simulate_worker_training(k, config) for _ in active]

    # Round completes when ALL active workers finish (slowest determines round time)
    round_time_ms = max(worker_times)
    round_time_s = round_time_ms / 1000.0

    # Probabilistic audit
    audited = sum(1 for _ in active if random.random() < config.audit_probability)

    return EpochResult(
        epoch=epoch,
        k=k,
        round_time_s=round_time_s,
        active_workers=len(active),
        dropped_workers=dropped,
        audited_workers=audited,
        slowest_worker_ms=max(worker_times),
        fastest_worker_ms=min(worker_times),
    )


def run_simulation(config: ConsensusConfig) -> list[EpochResult]:
    """Run full consensus simulation."""
    results = []
    k = config.initial_k

    for epoch in range(config.num_epochs):
        result = simulate_epoch(epoch, k, config)
        results.append(result)

        # Adjust difficulty for next epoch; failed rounds carry no timing
        # signal, so leave k unchanged rather than feeding a synthetic time.
        if not result.failed:
            k = adjust_difficulty(k, result.round_time_s, config.target_round_time_s, config.min_k, config.max_k)

    return results


def print_summary(results: list[EpochResult], config: ConsensusConfig) -> None:
    """Print simulation summary."""
    # Failed rounds carry no round time; exclude them from timing statistics.
    round_times = [r.round_time_s for r in results if r.round_time_s is not None]
    k_values = [r.k for r in results]
    active_counts = [r.active_workers for r in results]
    failed_rounds = sum(1 for r in results if r.failed)

    print("=" * 60)
    print("  FL-PoW Consensus Simulation")
    print("=" * 60)
    print(f"  Workers:            {config.num_workers}")
    print(f"  Epochs:             {config.num_epochs}")
    print(f"  Target round time:  {config.target_round_time_s}s")
    print(f"  Initial k:          {config.initial_k}")
    print(f"  Dropout rate:       {config.dropout_rate:.1%}")
    print()
    print("  Round Time (seconds):")
    if not round_times:
        print("    (no completed rounds — every epoch fell below min workers)")
    else:
        print(f"    Mean:    {statistics.mean(round_times):>8.2f}")
        print(f"    Median:  {statistics.median(round_times):>8.2f}")
        if len(round_times) >= 2:
            print(f"    Std:     {statistics.stdev(round_times):>8.2f}")
        else:
            print("    Std:     N/A (need >= 2 completed rounds)")
        print(f"    Min:     {min(round_times):>8.2f}")
        print(f"    Max:     {max(round_times):>8.2f}")
    print()
    print("  Difficulty (k steps):")
    if k_values:
        print(f"    Final:   {k_values[-1]:>8}")
        print(f"    Mean:    {statistics.mean(k_values):>8.1f}")
        print(f"    Range:   [{min(k_values)}, {max(k_values)}]")
    print()
    print("  Worker Activity:")
    if active_counts:
        print(f"    Avg active: {statistics.mean(active_counts):>6.1f} / {config.num_workers}")
    total_audits = sum(r.audited_workers for r in results)
    print(f"    Total audits: {total_audits}")
    if failed_rounds:
        print(f"    Failed rounds (below min workers): {failed_rounds}")
    print()

    # Convergence: did round time stabilize near target?
    last_10 = round_times[-10:]
    print("  Convergence (last 10 epochs):")
    if last_10:
        convergence_error = abs(statistics.mean(last_10) - config.target_round_time_s)
        print(f"    Mean round time:  {statistics.mean(last_10):.2f}s")
        print(f"    Error from target: {convergence_error:.2f}s ({convergence_error / config.target_round_time_s:.1%})")
    else:
        print("    (no completed rounds to measure convergence)")
    print("=" * 60)


def main():
    parser = argparse.ArgumentParser(description="FL contribution-cycle simulation")
    parser.add_argument("--workers", type=int, default=20)
    parser.add_argument("--epochs", type=int, default=50)
    parser.add_argument("--target-time", type=float, default=30.0)
    parser.add_argument("--dropout", type=float, default=0.05)
    parser.add_argument("--train-time-mu", type=float, default=3.0,
                        help="log-normal mean of per-step training time (ms)")
    parser.add_argument("--train-time-sigma", type=float, default=0.5,
                        help="log-normal std of per-step training time")
    parser.add_argument("--latency-ms", type=float, default=50.0,
                        help="mean network latency per round (ms, exponential)")
    parser.add_argument("--seed", type=int, default=42)
    parser.add_argument("--csv", default=None, help="Write per-epoch records to this CSV path")
    args = parser.parse_args()

    if args.epochs < 2:
        parser.error("--epochs must be >= 2 (stdev and the convergence window need at least 2 epochs)")

    random.seed(args.seed)

    config = ConsensusConfig(
        num_workers=args.workers,
        num_epochs=args.epochs,
        target_round_time_s=args.target_time,
        dropout_rate=args.dropout,
        train_time_mu=args.train_time_mu,
        train_time_sigma=args.train_time_sigma,
        network_latency_mean_ms=args.latency_ms,
    )

    results = run_simulation(config)
    print_summary(results, config)

    if args.csv:
        # Failed rounds carry no round_time_s; exclude them so the CSV keeps a
        # numeric timing column (scripts/make_whitepaper_tables.py reads it).
        completed = [r for r in results if r.round_time_s is not None]
        write_rows(args.csv, completed)
        print(f"  CSV written to {args.csv}")


if __name__ == "__main__":
    main()
