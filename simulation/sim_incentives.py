#!/usr/bin/env python3
"""
Game-theoretic equilibrium analysis for FLChain incentive mechanism.

Simulates rational and Byzantine workers to examine the following outcomes
under assumed detection rates:
  1. Honest workers earn more than cheaters in expectation
  2. Slashing makes cheating negative-EV
  3. Shapley weights correctly attribute contribution
  4. Reputation system converges for honest workers

Usage:
    python simulation/sim_incentives.py
    python simulation/sim_incentives.py --honest 15 --byzantine 5 --epochs 100
"""

import argparse
import math
import os
import random
import statistics
import sys
from dataclasses import dataclass, field
from enum import Enum

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from sim_csv import write_rows


class WorkerStrategy(Enum):
    HONEST = "honest"
    FREE_RIDER = "free_rider"       # Submit minimal work, claim full reward
    BYZANTINE = "byzantine"          # Submit poisoned gradients


@dataclass
class Worker:
    worker_id: str
    strategy: WorkerStrategy
    stake: int
    reputation: int = 7000          # Default reputation (basis points)
    balance: int = 0
    slash_count: int = 0
    slash_epochs: list[int] = field(default_factory=list)


@dataclass(slots=True)
class IncentiveConfig:
    num_honest: int = 15
    num_free_riders: int = 3
    num_byzantine: int = 2
    num_epochs: int = 100
    initial_stake: int = 10000
    reward_per_epoch: int = 1000
    # Reward weights (α, β, γ)
    alpha: float = 0.6              # Performance (Shapley)
    beta: float = 0.2               # Reliability (reputation)
    gamma: float = 0.2              # Stake
    # Detection and slashing
    audit_probability: float = 0.25       # 25% (matches chain AUDIT_PROBABILITY)
    byzantine_detect_prob: float = 0.90   # Synthetic model parameter
    free_rider_detect_prob: float = 0.30  # Synthetic model parameter
    # Slashing rates (basis points) — mirror chain/pallets/rewards/src/slashing.rs
    audit_slash_bps: int = 1000                       # AuditFailure::base_bps
    byzantine_slash_bps: int = 3500                   # ByzantineGradient::base_bps
    audit_escalation_bps: int = 250                   # AuditFailure::escalation_bps
    byzantine_escalation_bps: int = 500               # ByzantineGradient::escalation_bps
    max_slash_bps: int = 8000
    slash_escalation_window_epochs: int = 10
    max_reputation: int = 10000
    audit_reputation_penalty: int = 2000              # AuditFailure::reputation_penalty
    byzantine_reputation_penalty: int = 4000          # ByzantineGradient::reputation_penalty


def compute_contribution(worker: Worker, config: IncentiveConfig) -> float:
    """Simulate worker's utility contribution (loss reduction)."""
    if worker.strategy == WorkerStrategy.HONEST:
        # Honest workers provide genuine utility (Gaussian noise around 1.0)
        return max(0.0, random.gauss(1.0, 0.2))
    elif worker.strategy == WorkerStrategy.FREE_RIDER:
        # Free riders contribute near zero
        return max(0.0, random.gauss(0.1, 0.05))
    else:
        # Byzantine workers degrade the model: contribution is negative, and it
        # must stay negative so it flows into the Shapley weights (clamping to
        # 0 here would let a model-destroying worker earn a free-riders' share).
        return random.gauss(-0.3, 0.5)


def compute_shapley_weights(contributions: dict[str, float]) -> dict[str, float]:
    """Approximate Shapley value from contribution scores.

    Harmful (negative) contributions get zero reward weight. A negative total
    would reverse signs and pay the attacker more than the pool (Codex P2).
    Byzantine workers are penalized by slashing, not by inverted weights.
    """
    nonnegative = {wid: max(0.0, float(c)) for wid, c in contributions.items()}
    total = sum(nonnegative.values())
    if total <= 0:
        return {wid: 0.0 for wid in contributions}
    return {wid: c / total for wid, c in nonnegative.items()}


def compute_score(worker: Worker, shapley_weight: float, config: IncentiveConfig) -> float:
    """R_i = α·ΔL_i + β·Rep_i + γ·Stake_i (raw score, pre pool-normalization)."""
    rep_norm = worker.reputation / config.max_reputation
    stake_norm = worker.stake / config.initial_stake
    raw = (
        config.alpha * shapley_weight
        + config.beta * rep_norm
        + config.gamma * stake_norm
    )
    return max(0.0, raw)


def detect_and_slash(
    worker: Worker, epoch: int, config: IncentiveConfig
) -> tuple[bool, int]:
    """Attempt to detect cheating and compute slash amount."""
    detected = False

    if worker.strategy == WorkerStrategy.BYZANTINE:
        if random.random() < config.byzantine_detect_prob:
            detected = True
    elif worker.strategy == WorkerStrategy.FREE_RIDER:
        if random.random() < config.free_rider_detect_prob:
            detected = True
        # Probabilistic audit catches more
        elif random.random() < config.audit_probability:
            detected = True

    if not detected:
        return False, 0

    # Per-reason slashing constants mirror chain/pallets/rewards/src/slashing.rs
    # (ByzantineGradient vs AuditFailure).
    if worker.strategy == WorkerStrategy.BYZANTINE:
        base_bps = config.byzantine_slash_bps
        escalation_bps = config.byzantine_escalation_bps
    else:
        base_bps = config.audit_slash_bps
        escalation_bps = config.audit_escalation_bps
    recent = sum(
        1
        for offence_epoch in worker.slash_epochs
        if epoch - offence_epoch <= config.slash_escalation_window_epochs
    )
    applied_bps = min(base_bps + recent * escalation_bps, config.max_slash_bps)
    slash_amount = (worker.stake * applied_bps) // 10000

    return True, slash_amount


def quality_factor_bps(contribution: float, config: IncentiveConfig) -> int:
    """Worker-local quality on the 0..=10_000 scale (batch-size independent)."""
    del config
    return int(max(0.0, min(1.0, float(contribution))) * 10_000)


def update_reputation(worker: Worker, was_slashed: bool, contribution_score: float, config: IncentiveConfig) -> None:
    """Update reputation: EMA for honest, penalty for slashed."""
    if was_slashed:
        # Reputation penalty mirrors slashing.rs `reputation_penalty` for the
        # detected reason (ByzantineGradient vs AuditFailure).
        penalty = (
            config.byzantine_reputation_penalty
            if worker.strategy == WorkerStrategy.BYZANTINE
            else config.audit_reputation_penalty
        )
        worker.reputation = max(0, worker.reputation - penalty)
    else:
        contrib_rep = int(contribution_score)
        worker.reputation = (worker.reputation * 7 + contrib_rep * 3) // 10
        worker.reputation = min(config.max_reputation, worker.reputation)


def simulate_epoch(workers: list[Worker], epoch: int, config: IncentiveConfig) -> dict:
    """Simulate one incentive epoch."""
    # 1. Compute contributions
    contributions = {w.worker_id: compute_contribution(w, config) for w in workers}

    # 2. Shapley weights
    weights = compute_shapley_weights(contributions)

    # 3. Detect cheating and slash BEFORE rewarding, so slashed workers do not
    #    draw from the reward pool.
    total_slashed = 0
    slashed_ids = set()
    for worker in workers:
        detected, slash_amount = detect_and_slash(worker, epoch, config)
        if detected:
            worker.stake -= slash_amount
            worker.slash_count += 1
            worker.slash_epochs.append(epoch)
            total_slashed += slash_amount
            update_reputation(worker, was_slashed=True, contribution_score=0, config=config)
            slashed_ids.add(worker.worker_id)

    # 4. Distribute rewards from a CAPPED pool: raw scores are normalized so the
    #    total paid out never exceeds reward_per_epoch (the on-chain epoch pool).
    rewarded = [
        (w, compute_score(w, weights[w.worker_id], config))
        for w in workers
        if w.worker_id not in slashed_ids
    ]
    score_sum = sum(score for _, score in rewarded)

    total_rewarded = 0
    for worker, score in rewarded:
        if score_sum > 0:
            reward = int(score / score_sum * config.reward_per_epoch)
        else:
            reward = 0
        worker.balance += reward
        total_rewarded += reward
        update_reputation(
            worker,
            was_slashed=False,
            contribution_score=quality_factor_bps(contributions[worker.worker_id], config),
            config=config,
        )

    return {
        "epoch": epoch,
        "total_rewarded": total_rewarded,
        "total_slashed": total_slashed,
    }


def run_simulation(config: IncentiveConfig) -> tuple[list[Worker], list[dict]]:
    """Run full incentive simulation."""
    workers = []
    for i in range(config.num_honest):
        workers.append(Worker(f"honest-{i}", WorkerStrategy.HONEST, config.initial_stake))
    for i in range(config.num_free_riders):
        workers.append(Worker(f"freerider-{i}", WorkerStrategy.FREE_RIDER, config.initial_stake))
    for i in range(config.num_byzantine):
        workers.append(Worker(f"byzantine-{i}", WorkerStrategy.BYZANTINE, config.initial_stake))

    epoch_results = []
    for epoch in range(config.num_epochs):
        result = simulate_epoch(workers, epoch, config)
        epoch_results.append(result)

    return workers, epoch_results


def strategy_stats(workers: list[Worker], config: IncentiveConfig) -> dict[str, dict]:
    """Per-strategy aggregate stats for one simulation run (one seed)."""
    stats = {}
    for strategy in WorkerStrategy:
        group = [w for w in workers if w.strategy == strategy]
        if not group:
            continue
        stats[strategy.name.lower()] = {
            "count": len(group),
            "avg_balance": statistics.mean(w.balance for w in group),
            "avg_reputation": statistics.mean(w.reputation for w in group),
            "avg_stake": statistics.mean(w.stake for w in group),
            "total_slashes": sum(w.slash_count for w in group),
            "expected_value": statistics.mean(
                w.balance + (w.stake - config.initial_stake) for w in group
            ),
        }
    return stats


def aggregate_stats(runs: list[dict[str, dict]]) -> dict[str, dict[str, tuple[float, float]]]:
    """Aggregate per-seed strategy stats into ``{strategy: {metric: (mean, ci)}}``.

    ``ci`` is the 95% normal-approximation half-width ``1.96 * sample_std /
    sqrt(num_seeds)`` (0 for a single seed).
    """
    strategies = sorted({s for run in runs for s in run})
    agg = {}
    for strat in strategies:
        entries = [run[strat] for run in runs if strat in run]
        metrics = {}
        for key in entries[0]:
            values = [e[key] for e in entries]
            mean = statistics.mean(values)
            std = statistics.stdev(values) if len(values) > 1 else 0.0
            ci = 1.96 * std / math.sqrt(len(values)) if values else 0.0
            metrics[key] = (mean, ci)
        agg[strat] = metrics
    return agg


def print_summary(agg: dict[str, dict], config: IncentiveConfig, num_seeds: int) -> None:
    """Print game-theoretic analysis summary (mean ± 95% CI over seeds)."""
    metrics = [
        ("count", "Count"),
        ("avg_balance", "Avg Balance (CMP)"),
        ("avg_reputation", "Avg Reputation"),
        ("avg_stake", "Avg Remaining Stake"),
        ("total_slashes", "Total Slashes"),
        ("expected_value", "Expected Value (CMP)"),
    ]

    print("=" * 65)
    print("  FLChain Incentive Simulation — Game-Theoretic Analysis")
    print("=" * 65)
    print(f"  Epochs: {config.num_epochs} | Honest: {config.num_honest} | "
          f"Free-riders: {config.num_free_riders} | Byzantine: {config.num_byzantine}")
    print(f"  Assumed detection rates: Byzantine {config.byzantine_detect_prob:.0%}, "
          f"free-rider {config.free_rider_detect_prob:.0%} (synthetic model)")
    print(f"  Seeds: {num_seeds} (reported as mean ± 95% CI)")
    print()
    print(f"  {'Metric':<22} {'Honest':>16} {'Free-rider':>16} {'Byzantine':>16}")
    print(f"  {'-' * 22} {'-' * 16} {'-' * 16} {'-' * 16}")

    def cell(strat: str, key: str) -> str:
        metrics_row = agg.get(strat)
        if metrics_row is None or key not in metrics_row:
            return " " * 16
        mean, ci = metrics_row[key]
        return f"{mean:>9.1f}±{ci:>6.1f}"

    for key, label in metrics:
        print(f"  {label:<22} {cell('honest', key)} {cell('free_rider', key)} {cell('byzantine', key)}")
    print()

    # Equilibrium check from the mean expected value per strategy
    honest_ev = agg.get("honest", {}).get("expected_value", (0.0, 0.0))[0]
    fr_ev = agg.get("free_rider", {}).get("expected_value", (0.0, 0.0))[0]
    byz_ev = agg.get("byzantine", {}).get("expected_value", (0.0, 0.0))[0]

    print("  Expected Value (balance + stake change):")
    print(f"    Honest:      {honest_ev:>+10.0f} CMP")
    print(f"    Free-rider:  {fr_ev:>+10.0f} CMP")
    print(f"    Byzantine:   {byz_ev:>+10.0f} CMP")
    print()

    if honest_ev > fr_ev and honest_ev > byz_ev:
        print("  Honest strategy had the highest modeled mean expected value.")
    else:
        print("  The modeled mean expected value did not strictly favor the honest strategy.")

    print("=" * 65)


def main():
    parser = argparse.ArgumentParser(description="FLChain incentive simulation")
    parser.add_argument("--honest", type=int, default=15)
    parser.add_argument("--free-riders", type=int, default=3)
    parser.add_argument("--byzantine", type=int, default=2)
    parser.add_argument("--epochs", type=int, default=100)
    parser.add_argument(
        "--seed",
        type=int,
        nargs="+",
        default=[42],
        help="one or more seeds; multiple seeds report mean ± 95% CI",
    )
    parser.add_argument(
        "--csv",
        default=None,
        help="Write per-strategy final stats (mean over seeds) to this CSV path",
    )
    args = parser.parse_args()

    if args.honest < 0 or args.free_riders < 0 or args.byzantine < 0:
        parser.error("worker counts must be >= 0")
    if args.epochs < 1:
        parser.error("--epochs must be >= 1")

    config = IncentiveConfig(
        num_honest=args.honest,
        num_free_riders=args.free_riders,
        num_byzantine=args.byzantine,
        num_epochs=args.epochs,
    )

    runs = []
    for seed in args.seed:
        random.seed(seed)
        workers, _ = run_simulation(config)
        runs.append(strategy_stats(workers, config))

    agg = aggregate_stats(runs)
    print_summary(agg, config, num_seeds=len(args.seed))

    if args.csv:
        rows = []
        for strat in agg:
            row = {"strategy": strat, "seeds": len(args.seed)}
            for key in ("count", "avg_balance", "avg_reputation", "avg_stake",
                        "total_slashes", "expected_value"):
                row[key] = agg[strat][key][0]
            rows.append(row)
        write_rows(args.csv, rows)
        print(f"  CSV written to {args.csv}")


if __name__ == "__main__":
    main()
