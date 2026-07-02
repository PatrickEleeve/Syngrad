#!/usr/bin/env python3
"""
Game-theoretic equilibrium analysis for FLChain incentive mechanism.

Simulates rational and Byzantine workers to validate:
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
    audit_probability: float = 0.05
    byzantine_detect_prob: float = 0.90   # VSS catches 90% of bad proofs
    free_rider_detect_prob: float = 0.30  # Harder to detect
    # Slashing rates (basis points)
    audit_slash_bps: int = 1000
    byzantine_slash_bps: int = 3500
    escalation_bps: int = 250
    max_slash_bps: int = 8000
    max_reputation: int = 10000


def compute_contribution(worker: Worker, config: IncentiveConfig) -> float:
    """Simulate worker's utility contribution (loss reduction)."""
    if worker.strategy == WorkerStrategy.HONEST:
        # Honest workers provide genuine utility (Gaussian noise around 1.0)
        return max(0.0, random.gauss(1.0, 0.2))
    elif worker.strategy == WorkerStrategy.FREE_RIDER:
        # Free riders contribute near zero
        return max(0.0, random.gauss(0.1, 0.05))
    else:
        # Byzantine workers can have negative contribution (model degradation)
        return max(0.0, random.gauss(-0.3, 0.5))


def compute_shapley_weights(contributions: dict[str, float]) -> dict[str, float]:
    """Approximate Shapley value from contribution scores."""
    total = sum(max(0, c) for c in contributions.values())
    if total == 0:
        n = len(contributions)
        return {wid: 1.0 / n for wid in contributions}
    return {wid: max(0, c) / total for wid, c in contributions.items()}


def compute_reward(worker: Worker, shapley_weight: float, config: IncentiveConfig) -> int:
    """R_i = α·ΔL_i + β·Rep_i + γ·Stake_i"""
    rep_norm = worker.reputation / config.max_reputation
    stake_norm = worker.stake / config.initial_stake
    score = (
        config.alpha * shapley_weight
        + config.beta * rep_norm
        + config.gamma * stake_norm
    )
    return int(score * config.reward_per_epoch)


def detect_and_slash(worker: Worker, config: IncentiveConfig) -> tuple[bool, int]:
    """Attempt to detect cheating and compute slash amount."""
    detected = False

    if worker.strategy == WorkerStrategy.BYZANTINE:
        # VSS proof verification catches most Byzantine behavior
        if random.random() < config.byzantine_detect_prob:
            detected = True
    elif worker.strategy == WorkerStrategy.FREE_RIDER:
        # Free riders are harder to catch (statistical anomaly detection)
        if random.random() < config.free_rider_detect_prob:
            detected = True
        # Probabilistic audit catches more
        elif random.random() < config.audit_probability:
            detected = True

    if not detected:
        return False, 0

    base_bps = config.byzantine_slash_bps if worker.strategy == WorkerStrategy.BYZANTINE else config.audit_slash_bps
    applied_bps = min(base_bps + worker.slash_count * config.escalation_bps, config.max_slash_bps)
    slash_amount = (worker.stake * applied_bps) // 10000

    return True, slash_amount


def update_reputation(worker: Worker, was_slashed: bool, contribution_score: float, config: IncentiveConfig) -> None:
    """Update reputation: EMA for honest, penalty for slashed."""
    if was_slashed:
        worker.reputation = max(0, worker.reputation - 1500)
    else:
        contrib_rep = int(contribution_score * config.max_reputation)
        worker.reputation = (worker.reputation * 7 + contrib_rep * 3) // 10
        worker.reputation = min(config.max_reputation, worker.reputation)


def simulate_epoch(workers: list[Worker], epoch: int, config: IncentiveConfig) -> dict:
    """Simulate one incentive epoch."""
    # 1. Compute contributions
    contributions = {w.worker_id: compute_contribution(w, config) for w in workers}

    # 2. Shapley weights
    weights = compute_shapley_weights(contributions)

    # 3. Distribute rewards
    total_rewarded = 0
    total_slashed = 0

    for worker in workers:
        # Check for cheating
        detected, slash_amount = detect_and_slash(worker, config)

        if detected:
            worker.stake -= slash_amount
            worker.slash_count += 1
            total_slashed += slash_amount
            update_reputation(worker, was_slashed=True, contribution_score=0, config=config)
        else:
            reward = compute_reward(worker, weights[worker.worker_id], config)
            worker.balance += reward
            total_rewarded += reward
            update_reputation(worker, was_slashed=False, contribution_score=weights[worker.worker_id], config=config)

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


def print_summary(workers: list[Worker], epoch_results: list[dict], config: IncentiveConfig) -> None:
    """Print game-theoretic analysis summary."""
    honest = [w for w in workers if w.strategy == WorkerStrategy.HONEST]
    free_riders = [w for w in workers if w.strategy == WorkerStrategy.FREE_RIDER]
    byzantine = [w for w in workers if w.strategy == WorkerStrategy.BYZANTINE]

    def group_stats(group: list[Worker]) -> dict:
        if not group:
            return {"avg_balance": 0, "avg_reputation": 0, "avg_stake": 0, "total_slashes": 0}
        return {
            "avg_balance": statistics.mean(w.balance for w in group),
            "avg_reputation": statistics.mean(w.reputation for w in group),
            "avg_stake": statistics.mean(w.stake for w in group),
            "total_slashes": sum(w.slash_count for w in group),
        }

    h = group_stats(honest)
    f = group_stats(free_riders)
    b = group_stats(byzantine)

    print("=" * 65)
    print("  FLChain Incentive Simulation — Game-Theoretic Analysis")
    print("=" * 65)
    print(f"  Epochs: {config.num_epochs} | Honest: {config.num_honest} | "
          f"Free-riders: {config.num_free_riders} | Byzantine: {config.num_byzantine}")
    print()
    print(f"  {'Metric':<25} {'Honest':>12} {'Free-rider':>12} {'Byzantine':>12}")
    print(f"  {'-' * 25} {'-' * 12} {'-' * 12} {'-' * 12}")
    print(f"  {'Avg Balance (CMP)':<25} {h['avg_balance']:>12.0f} {f['avg_balance']:>12.0f} {b['avg_balance']:>12.0f}")
    print(f"  {'Avg Reputation':<25} {h['avg_reputation']:>12.0f} {f['avg_reputation']:>12.0f} {b['avg_reputation']:>12.0f}")
    print(f"  {'Avg Remaining Stake':<25} {h['avg_stake']:>12.0f} {f['avg_stake']:>12.0f} {b['avg_stake']:>12.0f}")
    print(f"  {'Total Slashes':<25} {h['total_slashes']:>12} {f['total_slashes']:>12} {b['total_slashes']:>12}")
    print()

    # Equilibrium check
    honest_ev = h["avg_balance"] + h["avg_stake"] - config.initial_stake
    fr_ev = f["avg_balance"] + f["avg_stake"] - config.initial_stake
    byz_ev = b["avg_balance"] + b["avg_stake"] - config.initial_stake

    print("  Expected Value (balance + stake change):")
    print(f"    Honest:      {honest_ev:>+10.0f} CMP")
    print(f"    Free-rider:  {fr_ev:>+10.0f} CMP")
    print(f"    Byzantine:   {byz_ev:>+10.0f} CMP")
    print()

    if honest_ev > fr_ev and honest_ev > byz_ev:
        print("  EQUILIBRIUM: Honest strategy is dominant (positive-EV)")
    else:
        print("  WARNING: Honest strategy is NOT dominant — adjust slashing params!")

    print("=" * 65)


def main():
    parser = argparse.ArgumentParser(description="FLChain incentive simulation")
    parser.add_argument("--honest", type=int, default=15)
    parser.add_argument("--free-riders", type=int, default=3)
    parser.add_argument("--byzantine", type=int, default=2)
    parser.add_argument("--epochs", type=int, default=100)
    parser.add_argument("--seed", type=int, default=42)
    parser.add_argument(
        "--csv",
        default=None,
        help="Write per-strategy final stats to this CSV path",
    )
    args = parser.parse_args()

    random.seed(args.seed)

    config = IncentiveConfig(
        num_honest=args.honest,
        num_free_riders=args.free_riders,
        num_byzantine=args.byzantine,
        num_epochs=args.epochs,
    )

    workers, epoch_results = run_simulation(config)
    print_summary(workers, epoch_results, config)

    if args.csv:
        rows = []
        for strategy in WorkerStrategy:
            group = [w for w in workers if w.strategy == strategy]
            if not group:
                continue
            rows.append(
                {
                    "strategy": strategy.name.lower(),
                    "count": len(group),
                    "avg_balance": statistics.mean(w.balance for w in group),
                    "avg_reputation": statistics.mean(w.reputation for w in group),
                    "avg_stake": statistics.mean(w.stake for w in group),
                    "total_slashes": sum(w.slash_count for w in group),
                    "expected_value": statistics.mean(
                        w.balance + (w.stake - config.initial_stake) for w in group
                    ),
                }
            )
        write_rows(args.csv, rows)
        print(f"  CSV written to {args.csv}")


if __name__ == "__main__":
    main()
