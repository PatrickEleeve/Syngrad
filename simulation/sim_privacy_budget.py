#!/usr/bin/env python3
"""
Privacy budget (epsilon) accumulation simulation over training rounds.

Tracks cumulative epsilon under:
  - RDP (Rényi Differential Privacy) composition
  - Simple sequential composition (baseline)
  - Different noise multiplier (sigma) settings
  - Subsampling amplification

Helps determine max training rounds before exceeding target epsilon.

Usage:
    python simulation/sim_privacy_budget.py
    python simulation/sim_privacy_budget.py --target-epsilon 8.0 --sigma 1.1 --rounds 500
"""

import argparse
import math
import os
import sys
from dataclasses import dataclass

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from sim_csv import write_rows


@dataclass(slots=True)
class PrivacyConfig:
    target_epsilon: float = 8.0       # Total privacy budget
    target_delta: float = 1e-5        # Delta parameter
    noise_multiplier: float = 1.1     # σ (Opacus convention)
    max_grad_norm: float = 1.0        # Per-sample clipping bound C
    num_rounds: int = 500             # Max training rounds to simulate
    batch_size: int = 64
    dataset_size: int = 10000         # Local dataset size per worker
    num_workers: int = 20


def compute_rdp_alpha(sigma: float, alpha: float) -> float:
    """
    Compute RDP guarantee for a single Gaussian mechanism step.
    RDP at order α: ε(α) = α / (2σ²)
    """
    return alpha / (2.0 * sigma * sigma)


def rdp_to_dp(rdp_epsilon: float, alpha: float, delta: float) -> float:
    """
    Convert RDP guarantee to (ε, δ)-DP via the optimal conversion.
    ε = rdp_ε - (log(δ) + log(α-1)) / (α-1) + log(1 - 1/α)
    """
    if alpha <= 1:
        return float("inf")
    return rdp_epsilon + math.log(1.0 / delta) / (alpha - 1) - math.log(alpha) / (alpha - 1)


def subsampling_rate(batch_size: int, dataset_size: int) -> float:
    """Poisson subsampling rate q = batch_size / dataset_size."""
    return min(1.0, batch_size / dataset_size)


def rdp_subsampled(sigma: float, alpha: float, q: float) -> float:
    """
    RDP for subsampled Gaussian mechanism (tight bound).
    Simplified: uses the Poisson subsampling amplification.
    For small q: ε_subsampled(α) ≈ q² · α / (2σ²)
    """
    base_rdp = compute_rdp_alpha(sigma, alpha)
    if q >= 1.0:
        return base_rdp
    # Subsampling amplification (first-order approximation)
    return min(base_rdp, q * q * alpha / (2.0 * sigma * sigma) + q * base_rdp)


def simulate_budget(config: PrivacyConfig) -> list[dict]:
    """Simulate privacy budget accumulation over training rounds."""
    q = subsampling_rate(config.batch_size, config.dataset_size)

    # Try multiple RDP orders and pick the tightest
    alphas = [1.5, 2, 3, 4, 5, 8, 16, 32, 64]

    results = []

    for round_num in range(1, config.num_rounds + 1):
        # RDP composition: sum over rounds
        best_epsilon = float("inf")
        best_alpha = 0

        for alpha in alphas:
            # Accumulate RDP epsilon over rounds (linear composition)
            rdp_eps = round_num * rdp_subsampled(config.noise_multiplier, alpha, q)
            # Convert to (ε, δ)-DP
            dp_eps = rdp_to_dp(rdp_eps, alpha, config.target_delta)
            if dp_eps < best_epsilon:
                best_epsilon = dp_eps
                best_alpha = alpha

        # Simple sequential composition (baseline)
        per_step_eps = math.sqrt(2.0 * math.log(1.25 / config.target_delta)) / config.noise_multiplier
        simple_epsilon = per_step_eps * round_num

        results.append({
            "round": round_num,
            "rdp_epsilon": best_epsilon,
            "rdp_best_alpha": best_alpha,
            "simple_epsilon": simple_epsilon,
            "budget_used_pct": best_epsilon / config.target_epsilon * 100,
        })

    return results


def find_max_rounds(results: list[dict], target_epsilon: float) -> dict:
    """Find maximum rounds before exceeding budget under different methods."""
    rdp_max = 0
    simple_max = 0

    for r in results:
        if r["rdp_epsilon"] <= target_epsilon:
            rdp_max = r["round"]
        if r["simple_epsilon"] <= target_epsilon:
            simple_max = r["round"]

    return {
        "rdp_max_rounds": rdp_max,
        "simple_max_rounds": simple_max,
        "improvement": f"{rdp_max / simple_max:.1f}x" if simple_max > 0 else "N/A",
    }


def print_summary(results: list[dict], config: PrivacyConfig) -> None:
    """Print privacy budget analysis."""
    max_rounds = find_max_rounds(results, config.target_epsilon)

    print("=" * 60)
    print("  FLChain Privacy Budget Simulation")
    print("=" * 60)
    print(f"  Target ε:      {config.target_epsilon}")
    print(f"  Target δ:      {config.target_delta}")
    print(f"  σ (noise):     {config.noise_multiplier}")
    print(f"  Clipping C:    {config.max_grad_norm}")
    print(f"  Batch size:    {config.batch_size}")
    print(f"  Dataset size:  {config.dataset_size}")
    print(f"  Subsampling q: {config.batch_size / config.dataset_size:.4f}")
    print()
    print("  Max Rounds Before Budget Exhaustion:")
    print(f"    RDP composition:    {max_rounds['rdp_max_rounds']:>6} rounds")
    print(f"    Simple composition: {max_rounds['simple_max_rounds']:>6} rounds")
    print(f"    RDP improvement:    {max_rounds['improvement']}")
    print()

    # Print trajectory at milestones
    milestones = [1, 10, 50, 100, 200, 500]
    print(f"  {'Round':>6}  {'RDP ε':>10}  {'Simple ε':>10}  {'Budget Used':>12}")
    print(f"  {'-----':>6}  {'------':>10}  {'--------':>10}  {'-----------':>12}")
    for r in results:
        if r["round"] in milestones:
            rdp_str = f"{r['rdp_epsilon']:.4f}" if r["rdp_epsilon"] < 1e6 else "overflow"
            simple_str = f"{r['simple_epsilon']:.4f}" if r["simple_epsilon"] < 1e6 else "overflow"
            pct = f"{r['budget_used_pct']:.1f}%"
            print(f"  {r['round']:>6}  {rdp_str:>10}  {simple_str:>10}  {pct:>12}")
    print()

    # Per-worker budget (distributed setting)
    if max_rounds["rdp_max_rounds"] > 0:
        per_worker_rounds = max_rounds["rdp_max_rounds"]
        epochs = per_worker_rounds  # 1 round = 1 epoch in our model
        print(f"  Distributed Training Budget ({config.num_workers} workers):")
        print(f"    Max epochs:        {epochs}")
        print(f"    Per-worker ε:      {config.target_epsilon:.1f} (local DP)")
        print(f"    Central model ε:   {config.target_epsilon:.1f} (secure agg preserves)")
    print("=" * 60)


def main():
    parser = argparse.ArgumentParser(description="Privacy budget simulation")
    parser.add_argument("--target-epsilon", type=float, default=8.0)
    parser.add_argument("--delta", type=float, default=1e-5)
    parser.add_argument("--sigma", type=float, default=1.1)
    parser.add_argument("--rounds", type=int, default=500)
    parser.add_argument("--batch-size", type=int, default=64)
    parser.add_argument("--dataset-size", type=int, default=10000)
    parser.add_argument("--workers", type=int, default=20)
    parser.add_argument("--csv", default=None, help="Write per-round records to this CSV path")
    args = parser.parse_args()

    config = PrivacyConfig(
        target_epsilon=args.target_epsilon,
        target_delta=args.delta,
        noise_multiplier=args.sigma,
        num_rounds=args.rounds,
        batch_size=args.batch_size,
        dataset_size=args.dataset_size,
        num_workers=args.workers,
    )

    results = simulate_budget(config)
    print_summary(results, config)

    if args.csv:
        write_rows(args.csv, results)
        print(f"  CSV written to {args.csv}")


if __name__ == "__main__":
    main()
