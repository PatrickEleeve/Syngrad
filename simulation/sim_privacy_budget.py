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
    if sigma <= 0.0:
        return float("inf")
    return alpha / (2.0 * sigma * sigma)


def rdp_to_dp(rdp_epsilon: float, alpha: float, delta: float) -> float:
    """
    Convert RDP guarantee to (ε, δ)-DP via the optimal conversion.

    ε = rdp_ε - log(δ) / (α-1) + log(1 - 1/α)

    Matches ``flchain_fl.dp.RDPAccountant._rdp_to_dp`` exactly (the ``+log(1 -
    1/α)`` term tightens the bound; an older version omitted it).
    """
    if alpha <= 1:
        return float("inf")
    if not math.isfinite(delta) or delta <= 0.0 or delta >= 1.0:
        raise ValueError(f"delta must satisfy 0 < delta < 1, got {delta!r}")
    return rdp_epsilon - math.log(delta) / (alpha - 1) + math.log(1.0 - 1.0 / alpha)


def subsampling_rate(batch_size: int, dataset_size: int) -> float:
    """Poisson subsampling rate q = batch_size / dataset_size."""
    return min(1.0, batch_size / dataset_size)


def _log_sum_exp(values: list[float]) -> float:
    """Numerically stable ``log(sum(exp(values)))``."""
    finite = [v for v in values if v != float("-inf")]
    if not finite:
        return float("-inf")
    m = max(finite)
    if m == float("inf"):
        return float("inf")
    total = 0.0
    for v in values:
        total += math.exp(v - m)
    return m + math.log(total)


def rdp_subsampled(sigma: float, alpha: float, q: float) -> float:
    """
    RDP for the subsampled Gaussian mechanism (Mironov et al. 2019).

    Implements the full integer-order binomial upper bound, matching
    ``flchain_fl.dp.RDPAccountant._subsampled_gaussian_rdp``::

        R_alpha <= 1/(alpha-1) *
            log( sum_{k=0}^{alpha} C(alpha, k) (1-q)^{alpha-k} q^k
                                   * exp( (k^2 - k) / (2 sigma^2) ) )

    rather than the leading-order ``q^2 * alpha / (2 sigma^2)`` term, which
    materially under-counts privacy spend as ``q`` grows. The sum is evaluated
    in log-space (log-sum-exp) for numerical stability. At ``q >= 1`` the bound
    collapses to the exact Gaussian RDP ``alpha / (2 sigma^2)``.
    """
    if sigma <= 0.0:
        return float("inf")
    if q <= 0.0:
        return 0.0
    if q >= 1.0:
        return compute_rdp_alpha(sigma, alpha)

    # The closed-form bound is defined for integer orders; round non-integer
    # alpha up (RDP is monotone in the order, so this stays an upper bound).
    a_int = int(alpha) if float(alpha).is_integer() else int(math.ceil(alpha))
    if a_int < 2:
        a_int = 2

    log_q = math.log(q)
    log_1mq = math.log1p(-q)
    two_sigma_sq = 2.0 * sigma * sigma

    log_terms: list[float] = []
    for k in range(a_int + 1):
        log_binom = (
            math.lgamma(a_int + 1)
            - math.lgamma(k + 1)
            - math.lgamma(a_int - k + 1)
        )
        log_term = (
            log_binom
            + (a_int - k) * log_1mq
            + k * log_q
            + (k * k - k) / two_sigma_sq
        )
        log_terms.append(log_term)

    return _log_sum_exp(log_terms) / (a_int - 1.0)


def simulate_budget(config: PrivacyConfig) -> list[dict]:
    """Simulate privacy budget accumulation over training rounds."""
    q = subsampling_rate(config.batch_size, config.dataset_size)

    # Try multiple RDP orders and pick the tightest.
    # Integer orders 2..=64 match fl/flchain_fl/dp.py DEFAULT_ALPHAS — the
    # closed-form subsampled-Gaussian binomial bound is only defined for
    # integer alpha.
    alphas = list(range(2, 65))

    results = []

    for round_num in range(1, config.num_rounds + 1):
        # RDP composition: sum over rounds
        best_epsilon = float("inf")
        best_alpha = 0

        for alpha in alphas:
            # Accumulate RDP epsilon over rounds (linear composition)
            rdp_eps = round_num * rdp_subsampled(config.noise_multiplier, alpha, q)
            # Convert to (ε, δ)-DP
            dp_eps = max(0.0, rdp_to_dp(rdp_eps, alpha, config.target_delta))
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

    if args.sigma <= 0:
        parser.error("--sigma must be > 0 (RDP formulas divide by sigma^2)")
    if not math.isfinite(args.delta) or args.delta <= 0.0 or args.delta >= 1.0:
        parser.error("--delta must satisfy 0 < delta < 1")
    if not math.isfinite(args.target_epsilon) or args.target_epsilon <= 0.0:
        parser.error("--target-epsilon must be > 0")
    if args.rounds < 1:
        parser.error("--rounds must be >= 1")
    if args.dataset_size <= 0:
        parser.error("--dataset-size must be > 0 (subsampling rate q = batch/size)")
    if args.batch_size <= 0:
        parser.error("--batch-size must be > 0")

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
