#!/usr/bin/env python3
"""
Model convergence simulation under Byzantine workers and differential privacy.

Simulates FedAvg with:
  - Honest workers contributing real gradient updates
  - Byzantine workers injecting poisoned gradients
  - Differential privacy noise (Gaussian)
  - Gradient clipping
  - VSS-based filtering (detected Byzantine gradients are excluded)

Tracks model loss convergence over training rounds.

Usage:
    python simulation/sim_convergence.py
    python simulation/sim_convergence.py --byzantine 5 --dp-sigma 1.0 --rounds 200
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
class ConvergenceConfig:
    num_honest: int = 15
    num_byzantine: int = 5
    num_rounds: int = 200
    learning_rate: float = 0.01
    dp_sigma: float = 0.5          # DP noise multiplier
    max_grad_norm: float = 1.0     # Gradient clipping bound
    byzantine_detect_rate: float = 0.90  # VSS catches 90%
    # Simulated loss landscape (quadratic)
    optimal_param: float = 5.0
    initial_param: float = 0.0
    noise_std: float = 0.3         # Gradient noise (data heterogeneity)
    # Byzantine attack type
    byzantine_scale: float = 10.0  # Magnitude of poisoned gradient


@dataclass(slots=True)
class RoundResult:
    round_num: int
    param: float
    loss: float
    num_accepted: int
    num_filtered: int
    dp_noise_added: float


def compute_loss(param: float, optimal: float) -> float:
    """Quadratic loss: L = (param - optimal)^2 / 2"""
    return (param - optimal) ** 2 / 2.0


def honest_gradient(param: float, optimal: float, noise_std: float) -> float:
    """Gradient of quadratic loss with noise (simulates data heterogeneity)."""
    true_grad = param - optimal
    noise = random.gauss(0, noise_std)
    return true_grad + noise


def byzantine_gradient(param: float, config: ConvergenceConfig) -> float:
    """Byzantine: submit gradient pointing AWAY from optimum."""
    # Sign-flip attack: negate the true gradient and amplify
    true_grad = param - config.optimal_param
    return -true_grad * config.byzantine_scale


def clip_gradient(grad: float, max_norm: float) -> float:
    """Per-sample gradient clipping."""
    if abs(grad) > max_norm:
        return max_norm * (1 if grad > 0 else -1)
    return grad


def add_dp_noise(grad: float, sigma: float, max_norm: float, num_grads: int) -> tuple[float, float]:
    """Add calibrated Gaussian noise for DP.

    Noise std = sigma * max_norm / num_grads. This matches standard DP-SGD /
    Opacus semantics: ``sigma * C`` noise is added to the per-sample gradient
    SUM, which is then divided by the batch size to obtain the average. Without
    the ``/ num_grads`` factor, sigma here would be n× the Opacus noise
    multiplier used by sim_privacy_budget.py.
    """
    noise = random.gauss(0, sigma * max_norm / num_grads)
    return grad + noise, abs(noise)


def simulate_round(
    param: float,
    round_num: int,
    config: ConvergenceConfig,
) -> RoundResult:
    """Simulate one federated learning round."""
    gradients = []
    filtered = 0

    # Honest workers
    for _ in range(config.num_honest):
        grad = honest_gradient(param, config.optimal_param, config.noise_std)
        grad = clip_gradient(grad, config.max_grad_norm)
        gradients.append(grad)

    # Byzantine workers (some detected by VSS, others slip through)
    for _ in range(config.num_byzantine):
        grad = byzantine_gradient(param, config)
        grad = clip_gradient(grad, config.max_grad_norm)  # Clipping limits damage

        if random.random() < config.byzantine_detect_rate:
            # VSS / anomaly detection filters this gradient
            filtered += 1
        else:
            gradients.append(grad)

    # Aggregate (FedAvg)
    if gradients:
        avg_grad = statistics.mean(gradients)
        # Add DP noise to the aggregate. Noise std = sigma*C/len so sigma has
        # the same meaning as the Opacus noise multiplier in sim_privacy_budget.
        avg_grad, dp_noise = add_dp_noise(avg_grad, config.dp_sigma, config.max_grad_norm, len(gradients))
    else:
        # No accepted gradients (e.g. --honest 0 and every Byzantine filtered):
        # nothing to aggregate, and no batch to calibrate noise against.
        avg_grad = 0.0
        dp_noise = 0.0

    # SGD update
    new_param = param - config.learning_rate * avg_grad
    loss = compute_loss(new_param, config.optimal_param)

    return RoundResult(
        round_num=round_num,
        param=new_param,
        loss=loss,
        num_accepted=len(gradients),
        num_filtered=filtered,
        dp_noise_added=dp_noise,
    )


def run_simulation(config: ConvergenceConfig) -> list[RoundResult]:
    """Run full convergence simulation."""
    results = []
    param = config.initial_param

    for r in range(config.num_rounds):
        result = simulate_round(param, r, config)
        results.append(result)
        param = result.param

    return results


def print_summary(results: list[RoundResult], config: ConvergenceConfig) -> None:
    """Print convergence analysis."""
    losses = [r.loss for r in results]
    final_loss = losses[-1]
    min_loss = min(losses)
    initial_loss = compute_loss(config.initial_param, config.optimal_param)

    print("=" * 60)
    print("  FL Convergence Simulation (Byzantine + DP)")
    print("=" * 60)
    print(f"  Workers:   {config.num_honest} honest + {config.num_byzantine} Byzantine")
    print(f"  Rounds:    {config.num_rounds}")
    print(f"  DP sigma:  {config.dp_sigma}")
    print(f"  Detection: {config.byzantine_detect_rate:.0%}")
    print()
    print("  Loss Trajectory:")
    print(f"    Initial:   {initial_loss:>10.4f}")
    print(f"    Final:     {final_loss:>10.4f}")
    print(f"    Minimum:   {min_loss:>10.4f}")
    print(f"    Reduction: {(1 - final_loss / initial_loss) * 100:>9.1f}%")
    print()

    # Convergence rate (epochs to reach 50% loss reduction)
    target_50 = initial_loss * 0.5
    rounds_to_50 = next((r.round_num for r in results if r.loss < target_50), None)
    print("  Convergence Speed:")
    print(f"    Rounds to 50% reduction: {rounds_to_50 if rounds_to_50 is not None else 'N/A'}")

    target_90 = initial_loss * 0.1
    rounds_to_90 = next((r.round_num for r in results if r.loss < target_90), None)
    print(f"    Rounds to 90% reduction: {rounds_to_90 if rounds_to_90 is not None else 'N/A'}")
    print()

    # Byzantine impact
    total_filtered = sum(r.num_filtered for r in results)
    total_byzantine = config.num_byzantine * config.num_rounds
    print("  Byzantine Defense:")
    print(f"    Total Byzantine attempts: {total_byzantine}")
    print(f"    Filtered by VSS:          {total_filtered} ({total_filtered / total_byzantine:.0%})")
    print(f"    Slipped through:          {total_byzantine - total_filtered}")
    print()

    # DP impact
    avg_dp_noise = statistics.mean(r.dp_noise_added for r in results)
    print("  DP Noise Impact:")
    print(f"    Avg noise magnitude: {avg_dp_noise:.4f}")
    print(f"    Final param:         {results[-1].param:.4f} (optimal: {config.optimal_param})")
    print(f"    Param error:         {abs(results[-1].param - config.optimal_param):.4f}")

    converged = final_loss < initial_loss * 0.05
    print()
    print(f"  Result: {'CONVERGED' if converged else 'DID NOT CONVERGE'} (threshold: 95% loss reduction)")
    print("=" * 60)


def main():
    parser = argparse.ArgumentParser(description="FL convergence simulation")
    parser.add_argument("--honest", type=int, default=15)
    parser.add_argument("--byzantine", type=int, default=5)
    parser.add_argument("--rounds", type=int, default=200)
    parser.add_argument("--dp-sigma", type=float, default=0.5)
    parser.add_argument("--detect-rate", type=float, default=0.90)
    parser.add_argument("--seed", type=int, default=42)
    parser.add_argument("--csv", default=None, help="Write per-round records to this CSV path")
    args = parser.parse_args()

    if args.rounds < 1:
        parser.error("--rounds must be >= 1")

    random.seed(args.seed)

    config = ConvergenceConfig(
        num_honest=args.honest,
        num_byzantine=args.byzantine,
        num_rounds=args.rounds,
        dp_sigma=args.dp_sigma,
        byzantine_detect_rate=args.detect_rate,
    )

    results = run_simulation(config)
    print_summary(results, config)

    if args.csv:
        write_rows(args.csv, results)
        print(f"  CSV written to {args.csv}")


if __name__ == "__main__":
    main()
