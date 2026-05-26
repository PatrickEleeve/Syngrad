#!/usr/bin/env python3
"""Run a Phase 4 long-run convergence experiment and emit a JSON report."""

from __future__ import annotations

import argparse
from dataclasses import asdict
import json
from pathlib import Path
import random
import statistics
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "simulation"))

from sim_convergence import ConvergenceConfig, compute_loss, run_simulation  # noqa: E402


def build_report(args: argparse.Namespace) -> dict:
    random.seed(args.seed)
    config = ConvergenceConfig(
        num_honest=args.honest,
        num_byzantine=args.byzantine,
        num_rounds=args.rounds,
        learning_rate=args.learning_rate,
        dp_sigma=args.dp_sigma,
        max_grad_norm=args.max_grad_norm,
        byzantine_detect_rate=args.detect_rate,
        optimal_param=args.optimal_param,
        initial_param=args.initial_param,
        noise_std=args.noise_std,
        byzantine_scale=args.byzantine_scale,
    )
    results = run_simulation(config)
    initial_loss = compute_loss(config.initial_param, config.optimal_param)
    final_loss = results[-1].loss
    min_loss = min(result.loss for result in results)
    loss_reduction = 1.0 - final_loss / initial_loss if initial_loss else 0.0
    tail = results[-min(50, len(results)) :]
    tail_loss_mean = statistics.mean(result.loss for result in tail)
    tail_loss_std = statistics.pstdev(result.loss for result in tail) if len(tail) > 1 else 0.0
    success = (
        loss_reduction >= args.min_loss_reduction
        and final_loss <= args.max_final_loss
        and tail_loss_std <= args.max_tail_loss_std
    )

    return {
        "summary": {
            "success": success,
            "rounds": args.rounds,
            "initial_loss": initial_loss,
            "final_loss": final_loss,
            "min_loss": min_loss,
            "loss_reduction": loss_reduction,
            "tail_loss_mean": tail_loss_mean,
            "tail_loss_std": tail_loss_std,
            "accepted_updates": sum(result.num_accepted for result in results),
            "filtered_updates": sum(result.num_filtered for result in results),
            "final_param": results[-1].param,
        },
        "thresholds": {
            "min_loss_reduction": args.min_loss_reduction,
            "max_final_loss": args.max_final_loss,
            "max_tail_loss_std": args.max_tail_loss_std,
        },
        "config": asdict(config),
        "samples": [
            asdict(results[index])
            for index in sorted({0, len(results) // 4, len(results) // 2, len(results) - 1})
        ],
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--honest", type=int, default=24)
    parser.add_argument("--byzantine", type=int, default=4)
    parser.add_argument("--rounds", type=int, default=1000)
    parser.add_argument("--learning-rate", type=float, default=0.01)
    parser.add_argument("--dp-sigma", type=float, default=0.5)
    parser.add_argument("--max-grad-norm", type=float, default=1.0)
    parser.add_argument("--detect-rate", type=float, default=0.90)
    parser.add_argument("--optimal-param", type=float, default=5.0)
    parser.add_argument("--initial-param", type=float, default=0.0)
    parser.add_argument("--noise-std", type=float, default=0.3)
    parser.add_argument("--byzantine-scale", type=float, default=10.0)
    parser.add_argument("--seed", type=int, default=42)
    parser.add_argument("--min-loss-reduction", type=float, default=0.90)
    parser.add_argument("--max-final-loss", type=float, default=1.25)
    parser.add_argument("--max-tail-loss-std", type=float, default=0.25)
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()

    report = build_report(args)
    payload = json.dumps(report, indent=2, sort_keys=True)
    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(payload + "\n", encoding="utf-8")
    print(payload)
    return 0 if report["summary"]["success"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
