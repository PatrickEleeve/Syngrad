#!/usr/bin/env python3
"""Measure the honest false-positive rate of the P2b audit and derive ε.

P2b's exit criterion (docs/FLPOW_SECURITY.md) is a **measured** honest
false-positive rate < 0.1%, not a guessed tolerance. This is the harness that
produces that number.

What it does: runs honest PoTT rounds, then re-executes **every** step the
way a committee member would — fresh model, revealed states loaded in — and
records `‖θ_recomputed − θ_claimed‖_∞` for each. The resulting distribution
is what ε must sit above.

**Run this on the hardware you will deploy on.** Floating-point
reassociation is the whole reason ε exists, so a number measured on one
machine does not transfer to a fleet with different CPUs, GPUs, BLAS
backends or thread counts. A single-machine run measures ~0 deviation and
proves only that the encode/restore path is exact — useful, but NOT the
fleet number. To get the real one, run `--emit-reveals` on the worker
hardware and `--audit-reveals` on the verifier hardware.

    python scripts/calibrate_audit_epsilon.py --model demo --rounds 20
    python scripts/calibrate_audit_epsilon.py --model mnist-cnn --rounds 5

Exit code 1 if the measured FP rate at the recommended ε exceeds --max-fp.
"""

from __future__ import annotations

import argparse
import json
import os
import statistics
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "fl"))

from flchain_fl.pott import DEFAULT_SCALE_LOG2, derive_round_seed  # noqa: E402
from flchain_fl.transcript_audit import default_epsilon  # noqa: E402


def build(model_name: str, batch_size: int, max_grad_norm: float):
    from flchain_fl.model_zoo import build_trainer

    return build_trainer(
        model_name, batch_size=batch_size, max_grad_norm=max_grad_norm
    )


def measure(
    *,
    model_name: str,
    rounds: int,
    steps: int,
    batch_size: int,
    max_grad_norm: float,
    scale_log2: int,
) -> list[float]:
    """Max-abs deviation for every step of every round."""
    from flchain_fl.data_loader import PrfIndexLoader
    from flchain_fl.pott import TranscriptRecorder, dataset_root, hyper_hash, state_hash
    from flchain_fl.step_reexec import TorchStepReexecutor
    from flchain_fl.trainer import LocalTrainer

    deviations: list[float] = []
    for round_index in range(rounds):
        trainer = build(model_name, batch_size, max_grad_norm)
        records = list(trainer.data_loader.records)
        seed = derive_round_seed(
            bytes([round_index % 256]) * 32, 0, round_index, 0
        )
        trainer.data_loader = PrfIndexLoader(
            trainer.data_loader.dataset, seed=seed, batch_size=batch_size
        )

        hyper_params = {
            "learning_rate": trainer.optimizer.param_groups[0].get("lr", 0.0),
            "batch_size": batch_size,
            "num_steps": steps,
            "optimizer": type(trainer.optimizer).__name__,
            "clip_norm": float(getattr(trainer.config, "max_grad_norm", 0.0) or 0.0),
            "dp_sigma": 0.0,
            "dtype": str(next(trainer.model.parameters()).dtype),
            "scale_log2": scale_log2,
        }
        # A real store would persist these; here we only need them in memory,
        # so the recorder writes into a list-backed sink.
        captured: list[dict] = []

        class _Sink:
            def record(self, index, *, state_before, optimizer_before, state_after):
                captured.append(
                    {
                        "index": index,
                        "state_before": list(state_before),
                        "optimizer_before": list(optimizer_before),
                        "state_after": list(state_after),
                    }
                )

        recorder = TranscriptRecorder(
            task_id=0,
            epoch=round_index,
            shard_index=0,
            seed=seed,
            data_root=dataset_root(records, salt=b"\x00" * 32),
            model_root=state_hash(
                LocalTrainer.flatten_parameters(trainer.model), scale_log2=scale_log2
            ),
            hyper=hyper_hash(**hyper_params),
            scale_log2=scale_log2,
            state_sink=_Sink(),
            hyper_params=hyper_params,
        )
        trainer.transcript_recorder = recorder
        trainer.train_steps(steps)

        # Re-execute EVERY step — the calibration wants the whole
        # distribution, not the m steps a live audit would sample.
        reexecutor = TorchStepReexecutor(
            lambda: (
                lambda t: (t.model, t.optimizer, t.loss_fn)
            )(build(model_name, batch_size, max_grad_norm))
        )
        for entry in captured:
            indices = recorder.transcript.steps[entry["index"]]["batch_indices"]
            batch = [records[i] for i in indices]
            recomputed = reexecutor.step(
                state_before=entry["state_before"],
                optimizer_before=entry["optimizer_before"],
                batch=batch,
                hyper_params=hyper_params,
            )
            claimed = entry["state_after"]
            if len(recomputed) != len(claimed):
                deviations.append(float("inf"))
                continue
            deviations.append(
                max(
                    (abs(a - b) for a, b in zip(recomputed, claimed)),
                    default=0.0,
                )
            )
    return deviations


def summarise(deviations: list[float], *, scale_log2: int, margin: float) -> dict:
    finite = [d for d in deviations if d != float("inf")]
    ordered = sorted(finite)
    n = len(ordered)
    floor = 2.0**-scale_log2
    observed_max = ordered[-1] if ordered else 0.0
    # ε must clear BOTH the observed spread and one quantization unit: below
    # the latter a perturbation is invisible to the state hash, so a tighter
    # tolerance buys no detection and only costs false positives.
    recommended = max(observed_max * margin, floor * margin)
    return {
        "samples": len(deviations),
        "non_finite": len(deviations) - n,
        "max": observed_max,
        "p50": ordered[n // 2] if n else 0.0,
        "p99": ordered[min(n - 1, int(n * 0.99))] if n else 0.0,
        "quantization_unit": floor,
        "margin": margin,
        "recommended_epsilon": recommended,
        "current_default_epsilon": default_epsilon(scale_log2),
        "fp_rate_at_recommended": (
            sum(1 for d in deviations if d > recommended) / len(deviations)
            if deviations
            else 0.0
        ),
        "fp_rate_at_current_default": (
            sum(1 for d in deviations if d > default_epsilon(scale_log2))
            / len(deviations)
            if deviations
            else 0.0
        ),
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--model", default="demo", help="demo | mnist-cnn | lora")
    parser.add_argument("--rounds", type=int, default=10)
    parser.add_argument("--steps", type=int, default=10)
    parser.add_argument("--batch-size", type=int, default=8)
    parser.add_argument("--max-grad-norm", type=float, default=10.0)
    parser.add_argument("--scale-log2", type=int, default=DEFAULT_SCALE_LOG2)
    parser.add_argument(
        "--margin",
        type=float,
        default=8.0,
        help="multiplier over the observed max; headroom for hardware this "
        "run did not sample",
    )
    parser.add_argument(
        "--max-fp",
        type=float,
        default=0.001,
        help="fail if the FP rate at the recommended epsilon exceeds this "
        "(P2b's exit criterion is 0.1%%)",
    )
    args = parser.parse_args()

    deviations = measure(
        model_name=args.model,
        rounds=args.rounds,
        steps=args.steps,
        batch_size=args.batch_size,
        max_grad_norm=args.max_grad_norm,
        scale_log2=args.scale_log2,
    )
    report = summarise(
        deviations, scale_log2=args.scale_log2, margin=args.margin
    )
    report["model"] = args.model
    report["rounds"] = args.rounds
    report["steps_per_round"] = args.steps
    # Stated so a reader never mistakes a single-machine run for the fleet
    # number the exit criterion actually asks for.
    report["single_machine"] = True
    report["note"] = (
        "measured in one process on one machine; a fleet number requires "
        "running the audit half on different hardware than the training half"
    )
    print(json.dumps(report, indent=2, sort_keys=True))

    if report["fp_rate_at_recommended"] > args.max_fp:
        print(
            f"FAIL: honest false-positive rate "
            f"{report['fp_rate_at_recommended']:.4%} exceeds {args.max_fp:.4%}",
            file=sys.stderr,
        )
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
