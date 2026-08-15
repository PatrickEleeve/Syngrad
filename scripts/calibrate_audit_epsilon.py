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
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "fl"))

from flchain_fl.pott import DEFAULT_SCALE_LOG2, derive_round_seed  # noqa: E402
from flchain_fl.transcript_audit import default_epsilon  # noqa: E402


def build(model_name: str, batch_size: int, max_grad_norm: float):
    from flchain_fl.model_zoo import build_trainer

    return build_trainer(
        model_name, batch_size=batch_size, max_grad_norm=max_grad_norm
    )


def emit(
    *,
    model_name: str,
    rounds: int,
    steps: int,
    batch_size: int,
    max_grad_norm: float,
    scale_log2: int,
) -> dict:
    """Run honest rounds and return the reveal bundle, WITHOUT re-executing.

    This is the worker half of a cross-hardware calibration. Everything the
    audit half needs travels in the returned bundle — states, optimizer
    states, the exact batch records, and the hyper-parameter preimage — so
    the audit can run in a different process, on a different machine, with a
    different BLAS backend. That separation is the entire point: measuring
    both halves in one process measures the encode/restore path, not the
    floating-point reassociation that ε exists to absorb."""
    from flchain_fl.data_loader import PrfIndexLoader
    from flchain_fl.pott import TranscriptRecorder, dataset_root, hyper_hash, state_hash
    from flchain_fl.trainer import LocalTrainer

    emitted: list[dict] = []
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
            def record(
                self,
                index,
                *,
                captured=captured,
                state_before,
                optimizer_before,
                state_after,
            ):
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

        for entry in captured:
            indices = recorder.transcript.steps[entry["index"]]["batch_indices"]
            entry["batch"] = [_encode_record(records[i]) for i in indices]
            entry["hyper_params"] = hyper_params
            entry["round"] = round_index
        emitted.extend(captured)

    return {
        "version": 1,
        "model": model_name,
        "batch_size": batch_size,
        "max_grad_norm": max_grad_norm,
        "scale_log2": scale_log2,
        "rounds": rounds,
        "steps_per_round": steps,
        "host": _host_fingerprint(),
        "steps": emitted,
    }


def _encode_record(record):
    """Records are model-specific — the demo/mnist loaders yield dicts of
    tensors, others yield tuples — so encode STRUCTURALLY rather than
    assuming a shape. Lossless by construction: a lossy encoding here would
    surface as a fake deviation and inflate ε for the whole fleet."""
    if isinstance(record, dict):
        return {"__kind__": "dict", "value": {k: _encode_record(v) for k, v in record.items()}}
    if hasattr(record, "tolist"):
        return {"__kind__": "tensor", "value": record.tolist(), "dtype": str(record.dtype)}
    if isinstance(record, (list, tuple)):
        return {
            "__kind__": "seq",
            "value": [_encode_record(v) for v in record],
        }
    return {"__kind__": "scalar", "value": record}


def _decode_record(encoded):
    import torch

    kind = encoded["__kind__"]
    if kind == "dict":
        return {k: _decode_record(v) for k, v in encoded["value"].items()}
    if kind == "tensor":
        # Preserve the dtype: re-materialising a float32 tensor as float64
        # changes the arithmetic and would be measured as hardware spread.
        dtype = getattr(torch, str(encoded.get("dtype", "")).removeprefix("torch."), None)
        tensor = torch.tensor(encoded["value"])
        return tensor.to(dtype) if dtype is not None else tensor
    if kind == "seq":
        return [_decode_record(v) for v in encoded["value"]]
    return encoded["value"]


def _host_fingerprint() -> dict:
    """What makes two runs differ. Recorded so a bundle audited on the same
    machine it was emitted on is VISIBLY not a fleet measurement."""
    import platform

    fingerprint = {
        "platform": platform.platform(),
        "processor": platform.processor() or platform.machine(),
        "python": platform.python_version(),
    }
    try:
        import torch

        fingerprint["torch"] = torch.__version__
        fingerprint["threads"] = torch.get_num_threads()
        fingerprint["cuda"] = torch.cuda.get_device_name(0) if torch.cuda.is_available() else None
    except Exception:  # noqa: BLE001 - torch optional at emit time
        pass
    return fingerprint


def audit(bundle: dict) -> list[float]:
    """Re-execute every step of a reveal bundle; return the deviations.

    The verifier half. Runs on whatever hardware it is invoked on — which is
    the measurement that matters."""
    from flchain_fl.step_reexec import TorchStepReexecutor

    model_name = bundle["model"]
    batch_size = int(bundle["batch_size"])
    max_grad_norm = float(bundle["max_grad_norm"])
    reexecutor = TorchStepReexecutor(
        lambda: (
            lambda t: (t.model, t.optimizer, t.loss_fn)
        )(build(model_name, batch_size, max_grad_norm))
    )

    deviations: list[float] = []
    for entry in bundle["steps"]:
        batch = [_decode_record(rec) for rec in entry["batch"]]
        recomputed = reexecutor.step(
            state_before=entry["state_before"],
            optimizer_before=entry["optimizer_before"],
            batch=batch,
            hyper_params=entry["hyper_params"],
        )
        claimed = entry["state_after"]
        if len(recomputed) != len(claimed):
            deviations.append(float("inf"))
            continue
        deviations.append(
            max((abs(a - b) for a, b in zip(recomputed, claimed)), default=0.0)
        )
    return deviations


def measure(**kwargs) -> list[float]:
    """Emit and audit in ONE process — the single-machine path. Convenient,
    and explicitly not the fleet number."""
    return audit(emit(**kwargs))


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
    parser.add_argument(
        "--emit-reveals",
        metavar="PATH",
        help="worker half of a CROSS-HARDWARE run: train honest rounds and "
        "write the reveal bundle here without re-executing. Copy the file to "
        "the verifier machine and run --audit-reveals there.",
    )
    parser.add_argument(
        "--audit-reveals",
        metavar="PATH",
        help="verifier half: re-execute a bundle written by --emit-reveals "
        "and report the deviation distribution measured on THIS hardware.",
    )
    args = parser.parse_args()

    if args.emit_reveals and args.audit_reveals:
        print(
            "--emit-reveals and --audit-reveals are the two HALVES of a "
            "cross-hardware run; running both here would measure one machine "
            "again, which is what the plain invocation already does.",
            file=sys.stderr,
        )
        return 2

    if args.emit_reveals:
        bundle = emit(
            model_name=args.model,
            rounds=args.rounds,
            steps=args.steps,
            batch_size=args.batch_size,
            max_grad_norm=args.max_grad_norm,
            scale_log2=args.scale_log2,
        )
        with open(args.emit_reveals, "w", encoding="utf-8") as handle:
            json.dump(bundle, handle)
        print(
            json.dumps(
                {
                    "emitted": args.emit_reveals,
                    "steps": len(bundle["steps"]),
                    "host": bundle["host"],
                    "next": (
                        "copy this file to the VERIFIER hardware and run: "
                        f"calibrate_audit_epsilon.py --audit-reveals {args.emit_reveals}"
                    ),
                },
                indent=2,
                sort_keys=True,
            )
        )
        return 0

    if args.audit_reveals:
        with open(args.audit_reveals, encoding="utf-8") as handle:
            bundle = json.load(handle)
        scale_log2 = int(bundle.get("scale_log2", args.scale_log2))
        deviations = audit(bundle)
        report = summarise(deviations, scale_log2=scale_log2, margin=args.margin)
        report["model"] = bundle.get("model")
        report["rounds"] = bundle.get("rounds")
        report["steps_per_round"] = bundle.get("steps_per_round")
        report["emit_host"] = bundle.get("host")
        report["audit_host"] = _host_fingerprint()
        # The only thing that makes this a FLEET number is the two halves
        # having run on different hardware. Say so from the data rather than
        # trusting the operator to have done it right.
        same = report["emit_host"] == report["audit_host"]
        report["single_machine"] = same
        report["note"] = (
            "emit and audit hosts are IDENTICAL — this is not a fleet "
            "measurement, it is the single-machine path with extra steps"
            if same
            else "cross-hardware: emit and audit ran on different hosts"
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
