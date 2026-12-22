#!/usr/bin/env python3
"""Local numeric-path experiment, NOT cross-host calibration evidence."""
from __future__ import annotations

import argparse
from collections import Counter
import json
import math
import os
from pathlib import Path
import subprocess
import sys
import time

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts"))
VARIANTS = ("portable", "default", "mkldnn", "threads4", "ulp")


def environment(variant):
    return dict(os.environ, FLCHAIN_PORTABLE_NUMERICS="0" if variant == "default" else "1",
                ATEN_CPU_CAPABILITY="default" if variant == "default" else "avx2",
                MKL_CBWR="AVX2,STRICT", MKL_ENABLE_INSTRUCTIONS="AVX2",
                OMP_NUM_THREADS="1", MKL_NUM_THREADS="1", OPENBLAS_NUM_THREADS="1")


def configure(cal, variant):
    import torch
    original = cal.apply_numeric_profile

    def apply():
        original()
        torch.backends.mkldnn.enabled = variant == "mkldnn"
        torch.set_num_threads(4 if variant == "threads4" else 1)

    cal.apply_numeric_profile = apply
    if variant == "ulp":
        build = cal.build

        def perturbed(*args, **kwargs):
            trainer = build(*args, **kwargs)
            generator = torch.Generator().manual_seed(20260301)

            def hook(module, inputs, output):
                direction = torch.where(torch.rand(output.shape, generator=generator) < .5,
                                        float("inf"), -float("inf"))
                shifted = torch.nextafter(output.detach(), direction)
                return output + (shifted - output.detach())

            for module in trainer.model.modules():
                if isinstance(module, (torch.nn.Conv2d, torch.nn.Linear)):
                    module.register_forward_hook(hook)
            return trainer

        cal.build = perturbed


def child(args):
    import calibrate_audit_epsilon as cal
    configure(cal, args.variant)
    start = time.monotonic()
    if args.mode == "emit":
        import torch
        from flchain_fl.step_reexec import _windows
        build = cal.build
        winners = [[], []]

        def traced_build(*a, **kw):
            trainer = build(*a, **kw)
            for layer, pool in enumerate(m for m in trainer.model.modules() if isinstance(m, torch.nn.MaxPool2d)):
                def trace(module, inputs, layer=layer):
                    with torch.no_grad():
                        winners[layer].append(_windows(module, inputs[0]).argmax(dim=1).tolist())
                pool.register_forward_pre_hook(trace)
            return trainer

        cal.build = traced_build
        bundle = cal.emit(model_name="mnist-cnn", rounds=1, steps=50, batch_size=8,
                          max_grad_norm=10., scale_log2=16, audited_steps=5,
                          campaign_id=args.campaign, round_offset=args.index,
                          host_id="local-worker-" + args.variant)
        cal.write_json_artifact(args.bundle, bundle, private=True)
        selected = {str(entry["index"]): [layer[entry["index"]] for layer in winners] for entry in bundle["steps"]}
        cal.write_json_artifact(str(args.bundle) + ".winners.json", selected, private=True)
        print(json.dumps({"emit_seconds": time.monotonic() - start}), flush=True)
        return

    from flchain_fl.step_reexec import TorchStepReexecutor, TieOverflowError
    from flchain_fl.transcript_audit import tie_overflow_finding, guided_overflow_deviation
    bundle = cal.read_json_artifact(args.bundle)
    worker_winners = json.loads(Path(str(args.bundle) + ".winners.json").read_text())
    events = []
    active = []
    phase = ["step"]
    run = TorchStepReexecutor._run
    candidates = TorchStepReexecutor.step_candidates_with_optimizer
    import flchain_fl.step_reexec as sr
    recorder = sr._tie_recorder

    def measured_recorder(layer, pool, ties, relu_inputs=None):
        hook = recorder(layer, pool, ties, relu_inputs)

        def trace(module, inputs):
            before = len(ties)
            hook(module, inputs)
            if active and phase[0] == "step":
                event = active[-1]
                step = bundle["steps"][sum(e["phase"] == "step" for e in events)]["index"]
                natural = sr._windows(pool, inputs[0]).argmax(dim=1)
                flips = event.setdefault("pool_winner_flips", [])
                for _, window, positions in ties[before:]:
                    if min(positions) < 0:
                        continue
                    worker = worker_winners[str(step)][layer][window]
                    auditor = int(natural[window])
                    if worker != auditor:
                        flips.append(dict(layer=layer, window=window, worker=worker, auditor=auditor))
        return trace

    sr._tie_recorder = measured_recorder

    def measured_run(self, *a, **kw):
        result = run(self, *a, **kw)
        if active and kw.get("record_ties") is not None:
            ties = kw["record_ties"]
            active[-1].update(ties=len(ties), branches=math.prod(len(t[2]) for t in ties),
                             pool_windows=sum(t[0] >= 0 and min(t[2]) >= 0 for t in ties),
                             pool_gates=sum(t[0] >= 0 and min(t[2]) < 0 for t in ties),
                             standalone_gates=sum(t[0] < 0 for t in ties))
            if result is not None:
                active[-1]["primary_parameter_deviation"] = cal._linf(result[0], active[-1].pop("claimed"))
        return result

    def measured_candidates(self, **kw):
        event = dict(phase=phase[0], claimed=kw["claimed"])
        active.append(event)
        try:
            result = candidates(self, **kw)
            event["candidates"] = len(result)
            event["best_parameter_deviation"] = min((cal._linf(c[0], kw["claimed"]) for c in result), default=None)
            return result
        except TieOverflowError as exc:
            event.update(overflow=str(exc), guided_candidates=len(exc.candidates))
            event["guided_parameter_deviation"] = guided_overflow_deviation(exc, kw["claimed"])
            event["production_finding"] = None
            # The real successor is supplied for independent audited steps below.
            if phase[0] == "step":
                entry = bundle["steps"][sum(e["phase"] == "step" for e in events)]
                finding = tie_overflow_finding(exc, kw["claimed"], epsilon=args.epsilon,
                                              step=entry["index"], successor=entry["optimizer_after"],
                                              optimizer_weight=entry["hyper_params"]["learning_rate"])
                event["production_finding"] = None if finding is None else finding.__dict__
            raise
        finally:
            event.pop("claimed", None)
            active.pop()
            events.append(event)

    TorchStepReexecutor._run = measured_run
    TorchStepReexecutor.step_candidates_with_optimizer = measured_candidates
    rollout = cal.continuous_rollout_search

    def measured_rollout(*a, **kw):
        phase[0] = "rollout"
        try:
            return rollout(*a, **kw)
        finally:
            phase[0] = "step"

    cal.continuous_rollout_search = measured_rollout
    observations, profile, host, fingerprint = cal._audit_with_context(bundle, audit_host_id="local-auditor-portable")
    for entry, event in zip(bundle["steps"], (e for e in events if e["phase"] == "step"), strict=True):
        event.update(round=entry["round"], step=entry["index"])
    result = dict(index=args.index, variant=args.variant, worker_variant=args.worker, observations=observations, events=events,
                  audit_seconds=time.monotonic() - start, epsilon=args.epsilon,
                  torch=cal.torch_facts(), profile=profile, fingerprint=fingerprint,
                  worker_profile=bundle.get("runtime_profile"), pid=os.getpid())
    Path(args.result).write_text(json.dumps(result, indent=2))
    print(json.dumps({k: result[k] for k in ("index", "variant", "audit_seconds", "observations")}), flush=True)


def summary(paths):
    causes = Counter()
    ties, branches = Counter(), Counter()
    inconclusive = 0
    primary, deviations = [], []
    flips = 0
    winner_flips = 0
    window_expansions, window_replays = [], []
    guided_windows = 0
    for path in paths:
        result = json.loads(path.read_text())
        round_causes = set()
        rollout_events = [e for e in result["events"] if e["phase"] == "rollout"]
        if rollout_events:
            window_expansions.append(len(rollout_events))
            window_replays.append(sum(e.get("candidates", e.get("guided_candidates", 0)) for e in rollout_events))
            guided_windows += any("overflow" in e for e in rollout_events)
        for observation in result["observations"]:
            if observation["status"] == "inconclusive":
                reason = observation.get("reason", "")
                if (
                    "continuous rollout expansion budget exceeded" in reason
                    or "expansion budget exceeded" in reason
                    or "branch budget exceeded" in reason  # legacy pre-expansion-budget artifacts
                ):
                    round_causes.add("b_rollout_path_budget")
                elif "continuous rollout unavailable:" in reason and "near-tied" in reason:
                    round_causes.add("c_rollout_step_overflow")
                elif "TieOverflowError" in reason or "a rollout step could not" in reason:
                    round_causes.add("a_step_overflow")
                else:
                    round_causes.add("d_other")
            if observation.get("deviation") is not None:
                deviations.append(observation["deviation"])
        for event in result["events"]:
            if event["phase"] != "step":
                continue
            ties[event.get("ties", -1)] += 1
            winner_flips += len(event.get("pool_winner_flips", []))
            branches[event.get("branches", -1)] += 1
            value = event.get("primary_parameter_deviation", 0)
            primary.append(value)
            finding = event.get("production_finding")
            if finding and finding["kind"] == "not_reexecutable":
                round_causes.add("a_step_overflow")
            best = event.get("best_parameter_deviation", event.get("guided_parameter_deviation"))
            if best is not None and value > result["epsilon"] and best <= result["epsilon"]:
                flips += 1
        inconclusive += bool(round_causes)
        causes.update(round_causes)
    return dict(rounds=len(paths), rounds_inconclusive=inconclusive, causes=dict(causes),
                tie_histogram=dict(sorted(ties.items())), branch_histogram=dict(sorted(branches.items())),
                primary_parameter_deviation_max=max(primary, default=0),
                measured_deviation_max=max(deviations, default=0), guided_rescued_primary_mismatches=flips,
                pool_winner_flips=winner_flips,
                rollout_windows=len(window_expansions), guided_windows=guided_windows,
                mean_expansions=sum(window_expansions) / len(window_expansions) if window_expansions else 0,
                max_expansions=max(window_expansions, default=0),
                mean_replays=sum(window_replays) / len(window_replays) if window_replays else 0,
                max_replays=max(window_replays, default=0))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--mode", choices=("run", "emit", "audit"), default="run")
    parser.add_argument("--worker", choices=VARIANTS, default="mkldnn")
    parser.add_argument("--variant", choices=VARIANTS, default="portable")
    parser.add_argument("--rounds", type=int, default=40)
    parser.add_argument("--index", type=int, default=0)
    parser.add_argument("--campaign", default="local-replay-overflow-v1")
    parser.add_argument("--epsilon", type=float, default=2**-16)
    parser.add_argument("--out", type=Path, default=Path(__file__).parent / "out")
    parser.add_argument("--bundle", type=Path)
    parser.add_argument("--result", type=Path)
    args = parser.parse_args()
    if args.mode != "run":
        child(args)
        return
    args.out.mkdir(parents=True, exist_ok=True)
    paths = []
    for index in range(args.index, args.index + args.rounds):
        stem = args.out / f"{args.worker}-{index:04d}"
        bundle, result = stem.with_suffix(".bundle.json.gz"), stem.with_suffix(".steps.json")
        for mode, variant in (("emit", args.worker), ("audit", "portable")):
            subprocess.run([sys.executable, __file__, "--mode", mode, "--variant", variant,
                            "--index", str(index), "--bundle", str(bundle), "--result", str(result),
                            "--worker", args.worker,
                            "--campaign", args.campaign, "--epsilon", str(args.epsilon)],
                           env=environment(variant), check=True)
        paths.append(result)
        print(json.dumps(summary(paths), sort_keys=True), flush=True)
    report = summary(paths)
    (args.out / f"{args.worker}-summary.json").write_text(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
