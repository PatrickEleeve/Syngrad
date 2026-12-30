"""Run isolated local cost trials and counterexamples without a live chain.

Usage: python -m experiments.audit_campaign.run --phase e0 --output reports/...
"""

from __future__ import annotations

import argparse
import gzip
import hashlib
import importlib.metadata
import json
import os
import resource
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path

from . import fixtures as f


def digest(value):
    return hashlib.sha256(f.cal.canonical_json_bytes(value)).hexdigest()


def configure(config):
    if config["execution_mode"] != "native-cpu" or config["image_digest"] is not None:
        raise ValueError(
            "this L0 adapter only implements explicitly uncontainerized CPU runs"
        )
    if config["evidence_level"] != "L0" or config["data"] != "repository-synthetic":
        raise ValueError("only local synthetic evidence is supported")
    for key, value in config["numeric_environment"].items():
        if os.environ.get(key) != value:
            raise ValueError(f"{key} must be explicitly set to {value}")
    import torch

    torch.set_num_threads(1)
    torch.set_num_interop_threads(1)


def measured(metrics, name, operation):
    wall, cpu = time.perf_counter(), time.process_time()
    try:
        return operation()
    finally:
        metrics[name + "_wall_s"] = time.perf_counter() - wall
        metrics[name + "_cpu_s"] = time.process_time() - cpu


def private_write(path, payload):
    raw = f.cal.canonical_json_bytes(payload)
    compressed = gzip.compress(raw, compresslevel=1, mtime=0)
    with path.open("xb") as handle:
        os.chmod(path, 0o600)
        handle.write(compressed)
        handle.flush()
        os.fsync(handle.fileno())
    return {
        "payload_bytes": len(raw),
        "compressed_bytes": len(compressed),
        "artifact_sha256": hashlib.sha256(compressed).hexdigest(),
    }


def outcome(result):
    return {
        "verdict": result.verdict.value.upper(),
        "reason": [entry.kind for entry in result.findings],
        "finding_details": [entry.detail for entry in result.findings],
        "steps_checked": result.steps_checked,
        "steps_reexecuted": result.steps_reexecuted,
        "max_deviation": result.max_deviation if result.steps_reexecuted else None,
    }


def one_trial(config, phase, round_id, case, private_dir):
    configure(config)
    metrics = {}
    start, cpu_start = time.perf_counter(), time.process_time()
    row = {
        "experiment_id": config["experiment_id"],
        "source_sha": config["source_sha"],
        "config_sha256": digest(config),
        "image_digest": None,
        "evidence_level": "L0",
        "chain_context": "simulated-scoped-read-only",
        "selection_context": "simulated-deterministic-beacon",
        "phase": phase,
        "round_id": round_id,
        "seed": f.seed_for(config, round_id, "training-beacon").hex(),
        "model": config["model"],
        "profile": "fresh-state-native-cpu-synthetic",
        "k": config["k"],
        "m": config["m"],
        "q": config["q"],
        "policy_hash": digest(
            {
                "epsilon": config["epsilon"],
                "m": config["m"],
                "status": config["epsilon_status"],
            }
        ),
        "attack_type": case,
        "attack_strength": 0,
        "selected_for_audit": True,
        "audit_selection_forced": True,
        "trial_kind": "cost-pilot" if phase == "e0" else "counterexample-smoke",
        "network_bytes": 0,
        "chain_wait_s": None,
        "chain_processing_s": None,
        "network_mode": "local-serialization-only",
        "metrics": metrics,
    }
    try:
        with tempfile.TemporaryDirectory(prefix="round-", dir=private_dir) as temp:
            trainer, session, recorder = measured(
                metrics, "prepare", lambda: f.prepare(config, round_id, temp)
            )
            profile = f.cal._runtime_profile(
                trainer,
                model_name=config["model"],
                batch_size=config["batch_size"],
                max_grad_norm=config["max_grad_norm"],
                scale_log2=config["scale_log2"],
            )
            fingerprint = f.cal.runtime_profile_fingerprint(profile)
            host = f.cal._host_fingerprint("local-single-host")
            row["environment_stratum"] = host["environment_sha256"]
            row["runtime_fingerprint"] = fingerprint
            row["parameter_count"] = len(
                f.LocalTrainer.flatten_parameters(trainer.model)
            )

            if phase == "e0":
                # Paired B0 uses the same initial state, data, PRF and clipping.
                plain = f.build_trainer(config)
                plain.data_loader = f.PrfIndexLoader(
                    plain.data_loader.dataset,
                    seed=recorder.transcript.seed,
                    batch_size=config["batch_size"],
                )
                measured(metrics, "b0_training", lambda: plain.train_steps(config["k"]))
                plain_final = f.LocalTrainer.flatten_parameters(plain.model)
                del plain

            skipped = (
                list(range(int(case.rsplit("_", 1)[1])))
                if case.startswith("skip_sgd_")
                else []
            )
            row["attack_strength"] = len(skipped)
            row["skipped_steps"] = skipped
            row["actual_sgd_steps"] = config["k"] - len(skipped)
            measured(
                metrics,
                "training_recording",
                lambda: (
                    f.train_with_skips(trainer, recorder, config["k"], skipped)
                    if skipped
                    else trainer.train_steps(config["k"])
                ),
            )
            if phase == "e0":
                row["b0_final_state_equal"] = (
                    plain_final == f.LocalTrainer.flatten_parameters(trainer.model)
                )
                if not row["b0_final_state_equal"]:
                    raise RuntimeError("B0 and recorded training final states differ")
                del plain_final
            chain = measured(
                metrics,
                "commit_persist",
                lambda: f.commit_context(config, round_id, session, recorder, trainer),
            )
            if case in {"parameter_splice", "optimizer_splice"}:
                row["mutation"] = measured(
                    metrics,
                    "attack_construction",
                    lambda: f.splice(
                        config,
                        session,
                        recorder,
                        chain,
                        round_id,
                        optimizer=case == "optimizer_splice",
                    ),
                )
            row["retained_state_bytes"] = sum(
                path.stat().st_size for path in Path(temp).rglob("*") if path.is_file()
            )
            steps = f.selected_steps(config, round_id)
            row["audited_steps"] = steps
            row["selected_bad_steps"] = sorted(set(steps) & set(skipped))
            reveal = measured(
                metrics,
                "build_reveal",
                lambda: f.reveal(session, chain, round_id, steps),
            )
            result = measured(
                metrics,
                "verifier",
                lambda: f.audit(config, chain, reveal, steps, fingerprint, case),
            )
            row.update(outcome(result))

            if case in {"parameter_splice", "optimizer_splice"}:
                # Diagnostic control includes both sides of the forged edge.
                # It is not counted as an independent trajectory or random sample.
                edge_steps = [0, 1, 2]
                edge_reveal = f.reveal(session, chain, round_id, edge_steps)
                edge = measured(
                    metrics,
                    "edge_control_verifier",
                    lambda: f.audit(
                        config,
                        chain,
                        edge_reveal,
                        edge_steps,
                        fingerprint,
                    ),
                )
                row["edge_control"] = dict(
                    outcome(edge), steps=edge_steps, independent_trial=False
                )
            if skipped:
                # Measure actual work skipped; a sampled PASS is not a universal bypass.
                row["attack_construction_in_training_time"] = True
                row["claimed_speedup"] = None

            artifact = {
                "schema_version": 1,
                "config": config,
                "case": case,
                "chain_context": {
                    "task_id": chain.task_id,
                    "epoch": chain.epoch,
                    "shard_index": chain.shard_index,
                    "worker": chain.worker,
                    "data_root": chain.data_root.hex(),
                    "n_records": chain.n_records,
                    # Replay reads the committed update independently of the reveal.
                    "update_root": (
                        chain.update_root.hex()
                        if chain.update_root is not None
                        else None
                    ),
                    "vector_len": chain.vector_len,
                    "audit_beacon": chain.audit_beacon.hex(),
                    "metadata": {
                        key: value.hex() if isinstance(value, bytes) else value
                        for key, value in chain.metadata.items()
                    },
                },
                "steps": steps,
                "runtime_profile": profile,
                "runtime_fingerprint": fingerprint,
                "environment": host,
                "transcript_leaves": [
                    leaf.hex() for leaf in recorder.transcript.leaves
                ],
                "reveal": f.encode_reveal(reveal),
            }
            artifact_path = private_dir / f"{phase}-{round_id}-{case}.json.gz"
            if case in {"parameter_splice", "optimizer_splice"}:
                artifact["edge_control_reveal"] = f.encode_reveal(edge_reveal)
            row.update(
                measured(
                    metrics,
                    "serialize_persist",
                    lambda: private_write(artifact_path, artifact),
                )
            )
            row["artifact_name"] = artifact_path.name
            row["temporary_full_state_retained"] = False
            row["private_retention"] = (
                "selected-reveal-and-transcript-leaves; full temporary states regenerated by seed"
            )
    except Exception as exc:  # noqa: BLE001 - preserve failed experiments as inconclusive
        row.update(
            verdict="INCONCLUSIVE",
            reason=["experiment_exception"],
            error=f"{type(exc).__name__}: {str(exc)[:300]}",
            max_deviation=None,
        )
    row["total_wall_s"] = time.perf_counter() - start
    row["total_cpu_s"] = time.process_time() - cpu_start
    # Darwin ru_maxrss is bytes; Linux uses KiB. Fresh process for every trial.
    rss = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
    row["process_peak_rss_bytes"] = int(rss if sys.platform == "darwin" else rss * 1024)
    return row


def schedule(config, phase):
    if phase == "e0":
        return [
            (config["round_offset"] + i, "honest") for i in range(config["e0_rounds"])
        ]
    return [
        (config["attack_round_offset"] + i, case)
        for i, case in enumerate(config["attack_cases"])
    ]


def validate_records(records, plan, config):
    actual = [(r["round_id"], r["attack_type"]) for r in records]
    if len(actual) != len(set(actual)) or set(actual) != set(map(tuple, plan)):
        raise ValueError("missing, duplicate or unplanned complete-round records")
    for row in records:
        if (
            row["config_sha256"] != digest(config)
            or row["source_sha"] != config["source_sha"]
        ):
            raise ValueError("mixed configuration or source evidence")
        if row["verdict"] not in {"PASS", "FAIL", "INCONCLUSIVE"}:
            raise ValueError("invalid three-state result")


def verify_baseline(source_sha, root):
    """Allow a committed research overlay while keeping the measured core fixed."""
    subprocess.run(
        ["git", "cat-file", "-e", source_sha + "^{commit}"],
        cwd=root,
        check=True,
    )
    subprocess.run(
        ["git", "diff", "--exit-code", source_sha, "--", "fl", "scripts", "protocol"],
        cwd=root,
        check=True,
    )
    return subprocess.check_output(
        ["git", "rev-parse", "HEAD"], cwd=root, text=True
    ).strip()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--config", type=Path, default=Path(__file__).with_name("config.json")
    )
    parser.add_argument("--phase", choices=["e0", "e2"], required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--trial", type=int)
    parser.add_argument("--case", default="honest")
    args = parser.parse_args()
    os.umask(0o077)
    config = json.loads(args.config.read_text())
    if args.trial is not None:
        row = one_trial(config, args.phase, args.trial, args.case, args.output)
        print(f.cal.canonical_json_bytes(row).decode())
        return 0
    for key, value in config["numeric_environment"].items():
        os.environ[key] = value
    sha = verify_baseline(config["source_sha"], f.ROOT)
    output = args.output.resolve()
    output.mkdir(parents=True, exist_ok=False)
    private_dir = f.ROOT / "private_artifacts" / "audit_campaign_v1" / output.name
    private_dir.mkdir(parents=True, mode=0o700, exist_ok=False)
    plan = schedule(config, args.phase)
    source_files = sorted(Path(__file__).parent.glob("*.py"))
    source_files += [
        args.config.resolve(),
        Path(__file__).with_name("requirements.lock"),
    ]
    manifest = {
        "schema_version": 1,
        "experiment_git_sha": sha,
        "config": config,
        "config_sha256": digest(config),
        "phase": args.phase,
        "schedule": plan,
        "adapter_sources": {
            str(path.relative_to(f.ROOT)): hashlib.sha256(path.read_bytes()).hexdigest()
            for path in source_files
        },
        "core_sources": f.cal._source_digests(),
        "python_version": sys.version.split()[0],
        "dependencies": dict(
            sorted(
                (dist.metadata["Name"], dist.version)
                for dist in importlib.metadata.distributions()
            )
        ),
        "started_unix": time.time(),
        "evidence_level": "L0",
        "image_digest": None,
    }
    (output / "manifest.json").write_bytes(f.cal.canonical_json_bytes(manifest))
    records = []
    with (output / "rounds.jsonl").open("x") as handle:
        for round_id, case in plan:
            if shutil.disk_usage(private_dir).free < config["min_free_bytes"]:
                raise RuntimeError(
                    "disk reserve reached; preserve partial evidence and stop"
                )
            if (
                sum(p.stat().st_size for p in private_dir.glob("*.gz"))
                > config["max_private_bytes"]
            ):
                raise RuntimeError("private evidence quota reached")
            wall = time.perf_counter()
            process = subprocess.run(
                [
                    sys.executable,
                    "-m",
                    "experiments.audit_campaign.run",
                    "--config",
                    str(args.config.resolve()),
                    "--phase",
                    args.phase,
                    "--output",
                    str(private_dir),
                    "--trial",
                    str(round_id),
                    "--case",
                    case,
                ],
                cwd=f.ROOT,
                capture_output=True,
                text=True,
                timeout=180,
                check=False,
            )
            if process.returncode:
                (output / f"process-error-{round_id}.txt").write_text(process.stderr)
                raise RuntimeError(
                    f"trial {round_id} process failed; no synthetic result inserted"
                )
            row = json.loads(process.stdout)
            row["subprocess_wall_s"] = time.perf_counter() - wall
            row["adapter_manifest_sha256"] = digest(manifest)
            records.append(row)
            handle.write(f.cal.canonical_json_bytes(row).decode() + "\n")
            handle.flush()
            os.fsync(handle.fileno())
            print(
                f"{args.phase} round={round_id} {case}: {row['verdict']} ({row['total_wall_s']:.2f}s)",
                flush=True,
            )
    validate_records(records, plan, config)
    completion = {
        "complete": True,
        "rounds": len(records),
        "experiment_exceptions": sum(
            "experiment_exception" in r["reason"] for r in records
        ),
        "rounds_sha256": hashlib.sha256(
            (output / "rounds.jsonl").read_bytes()
        ).hexdigest(),
        "manifest_sha256": digest(manifest),
    }
    (output / "completion.json").write_bytes(f.cal.canonical_json_bytes(completion))
    return int(completion["experiment_exceptions"] > 0)


if __name__ == "__main__":
    raise SystemExit(main())
