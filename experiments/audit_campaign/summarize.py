"""Rebuild a local descriptive summary, rejecting mixed/incomplete evidence."""

from __future__ import annotations

import argparse
import hashlib
import json
import math
from collections import Counter
from pathlib import Path
from statistics import mean, median

from .run import digest, validate_records


def summarize(directory):
    manifest = json.loads((directory / "manifest.json").read_text())
    completion = json.loads((directory / "completion.json").read_text())
    raw = (directory / "rounds.jsonl").read_bytes()
    if hashlib.sha256(raw).hexdigest() != completion["rounds_sha256"]:
        raise ValueError("rounds content hash mismatch")
    if digest(manifest) != completion["manifest_sha256"]:
        raise ValueError("manifest hash mismatch")
    rows = [json.loads(line) for line in raw.splitlines()]
    validate_records(rows, manifest["schedule"], manifest["config"])
    if len(rows) != completion["rounds"] or completion["complete"] is not True:
        raise ValueError("incomplete campaign")
    for row in rows:
        if row["phase"] != manifest["phase"] or row[
            "adapter_manifest_sha256"
        ] != digest(manifest):
            raise ValueError("mixed phase or adapter manifest")
    environment_fields = ["environment_stratum", "runtime_fingerprint", "policy_hash"]
    for field in environment_fields:
        if (
            len(
                {
                    row.get(field)
                    for row in rows
                    if "experiment_exception" not in row["reason"]
                }
            )
            > 1
        ):
            raise ValueError(f"mixed {field}; split local report")
    summary = {
        "evidence_level": "L0",
        "phase": manifest["phase"],
        "rounds": len(rows),
        "verdicts": dict(Counter(row["verdict"] for row in rows)),
        "all_audits_forced": True,
        "overall_detection_rate": None,
        "production_eligible": False,
        "source_sha": manifest["config"]["source_sha"],
        "image_digest": None,
        "manifest_sha256": digest(manifest),
        "limitations": [
            "one native CPU host",
            "synthetic fresh-state fixture",
            "simulated chain and sampling",
            "unfitted epsilon",
            "pilot and counterexamples excluded from held-out inference",
            "one verifier measured; seven-verifier costs are extrapolations",
        ],
    }
    numeric_fields = [
        "total_wall_s",
        "total_cpu_s",
        "subprocess_wall_s",
        "process_peak_rss_bytes",
        "retained_state_bytes",
        "payload_bytes",
        "compressed_bytes",
    ]
    metric_names = sorted({key for row in rows for key in row["metrics"]})
    costs = {}
    for key in numeric_fields + metric_names:
        values = [row.get(key, row["metrics"].get(key)) for row in rows]
        values = [value for value in values if value is not None]
        if values:
            costs[key] = {
                "n": len(values),
                "mean": mean(values),
                "median": median(values),
                "min": min(values),
                "max": max(values),
                # Keep byte counts exact and float totals stable across Python versions.
                "sum": math.fsum(values) if any(isinstance(v, float) for v in values) else sum(values),
            }
    summary["costs"] = costs
    if manifest["phase"] == "e0" and completion["experiment_exceptions"] == 0:
        q, committee = manifest["config"]["q"], manifest["config"]["committee_size"]
        # Sampling does not remove the worker's obligation to record all k steps.
        worker = math.fsum(
            costs[name]["mean"]
            for name in [
                "prepare_cpu_s",
                "training_recording_cpu_s",
                "commit_persist_cpu_s",
            ]
        )
        audit = (
            math.fsum(
                costs[name]["mean"]
                for name in [
                    "build_reveal_cpu_s",
                    "serialize_persist_cpu_s",
                ]
            )
            + committee * costs["verifier_cpu_s"]["mean"]
        )
        expected_cpu = worker + q * audit
        summary["planning_estimate"] = {
            "method": "worker CPU always + q * (reveal/serialization CPU + 7 * one-verifier CPU)",
            "expected_participant_cpu_seconds_per_round": expected_cpu,
            "cpu_hours_400_plus_300_audited_rounds_with_30pct_margin": (worker + audit)
            * 700
            * 1.3
            / 3600,
            "warning": "extrapolated; excludes network, real chain, contention and retries; calibration audits every emitted round",
        }
    summary["cases"] = [
        {
            key: row.get(key)
            for key in [
                "round_id",
                "attack_type",
                "attack_strength",
                "verdict",
                "reason",
                "audited_steps",
                "selected_bad_steps",
                "actual_sgd_steps",
                "max_deviation",
                "mutation",
                "edge_control",
            ]
        }
        for row in rows
    ]
    return summary


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path)
    args = parser.parse_args()
    summary = summarize(args.directory)
    (args.directory / "summary.json").write_text(
        json.dumps(summary, indent=2, allow_nan=False) + "\n"
    )
    print(
        json.dumps(
            {
                key: summary[key]
                for key in ["phase", "rounds", "verdicts", "production_eligible"]
            }
        )
    )


if __name__ == "__main__":
    main()
