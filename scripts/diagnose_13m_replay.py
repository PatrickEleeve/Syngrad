"""Diagnostics only: compare a fresh replay with preserved historical CUDA output.

This script issues no acceptance observation, receipt or transaction. Policy
constants are imported unchanged from the pinned candidate.
"""

import argparse
import datetime
import hashlib
import json
import math
import platform
import subprocess
import time
from pathlib import Path

import torch
from flchain_fl.compute_workloads import canonical_digest, run_builtin
from flchain_fl import compute_training_verifier as verifier

parser = argparse.ArgumentParser()
parser.add_argument("source", type=Path)
parser.add_argument("historical", type=Path)
parser.add_argument("destination", type=Path)
parser.add_argument("--device", choices=("cpu", "cuda"), default="cpu")
args = parser.parse_args()
args.destination.mkdir(parents=True, exist_ok=False)
config_path = args.source / "fl/examples/compute-workloads/byte-lm-13m-train.json"
config = json.loads(config_path.read_text())
assert config["device"] == "cuda"
assert (
    canonical_digest(config)
    == "b84a660385b3baffd7e75ee9fe3b812878d9c605beff1706e32d6c20e2bc03e9"
)
historical_path = args.historical / "checkpoint.pt"


def digest(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


before = digest(historical_path)
assert before == "aaf1f9622f98c94af2c0c76afc130dff0f5b014189e27ed88a2b43bbbe001953"
actual_result = json.loads((args.historical / "result.json").read_text())
started = time.monotonic()
reference_config = dict(config, device=args.device)
reference_result = run_builtin(
    reference_config,
    args.source / "fl/examples/compute-workloads",
    args.destination / "reference",
)
if args.device == "cuda":
    torch.cuda.synchronize()
elapsed = time.monotonic() - started
actual = torch.load(historical_path, map_location="cpu", weights_only=True)
expected = torch.load(
    args.destination / "reference/checkpoint.pt", map_location="cpu", weights_only=True
)
tensors, structural = [], []


def compare(a, e, path=""):
    if isinstance(e, torch.Tensor):
        if (
            type(a) is not torch.Tensor
            or a.shape != e.shape
            or a.dtype != e.dtype
            or a.layout != e.layout
        ):
            structural.append(
                {"path": path, "reason": "tensor type/shape/dtype/layout mismatch"}
            )
            return
        delta = (a.to(torch.float64) - e.to(torch.float64)).abs()
        allowance = verifier.ATOL + verifier.RTOL * e.to(torch.float64).abs()
        finite = bool(torch.isfinite(a).all() and torch.isfinite(e).all())
        row = {
            "path": path,
            "shape": list(e.shape),
            "elements": e.numel(),
            "finite": finite,
            "bitwise_equal": torch.equal(a, e),
            "policy_allclose": torch.allclose(
                a, e, rtol=verifier.RTOL, atol=verifier.ATOL
            ),
            "outside_policy_elements": int(
                (~torch.isclose(a, e, rtol=verifier.RTOL, atol=verifier.ATOL)).sum()
            ),
            "max_abs_error": float(delta.max()) if delta.numel() else 0.0,
            "mean_abs_error": float(delta.mean()) if delta.numel() else 0.0,
            "max_error_over_allowance": float((delta / allowance).max())
            if delta.numel()
            else 0.0,
        }
        tensors.append(row)
    elif isinstance(e, dict):
        if not isinstance(a, dict) or a.keys() != e.keys():
            structural.append({"path": path, "reason": "mapping keys mismatch"})
            return
        for key in e:
            compare(a[key], e[key], f"{path}.{key}" if path else str(key))
    elif isinstance(e, (list, tuple)):
        if type(a) is not type(e) or len(a) != len(e):
            structural.append({"path": path, "reason": "sequence mismatch"})
            return
        for index, (av, ev) in enumerate(zip(a, e)):
            compare(av, ev, f"{path}[{index}]")
    elif type(a) is not type(e) or a != e:
        structural.append({"path": path, "actual": a, "expected": e})


compare(actual, expected)


def aggregate(prefix):
    rows = [r for r in tensors if r["path"].startswith(prefix + ".")]
    return {
        "tensor_count": len(rows),
        "elements": sum(r["elements"] for r in rows),
        "failing_tensors": sum(not r["policy_allclose"] for r in rows),
        "outside_policy_elements": sum(r["outside_policy_elements"] for r in rows),
        "bitwise_equal_tensors": sum(r["bitwise_equal"] for r in rows),
        "max_abs_error": max((r["max_abs_error"] for r in rows), default=0),
        "max_error_over_allowance": max(
            (r["max_error_over_allowance"] for r in rows), default=0
        ),
    }


report = {
    "scope": "diagnostic replay comparison, not an acceptance verdict",
    "observed_at_utc": datetime.datetime.now(datetime.timezone.utc).isoformat(),
    "candidate_revision": subprocess.check_output(
        ["git", "-C", str(args.source), "rev-parse", "HEAD"], text=True
    ).strip(),
    "python": platform.python_version(),
    "torch": torch.__version__,
    "reference_device": args.device,
    "reference_elapsed_seconds": elapsed,
    "historical_config_device": config["device"],
    "historical_config_digest": canonical_digest(config),
    "policy_constants_unchanged": {"rtol": verifier.RTOL, "atol": verifier.ATOL},
    "historical_checkpoint_sha256_before": before,
    "historical_checkpoint_sha256_after": digest(historical_path),
    "reference_checkpoint_sha256": digest(args.destination / "reference/checkpoint.pt"),
    "structural_mismatches": structural,
    "model": aggregate("model"),
    "optimizer": aggregate("optimizer"),
    "loss": {
        "historical": actual_result["loss"],
        "reference": reference_result["loss"],
        "absolute_error": abs(actual_result["loss"] - reference_result["loss"]),
        "policy_isclose": math.isclose(
            actual_result["loss"],
            reference_result["loss"],
            rel_tol=verifier.RTOL,
            abs_tol=verifier.ATOL,
        ),
    },
    "worst_tensors": sorted(
        tensors, key=lambda r: r["max_error_over_allowance"], reverse=True
    )[:12],
    "all_tensors": tensors,
}
assert (
    report["historical_checkpoint_sha256_before"]
    == report["historical_checkpoint_sha256_after"]
)
(args.destination / "comparison.json").write_text(
    json.dumps(report, indent=2, allow_nan=False) + "\n"
)
print(
    json.dumps(
        {k: v for k, v in report.items() if k != "all_tensors"},
        indent=2,
        allow_nan=False,
    )
)
