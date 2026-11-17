"""Bound the entire campaign, including preflight and comparisons, by wall time."""

import argparse
import math
import signal
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "fl"))
from flchain_fl.general_lm_checkpoint import atomic_json
from flchain_fl.general_lm_verifier import execution_environment, supervised


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--output", type=Path, required=True)
    p.add_argument(
        "--deadline-epoch",
        type=float,
        required=True,
        help="creation+90min, not current time+90min",
    )
    a = p.parse_args()
    remaining = (
        a.deadline_epoch - time.time() - 300
    )  # reserve final five minutes for export/deletion
    if not math.isfinite(remaining) or remaining < 60 or remaining > 5400:
        p.error("invalid or expired external-guard deadline")
    a.output = a.output.resolve()
    if a.output.exists() or a.output.with_suffix(".supervisor.log").exists():
        p.error("fresh campaign output required")
    a.output.parent.mkdir(parents=True, exist_ok=True)
    env = execution_environment()
    env["PYTHONPATH"] = str(ROOT / "fl")
    env["CUBLAS_WORKSPACE_CONFIG"] = ":4096:8"
    result = {"status": "INCONCLUSIVE", "gpu_qualified": False, "paid_eligible": False}
    try:
        code = supervised(
            [
                sys.executable,
                str(Path(__file__).with_name("qualification.py")),
                "--output",
                str(a.output),
                "--deadline-epoch",
                str(a.deadline_epoch - 300),
            ],
            a.output.with_suffix(".supervisor.log"),
            timeout=remaining,
            env=env,
        )
        result["exit_code"] = code
        if code == 0:
            result["status"] = "QUALIFICATION_PASSED"
            result["gpu_qualified"] = True
    finally:
        atomic_json(a.output.with_suffix(".supervisor.json"), result)
    raise SystemExit(0 if result["gpu_qualified"] else 1)


if __name__ == "__main__":

    def cancel(signum, frame):
        raise KeyboardInterrupt

    signal.signal(signal.SIGTERM, cancel)
    main()
