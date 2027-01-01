"""Single-host supervised launcher. No cloud provisioning or paid admission."""

import argparse
import json
import math
import os
from pathlib import Path
import stat
import subprocess
import signal
import sys

from .general_lm import validate_spec
from .general_lm_checkpoint import atomic_json
from .general_lm_verifier import supervised, execution_environment

_MAX_RESULT_JSON_BYTES = 65536


def _read_bounded_result(output: Path) -> dict:
    if output.is_symlink() or not output.is_dir():
        raise ValueError("ordinary output directory required")
    path = output / "result.json"
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    fd = os.open(path, flags)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_size > _MAX_RESULT_JSON_BYTES:
            raise ValueError("bounded ordinary result.json required")
        with os.fdopen(fd, "rb") as stream:
            fd = -1
            raw = stream.read(_MAX_RESULT_JSON_BYTES + 1)
        if len(raw) > _MAX_RESULT_JSON_BYTES:
            raise ValueError("result.json exceeds size limit")
        return json.loads(raw)
    finally:
        if fd >= 0:
            os.close(fd)


def launch(
    spec_path,
    model,
    tokens,
    output,
    *,
    timeout=600,
    resume=None,
    checkpoint_every=10,
    stop_after=None,
    checkpoint_version=1,
):
    if type(checkpoint_version) is not int or checkpoint_version not in (1, 2):
        raise ValueError("unsupported checkpoint version")
    spec_path, output = Path(spec_path).resolve(), Path(output).absolute()
    spec = validate_spec(json.loads(spec_path.read_text()))
    if output.exists() or output.is_symlink():
        raise ValueError("fresh output directory required")
    if not math.isfinite(timeout) or timeout <= 0:
        raise ValueError("positive wall-time budget required")
    # A separate exclusive log directory prevents overwriting prior diagnostics.
    logs = output.with_name(output.name + ".launcher")
    logs.mkdir(parents=True, exist_ok=False)
    command = [sys.executable]
    if spec["world_size"] > 1:
        command += [
            "-m",
            "torch.distributed.run",
            "--standalone",
            "--local-addr=127.0.0.1",
            "--nnodes=1",
            f"--nproc-per-node={spec['world_size']}",
            "--max-restarts=0",
        ]
    command += [
        "-m",
        "flchain_fl.general_lm",
        "--spec",
        str(spec_path),
        "--model",
        str(Path(model).absolute()),
        "--tokens",
        str(Path(tokens).absolute()),
        "--output",
        str(output),
        "--checkpoint-every",
        str(checkpoint_every),
        "--checkpoint-version",
        str(checkpoint_version),
    ]
    if resume is not None:
        command += ["--resume", str(Path(resume).absolute())]
    if stop_after is not None:
        command += ["--stop-after", str(stop_after)]
    env = execution_environment()
    for key in (
        "RANK",
        "WORLD_SIZE",
        "LOCAL_RANK",
        "LOCAL_WORLD_SIZE",
        "GROUP_RANK",
        "MASTER_ADDR",
        "MASTER_PORT",
    ):
        env.pop(key, None)
    status = {"execution": "FAILED", "paid_eligible": False}
    try:
        code = supervised(command, logs / "training.log", timeout=timeout, env=env)
        status["returncode"] = code
        if code == 0:
            result = _read_bounded_result(output)
            status["execution"] = result["execution"]
    except subprocess.TimeoutExpired:
        status["execution"] = "TIMED_OUT"
    except KeyboardInterrupt:
        status["execution"] = "CANCELLED"
        raise
    finally:
        atomic_json(logs / "status.json", status)
    return status


def main():
    def cancelled(signum, frame):
        raise KeyboardInterrupt("launcher cancelled")

    signal.signal(signal.SIGTERM, cancelled)
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--spec", type=Path, required=True)
    parser.add_argument("--model", type=Path, required=True)
    parser.add_argument("--tokens", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--timeout", type=float, default=600)
    parser.add_argument("--resume", type=Path)
    parser.add_argument("--checkpoint-every", type=int, default=10)
    parser.add_argument("--stop-after", type=int)
    parser.add_argument("--checkpoint-version", type=int, choices=(1, 2), default=1)
    args = parser.parse_args()
    result = launch(
        args.spec,
        args.model,
        args.tokens,
        args.output,
        timeout=args.timeout,
        resume=args.resume,
        checkpoint_every=args.checkpoint_every,
        stop_after=args.stop_after,
        checkpoint_version=args.checkpoint_version,
    )
    print(json.dumps(result))
    raise SystemExit(0 if result["execution"] in ("COMPLETED", "CHECKPOINTED") else 1)


if __name__ == "__main__":
    main()
