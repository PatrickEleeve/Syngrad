"""Isolated full CPU replay for offline diagnostics, never a settlement policy.

The coordinator supplies the expected specification and immutable initial model.
Replay uses fresh processes of the installed runner (not an independent model
implementation). CUDA/FSDP abstain until actual GPU qualification is available.
"""

import argparse
import json
import math
import os
from pathlib import Path
import signal
import subprocess
import sys
import tempfile
import time

RTOL = 1e-5
ATOL = 1e-6


def verdict(status, reason):
    return {"status": status, "reason": reason, "paid_eligible": False}


def execution_environment():
    """Training/replay do not need cloud, GitHub or other application secrets."""
    allowed = {
        "PATH",
        "HOME",
        "TMPDIR",
        "TMP",
        "TEMP",
        "LANG",
        "LC_ALL",
        "PYTHONPATH",
        "VIRTUAL_ENV",
        "SYSTEMROOT",
        "LD_LIBRARY_PATH",
        "OMP_NUM_THREADS",
        "MKL_NUM_THREADS",
        "OPENBLAS_NUM_THREADS",
        "CUBLAS_WORKSPACE_CONFIG",
        "CUDA_VISIBLE_DEVICES",
        "NVIDIA_VISIBLE_DEVICES",
        "GLOO_SOCKET_IFNAME",
        "NCCL_SOCKET_IFNAME",
        "NCCL_P2P_DISABLE",
        "NCCL_IB_DISABLE",
        "TORCH_DISTRIBUTED_DEBUG",
    }
    return {key: value for key, value in os.environ.items() if key in allowed}


def supervised(command, log, *, timeout, env=None):
    """Kill the whole owned process group on timeout, failure, or cancellation."""
    import psutil

    if not math.isfinite(timeout) or timeout <= 0:
        raise ValueError("positive finite wall-time budget required")

    descendants = set()
    with Path(log).open("wb") as stream:
        child = subprocess.Popen(
            command,
            stdout=stream,
            stderr=subprocess.STDOUT,
            env=env,
            start_new_session=True,
        )
        deadline = time.monotonic() + timeout

        def signal_group(sig):
            if child.poll() is not None:
                return
            try:
                os.killpg(child.pid, sig)
            except ProcessLookupError:
                pass
            except PermissionError:
                # Darwin can return EPERM for a just-exited zombie group.
                # Do not suppress a permission error for a still-live child.
                if child.poll() is None:
                    raise

        try:
            parent = psutil.Process(child.pid)
            while True:
                try:
                    descendants.update(parent.children(recursive=True))
                except psutil.NoSuchProcess:
                    pass
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise subprocess.TimeoutExpired(command, timeout)
                try:
                    return child.wait(timeout=min(0.1, remaining))
                except subprocess.TimeoutExpired:
                    continue
        finally:
            # torchrun creates separate sessions for ranks. Track descendants,
            # not merely the launcher's process group, using PID identity guards.
            try:
                descendants.update(psutil.Process(child.pid).children(recursive=True))
            except psutil.NoSuchProcess:
                pass
            for process in descendants:
                try:
                    process.terminate()
                except psutil.NoSuchProcess:
                    pass
            signal_group(signal.SIGTERM)
            try:
                child.wait(timeout=2)
            except subprocess.TimeoutExpired:
                pass
            _, alive = psutil.wait_procs(list(descendants), timeout=2)
            for process in alive:
                try:
                    process.kill()
                except psutil.NoSuchProcess:
                    pass
            signal_group(signal.SIGKILL)
            child.wait()
            psutil.wait_procs(alive, timeout=2)


def compare(left, right):
    """Complete recursive state comparison, including optimizer counters."""
    import torch

    if isinstance(left, torch.Tensor):
        if (
            not isinstance(right, torch.Tensor)
            or left.shape != right.shape
            or left.dtype != right.dtype
        ):
            return False
        if left.is_floating_point():
            return bool(
                torch.isfinite(left).all()
                and torch.isfinite(right).all()
                and torch.allclose(left, right, rtol=RTOL, atol=ATOL)
            )
        return torch.equal(left, right)
    if isinstance(left, dict):
        return (
            isinstance(right, dict)
            and left.keys() == right.keys()
            and all(compare(left[k], right[k]) for k in left)
        )
    if isinstance(left, (list, tuple)):
        return (
            type(right) is type(left)
            and len(left) == len(right)
            and all(compare(a, b) for a, b in zip(left, right))
        )
    if type(left) is float:
        return (
            type(right) is float
            and math.isfinite(left)
            and math.isfinite(right)
            and math.isclose(left, right, rel_tol=RTOL, abs_tol=ATOL)
        )
    return type(left) is type(right) and left == right


def completed_snapshot(output, spec, max_bytes):
    from .general_lm import sha256
    from .general_lm_checkpoint import read_snapshot

    output = Path(output)
    if output.is_symlink() or (output / "failure.json").exists():
        raise ValueError("failed or unsafe output")
    result_path = output / "result.json"
    if result_path.is_symlink() or result_path.stat().st_size > 1024 * 1024:
        raise ValueError("invalid result manifest")
    result = json.loads(result_path.read_text())
    if (
        result["spec"] != spec
        or result["execution"] != "COMPLETED"
        or result["paid_eligible"] is not False
    ):
        raise ValueError("result contract/completion mismatch")
    expected = f"step-{spec['steps']:08d}"
    if result["snapshot"] != expected:
        raise ValueError("final snapshot step mismatch")
    snapshot = output / expected
    manifest = read_snapshot(snapshot, spec, max_bytes=max_bytes)
    if manifest["step"] != spec["steps"]:
        raise ValueError("incomplete training")
    checkpoint_name = "checkpoint.pt" if manifest["version"] == 1 else "checkpoint.json"
    names = {checkpoint_name} | {f"rank-{r}.json" for r in range(spec["world_size"])}
    if set(result["artifacts"]) != names:
        raise ValueError("result artifact set mismatch")
    for name in names:
        path = output / name
        limit = max_bytes if name == "checkpoint.pt" else 1024 * 1024
        if (
            path.is_symlink()
            or path.stat().st_size > limit
            or sha256(path) != result["artifacts"][name]
        ):
            raise ValueError("result artifact digest/size mismatch")
    expected_digest = (
        manifest["files"]["checkpoint.pt"]
        if manifest["version"] == 1
        else sha256(snapshot / "manifest.json")
    )
    if sha256(output / checkpoint_name) != expected_digest:
        raise ValueError("result/snapshot checkpoint mismatch")
    return snapshot


def _worker(request):
    from .general_lm_checkpoint import read_snapshot

    spec = request["spec"]
    candidate = completed_snapshot(request["candidate"], spec, request["max_bytes"])
    version = read_snapshot(candidate, spec, max_bytes=request["max_bytes"])["version"]
    reference = Path(request["reference"])
    spec_path = reference.parent / "spec.json"
    spec_path.write_text(json.dumps(spec))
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
        request["model"],
        "--tokens",
        request["tokens"],
        "--output",
        str(reference),
        "--checkpoint-every",
        str(spec["steps"]),
        "--checkpoint-version",
        str(version),
    ]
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
    # Inherit the verifier's owned process group so an outer timeout kills ranks.
    with (reference.parent / "replay.log").open("wb") as stream:
        proc = subprocess.run(
            command, stdout=stream, stderr=subprocess.STDOUT, env=env, check=False
        )
    if proc.returncode:
        return verdict("INCONCLUSIVE", "independent replay infrastructure unavailable")
    return compare_completed(spec, request["candidate"], reference, max_bytes=request["max_bytes"])


def compare_completed(spec, candidate_output, reference, *, max_bytes=256 * 1024**2):
    """Compare a separately supervised trusted replay; never authorizes payment.

    The caller must establish fresh reference provenance. A worker-provided
    reference directory must never be passed here by a paid verifier.
    """
    import torch
    from .general_lm_checkpoint import runtime_identity, read_snapshot, snapshot_files

    candidate = completed_snapshot(candidate_output, spec, max_bytes)
    version = read_snapshot(candidate, spec, max_bytes=max_bytes)["version"]
    reference = Path(reference)
    reference_snapshot = completed_snapshot(reference, spec, max_bytes)
    for name in sorted(snapshot_files(spec, version)):
        actual = torch.load(
            candidate / name, map_location="cpu", weights_only=True, mmap=True
        )
        expected = torch.load(
            reference_snapshot / name, map_location="cpu", weights_only=True, mmap=True
        )
        if not compare(expected, actual):
            return verdict("INCONCLUSIVE", "candidate differs from complete replay")
    runtime = runtime_identity()
    for rank in range(spec["world_size"]):
        info = json.loads(
            (Path(candidate_output) / f"rank-{rank}.json").read_text()
        )
        expected = json.loads((reference / f"rank-{rank}.json").read_text())
        if (
            not compare(expected, info)
            or info["implementation_sha256"] != runtime["runner"]
        ):
            return verdict("INCONCLUSIVE", "rank evidence differs from replay")
    return verdict("PASS", "complete same-runtime replay matches; diagnostic only")


def verify(spec, model, tokens, candidate, *, timeout=120, max_bytes=256 * 1024**2):
    from .general_lm import validate_spec

    try:
        spec = validate_spec(spec)
        if spec["device"] != "cpu" or spec["parallelism"] not in ("single", "ddp"):
            return verdict("INCONCLUSIVE", "GPU replay qualification required")
        if (
            not math.isfinite(timeout)
            or timeout <= 0
            or type(max_bytes) is not int
            or max_bytes <= 0
        ):
            raise ValueError("positive operator resource budget required")
        with tempfile.TemporaryDirectory(prefix="flchain-general-replay-") as temporary:
            root = Path(temporary)
            request = {
                "spec": spec,
                "model": str(Path(model).resolve()),
                "tokens": str(Path(tokens).resolve()),
                "candidate": str(Path(candidate).absolute()),
                "reference": str(root / "reference"),
                "max_bytes": max_bytes,
            }
            (root / "request.json").write_text(json.dumps(request))
            code = supervised(
                [
                    sys.executable,
                    "-m",
                    "flchain_fl.general_lm_verifier",
                    "--worker",
                    str(root / "request.json"),
                    "--verdict",
                    str(root / "verdict.json"),
                ],
                root / "worker.log",
                timeout=timeout,
                env=execution_environment(),
            )
            if code:
                return verdict("INCONCLUSIVE", "verifier process unavailable")
            return json.loads((root / "verdict.json").read_text())
    except subprocess.TimeoutExpired:
        return verdict(
            "INCONCLUSIVE", "replay timed out; owned process group terminated"
        )
    except Exception:
        return verdict("INCONCLUSIVE", "evidence or replay infrastructure unavailable")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--worker", type=Path)
    parser.add_argument("--verdict", type=Path, required=True)
    parser.add_argument("--spec", type=Path)
    parser.add_argument("--model", type=Path)
    parser.add_argument("--tokens", type=Path)
    parser.add_argument("--candidate", type=Path)
    parser.add_argument("--timeout", type=float, default=120)
    args = parser.parse_args()
    if args.worker:
        try:
            result = _worker(json.loads(args.worker.read_text()))
        except Exception:
            result = verdict(
                "INCONCLUSIVE", "evidence or replay infrastructure unavailable"
            )
    else:
        if any(x is None for x in (args.spec, args.model, args.tokens, args.candidate)):
            parser.error("spec, model, tokens and candidate required")
        result = verify(
            json.loads(args.spec.read_text()),
            args.model,
            args.tokens,
            args.candidate,
            timeout=args.timeout,
        )
    from .general_lm_checkpoint import atomic_json

    atomic_json(args.verdict, result)


if __name__ == "__main__":
    main()
