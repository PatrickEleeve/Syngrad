"""Operator-installed two-host CUDA DDP adapter; never self-authorizes payment.

GPU policy installation is separate from the qualified CPU registry. Each
physical host has one leased GPU and its own complete v2 snapshot replica.
"""

import json
import os
from pathlib import Path
import shutil
import signal

from .compute_general_model import (
    GeneralModelDescriptor, PROFILE_ENV, validate_inputs, validate_profile,
)
from .compute_workloads import canonical_digest
from .general_lm import validate_spec

POLICY_ID = "general-lm-two-host-cuda-replay-v1"


def gpu_profile(value):
    spec = validate_spec(value["spec"])
    if (spec["device"], spec["parallelism"], spec["world_size"]) != ("cuda", "ddp", 2):
        raise ValueError("exact two-rank CUDA DDP profile required")
    # Reuse the resource/input limits without changing the CPU admission gate.
    validate_profile(dict(value, spec=dict(spec, device="cpu")))
    return json.loads(json.dumps(value, allow_nan=False))


def parameters(profile):
    profile = gpu_profile(profile)
    return {
        "workload": profile["id"], "profile": canonical_digest(profile),
        "device": "cuda",
        "distributed": {"nodes": 2, "ranks_per_node": 1, "world_size": 2,
                        "backend": "nccl", "parallelism": "ddp",
                        "timeout_seconds": profile["seconds"]},
    }


class GeneralGPUDescriptor(GeneralModelDescriptor):
    @property
    def profile(self):
        return gpu_profile(json.loads(dict(self.environment)[PROFILE_ENV]))

    def validate_params(self, params):
        expected = parameters(self.profile)
        if params != expected:
            raise ValueError("submitted GPU contract differs from installed profile")
        return expected

    def execution_spec(self, **kwargs):
        raise PermissionError("two-host GPU descriptor requires fenced gang service")


def installed_descriptor(image, profile, architecture=None):
    if architecture != "amd64":
        raise ValueError("Linux amd64 GPU service required")
    profile = gpu_profile(profile)
    return GeneralGPUDescriptor(
        profile["id"], image,
        ("python", "-m", "flchain_fl.compute_general_gpu"),
        device="cuda", architecture="amd64", independent_verifier=POLICY_ID,
        environment=((PROFILE_ENV, json.dumps(profile, sort_keys=True)),
                     ("CUBLAS_WORKSPACE_CONFIG", ":4096:8")),
    )


def output_names(descriptor):
    from .general_lm_checkpoint import snapshot_files
    spec = descriptor.profile["spec"]
    prefix = f"training/step-{spec['steps']:08d}"
    return {"training/result.json", "training/checkpoint.json"} | {
        f"training/rank-{r}.json" for r in range(spec["world_size"])
    } | {prefix + "/" + n for n in snapshot_files(spec, 2) | {"manifest.json"}}


def main():
    from .general_lm import run

    profile = gpu_profile(json.loads(os.environ[PROFILE_ENV]))
    inputs, outputs = Path("/inputs"), Path("/outputs/candidate")
    if json.loads((inputs / "config.json").read_text()) != parameters(profile):
        raise ValueError("installed GPU execution parameters mismatch")
    validate_inputs(profile, inputs)
    if int(os.environ.get("LOCAL_WORLD_SIZE", "0")) != 1:
        raise ValueError("one CUDA rank on each physical host required")
    mode = os.environ.get("FLCHAIN_GENERAL_RUN_MODE", "replay")
    restart_count = int(os.environ.get("TORCHELASTIC_RESTART_COUNT", "0"))
    if mode == "resume" and restart_count == 1:
        # Static agents retain their store across local restarts. Use a fresh
        # store for the retried process group on the isolated rank network.
        master_port = int(os.environ["MASTER_PORT"])
        if not 1 <= master_port <= 65534:
            raise ValueError("MASTER_PORT + 1 must be <= 65535")
        os.environ["MASTER_PORT"] = str(master_port + 1)
        os.environ["TORCHELASTIC_USE_AGENT_STORE"] = "False"
    run_gpu_attempt(
        profile["spec"], inputs, outputs, run,
        mode=mode, restart_count=restart_count,
        first_continuation_seconds=max(1, profile["seconds"] // 2),
    )


def run_gpu_attempt(
    spec, inputs, outputs, run, *, mode, restart_count, first_continuation_seconds=None
):
    """Restart only inside the same fenced OCI attempt, from its committed midpoint."""
    from .general_lm_checkpoint import read_snapshot, sync_directory

    if mode not in ("replay", "resume"):
        raise ValueError("installed execution mode required")
    if restart_count not in (0, 1) or (restart_count and mode != "resume"):
        raise ValueError("unexpected GPU rank restart")
    final = outputs / "training"
    if final.exists() or final.is_symlink():
        raise ValueError("GPU output was already published for this attempt")
    resume = None
    if mode == "resume":
        stop = spec["steps"] // 2
        if stop < 1:
            raise ValueError("recovery campaign requires at least two steps")
        midpoint = outputs / "interrupted"
        resume = midpoint / f"step-{stop:08d}"
        if restart_count == 0:
            run(spec, inputs / "model", inputs / "tokens.npy", midpoint,
                checkpoint_version=2, isolated_outputs=True,
                checkpoint_every=stop, stop_after=stop)
        manifest = read_snapshot(resume, spec)
        if manifest["version"] != 2 or manifest["step"] != stop:
            raise ValueError("committed v2 midpoint checkpoint required")
        print(
            f"FLChain CUDA continuation restart={restart_count} step={stop}",
            flush=True,
        )
    staging = outputs / f".training-attempt-{restart_count}"
    # NCCL can hang during communicator startup before its collective timeout
    # fires. Bound the first continuation so torchrun can use its one retry
    # before the enclosing OCI execution expires.
    bounded = mode == "resume" and restart_count == 0 and first_continuation_seconds
    if bounded:
        previous_alarm_handler = signal.signal(signal.SIGALRM, signal.SIG_DFL)
        signal.alarm(first_continuation_seconds)
    try:
        run(spec, inputs / "model", inputs / "tokens.npy", staging,
            checkpoint_version=2, isolated_outputs=True, resume=resume,
            checkpoint_every=spec["steps"])
    finally:
        if bounded:
            signal.alarm(0)
            signal.signal(signal.SIGALRM, previous_alarm_handler)
    checkpoint = staging / "checkpoint.json"
    detached = checkpoint.with_suffix(".detached")
    shutil.copyfile(checkpoint, detached)
    detached.replace(checkpoint)
    sync_directory(staging)
    staging.rename(final)
    sync_directory(outputs)


if __name__ == "__main__":
    main()
