"""Offline lower bounds for the current FP32/full-state runner, never admission.

No GPU allocation, model download, precision change or paid-policy registration.
Activation/allocator peaks require real measurement, even when all bounds fit.
"""

import argparse
import json

GIB = 1024**3


def estimate(
    *,
    parameters,
    world_size,
    parallelism,
    gpu_bytes,
    host_bytes,
    resume_limit_bytes=8 * GIB,
    verifier_limit_bytes=256 * 1024**2,
):
    for value in (
        parameters,
        world_size,
        gpu_bytes,
        host_bytes,
        resume_limit_bytes,
        verifier_limit_bytes,
    ):
        if type(value) is not int or value <= 0:
            raise ValueError("positive integer counts and byte budgets required")
    if parallelism not in ("ddp", "fsdp") or world_size < 2:
        raise ValueError("explicit multi-rank DDP/FSDP profile required")
    # FP32 parameters + gradients + two Adam moments. Excludes buffers,
    # activations, all-gathers, padding, allocator and CUDA/NCCL workspaces.
    state = 16 * parameters
    per_gpu = state if parallelism == "ddp" else (state + world_size - 1) // world_size
    snapshot = 12 * parameters  # parameters + two moments; excludes metadata/RNG
    # Each rank loads a full CPU checkpoint on resume; comparison loads two.
    host = max(world_size * snapshot, 2 * snapshot)
    blockers = []
    for name, required, available in (
        ("gpu_training_state", per_gpu, gpu_bytes),
        ("host_full_state", host, host_bytes),
        ("resume_snapshot_limit", snapshot, resume_limit_bytes),
        ("verifier_snapshot_limit", snapshot, verifier_limit_bytes),
    ):
        if required > available:
            blockers.append(name)
    return {
        "status": "BLOCKED" if blockers else "REQUIRES_MEASUREMENT",
        "parameters": parameters,
        "world_size": world_size,
        "parallelism": parallelism,
        "precision": "fp32",
        "per_gpu_state_lower_bound_bytes": per_gpu,
        "full_snapshot_lower_bound_bytes": snapshot,
        "host_state_lower_bound_bytes": host,
        "blockers": blockers,
        "unmeasured": [
            "activations",
            "buffers_and_padding",
            "all_gathers",
            "allocator_and_nccl",
            "checkpoint_serialization_peak",
            "replay_wall_time",
        ],
        "paid_eligible": False,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--parameters", type=int, required=True)
    parser.add_argument("--world-size", type=int, required=True)
    parser.add_argument("--parallelism", choices=("ddp", "fsdp"), required=True)
    parser.add_argument("--gpu-bytes", type=int, required=True)
    parser.add_argument("--host-bytes", type=int, required=True)
    print(json.dumps(estimate(**vars(parser.parse_args())), indent=2))


if __name__ == "__main__":
    main()
