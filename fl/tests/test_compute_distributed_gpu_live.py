"""CUDA/NCCL/FSDP acceptance only inside an explicitly allocated two-GPU job."""

import hashlib
import os
from dataclasses import replace
import time

import pytest

from flchain_fl.compute_distributed import run_distributed
from test_compute_distributed import fixture, free_port


@pytest.mark.parametrize("parallelism", ["ddp", "fsdp"])
def test_actual_cuda_distributed_training_and_global_resume(tmp_path, parallelism):
    if os.environ.get("FLCHAIN_LIVE_DISTRIBUTED_GPU") != "1":
        pytest.skip(
            "opt-in actual NCCL/FSDP qualification requires allocated GPU execution"
        )
    torch = pytest.importorskip("torch")
    if not torch.cuda.is_available() or not torch.distributed.is_nccl_available():
        pytest.skip("actual CUDA/NCCL unavailable; no GPU/FSDP acceptance claimed")
    devices = tuple(os.environ.get("CUDA_VISIBLE_DEVICES", "").split(","))
    if (
        len(devices) != 2
        or any(not value.startswith("GPU-") for value in devices)
        or torch.cuda.device_count() != 2
        or "FLCHAIN_EXECUTOR_COMPATIBILITY_DIGEST" not in os.environ
    ):
        pytest.skip(
            "requires exactly two immutable UUIDs under an approved exclusive OCI GPU lease"
        )
    inputs, config, policy = fixture(tmp_path, steps=2, timeout=120)
    config["workload"] = "byte-lm-" + parallelism + "-train-v1"
    config["device"] = "cuda"
    config["distributed"].update(
        nodes=1, ranks_per_node=2, backend="nccl", parallelism=parallelism
    )
    policy = replace(
        policy,
        node_ids=("gpu-node",),
        node_islands=("island",),
        node_gpu_devices=(devices,),
        gang_expires_at=int(time.time()) + 300,
        rendezvous_port=free_port(),
    )
    result = run_distributed(config, inputs, tmp_path / "cuda", policy)
    checkpoint = tmp_path / "cuda/checkpoint/checkpoint.pt"
    (inputs / "resume.pt").write_bytes(checkpoint.read_bytes())
    config["resume"] = {
        "name": "resume.pt",
        "sha256": hashlib.sha256(checkpoint.read_bytes()).hexdigest(),
    }
    resumed = run_distributed(
        config,
        inputs,
        tmp_path / "resume",
        replace(policy, rendezvous_port=free_port()),
    )
    assert result["steps"] == 2 and resumed["steps"] == 4
    assert (
        resumed["parallelism"] == parallelism
        and resumed["verification"] == "UNVERIFIED"
    )
    state = torch.load(tmp_path / "resume/checkpoint/checkpoint.pt", weights_only=True)
    assert state["completion"]["rank_ids"] == [0, 1] and state["completion"][
        "node_exit_codes"
    ] == [0]
    assert all(rank["cuda_rng"] is not None for rank in state["state"]["ranks"])
