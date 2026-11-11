"""Atomic, complete snapshots for the experimental offline general LM runner."""

import json
import os
from pathlib import Path
import platform
import random


def runtime_identity():
    import numpy as np
    import torch
    import transformers
    from .general_lm import sha256

    return {
        "torch": str(torch.__version__),
        "transformers": transformers.__version__,
        "cuda": torch.version.cuda,
        "machine": platform.machine(),
        "system": platform.system(),
        "python": platform.python_version(),
        "numpy": np.__version__,
        "runner": sha256(Path(__file__).with_name("general_lm.py")),
        "checkpoint": sha256(__file__),
    }


def atomic_json(path, value):
    path = Path(path)
    temporary = path.with_suffix(path.suffix + ".partial")
    with temporary.open("w") as stream:
        json.dump(value, stream, sort_keys=True, allow_nan=False)
        stream.flush()
        os.fsync(stream.fileno())
    temporary.replace(path)


def sync_file(path):
    with Path(path).open("rb") as stream:
        os.fsync(stream.fileno())


def sync_directory(path):
    fd = os.open(path, os.O_RDONLY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def read_snapshot(path, spec, *, max_bytes=8 * 1024**3):
    """Read only a fully published, hash-complete snapshot; no partial fallback."""
    from .general_lm import sha256

    path = Path(path)
    if path.is_symlink() or not path.is_dir() or path.name.endswith(".partial"):
        raise ValueError("committed snapshot directory required")
    manifest_path = path / "manifest.json"
    if manifest_path.is_symlink() or manifest_path.stat().st_size > 1024 * 1024:
        raise ValueError("invalid snapshot manifest")
    manifest = json.loads(manifest_path.read_text())
    if (
        set(manifest) != {"version", "spec", "step", "runtime", "files"}
        or manifest["version"] != 1
    ):
        raise ValueError("unknown snapshot format")
    if manifest["spec"] != spec or manifest["runtime"] != runtime_identity():
        raise ValueError("snapshot contract/runtime mismatch")
    if type(manifest["step"]) is not int or not 1 <= manifest["step"] <= spec["steps"]:
        raise ValueError("invalid snapshot step")
    names = {"checkpoint.pt"} | {f"rank-{r}.pt" for r in range(spec["world_size"])}
    if set(manifest["files"]) != names or {p.name for p in path.iterdir()} != names | {
        "manifest.json"
    }:
        raise ValueError("snapshot rank/file set mismatch")
    total = 0
    for name in names:
        item = path / name
        if item.is_symlink() or not item.is_file():
            raise ValueError("snapshot requires regular files")
        total += item.stat().st_size
        if total > max_bytes:
            raise ValueError("snapshot exceeds operator byte budget")
        if sha256(item) != manifest["files"][name]:
            raise ValueError("snapshot digest mismatch")
    return manifest


def save_snapshot(output, spec, model, optimizer, step, loss, device, rank):
    import numpy as np
    import torch
    import torch.distributed as dist
    from .general_lm import sha256

    world = spec["world_size"]
    stage = Path(output) / f"step-{step:08d}.partial"
    destination = Path(output) / f"step-{step:08d}"
    if rank == 0:
        stage.mkdir(exist_ok=False)
    if world > 1:
        dist.barrier()
    if spec["parallelism"] == "fsdp":
        from torch.distributed.fsdp import (
            FullyShardedDataParallel as FSDP,
            StateDictType,
            FullStateDictConfig,
            FullOptimStateDictConfig,
        )

        with FSDP.state_dict_type(
            model,
            StateDictType.FULL_STATE_DICT,
            FullStateDictConfig(offload_to_cpu=True, rank0_only=True),
            FullOptimStateDictConfig(offload_to_cpu=True, rank0_only=True),
        ):
            weights, optim = model.state_dict(), FSDP.optim_state_dict(model, optimizer)
    elif rank == 0:
        weights = (model.module if world > 1 else model).state_dict()
        optim = optimizer.state_dict()
    if rank == 0:
        torch.save(
            {"model": weights, "optimizer": optim, "spec": spec, "step": step},
            stage / "checkpoint.pt",
        )
        sync_file(stage / "checkpoint.pt")
    numpy_rng = np.random.get_state()
    torch.save(
        {
            "rank": rank,
            "step": step,
            "cpu_rng": torch.get_rng_state(),
            "python_rng": random.getstate(),
            "numpy_rng": {
                "algorithm": numpy_rng[0],
                "keys": torch.tensor(numpy_rng[1].astype("int64")),
                "position": numpy_rng[2],
                "has_gauss": numpy_rng[3],
                "cached_gauss": numpy_rng[4],
            },
            "cuda_rng": torch.cuda.get_rng_state(device)
            if device.type == "cuda"
            else None,
            "loss": float(loss.detach()),
        },
        stage / f"rank-{rank}.pt",
    )
    sync_file(stage / f"rank-{rank}.pt")
    if world > 1:
        dist.barrier()
    if rank == 0:
        files = {p.name: sha256(p) for p in stage.iterdir()}
        atomic_json(
            stage / "manifest.json",
            {
                "version": 1,
                "spec": spec,
                "step": step,
                "runtime": runtime_identity(),
                "files": files,
            },
        )
        sync_directory(stage)
        stage.rename(destination)
        sync_directory(output)
    if world > 1:
        dist.barrier()
    return destination


def restore_snapshot(path, spec, model, optimizer, device, rank):
    import numpy as np
    import torch

    manifest = read_snapshot(path, spec)
    path = Path(path)
    state = torch.load(path / "checkpoint.pt", map_location="cpu", weights_only=True)
    local = torch.load(path / f"rank-{rank}.pt", map_location="cpu", weights_only=True)
    if (
        state["spec"] != spec
        or state["step"] != manifest["step"]
        or local["step"] != state["step"]
        or local["rank"] != rank
    ):
        raise ValueError("snapshot step/rank binding mismatch")
    if spec["parallelism"] == "fsdp":
        from torch.distributed.fsdp import (
            FullyShardedDataParallel as FSDP,
            StateDictType,
            FullStateDictConfig,
        )

        with FSDP.state_dict_type(
            model,
            StateDictType.FULL_STATE_DICT,
            FullStateDictConfig(offload_to_cpu=True, rank0_only=False),
        ):
            model.load_state_dict(state["model"], strict=True)
        optimizer.load_state_dict(
            FSDP.optim_state_dict_to_load(model, optimizer, state["optimizer"])
        )
    else:
        (model.module if spec["world_size"] > 1 else model).load_state_dict(
            state["model"], strict=True
        )
        optimizer.load_state_dict(state["optimizer"])
    torch.set_rng_state(local["cpu_rng"])
    random.setstate(local["python_rng"])
    numpy_rng = local["numpy_rng"]
    np.random.set_state(
        (
            numpy_rng["algorithm"],
            numpy_rng["keys"].numpy().astype("uint32"),
            numpy_rng["position"],
            numpy_rng["has_gauss"],
            numpy_rng["cached_gauss"],
        )
    )
    if device.type == "cuda":
        torch.cuda.set_rng_state(local["cuda_rng"], device)
    elif local["cuda_rng"] is not None:
        raise ValueError("unexpected CUDA RNG in CPU snapshot")
    return state["step"], torch.tensor(local["loss"], device=device)
