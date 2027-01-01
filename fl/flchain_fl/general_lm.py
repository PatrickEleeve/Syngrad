"""Experimental operator CLI for pinned causal models; never a paid verifier.

Run with torchrun for DDP/FSDP. Only installed Transformers architectures and
local safetensors are supported. No hub lookup or task-selected Python imports.
"""

from __future__ import annotations

import argparse
from datetime import timedelta
from functools import partial
import hashlib
import json
import math
import os
import random
from pathlib import Path


def sha256(path):
    digest = hashlib.sha256()
    with Path(path).open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def bundle_manifest(root):
    """Hash every model/config file; reject executable and pickle artifacts."""
    root = Path(root)
    if root.is_symlink() or not root.is_dir():
        raise ValueError("model root must be a real directory")
    files = {}
    for path in sorted(root.rglob("*")):
        if path.is_symlink():
            raise ValueError("model bundle must not contain symlinks")
        if path.is_dir():
            continue
        if not path.is_file():
            raise ValueError("model bundle must contain only ordinary files")
        if path.suffix not in (".json", ".safetensors"):
            raise ValueError("model bundle accepts only JSON and safetensors")
        files[path.relative_to(root).as_posix()] = sha256(path)
    if "config.json" not in files or not any(
        name.endswith(".safetensors") for name in files
    ):
        raise ValueError("config.json and safetensors weights required")
    return files


def validate_spec(spec):
    required = {
        "model_files",
        "tokens_sha256",
        "context",
        "steps",
        "batch_size",
        "learning_rate",
        "max_grad_norm",
        "seed",
        "device",
        "parallelism",
        "world_size",
    }
    if type(spec) is not dict or set(spec) != required:
        raise ValueError("exact experimental training specification required")
    for key in ("context", "steps", "batch_size", "world_size"):
        if type(spec[key]) is not int or spec[key] < 1:
            raise ValueError(f"positive integer {key} required")
    if type(spec["seed"]) is not int or not 0 <= spec["seed"] < 2**32:
        raise ValueError("seed must be an integer in [0, 2**32)")
    for key in ("learning_rate", "max_grad_norm"):
        if (
            type(spec[key]) not in (int, float)
            or not math.isfinite(spec[key])
            or spec[key] <= 0
        ):
            raise ValueError(f"positive finite {key} required")
    if spec["device"] not in ("cpu", "cuda") or spec["parallelism"] not in (
        "single",
        "ddp",
        "fsdp",
    ):
        raise ValueError("unsupported device or parallelism")
    if (spec["parallelism"] == "single") != (spec["world_size"] == 1):
        raise ValueError(
            "single requires one rank; distributed requires multiple ranks"
        )
    if spec["parallelism"] == "fsdp" and spec["device"] != "cuda":
        raise ValueError("FSDP requires actual CUDA")
    files = spec["model_files"]
    if type(files) is not dict or not files:
        raise ValueError("pinned model files required")
    for digest in [spec["tokens_sha256"], *files.values()]:
        if (
            type(digest) is not str
            or len(digest) != 64
            or any(c not in "0123456789abcdef" for c in digest)
        ):
            raise ValueError("SHA256 digest required")
    return json.loads(json.dumps(spec, allow_nan=False))


def load_model(root, expected_files):
    if bundle_manifest(root) != expected_files:
        raise ValueError("model bundle identity mismatch")
    # Transformers can follow index paths or redirect an adapter to a base model.
    # Neither may escape the files actually pinned by this operator contract.
    if "adapter_config.json" in expected_files:
        raise ValueError(
            "adapter redirection is outside the pinned causal-model contract"
        )
    for name in expected_files:
        if name.endswith(".safetensors.index.json"):
            index = json.loads((Path(root) / name).read_text())
            for target in index["weight_map"].values():
                if (
                    type(target) is not str
                    or target not in expected_files
                    or not target.endswith(".safetensors")
                    or Path(target).is_absolute()
                    or ".." in Path(target).parts
                ):
                    raise ValueError("weight index references an unpinned file")
    from transformers import AutoModelForCausalLM

    return AutoModelForCausalLM.from_pretrained(
        str(root),
        local_files_only=True,
        trust_remote_code=False,
        use_safetensors=True,
        dtype="float32",
        attn_implementation="eager",
    )


def run(
    spec,
    model_dir,
    tokens_path,
    output,
    *,
    resume=None,
    checkpoint_every=10,
    stop_after=None,
    checkpoint_version=1,
    isolated_outputs=False,
):
    """Produce diagnostic artifacts, not PASS, receipts, or settlement rights.

    Version 1 gathers full state. Opt-in version 2 saves rank-local parameters,
    buffers, optimizer and RNG without a full-state gather; topology is fixed.
    """
    spec = validate_spec(spec)
    if type(isolated_outputs) is not bool or (isolated_outputs and checkpoint_version != 2):
        raise ValueError("isolated outputs require explicit v2 snapshot mode")
    from .general_lm_checkpoint import (
        atomic_json,
        save_snapshot,
        restore_snapshot,
        sync_directory,
    )

    if type(checkpoint_version) is not int or checkpoint_version not in (1, 2):
        raise ValueError("unsupported checkpoint version")
    if type(checkpoint_every) is not int or checkpoint_every < 1:
        raise ValueError("positive checkpoint interval required")
    if stop_after is not None and (
        type(stop_after) is not int or not 1 <= stop_after <= spec["steps"]
    ):
        raise ValueError("stop_after must be a step within the contract")
    import numpy as np
    import torch
    import torch.distributed as dist
    import transformers

    rank = int(os.environ.get("RANK", "0"))
    world = int(os.environ.get("WORLD_SIZE", "1"))
    local = int(os.environ.get("LOCAL_RANK", "0"))
    if world != spec["world_size"] or not 0 <= rank < world:
        raise ValueError("launcher world/rank differs from declared topology")
    device = torch.device(spec["device"], local if spec["device"] == "cuda" else None)
    if device.type == "cuda":
        if not torch.cuda.is_available() or torch.cuda.device_count() != int(
            os.environ.get("LOCAL_WORLD_SIZE", "1")
        ):
            raise RuntimeError("exact CUDA rank/device mapping unavailable")
        torch.cuda.set_device(device)
    if sha256(tokens_path) != spec["tokens_sha256"]:
        raise ValueError("token dataset identity mismatch")
    tokens = np.load(tokens_path, mmap_mode="r", allow_pickle=False)
    if tokens.dtype != np.int64 or tokens.ndim != 1:
        raise ValueError("packed one-dimensional int64 token array required")
    context, batch = spec["context"], spec["batch_size"]
    sequences = (len(tokens) - 1) // context
    if sequences < world * batch:
        raise ValueError("dataset too short for a complete global batch")
    output = Path(output)
    torch.set_num_threads(1)
    torch.manual_seed(spec["seed"])
    random.seed(spec["seed"])
    np.random.seed(spec["seed"])
    torch.use_deterministic_algorithms(True)
    if device.type == "cuda":
        if os.environ.get("CUBLAS_WORKSPACE_CONFIG") not in (":4096:8", ":16:8"):
            raise ValueError("set CUBLAS_WORKSPACE_CONFIG before starting CUDA ranks")
        torch.backends.cudnn.deterministic = True
        torch.backends.cudnn.benchmark = False
        torch.backends.cuda.matmul.allow_tf32 = False
        torch.backends.cudnn.allow_tf32 = False
    distributed = world > 1
    if distributed:
        dist.init_process_group(
            "nccl" if device.type == "cuda" else "gloo", timeout=timedelta(seconds=120)
        )
    owns_output = False
    try:
        if rank == 0 or isolated_outputs:
            output.mkdir(parents=True, exist_ok=False)
            owns_output = True
        if distributed:
            dist.barrier()
        model = load_model(model_dir, spec["model_files"])
        if tokens.min() < 0 or tokens.max() >= model.config.vocab_size:
            raise ValueError("token outside pinned model vocabulary")
        model.config.use_cache = False
        fsdp = spec["parallelism"] == "fsdp"
        if fsdp:
            from torch.distributed.fsdp import FullyShardedDataParallel as FSDP
            from torch.distributed.fsdp.wrap import size_based_auto_wrap_policy

            model = FSDP(
                model,
                device_id=device,
                use_orig_params=True,
                auto_wrap_policy=partial(
                    size_based_auto_wrap_policy, min_num_params=1_000_000
                ),
            )
        else:
            model.to(device)
            if distributed:
                model = torch.nn.parallel.DistributedDataParallel(
                    model, device_ids=[local] if device.type == "cuda" else None
                )
        optimizer = torch.optim.AdamW(
            model.parameters(),
            lr=spec["learning_rate"],
            weight_decay=0.0,
            foreach=False,
        )
        torch.manual_seed(spec["seed"] + rank)
        random.seed(spec["seed"] + rank)
        np.random.seed((spec["seed"] + rank) % 2**32)
        completed = 0
        if resume is not None:
            completed, loss = restore_snapshot(
                resume, spec, model, optimizer, device, rank
            )
        end_step = spec["steps"] if stop_after is None else stop_after
        if completed > end_step:
            raise ValueError("resume step exceeds requested stopping point")
        model.train()
        for step in range(completed, end_step):
            indices = [
                (step * world * batch + rank * batch + i) % sequences
                for i in range(batch)
            ]
            x = torch.tensor(
                np.stack(
                    [tokens[i * context : i * context + context] for i in indices]
                ),
                device=device,
            )
            y = torch.tensor(
                np.stack(
                    [
                        tokens[i * context + 1 : i * context + context + 1]
                        for i in indices
                    ]
                ),
                device=device,
            )
            optimizer.zero_grad(set_to_none=True)
            logits = model(input_ids=x).logits
            loss = torch.nn.functional.cross_entropy(
                logits.reshape(-1, logits.shape[-1]), y.reshape(-1)
            )
            if not torch.isfinite(loss):
                raise RuntimeError("nonfinite loss")
            loss.backward()
            if fsdp:
                norm = model.clip_grad_norm_(spec["max_grad_norm"])
                if not torch.isfinite(norm):
                    raise RuntimeError("nonfinite gradient norm")
            else:
                torch.nn.utils.clip_grad_norm_(
                    model.parameters(), spec["max_grad_norm"], error_if_nonfinite=True
                )
            optimizer.step()
            completed = step + 1
            if completed % checkpoint_every == 0 and completed != end_step:
                save_snapshot(
                    output,
                    spec,
                    model,
                    optimizer,
                    completed,
                    loss,
                    device,
                    rank,
                    version=checkpoint_version,
                    isolated=isolated_outputs,
                )
        final_snapshot = save_snapshot(
            output,
            spec,
            model,
            optimizer,
            completed,
            loss,
            device,
            rank,
            version=checkpoint_version,
            isolated=isolated_outputs,
        )
        rank_info = {
            "rank": rank,
            "world_size": world,
            "device": str(device),
            "device_name": torch.cuda.get_device_name(device)
            if device.type == "cuda"
            else "cpu",
            "steps": completed,
            "loss": float(loss.detach()),
            "torch": torch.__version__,
            "cuda": torch.version.cuda,
            "transformers": transformers.__version__,
            "implementation_sha256": sha256(__file__),
        }
        atomic_json(output / f"rank-{rank}.json", rank_info)
        if isolated_outputs:
            from .general_lm_exchange import exchange_files

            exchange_files(output, {r: (f"rank-{r}.json",) for r in range(world)}, device)
        if rank == 0 or isolated_outputs:
            checkpoint_name = (
                "checkpoint.pt" if checkpoint_version == 1 else "checkpoint.json"
            )
            source_name = (
                "checkpoint.pt" if checkpoint_version == 1 else "manifest.json"
            )
            os.link(final_snapshot / source_name, output / checkpoint_name)
        if distributed:
            dist.barrier()
        if rank == 0 or isolated_outputs:
            artifacts = {
                p.name: sha256(p) for p in sorted(output.iterdir()) if p.is_file()
            }
            result = {
                "execution": "COMPLETED"
                if completed == spec["steps"]
                else "CHECKPOINTED",
                "verification": "NOT_RUN",
                "paid_eligible": False,
                "spec": spec,
                "snapshot": final_snapshot.name,
                "artifacts": artifacts,
            }
            atomic_json(output / "result.json", result)
            sync_directory(output)
        return rank_info
    except BaseException as exc:
        # Keep committed snapshots and partial diagnostics. Never invent completion.
        if owns_output:
            try:
                atomic_json(
                    output / "failure.json",
                    {
                        "execution": "FAILED",
                        "error_type": type(exc).__name__,
                        "reason": str(exc)[:1000],
                        "paid_eligible": False,
                    },
                )
            except OSError:
                pass  # e.g. disk full: absence of result.json remains authoritative.
        raise
    finally:
        if distributed:
            dist.destroy_process_group()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--spec", required=True, type=Path)
    parser.add_argument("--model", required=True, type=Path)
    parser.add_argument("--tokens", required=True, type=Path)
    parser.add_argument("--output", required=True, type=Path)
    parser.add_argument("--resume", type=Path)
    parser.add_argument("--checkpoint-every", type=int, default=10)
    parser.add_argument("--stop-after", type=int)
    parser.add_argument("--checkpoint-version", type=int, choices=(1, 2), default=1)
    parser.add_argument("--isolated-outputs", action="store_true")
    args = parser.parse_args()
    run(
        json.loads(args.spec.read_text()),
        args.model,
        args.tokens,
        args.output,
        resume=args.resume,
        checkpoint_every=args.checkpoint_every,
        stop_after=args.stop_after,
        checkpoint_version=args.checkpoint_version,
        isolated_outputs=args.isolated_outputs,
    )


if __name__ == "__main__":
    main()
