"""Offline two-GPU qualification harness; never changes a funded replay policy."""

import argparse
import json
import os
import platform
import shutil
import subprocess
import sys
import time
from pathlib import Path

CASES = (
    "fresh_reference",
    "resume",
    "forged_49",
    "rank_failure_cleanup",
    "recovery_after_rank_failure",
)


def compare_outputs(spec, candidate, reference):
    import torch
    from flchain_fl.general_lm_verifier import compare, completed_snapshot

    snapshots = [
        completed_snapshot(p, spec, 256 * 1024**2) for p in (candidate, reference)
    ]
    mismatches = []
    for name in ["checkpoint.pt"] + [f"rank-{r}.pt" for r in range(spec["world_size"])]:
        states = [
            torch.load(p / name, map_location="cpu", weights_only=True, mmap=True)
            for p in snapshots
        ]
        if not compare(states[1], states[0]):
            mismatches.append(name)
    for rank in range(spec["world_size"]):
        name = f"rank-{rank}.json"
        if not compare(
            json.loads((reference / name).read_text()),
            json.loads((candidate / name).read_text()),
        ):
            mismatches.append(name)
    return {
        "comparison": "MISMATCH" if mismatches else "MATCH",
        "mismatches": mismatches,
        "rtol": 1e-5,
        "atol": 1e-6,
        "paid_eligible": False,
    }


def forge_49(output):
    """Forge counters AND digests, leaving actual 49-step numerical state intact."""
    import torch
    from flchain_fl.general_lm import sha256

    old = output / "step-00000049"
    new = output / "step-00000050"
    old.rename(new)
    checkpoint = torch.load(new / "checkpoint.pt", weights_only=True)
    checkpoint["step"] = 50
    for value in checkpoint["optimizer"]["state"].values():
        value["step"].fill_(50)
    torch.save(checkpoint, new / "checkpoint.pt")
    for rank in range(checkpoint["spec"]["world_size"]):
        local = torch.load(new / f"rank-{rank}.pt", weights_only=True)
        local["step"] = 50
        torch.save(local, new / f"rank-{rank}.pt")
        info = json.loads((output / f"rank-{rank}.json").read_text())
        info["steps"] = 50
        (output / f"rank-{rank}.json").write_text(json.dumps(info))
    manifest = json.loads((new / "manifest.json").read_text())
    manifest["step"] = 50
    manifest["files"] = {name: sha256(new / name) for name in manifest["files"]}
    (new / "manifest.json").write_text(json.dumps(manifest))
    result = json.loads((output / "result.json").read_text())
    result.update(execution="COMPLETED", snapshot=new.name)
    result["artifacts"] = {name: sha256(output / name) for name in result["artifacts"]}
    (output / "result.json").write_text(json.dumps(result))


def fixture(root, architecture):
    import numpy as np
    import torch
    from flchain_fl.general_lm import bundle_manifest, sha256
    from transformers import GPT2Config, GPT2LMHeadModel, LlamaConfig, LlamaForCausalLM

    torch.manual_seed(42)
    if architecture == "gpt2":
        model = GPT2LMHeadModel(
            GPT2Config(vocab_size=256, n_positions=64, n_embd=128, n_layer=2, n_head=4)
        )
    else:
        model = LlamaForCausalLM(
            LlamaConfig(
                vocab_size=256,
                hidden_size=128,
                intermediate_size=512,
                num_hidden_layers=2,
                num_attention_heads=4,
                num_key_value_heads=4,
                max_position_embeddings=64,
                tie_word_embeddings=False,
            )
        )
    model.save_pretrained(root / "model", safe_serialization=True)
    np.save(root / "tokens.npy", np.arange(4097, dtype=np.int64) % 256)
    return {
        "model_files": bundle_manifest(root / "model"),
        "tokens_sha256": sha256(root / "tokens.npy"),
        "context": 16,
        "steps": 50,
        "batch_size": 2,
        "learning_rate": 0.001,
        "max_grad_norm": 1.0,
        "seed": 42,
        "device": "cuda",
        "parallelism": "ddp",
        "world_size": 2,
    }


def preflight(output):
    import psutil
    import torch

    if platform.system() != "Linux" or platform.machine() not in ("x86_64", "AMD64"):
        raise RuntimeError("actual Linux x86-64 host required")
    if not torch.cuda.is_available() or torch.cuda.device_count() != 2:
        raise RuntimeError("exactly two visible CUDA GPUs required; no CPU fallback")
    if not torch.distributed.is_nccl_available():
        raise RuntimeError("NCCL unavailable")
    if (
        psutil.virtual_memory().total < 30 * 1024**3
        or shutil.disk_usage(output).free < 12 * 1024**3
    ):
        raise RuntimeError("insufficient host RAM or disk")
    rows = subprocess.check_output(
        [
            "nvidia-smi",
            "--query-gpu=index,uuid,name,memory.total,driver_version",
            "--format=csv,noheader",
        ],
        text=True,
    )
    (output / "nvidia-smi.csv").write_text(rows)
    (output / "topology.txt").write_text(
        subprocess.check_output(["nvidia-smi", "topo", "-m"], text=True)
    )
    devices = [torch.cuda.get_device_properties(i) for i in range(2)]
    if devices[0].name != devices[1].name or any(
        d.total_memory < 23 * 1024**3 for d in devices
    ):
        raise RuntimeError("two same-model 24 GB GPUs required")
    return {
        "torch": str(torch.__version__),
        "cuda_build": torch.version.cuda,
        "devices": [d.name for d in devices],
        "platform": platform.platform(),
    }


def kill_rank_after_checkpoint(spec_file, root, output, timeout):
    """Kill an actual rank after a published checkpoint; monitor the whole tree."""
    import psutil
    from flchain_fl.general_lm_verifier import execution_environment

    command = [
        sys.executable,
        "-m",
        "flchain_fl.general_lm_launch",
        "--spec",
        str(spec_file),
        "--model",
        str(root / "model"),
        "--tokens",
        str(root / "tokens.npy"),
        "--output",
        str(output),
        "--checkpoint-every",
        "1",
        "--timeout",
        str(timeout),
    ]
    seen = set()
    victim = None
    with (root / (output.name + "-fault-launch.log")).open("wb") as stream:
        proc = subprocess.Popen(
            command,
            stdout=stream,
            stderr=subprocess.STDOUT,
            env=execution_environment(),
            start_new_session=True,
        )
        deadline = time.monotonic() + timeout
        try:
            parent = psutil.Process(proc.pid)
            while proc.poll() is None:
                seen.update(parent.children(recursive=True))
                if victim is None and (output / "step-00000001/manifest.json").exists():
                    for child in seen:
                        try:
                            if child.environ().get("LOCAL_RANK") == "1":
                                victim = child.pid
                                child.kill()
                                break
                        except psutil.NoSuchProcess:
                            pass
                if time.monotonic() >= deadline:
                    raise TimeoutError("fault cleanup exceeded deadline")
                time.sleep(0.01)
            code = proc.wait()
            alive = [
                p.pid
                for p in seen
                if p.is_running() and p.status() != psutil.STATUS_ZOMBIE
            ]
            if (
                victim is None
                or code == 0
                or alive
                or (output / "result.json").exists()
            ):
                raise RuntimeError(
                    f"fault was not contained: victim={victim}, exit={code}, alive={alive}"
                )
            return {
                "killed_rank": 1,
                "victim_pid": victim,
                "exit_code": code,
                "live_descendants": alive,
            }
        finally:
            for child in seen:
                try:
                    child.kill()
                except psutil.NoSuchProcess:
                    pass
            if proc.poll() is None:
                proc.terminate()
                try:
                    proc.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait()
            psutil.wait_procs(list(seen), timeout=5)


def campaign(output, deadline_epoch):
    from flchain_fl.general_lm_checkpoint import atomic_json
    from flchain_fl.general_lm_launch import launch

    output = Path(output).resolve()
    output.mkdir(parents=True, exist_ok=False)
    report = {
        "status": "INCOMPLETE",
        "paid_eligible": False,
        "cases": {},
        "hardware": None,
    }
    os.environ["CUBLAS_WORKSPACE_CONFIG"] = ":4096:8"

    def remaining():
        seconds = int(deadline_epoch - time.time())
        if seconds < 60:
            raise TimeoutError("reserved collection/deletion time reached")
        return min(seconds - 30, 600)

    try:
        report["hardware"] = preflight(output)
        for architecture in ("gpt2", "llama"):
            root = output / architecture
            root.mkdir()
            base = fixture(root, architecture)
            for mode in ("ddp", "fsdp"):
                spec = dict(base, parallelism=mode)
                spec_file = root / f"{mode}.json"
                spec_file.write_text(json.dumps(spec))

                def execute(name, root=root, mode=mode, spec_file=spec_file, **kwargs):
                    destination = root / f"{mode}-{name}"
                    status = launch(
                        spec_file,
                        root / "model",
                        root / "tokens.npy",
                        destination,
                        timeout=remaining(),
                        checkpoint_every=10,
                        **kwargs,
                    )
                    expected = "CHECKPOINTED" if "stop_after" in kwargs else "COMPLETED"
                    if status["execution"] != expected:
                        raise RuntimeError(f"{destination.name}: {status}")
                    return destination

                def record(
                    name, result, expected="MATCH", architecture=architecture, mode=mode
                ):
                    report["cases"][f"{architecture}/{mode}/{name}"] = result
                    atomic_json(output / "qualification.json", report)
                    if result.get("comparison") != expected:
                        raise RuntimeError(
                            f"{architecture}/{mode}/{name}: unexpected comparison"
                        )

                # Both runs start from the operator-created model, never a worker checkpoint.
                honest = execute("honest")
                reference = execute("reference")
                record("fresh_reference", compare_outputs(spec, honest, reference))
                paused = execute("paused", stop_after=20)
                resumed = execute("resumed", resume=paused / "step-00000020")
                record("resume", compare_outputs(spec, resumed, reference))
                forged = execute("forged", stop_after=49)
                forge_49(forged)
                record(
                    "forged_49", compare_outputs(spec, forged, reference), "MISMATCH"
                )
                failed = root / f"{mode}-killed"
                fault = kill_rank_after_checkpoint(spec_file, root, failed, remaining())
                report["cases"][f"{architecture}/{mode}/rank_failure_cleanup"] = fault
                recovered = execute("recovered", resume=failed / "step-00000001")
                record(
                    "recovery_after_rank_failure",
                    compare_outputs(spec, recovered, reference),
                )
        report["status"] = "QUALIFICATION_PASSED"
    except Exception as exc:  # noqa: BLE001 -- persist diagnostics, never convert an error to PASS
        report["status"] = "INCONCLUSIVE"
        report["error"] = f"{type(exc).__name__}: {exc}"
    finally:
        atomic_json(output / "qualification.json", report)
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path)
    parser.add_argument("--deadline-epoch", type=float)
    parser.add_argument("--plan", action="store_true")
    args = parser.parse_args()
    if args.plan:
        print(
            json.dumps(
                {
                    "hardware": "two physical CUDA GPUs, Linux x86-64",
                    "models": ["gpt2", "llama"],
                    "modes": ["ddp", "fsdp"],
                    "cases_per_mode": CASES,
                    "gpu_status": "NOT_RUN",
                    "paid_eligible": False,
                },
                indent=2,
            )
        )
        return
    if args.output is None or args.deadline_epoch is None:
        parser.error("output and absolute deadline required")
    result = campaign(args.output, args.deadline_epoch)
    raise SystemExit(0 if result["status"] == "QUALIFICATION_PASSED" else 1)


if __name__ == "__main__":
    main()
