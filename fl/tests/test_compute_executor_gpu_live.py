"""Opt-in real CUDA acceptance; no GPU/driver/toolkit result is fabricated.

Set FLCHAIN_LIVE_GPU=1 and FLCHAIN_GPU_IMAGE to an operator-reviewed cached
PyTorch CUDA image pinned by digest. This test never pulls an arbitrary image.
"""

import json
import os
import shutil
import time

import pytest

from flchain_fl.compute_executor import (
    DockerCapabilities,
    DockerOCIBackend,
    ExecutionSpec,
    ExecutionLease,
)


def test_real_exclusive_gpu_cuda_input_computation(tmp_path):
    if os.environ.get("FLCHAIN_LIVE_GPU") != "1":
        pytest.skip("opt-in real GPU acceptance requires FLCHAIN_LIVE_GPU=1")
    if shutil.which("nvidia-smi") is None:
        pytest.skip("no NVIDIA device measurement tool; real GPU acceptance not run")
    image = os.environ.get("FLCHAIN_GPU_IMAGE")
    if not image:
        pytest.skip(
            "operator-reviewed cached digest-pinned CUDA fixture image not configured"
        )
    capability = DockerCapabilities.probe(admitted_provider=True, include_gpus=True)
    device = next(
        (device for device in capability.gpus if not device.mig_enabled), None
    )
    if device is None:
        pytest.skip("no supported exclusive non-MIG NVIDIA GPU measured")
    backend = DockerOCIBackend(capability, workspace_root=tmp_path)
    inputs, outputs = tmp_path / "inputs", tmp_path / "outputs"
    inputs.mkdir(mode=0o755)
    inputs.chmod(0o755)
    outputs.mkdir(mode=0o777)
    outputs.chmod(0o777)
    (inputs / "numbers").write_text("1 2 3")
    (inputs / "numbers").chmod(0o444)
    code = """
import json,torch
from pathlib import Path
assert torch.cuda.is_available(), 'CUDA unavailable: CPU fallback prohibited'
assert torch.cuda.device_count()==1
numbers=list(map(int,Path('/inputs/numbers').read_text().split()))
tensor=torch.tensor(numbers,device='cuda',dtype=torch.float64)
result=tensor.sum().item()
torch.cuda.synchronize()
assert result==6
Path('/outputs/result').write_text(json.dumps({'result':result,'cuda':tensor.is_cuda,'visible_count':torch.cuda.device_count(),'model':torch.cuda.get_device_name(0)}))
"""
    spec = ExecutionSpec(
        image,
        ("python", "-c", code),
        1,
        2048,
        inputs,
        outputs,
        60,
        architecture=capability.architecture,
        gpu_devices=(device.uuid,),
        gpu_memory_mib=min(1024, device.memory_mib),
        gpu_model=device.model,
    )
    lease = ExecutionLease(
        "real-gpu-fixture",
        0,
        time.time() + 90,
        time.time() + 90,
        True,
        architecture=capability.architecture,
        cpus=1,
        memory_mib=2048,
        gpu_devices=(device.uuid,),
        gpu_memory_mib=device.memory_mib,
        gpu_model=device.model,
    )
    result = backend.run(spec, lease)
    assert result.status == "COMPLETED", result
    output = json.loads((outputs / "result").read_text())
    assert (
        output["result"] == 6
        and output["cuda"] is True
        and output["visible_count"] == 1
    )
    assert device.uuid in result.evidence
    assert (
        backend.journal.execute("SELECT COUNT(*) FROM gpu_allocations").fetchone()[0]
        == 0
    )
