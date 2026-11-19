"""Mocked GPU command/lease tests do not claim physical CUDA acceptance."""

from dataclasses import replace
import json
from types import SimpleNamespace

import pytest

from flchain_fl.compute_executor import (
    DockerCapabilities,
    DockerOCIBackend,
    ExecutionLease,
    ExecutionSpec,
    GPUDevice,
)

GPU0 = "GPU-00000000-0000-0000-0000-000000000001"
GPU1 = "GPU-00000000-0000-0000-0000-000000000002"
MODEL = "NVIDIA Test GPU"
IMAGE = "trusted@sha256:" + "a" * 64


def gpu_fixture(tmp_path, runner=None):
    inputs, outputs = tmp_path / "inputs", tmp_path / "outputs"
    inputs.mkdir(exist_ok=True)
    outputs.mkdir(exist_ok=True)

    def default(command, **kwargs):
        if "ps" in command:
            return SimpleNamespace(stdout="", returncode=0)
        return SimpleNamespace(returncode=0, stdout="")

    capabilities = DockerCapabilities(
        True,
        True,
        False,
        True,
        "amd64",
        True,
        (
            GPUDevice(0, GPU0, MODEL, 8192, "550.1"),
            GPUDevice(1, GPU1, MODEL, 8192, "550.1"),
        ),
        100,
        30,
    )
    backend = DockerOCIBackend(
        capabilities,
        workspace_root=tmp_path,
        runner=runner or default,
        clock=lambda: 100,
    )
    spec = ExecutionSpec(
        IMAGE,
        ("/reviewed-fixture",),
        2,
        128,
        inputs,
        outputs,
        20,
        architecture="amd64",
        gpu_devices=("0",),
        gpu_memory_mib=4096,
        gpu_model=MODEL,
        environment=(("OMP_NUM_THREADS", "1"),),
    )
    lease = ExecutionLease(
        "r",
        1,
        120,
        130,
        True,
        architecture="amd64",
        cpus=2,
        memory_mib=128,
        gpu_devices=(GPU0,),
        gpu_memory_mib=8192,
        gpu_model=MODEL,
    )
    return backend, spec, lease


def test_explicit_measured_uuid_command_and_environment(tmp_path):
    backend, spec, lease = gpu_fixture(tmp_path)
    command = backend.build_command(spec, lease)
    assert command[command.index("--gpus") + 1] == '"device=' + GPU0 + '"'
    assert "--runtime=nvidia" in command
    assert command[command.index("--platform") + 1] == "linux/amd64"
    assert "NVIDIA_VISIBLE_DEVICES=" + GPU0 in command
    assert "CUDA_VISIBLE_DEVICES=" + GPU0 in command
    assert "NVIDIA_DRIVER_CAPABILITIES=compute,utility" in command
    assert "OMP_NUM_THREADS=1" in command
    assert not any("all" == argument for argument in command)
    assert GPU1 not in " ".join(command)
    assert "--privileged" not in command and "--network=none" in command


@pytest.mark.parametrize(
    "changes",
    [
        {"gpu_devices": ("all",)},
        {"gpu_devices": ("MIG-invalid",)},
        {"gpu_devices": ("0", GPU0)},
        {"gpu_devices": (GPU1,)},
        {"gpu_memory_mib": 9000},
        {"gpu_model": "wrong-model"},
        {"architecture": "arm64"},
        {"cpus": 3},
        {"memory_mib": 129},
        {"environment": (("NVIDIA_VISIBLE_DEVICES", "all"),)},
        {"environment": (("CUDA_VISIBLE_DEVICES", "0"),)},
        {"environment": (("HTTPS_PROXY", "https://unexpected"),)},
    ],
)
def test_unleased_or_unsafe_gpu_resources_are_rejected(tmp_path, changes):
    backend, spec, lease = gpu_fixture(tmp_path)
    with pytest.raises((ValueError, RuntimeError)):
        backend.build_command(replace(spec, **changes), lease)


def test_gpu_never_falls_back_and_must_have_explicit_caps(tmp_path):
    backend, spec, lease = gpu_fixture(tmp_path)
    for bad in (
        replace(lease, gpu_devices=()),
        replace(lease, cpus=None),
        replace(lease, gpu_devices=("0",)),
        replace(lease, architecture=None),
        replace(lease, gpu_model=""),
    ):
        with pytest.raises(ValueError):
            backend.build_command(spec, bad)
    backend.capabilities = replace(backend.capabilities, gpu_runtime=False)
    with pytest.raises(RuntimeError, match="fallback"):
        backend.build_command(spec, lease)
    backend.capabilities = replace(
        backend.capabilities, gpu_runtime=True, measured_at=0
    )
    with pytest.raises(RuntimeError, match="expired"):
        backend.build_command(spec, lease)
    backend.capabilities = replace(
        backend.capabilities,
        measured_at=100,
        gpus=(replace(backend.capabilities.gpus[0], mig_enabled=True),),
    )
    with pytest.raises(ValueError, match="MIG"):
        backend.build_command(spec, lease)


def test_cpu_native_platform_and_no_implicit_gpu(tmp_path):
    backend, spec, lease = gpu_fixture(tmp_path)
    cpu = replace(spec, gpu_devices=(), gpu_memory_mib=0, gpu_model="")
    cpu_lease = replace(lease, gpu_devices=(), gpu_memory_mib=0, gpu_model="")
    command = backend.build_command(cpu, cpu_lease)
    assert "--gpus" not in command
    assert (
        "NVIDIA_VISIBLE_DEVICES=void" in command and "CUDA_VISIBLE_DEVICES=" in command
    )
    with pytest.raises(ValueError, match="silently"):
        backend.build_command(cpu, lease)
    backend.capabilities = replace(backend.capabilities, architecture="arm64")
    with pytest.raises(ValueError, match="architecture"):
        backend.build_command(cpu, cpu_lease)


def test_probe_reads_driver_model_memory_uuid_and_architecture():
    calls = []

    def runner(command, **kwargs):
        calls.append(command)
        if command[0] == "nvidia-smi":
            return SimpleNamespace(
                stdout=f"0, {GPU0}, {MODEL}, 8192, 550.1, Disabled\n"
            )
        return SimpleNamespace(
            stdout=json.dumps(
                dict(
                    OSType="linux",
                    Architecture="aarch64",
                    MemoryLimit=True,
                    SwapLimit=True,
                    CpuCfsQuota=True,
                    PidsLimit=True,
                    SecurityOptions=["name=seccomp"],
                    Runtimes={"nvidia": {}},
                )
            )
        )

    result = DockerCapabilities.probe(
        admitted_provider=True, runner=runner, include_gpus=True
    )
    assert result.architecture == "arm64" and result.gpus[0].uuid == GPU0
    assert (
        result.gpus[0].memory_mib == 8192 and result.gpus[0].driver_version == "550.1"
    )
    assert len(calls) == 2


def test_exclusive_allocation_survives_process_restart_until_confirmed_stop(tmp_path):
    backend, spec, lease = gpu_fixture(tmp_path)
    devices = backend.resolve_gpu_devices(spec.gpu_devices)
    backend._allocate_gpus(devices, lease)
    replacement, _, _ = gpu_fixture(tmp_path)
    with pytest.raises(RuntimeError, match="already reserved"):
        replacement._allocate_gpus(devices, replace(lease, reservation_id="other"))
    # An expired deadline by itself does not revoke a still-running device.
    replacement.clock = lambda: 200
    replacement.runner = lambda *a, **k: SimpleNamespace(
        stdout=json.dumps({"State": "running"}), returncode=0
    )
    assert not replacement._confirm_stopped(replacement.container_name(lease))
    assert (
        replacement.journal.execute("SELECT COUNT(*) FROM gpu_allocations").fetchone()[
            0
        ]
        == 1
    )
    replacement.runner = lambda *a, **k: SimpleNamespace(stdout="", returncode=0)
    replacement.reap_expired()
    assert (
        replacement.journal.execute("SELECT COUNT(*) FROM gpu_allocations").fetchone()[
            0
        ]
        == 0
    )
    replacement._allocate_gpus(devices, replace(lease, reservation_id="other"))


def test_normal_gpu_exit_releases_allocation_and_records_device_evidence(tmp_path):
    backend, spec, lease = gpu_fixture(tmp_path)
    result = backend.run(spec, lease)
    assert result.status == "COMPLETED"
    assert result.gpu_devices == (GPU0,) and result.architecture == "amd64"
    assert result.environment_digest.startswith("sha256:")
    assert (
        GPU0 in result.evidence
        and "drivers=550.1" in result.evidence
        and "architecture=amd64" in result.evidence
    )
    assert (
        backend.journal.execute("SELECT COUNT(*) FROM gpu_allocations").fetchone()[0]
        == 0
    )


def test_unconfirmed_gpu_process_stop_retains_reservation(tmp_path):
    def running(command, **kwargs):
        if "ps" in command:
            return SimpleNamespace(
                stdout=json.dumps({"State": "running"}), returncode=0
            )
        return SimpleNamespace(stdout="", returncode=0)

    backend, spec, lease = gpu_fixture(tmp_path, running)
    result = backend.run(spec, lease)
    assert result.status == "INCONCLUSIVE"
    assert (
        backend.journal.execute("SELECT COUNT(*) FROM gpu_allocations").fetchone()[0]
        == 1
    )
    assert backend.cancel(lease).status == "CANCELLED"
    assert (
        backend.journal.execute("SELECT COUNT(*) FROM gpu_allocations").fetchone()[0]
        == 0
    )


def test_gpu_reservation_is_durable_across_real_process_exit(tmp_path):
    import os, subprocess, sys
    from pathlib import Path

    backend, spec, lease = gpu_fixture(tmp_path)
    code = """
import os,sys
from pathlib import Path
from types import SimpleNamespace
from flchain_fl.compute_executor import *
root=Path(sys.argv[1]);uuid=sys.argv[2]
caps=DockerCapabilities(True,True,False,True,'amd64',True,(GPUDevice(0,uuid,'NVIDIA Test GPU',8192,'550.1'),),100,30)
b=DockerOCIBackend(caps,workspace_root=root,runner=lambda *a,**k:SimpleNamespace(stdout='',returncode=0),clock=lambda:100)
lease=ExecutionLease('crashed-owner',1,120,130,True)
b._allocate_gpus(caps.gpus,lease)
os._exit(17)
"""
    result = subprocess.run(
        [sys.executable, "-c", code, str(tmp_path), GPU0],
        env={**os.environ, "PYTHONPATH": str(Path(__file__).resolve().parents[1])},
        capture_output=True,
        text=True,
    )
    assert result.returncode == 17, result.stderr
    with pytest.raises(RuntimeError, match="already reserved"):
        backend._allocate_gpus(backend.resolve_gpu_devices(spec.gpu_devices), lease)
    backend.clock = lambda: 200
    backend.reap_expired()
    backend._allocate_gpus(backend.capabilities.gpus[:1], lease)


@pytest.mark.parametrize(
    "changes", [{"deadline": float("nan")}, {"expires_at": float("inf")}]
)
def test_nonfinite_authorization_is_never_executable(tmp_path, changes):
    backend, spec, lease = gpu_fixture(tmp_path)
    with pytest.raises(ValueError, match="finite"):
        backend.build_command(spec, replace(lease, **changes))


def test_allocation_delay_cannot_launch_after_lease_deadline(tmp_path):
    calls = []

    def runner(command, **kwargs):
        calls.append(command)
        return SimpleNamespace(stdout="", returncode=0)

    backend, spec, lease = gpu_fixture(tmp_path, runner)
    allocate = backend._allocate_gpus

    def delayed(devices, authorization):
        allocate(devices, authorization)
        backend.clock = lambda: 121

    backend._allocate_gpus = delayed
    result = backend.run(spec, lease)
    assert result.status == "EXPIRED"
    assert not any(
        any(op in command for op in ("run", "create", "start")) for command in calls
    )
    assert (
        backend.journal.execute("SELECT COUNT(*) FROM gpu_allocations").fetchone()[0]
        == 0
    )


def test_multi_gpu_mapping_and_atomic_gang_allocation_rollback(tmp_path):
    import csv

    backend, spec, lease = gpu_fixture(tmp_path)
    multi = replace(spec, gpu_devices=("0", "1"))
    authorization = replace(lease, gpu_devices=(GPU0, GPU1))
    command = backend.build_command(multi, authorization)
    request = command[command.index("--gpus") + 1]
    assert next(csv.reader([request])) == ["device=" + GPU0 + "," + GPU1]
    backend._allocate_gpus(
        backend.capabilities.gpus[1:], replace(lease, reservation_id="other")
    )
    with pytest.raises(RuntimeError, match="already reserved"):
        backend._allocate_gpus(backend.capabilities.gpus, authorization)
    assert backend.journal.execute("SELECT uuid FROM gpu_allocations").fetchall() == [
        (GPU1,)
    ]


def test_native_arm_cpu_platform_is_supported_without_emulation(tmp_path):
    backend, spec, lease = gpu_fixture(tmp_path)
    backend.capabilities = replace(backend.capabilities, architecture="arm64")
    cpu = replace(
        spec, architecture="arm64", gpu_devices=(), gpu_memory_mib=0, gpu_model=""
    )
    auth = replace(
        lease, architecture="arm64", gpu_devices=(), gpu_memory_mib=0, gpu_model=""
    )
    command = backend.build_command(cpu, auth)
    assert command[command.index("--platform") + 1] == "linux/arm64"
    assert "--gpus" not in command
