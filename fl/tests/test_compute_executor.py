import subprocess
from types import SimpleNamespace
import pytest
from flchain_fl.compute_executor import (
    DockerCapabilities,
    DockerOCIBackend,
    ExecutionLease,
    ExecutionSpec,
    OutputCommitter,
)


def fixture(tmp_path, runner=lambda *a, **k: SimpleNamespace(returncode=0), now=10):
    inputs, outputs = tmp_path / "inputs", tmp_path / "outputs"
    inputs.mkdir(exist_ok=True)
    outputs.mkdir(exist_ok=True)
    spec = ExecutionSpec(
        "fixture@sha256:" + "a" * 64, ("/bin/fixture", "--cpu"), 2, 128, inputs, outputs
    )
    lease = ExecutionLease("reservation", 0, 20, 30, True)
    backend = DockerOCIBackend(
        DockerCapabilities(True, True, True, True),
        workspace_root=tmp_path,
        runner=runner,
        clock=lambda: now,
    )
    return spec, lease, backend


def test_hardened_command_and_bounded_run(tmp_path):
    calls = []

    def runner(command, **kwargs):
        calls.append((command, kwargs))
        return SimpleNamespace(returncode=0)

    spec, lease, backend = fixture(tmp_path, runner)
    command = backend.build_command(spec, lease)
    for flag in (
        "--read-only",
        "--cap-drop=ALL",
        "--network=none",
        "--user=65534:65534",
        "--pull=never",
    ):
        assert flag in command
    assert "--privileged" not in command
    assert command[-2:] == [spec.image, "--cpu"]
    assert command[command.index("--entrypoint") + 1] == "/bin/fixture"
    assert backend.run(spec, lease).status == "COMPLETED"
    assert calls[0][1]["timeout"] == 10
    assert set(calls[0][1]["env"]) == {"PATH"}


def test_capabilities_and_expired_lease(tmp_path):
    with pytest.raises(RuntimeError):
        DockerOCIBackend(
            DockerCapabilities(True, False, True, True), workspace_root=tmp_path
        )
    spec, lease, backend = fixture(tmp_path, now=20)
    with pytest.raises(ValueError, match="expired"):
        backend.build_command(spec, lease)


def test_timeout_removes_container(tmp_path):
    calls = []

    def runner(command, **kwargs):
        calls.append(command)
        if "run" in command:
            raise subprocess.TimeoutExpired(command, kwargs["timeout"])
        return SimpleNamespace(returncode=0)

    spec, lease, backend = fixture(tmp_path, runner)
    assert backend.run(spec, lease).status == "EXPIRED"
    assert calls[1][2:4] == ["rm", "--force"]


def test_unique_durable_outputs(tmp_path):
    committer = OutputCommitter(tmp_path / "outputs.sqlite")
    assert committer.commit("u", 1, "a" * 64, authorized_generation=1) == "a" * 64
    committer = OutputCommitter(tmp_path / "outputs.sqlite")
    assert committer.commit("u", 1, "a" * 64, authorized_generation=1) == "a" * 64
    with pytest.raises(ValueError, match="already"):
        committer.commit("u", 1, "b" * 64, authorized_generation=1)
    with pytest.raises(ValueError, match="stale"):
        committer.commit("u", 0, "a" * 64, authorized_generation=1)


def test_mount_and_image_rejection(tmp_path):
    from dataclasses import replace

    spec, lease, backend = fixture(tmp_path)
    with pytest.raises(ValueError, match="pinned"):
        backend.build_command(replace(spec, image="ubuntu:latest"), lease)
    outside = tmp_path.parent
    with pytest.raises(ValueError):
        backend.build_command(replace(spec, input_dir=outside), lease)


def test_nested_links_are_not_mounted(tmp_path):
    spec, lease, backend = fixture(tmp_path)
    (spec.input_dir / "host-secret").symlink_to("/etc/passwd")
    with pytest.raises(ValueError, match="mount trees"):
        backend.build_command(spec, lease)


def test_probe_uses_daemon_evidence():
    import json

    def probe(command, **kwargs):
        return SimpleNamespace(
            stdout=json.dumps(
                dict(
                    OSType="linux",
                    Architecture="x86_64",
                    MemoryLimit=True,
                    SwapLimit=True,
                    CpuCfsQuota=True,
                    PidsLimit=True,
                    SecurityOptions=["name=seccomp,profile=builtin"],
                )
            )
        )

    capability = DockerCapabilities.probe(admitted_provider=True, runner=probe)
    assert not capability.rootless
    capability.require_supported()


def test_supervisor_recovers_expired_orphan(tmp_path):
    import json

    calls = []

    def runner(command, **kwargs):
        calls.append(command)
        if "ps" in command:
            return SimpleNamespace(stdout="abcdef012345\n")
        if "inspect" in command:
            return SimpleNamespace(
                stdout=json.dumps([{"Config": {"Labels": {"flchain.deadline": "9"}}}])
            )
        return SimpleNamespace(stdout="")

    spec, lease, backend = fixture(tmp_path, runner)
    assert backend.reap_expired() == ("abcdef012345",)
    assert calls[-1][-3:] == ["rm", "--force", "abcdef012345"]
