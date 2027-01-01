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
        if "start" in command:
            raise subprocess.TimeoutExpired(command, kwargs["timeout"])
        return SimpleNamespace(returncode=0)

    spec, lease, backend = fixture(tmp_path, runner)
    assert backend.run(spec, lease).status == "EXPIRED"
    assert calls[2][2:4] == ["rm", "--force"]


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
                stdout=json.dumps(
                    [
                        {
                            "Name": "/" + backend.container_name(lease),
                            "Config": {"Labels": {"flchain.deadline": "9"}},
                        }
                    ]
                )
            )
        return SimpleNamespace(stdout="")

    spec, lease, backend = fixture(tmp_path, runner)
    assert backend.reap_expired() == ("abcdef012345",)
    assert calls[-1][-3:] == ["rm", "--force", backend.container_name(lease)]


def test_cancel_before_create_is_durable_across_backend_restart(tmp_path):
    calls = []

    def runner(command, **kwargs):
        calls.append(command)
        if "rm" in command:
            raise subprocess.CalledProcessError(1, command)  # no container yet
        return SimpleNamespace(returncode=0, stdout="")

    spec, lease, backend = fixture(tmp_path, runner)
    assert backend.cancel(lease).status == "CANCELLED"
    _, _, replacement = fixture(tmp_path, runner)
    assert replacement.run(spec, lease).status == "CANCELLED"
    assert not any(
        any(op in call for op in ("run", "create", "start")) for call in calls
    )


def test_cancel_during_launch_cannot_claim_absence_as_stop_proof(tmp_path):
    import threading

    entered, release = threading.Event(), threading.Event()
    calls = []

    def runner(command, **kwargs):
        calls.append(command)
        if "start" in command:
            entered.set()
            assert release.wait(5)
        if "rm" in command:
            raise subprocess.CalledProcessError(1, command)
        return SimpleNamespace(returncode=0, stdout="")

    spec, lease, backend = fixture(tmp_path, runner)
    result = []
    thread = threading.Thread(target=lambda: result.append(backend.run(spec, lease)))
    thread.start()
    assert entered.wait(5)
    assert backend.cancel(lease).status == "INCONCLUSIVE"
    release.set()
    thread.join(5)
    assert result[0].status == "CANCELLED"
    assert backend.cancel(lease).status == "CANCELLED"
    assert backend.run(spec, lease).status == "CANCELLED"


def test_supervisor_retries_unconfirmed_durable_cancellation(tmp_path):
    available = [False]
    calls = []

    def runner(command, **kwargs):
        calls.append(command)
        if not available[0]:
            raise OSError("daemon unavailable")
        return SimpleNamespace(returncode=0, stdout="")

    spec, lease, backend = fixture(tmp_path, runner)
    assert backend.cancel(lease).status == "INCONCLUSIVE"
    available[0] = True
    _, _, replacement = fixture(tmp_path, runner)
    replacement.reap_expired()
    assert (
        replacement.journal.execute(
            "SELECT COUNT(*) FROM cancellation_stops"
        ).fetchone()[0]
        == 1
    )
    before = len(calls)
    assert replacement.run(spec, lease).status == "CANCELLED"
    assert replacement.cancel(lease).status == "CANCELLED"
    assert not any("create" in call or "start" in call for call in calls[before:])


def test_cancel_during_create_never_starts_delayed_container(tmp_path):
    import threading

    entered, release = threading.Event(), threading.Event()
    calls = []

    def runner(command, **kwargs):
        calls.append(command)
        if "create" in command:
            entered.set()
            assert release.wait(5)
        if "rm" in command:
            raise subprocess.CalledProcessError(1, command)  # create not visible
        return SimpleNamespace(returncode=0, stdout="")

    spec, lease, backend = fixture(tmp_path, runner)
    results = []
    thread = threading.Thread(target=lambda: results.append(backend.run(spec, lease)))
    thread.start()
    assert entered.wait(5)
    assert backend.cancel(lease).status == "INCONCLUSIVE"
    release.set()
    thread.join(5)
    assert results[0].status == "CANCELLED"
    assert any("create" in call for call in calls)
    assert not any("start" in call or "run" in call for call in calls)
    assert (
        backend.journal.execute(
            "SELECT COUNT(*) FROM cancellation_stops"
        ).fetchone()[0]
        == 1
    )


@pytest.mark.parametrize(
    "security",
    [
        ["name=seccomp,profile=unconfined"],
        ["seccomp=unconfined"],
        ["name=seccomp", "profile=unconfined"],
        [],
    ],
)
def test_probe_rejects_unconfined_seccomp(security):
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
                    SecurityOptions=security,
                )
            )
        )

    with pytest.raises(RuntimeError, match="seccomp"):
        DockerCapabilities.probe(admitted_provider=True, runner=probe)


def test_journal_symlink_rejected(tmp_path):
    target = tmp_path / "elsewhere.sqlite"
    target.write_bytes(b"")
    (tmp_path / ".execution-journal.sqlite").symlink_to(target)
    with pytest.raises(ValueError, match="symlink"):
        DockerOCIBackend(
            DockerCapabilities(True, True, True, True),
            workspace_root=tmp_path,
            runner=lambda *a, **k: SimpleNamespace(returncode=0),
        )


def test_docker_start_failure_cleans_up_created_container(tmp_path):
    calls = []

    def runner(command, **kwargs):
        calls.append(command)
        if "start" in command:
            return SimpleNamespace(returncode=125)
        return SimpleNamespace(returncode=0, stdout="")

    spec, lease, backend = fixture(tmp_path, runner)
    res = backend.run(spec, lease)
    assert res.status == "INCONCLUSIVE"
    assert any(c[2:4] == ["rm", "--force"] for c in calls)


def test_docker_start_oserror_cleans_up_created_container(tmp_path):
    calls = []

    def runner(command, **kwargs):
        calls.append(command)
        if "start" in command:
            raise OSError("daemon socket dropped")
        return SimpleNamespace(returncode=0, stdout="")

    spec, lease, backend = fixture(tmp_path, runner)
    res = backend.run(spec, lease)
    assert res.status == "INCONCLUSIVE"
    assert any(c[2:4] == ["rm", "--force"] for c in calls)


def test_overlay_rejects_encrypted_false(tmp_path, monkeypatch):
    import json
    from dataclasses import replace
    from flchain_fl import compute_executor as executor
    from flchain_fl.compute_executor import PrivateIslandNetwork

    spec, lease, backend = fixture(tmp_path)
    policy = PrivateIslandNetwork(
        "reviewed-island",
        ("10.45.0.0/24",),
        "island",
        "a" * 64,
        5,
        100,
        "10.45.0.2",
        "overlay",
        "a" * 24,
        "10.45.0.3",
    )
    info = {
        "Name": policy.network_name,
        "Id": policy.network_id,
        "Driver": "overlay",
        "Scope": "swarm",
        "Internal": True,
        "Attachable": True,
        "Options": {"encrypted": "false"},
        "IPAM": {"Config": [{"Subnet": "10.45.0.0/24"}]},
    }

    def run(*args, **kwargs):
        return SimpleNamespace(stdout=json.dumps(info), returncode=0)

    backend.runner = run
    monkeypatch.setattr(executor.subprocess, "run", run)
    with pytest.raises(PermissionError, match="encrypted"):
        backend._network(replace(spec, network_policy=policy))
    info["Options"] = {"encrypted": "true"}
    assert backend._network(replace(spec, network_policy=policy)) == "reviewed-island"
