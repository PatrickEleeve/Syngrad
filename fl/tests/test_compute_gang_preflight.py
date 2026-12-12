"""Deployment admission must reject heterogeneous/unknown runtimes before training."""

import importlib.util
from copy import deepcopy
from pathlib import Path

import pytest

path = Path(__file__).resolve().parents[2] / "scripts/compute_gang_preflight.py"
spec = importlib.util.spec_from_file_location("gang_preflight", path)
m = importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)
IMAGE = "sha256:" + "a" * 64
SOURCE = "b" * 64


def report():
    return {**deepcopy(m.PROFILE), "image": IMAGE, "implementation_sha256": SOURCE}


@pytest.mark.parametrize(
    "field,value",
    [
        ("system", "Darwin"),
        ("machine", "aarch64"),
        ("torch", "2.10.0+cpu"),
        ("torch", "2.13.0"),
        ("cuda", "12.8"),
        ("gloo", False),
        ("gloo", 1),
        ("python", "3.13"),
        ("numpy", "2.4.0"),
        ("cpu_capability", "AVX512"),
        ("image", "sha256:" + "c" * 64),
        ("implementation_sha256", "d" * 64),
    ],
)
def test_rejects_runtime_mismatch(field, value):
    x = report()
    x[field] = value
    with pytest.raises(ValueError):
        m.validate_report(x, IMAGE, SOURCE)


@pytest.mark.parametrize("key", list(m.PROFILE))
def test_missing_field_is_not_compatible(key):
    x = report()
    del x[key]
    with pytest.raises(ValueError):
        m.validate_report(x, IMAGE, SOURCE)


@pytest.mark.parametrize("key", list(m.PROFILE["environment"]))
def test_numeric_or_transport_environment_cannot_drift(key):
    x = report()
    x["environment"][key] = "unreviewed"
    with pytest.raises(ValueError):
        m.validate_report(x, IMAGE, SOURCE)


def test_exact_profile_does_not_claim_training_acceptance(monkeypatch):
    node = {"host": "worker@host1", "container": "cpu", "image": IMAGE}
    config = {
        "version": 1,
        "profile": "linux-amd64-cpu-gloo-v1",
        "image": IMAGE,
        "implementation_sha256": SOURCE,
        "nodes": {"one": node, "two": {**node, "host": "worker@host2"}},
    }
    monkeypatch.setattr(m, "probe", lambda _, **kwargs: report())
    x = m.preflight(config)
    assert x["status"] == "PASS_RUNTIME_COMPATIBILITY_ONLY" and "training" not in x


def test_duplicate_endpoint_rejected_before_any_remote_probe(monkeypatch):
    node = {"host": "worker@host", "container": "cpu", "image": IMAGE}
    monkeypatch.setattr(
        m, "probe", lambda _: pytest.fail("must reject before remote access")
    )
    with pytest.raises(ValueError, match="duplicate"):
        m.preflight(
            {
                "version": 1,
                "profile": "linux-amd64-cpu-gloo-v1",
                "image": IMAGE,
                "implementation_sha256": SOURCE,
                "nodes": {"one": node, "two": node},
            }
        )


@pytest.mark.parametrize(
    "host", ["-oProxyCommand=evil", "user@host;evil", "user@$(evil)", "host"]
)
def test_operator_host_is_not_a_shell_program(host):
    with pytest.raises(ValueError, match="user@host"):
        m.ssh_command({"host": host}, ["docker", "inspect", "cpu"])


@pytest.mark.parametrize("mismatch", ["image", "replacement", "stopped"])
def test_probe_rejects_container_substitution(tmp_path, mismatch):
    import json
    from types import SimpleNamespace

    known = tmp_path / "known_hosts"
    known.write_text("fixture")
    node = {
        "host": "user@host",
        "known_hosts": str(known),
        "docker": "/usr/bin/docker",
        "container": "cpu",
        "image": IMAGE,
        "pythonpath": "/source/fl",
    }
    before = {"Id": "original", "Image": IMAGE, "State": {"Running": True}}
    after = deepcopy(before)
    if mismatch == "replacement":
        after["Id"] = "replacement"
    if mismatch == "stopped":
        after["State"]["Running"] = False
    responses = iter(
        [
            before,
            "sha256:" + "c" * 64 if mismatch == "image" else IMAGE,
            report(),
            after,
        ]
    )

    def runner(*a, **kw):
        return SimpleNamespace(stdout=json.dumps(next(responses)))

    with pytest.raises(ValueError):
        m.probe(node, runner=runner)


@pytest.mark.parametrize(
    "daemon,image,permitted",
    [
        ({"os": "linux", "arch": "aarch64"}, {"os": "linux", "arch": "amd64"}, False),
        ({"os": "linux"}, {"os": "linux", "arch": "amd64"}, False),
        ({"os": "linux", "arch": "x86_64"}, {"os": "linux", "arch": "arm64"}, False),
        ({"os": "linux", "arch": "x86_64"}, {"os": "linux", "arch": "amd64"}, True),
    ],
)
def test_funded_probe_checks_actual_executor_socket(tmp_path, daemon, image, permitted):
    import json
    from types import SimpleNamespace

    known = tmp_path / "known_hosts"
    known.touch()
    node = {
        "host": "worker@vm",
        "known_hosts": str(known),
        "docker": "/usr/bin/docker",
        "container": "probe",
        "image": IMAGE,
        "pythonpath": "/opt/flchain",
    }
    container = {"Id": "running", "Image": IMAGE, "State": {"Running": True}}
    responses = iter([daemon, image, container, IMAGE, report(), container])
    commands = []

    def runner(argv, **kwargs):
        commands.append(argv[-1])
        assert argv[-1].startswith(
            "/usr/bin/docker --host=unix:///var/run/docker.sock "
        )
        return SimpleNamespace(stdout=json.dumps(next(responses)))

    if permitted:
        observed = m.probe(node, runner=runner, funded=True)
        assert (
            observed["docker_daemon"] == daemon and observed["image_platform"] == image
        )
    else:
        with pytest.raises(ValueError, match="funded CPU gang requires"):
            m.probe(node, runner=runner, funded=True)
        assert not any(" exec " in cmd for cmd in commands)


def test_executor_cli_can_reject_before_a_contract_exists(tmp_path, monkeypatch):
    import json

    config = tmp_path / "runtime.json"
    report_path = tmp_path / "result.json"
    node = {"host": "user@mini", "container": "cpu", "image": IMAGE}
    config.write_text(
        json.dumps(
            {
                "version": 1,
                "profile": "linux-amd64-cpu-gloo-v1",
                "image": IMAGE,
                "implementation_sha256": SOURCE,
                "nodes": {"mini": node, "wsl": {**node, "host": "user@wsl"}},
            }
        )
    )

    def incompatible(node, *, funded):
        assert funded
        raise ValueError("incompatible Docker daemon")

    monkeypatch.setattr(m, "probe", incompatible)
    monkeypatch.setattr(
        m.sys,
        "argv",
        [
            "preflight",
            "--config",
            str(config),
            "--report",
            str(report_path),
            "--check-executor",
        ],
    )
    with pytest.raises(ValueError, match="incompatible Docker daemon"):
        m.main()
    result = json.loads(report_path.read_text())
    assert result["status"] == "REJECTED"
    assert result["phase"] == "funded_executor_preflight"
