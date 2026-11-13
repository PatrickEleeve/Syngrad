"""Network policy command/probe tests, not overlay hardware acceptance."""

from dataclasses import replace
import json
from types import SimpleNamespace

import pytest

import flchain_fl.compute_executor as executor
from flchain_fl.compute_executor import (
    DockerCapabilities,
    DockerOCIBackend,
    ExecutionLease,
    ExecutionSpec,
    PrivateIslandNetwork,
)
from flchain_fl.compute_distributed import IslandTrainingPolicy, rendezvous_endpoint


def fixture(tmp_path):
    inputs, outputs = tmp_path / "in", tmp_path / "out"
    inputs.mkdir()
    outputs.mkdir()
    policy = PrivateIslandNetwork(
        "reviewed-island",
        ("10.45.0.0/24",),
        "island",
        "a" * 64,
        100,
        30,
        "10.45.0.2",
        "overlay",
        "abcdefghijklmnopqrstuvwxy",
        "10.45.0.3",
    )
    spec = ExecutionSpec(
        "fixture@sha256:" + "a" * 64,
        ("/reviewed",),
        1,
        64,
        inputs,
        outputs,
        network_policy=policy,
    )
    lease = ExecutionLease("r", 1, 120, 130, True)
    backend = DockerOCIBackend(
        DockerCapabilities(True, True, False, True),
        workspace_root=tmp_path,
        runner=lambda *a, **k: SimpleNamespace(stdout="", returncode=0),
        clock=lambda: 100,
    )
    return backend, spec, lease


def observed(policy):
    return {
        "Name": policy.network_name,
        "Id": policy.network_id,
        "Driver": "overlay",
        "Scope": "swarm",
        "Internal": True,
        "Attachable": True,
        "Options": {"encrypted": ""},
        "IPAM": {"Config": [{"Subnet": "10.45.0.0/24"}]},
    }


def test_reviewed_overlay_explicit_device_ip_and_node_names(tmp_path):
    backend, spec, lease = fixture(tmp_path)
    command = backend.build_command(spec, lease)
    assert "--network=reviewed-island" in command
    assert command[command.index("--ip") + 1] == "10.45.0.3"
    assert "--network=host" not in command
    assert (
        len(
            {
                backend.container_name(lease),
                backend.container_name(replace(lease, node_id="a")),
                backend.container_name(replace(lease, node_id="b")),
            }
        )
        == 3
    )


@pytest.mark.parametrize(
    "changes",
    [
        {"Internal": False},
        {"Attachable": False},
        {"Options": {}},
        {"Id": "another-network"},
        {"Scope": "local"},
        {"Driver": "bridge"},
        {"IPAM": {"Config": [{"Subnet": "10.46.0.0/24"}]}},
    ],
)
def test_actual_overlay_observation_must_match_pinned_encrypted_scope(
    tmp_path, monkeypatch, changes
):
    backend, spec, lease = fixture(tmp_path)
    info = {**observed(spec.network_policy), **changes}

    def run(*args, **kwargs):
        return SimpleNamespace(stdout=json.dumps(info), returncode=0)

    backend.runner = run
    monkeypatch.setattr(executor.subprocess, "run", run)
    with pytest.raises(PermissionError):
        backend._network(spec)


def test_actual_overlay_qualified_metadata_is_accepted(tmp_path, monkeypatch):
    backend, spec, lease = fixture(tmp_path)

    def run(*args, **kwargs):
        return SimpleNamespace(
            stdout=json.dumps(observed(spec.network_policy)), returncode=0
        )

    backend.runner = run
    monkeypatch.setattr(executor.subprocess, "run", run)
    assert backend._network(spec) == "reviewed-island"
    with pytest.raises(PermissionError):
        replace(
            spec.network_policy,
            allowed_subnets=("8.8.8.0/24",),
            rendezvous_address="8.8.8.8",
            local_address="8.8.8.9",
        ).validate(100)


def test_fresh_placement_proof_changes_evidence_not_runtime_compatibility(tmp_path):
    backend, spec, lease = fixture(tmp_path)
    refreshed = replace(
        spec,
        network_policy=replace(
            spec.network_policy,
            measured_at=99,
            evidence_sha256="b" * 64,
            local_address="10.45.0.4",
        ),
    )
    assert backend.environment_fingerprint(spec) != backend.environment_fingerprint(
        refreshed
    )
    assert backend.environment_fingerprint(
        spec, compatibility=True
    ) == backend.environment_fingerprint(refreshed, compatibility=True)


def test_ipv6_rendezvous_is_bracketed_and_private_nodes_have_exact_addresses():
    policy = IslandTrainingPolicy(
        "island",
        ("a", "b"),
        ("island", "island"),
        "gang",
        200,
        100,
        50,
        0.1,
        10000,
        "a" * 64,
        rendezvous_address="fd00::2",
        network_scope="private-island",
        allowed_private_cidrs=("fd00::/64",),
        docker_network="reviewed-island",
        interface="eth0",
        docker_network_driver="overlay",
        docker_network_id="abcdefghijklmnopqrstuvwxy",
        node_data_addresses=("fd00::2", "fd00::3"),
    )
    policy.validate(nodes=2, now=100)
    assert rendezvous_endpoint(policy) == "[fd00::2]:29500"
    with pytest.raises(PermissionError):
        replace(policy, node_data_addresses=()).validate(nodes=2, now=100)


def test_rank_bootstrap_uses_approved_ip_and_never_container_hostname():
    from types import SimpleNamespace
    from flchain_fl.compute_gang_transport import rank_command

    config = {"distributed": {"nodes": 2, "ranks_per_node": 1, "timeout_seconds": 30}}
    policy = IslandTrainingPolicy(
        "island",
        ("a", "b"),
        ("island", "island"),
        "gang",
        200,
        100,
        50,
        0.1,
        10000,
        "a" * 64,
    )
    loopback = rank_command(
        config, policy, SimpleNamespace(node_rank=1, session="1" * 32)
    )
    assert loopback[loopback.index("--local_addr") + 1] == "127.0.0.1"
    assert loopback[loopback.index("--module") + 1] == "flchain_fl.compute_distributed"
    generic = rank_command(
        dict(config, workload="general-lm-tiny-gpt2-gpu-v1"), policy,
        SimpleNamespace(node_rank=1, session="1" * 32),
    )
    assert generic[generic.index("--module") + 1:] == ["flchain_fl.compute_general_gpu"]
    private = replace(
        policy,
        rendezvous_address="10.45.0.2",
        network_scope="private-island",
        allowed_private_cidrs=("10.45.0.0/24",),
        docker_network="reviewed-island",
        interface="eth0",
        node_data_addresses=("10.45.0.2", "10.45.0.3"),
    )
    command = rank_command(
        config, private, SimpleNamespace(node_rank=1, session="1" * 32)
    )
    assert command[command.index("--local_addr") + 1] == "10.45.0.3"
    assert command[command.index("--rdzv_endpoint") + 1] == "10.45.0.2:29500"
