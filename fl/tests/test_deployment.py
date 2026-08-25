"""Deployment bundle generation for the multi-machine devnet (M1-D)."""

from __future__ import annotations

import json
import os

import pytest

from flchain_fl.deployment import (
    HostSpec,
    build_deployment,
    derive_peer_id,
    generate_node_key,
    parse_host_arg,
    write_deployment,
)


def _three_hosts() -> list[HostSpec]:
    return [
        HostSpec(
            name="machine-a",
            address="10.0.0.1",
            validator=True,
            aggregator=True,
            worker=True,
            verifier=True,
        ),
        HostSpec(
            name="machine-b",
            address="10.0.0.2",
            validator=True,
            worker=True,
            verifier=True,
        ),
        HostSpec(
            name="machine-c",
            address="devnet-c.example.com",
            validator=True,
            worker=True,
            verifier=True,
        ),
    ]


def test_peer_id_matches_substrate_dev_node_key():
    # Substrate's well-known dev node key 0x00..01 has a documented peer id
    # (hardcoded in docker-compose.yml bootnode multiaddrs).
    assert (
        derive_peer_id("0000000000000000000000000000000000000000000000000000000000000001")
        == "12D3KooWEyoppNCUx8Yx66oV9fJnriXwCcXwDDUA2kj6vnc6iDEp"
    )


def test_generated_keys_are_unique_and_derivable():
    keys = {generate_node_key() for _ in range(8)}
    assert len(keys) == 8
    for key in keys:
        assert derive_peer_id(key).startswith("12D3KooW")


def test_build_deployment_wires_bootnodes_authorities_and_roles():
    bundles = build_deployment(_three_hosts(), task_id=3)

    assert [b.authority_flag for b in bundles] == ["--alice", "--bob", "--charlie"]

    by_name = {b.spec.name: b for b in bundles}
    for bundle in bundles:
        args = bundle.env["FLCHAIN_NODE_EXTRA_ARGS"]
        assert "--node-key-file /keys/node.key" in args
        assert bundle.authority_flag in args
        # Bootnodes reference every OTHER host by its derived peer id.
        for other in bundles:
            addr = f"/p2p/{other.peer_id}"
            if other.spec.name == bundle.spec.name:
                assert addr not in args
            else:
                assert addr in args
        assert bundle.env["TASK_ID"] == "3"

    # DNS vs IP multiaddr protocols.
    a_args = by_name["machine-a"].env["FLCHAIN_NODE_EXTRA_ARGS"]
    assert "/ip4/10.0.0.2/tcp/30333/p2p/" in a_args
    assert "/dns/devnet-c.example.com/tcp/30333/p2p/" in a_args

    # Roles: one aggregator, everyone points at it, shared token.
    assert by_name["machine-a"].env["COMPOSE_PROFILES"] == "aggregator,worker,verifier"
    assert by_name["machine-b"].env["COMPOSE_PROFILES"] == "worker,verifier"
    tokens = {b.env["AGGREGATOR_AUTH_TOKEN"] for b in bundles}
    assert len(tokens) == 1
    for bundle in bundles:
        assert bundle.env["AGGREGATOR_URL"] == "10.0.0.1:8080"

    # Each worker host gets its own funded dev signer.
    signers = [by_name[n].env["CHAIN_SIGNER_URI"] for n in ("machine-a", "machine-b", "machine-c")]
    assert len(set(signers)) == 3
    verifier_signers = [
        by_name[n].env["VERIFIER_SIGNER_URI"]
        for n in ("machine-a", "machine-b", "machine-c")
    ]
    assert verifier_signers == ["//Alice", "//Bob", "//Charlie"]
    assert set(signers).isdisjoint(verifier_signers)
    assert all(bundle.env["CHAIN_ALLOW_DEV_KEYS"] == "1" for bundle in bundles)
    assert all(
        bundle.env["FLCHAIN_ALLOW_INSECURE_GRPC"] == "1" for bundle in bundles
    )


def test_build_deployment_declares_the_fixed_set_as_reserved_peers():
    # Every other host must appear as BOTH a bootnode (startup discovery) and a
    # reserved node (persistent redial) so a link dropped after a transient ban
    # self-heals instead of stranding the node at a reduced peer count.
    bundles = build_deployment(_three_hosts())
    for bundle in bundles:
        args = bundle.env["FLCHAIN_NODE_EXTRA_ARGS"]
        others = [b for b in bundles if b.spec.name != bundle.spec.name]
        assert args.count("--bootnodes ") == len(others)
        assert args.count("--reserved-nodes ") == len(others)
        reserved_addrs = [seg.split()[0] for seg in args.split("--reserved-nodes ")[1:]]
        for other in others:
            assert any(other.peer_id in addr for addr in reserved_addrs)
        # Generic discovery stays enabled: reserved is additive, not exclusive.
        assert "--reserved-only" not in args


def test_build_deployment_rejects_bad_topologies():
    with pytest.raises(ValueError, match="exactly one host"):
        build_deployment([HostSpec(name="solo", address="10.0.0.1")])
    hosts = _three_hosts()
    with pytest.raises(ValueError, match="genesis"):
        build_deployment(hosts + [HostSpec(name="machine-d", address="10.0.0.4", validator=True)])
    with pytest.raises(ValueError, match="unique"):
        build_deployment([hosts[0], hosts[0]])
    with pytest.raises(ValueError, match="requires a co-located validator"):
        HostSpec(
            name="verifier-only",
            address="10.0.0.9",
            validator=False,
            verifier=True,
        )


def test_write_deployment_layout_and_permissions(tmp_path):
    bundles = build_deployment(_three_hosts())
    out = write_deployment(bundles, tmp_path / "deploy")

    manifest = json.loads((out / "manifest.json").read_text())
    assert [entry["name"] for entry in manifest] == ["machine-a", "machine-b", "machine-c"]
    assert all("node_key" not in entry for entry in manifest)  # no secrets in manifest
    assert all(entry["verifier"] is True for entry in manifest)

    for bundle in bundles:
        key_path = out / bundle.spec.name / "node.key"
        env_path = out / bundle.spec.name / ".env"
        # Hex key with no trailing newline (substrate --node-key-file format).
        content = key_path.read_text()
        assert content == bundle.node_key and not content.endswith("\n")
        # Windows ACLs do not expose POSIX chmod bits through ``st_mode``.
        if os.name != "nt":
            assert key_path.stat().st_mode & 0o777 == 0o600
            assert env_path.stat().st_mode & 0o777 == 0o600
        env_text = env_path.read_text()
        assert f"FLCHAIN_NODE_NAME=flchain-{bundle.spec.name}" in env_text
        assert derive_peer_id(content) == bundle.peer_id


def test_parse_host_arg_roles_and_defaults():
    spec = parse_host_arg("machine-a=10.0.0.1:vawr")
    assert (spec.validator, spec.aggregator, spec.worker, spec.verifier) == (
        True,
        True,
        True,
        True,
    )
    spec = parse_host_arg("machine-b=devnet-b.example.com")
    assert (spec.validator, spec.aggregator, spec.worker, spec.verifier) == (
        True,
        False,
        False,
        False,
    )
    with pytest.raises(ValueError):
        parse_host_arg("no-equals-sign")
    with pytest.raises(ValueError):
        parse_host_arg("Bad_Name=10.0.0.1")
