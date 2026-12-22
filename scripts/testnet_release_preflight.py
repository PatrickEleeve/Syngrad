#!/usr/bin/env python3
"""Rehearse the public-testnet node image using disposable keys and an isolated Docker network."""

import argparse
import hashlib
import json
from pathlib import Path
import re
import subprocess
import sys
import time
import uuid

from testnet_governance_rehearsal import GovernanceChecks, governed_spec, new_signer


def docker(*args, data=None, check=True):
    return subprocess.run(
        ["docker", *args],
        input=data,
        text=True,
        capture_output=True,
        check=check,
        timeout=150,
    )


def rpc(container, method, *params):
    request = json.dumps(
        {"jsonrpc": "2.0", "id": 1, "method": method, "params": params}
    )
    response = docker(
        "exec",
        container,
        "curl",
        "--fail",
        "--silent",
        "--max-time",
        "3",
        "-H",
        "Content-Type: application/json",
        "-d",
        request,
        "http://127.0.0.1:9944",
    )
    return json.loads(response.stdout)["result"]


def wait_for_finality(containers, minimum, expected_peers):
    deadline = time.monotonic() + 150
    while time.monotonic() < deadline:
        try:
            snapshots = []
            for container in containers:
                finalized = rpc(container, "chain_getFinalizedHead")
                header = rpc(container, "chain_getHeader", finalized)
                snapshots.append(
                    {
                        "genesis": rpc(container, "chain_getBlockHash", 0),
                        "height": int(header["number"], 16),
                        "peers": rpc(container, "system_health")["peers"],
                    }
                )
            if all(
                item["height"] >= minimum and item["peers"] >= 1 for item in snapshots
            ):
                if snapshots[0]["peers"] >= expected_peers:
                    for container, item in zip(containers, snapshots, strict=True):
                        item["finalized_at_gate"] = rpc(
                            container, "chain_getBlockHash", minimum
                        )
                    if (
                        len({item["genesis"] for item in snapshots}) == 1
                        and len({item["finalized_at_gate"] for item in snapshots}) == 1
                    ):
                        return snapshots
        except (subprocess.SubprocessError, KeyError, ValueError, TypeError):
            pass
        time.sleep(2)
    raise RuntimeError(f"network did not agree on finalized block {minimum}")


def rehearse(image, evidence, old_sudo, *, council=(), safety=()):
    prefix = f"release-testnet-{uuid.uuid4().hex[:10]}"
    containers = [
        f"{prefix}-{name}"
        for name in ("boot", "validator-0", "validator-1", "validator-2")
    ]
    volumes = [f"{name}-data" for name in containers]
    evidence.mkdir(parents=True, exist_ok=True)
    governed = bool(council)
    spec = evidence / "chain-raw.json"
    spec_mount = f"{spec}:/spec/chain-raw.json:ro"

    def key(scheme):
        output = docker(
            "run",
            "--rm",
            "--network",
            "none",
            image,
            "key",
            "generate",
            "--scheme",
            scheme,
            "--output-type",
            "json",
        )
        value = json.loads(output.stdout)
        public = value["publicKey"]
        if not re.fullmatch(r"0x[0-9a-fA-F]{64}", public):
            raise ValueError("node key command did not return a 32-byte public key")
        return public, value["secretPhrase"]

    def utility(volume, *command, mount_spec=False, data=None):
        mounts = ["-v", f"{volume}:/data"]
        if mount_spec:
            mounts.extend(["-v", spec_mount])
        return docker(
            "run",
            "--rm",
            "-i",
            "--network",
            "none",
            "-e",
            "FLCHAIN_UMASK=077",
            *mounts,
            image,
            *command,
            data=data,
        )

    def start(container, volume, authority=False):
        args = [
            "run",
            "-d",
            "--name",
            container,
            "--network",
            prefix,
            "-e",
            "FLCHAIN_DEPLOYMENT_MODE=production",
            "-e",
            "FLCHAIN_UMASK=077",
        ]
        if not authority:
            # Bootnode exposes RPC only inside the isolated --internal Docker
            # network so GovernanceChecks can reach ws://<container-ip>:9944.
            args.extend(["-e", "FLCHAIN_ALLOW_PUBLIC_BIND=1"])
        args.extend(
            [
                "-v",
                f"{volume}:/data",
                "-v",
                spec_mount,
                image,
                "--chain",
                "/spec/chain-raw.json",
                "--base-path",
                "/data",
                "--node-key-file",
                "/data/p2p.key",
                "--name",
                container,
                "--listen-addr",
                "/ip4/0.0.0.0/tcp/30333",
                "--rpc-methods",
                "Safe",
                "--rpc-port",
                "9944",
                "--no-telemetry",
                "--no-prometheus",
                "--no-mdns",
                "--allow-private-ip",
                "--discover-local",
            ]
        )
        if authority:
            args.append("--validator")
        else:
            args.append("--rpc-external")
        docker(*args)

    docker("network", "create", "--internal", prefix)
    try:
        peers = []
        for volume in volumes:
            generated = utility(
                volume, "key", "generate-node-key", "--file", "/data/p2p.key"
            )
            ids = re.findall(r"12D3Koo[1-9A-HJ-NP-Za-km-z]+", generated.stderr)
            if len(ids) != 1:
                raise RuntimeError("node key command did not report one peer ID")
            peers.append(ids[0])
        if len(set(peers)) != len(peers):
            raise RuntimeError("repeated node peer identity")

        sudo = "0x" + old_sudo.public_key.hex()
        validators, secrets = [], []
        for _ in containers[1:]:
            account, _ = key("sr25519")
            aura, aura_phrase = key("sr25519")
            grandpa, grandpa_phrase = key("ed25519")
            validators.append(
                {
                    "account_id": account,
                    "aura_public_key": aura,
                    "grandpa_public_key": grandpa,
                }
            )
            secrets.append((aura_phrase, grandpa_phrase))

        boot = f"/dns4/{containers[0]}/tcp/30333/p2p/{peers[0]}"
        flags = [
            "-e",
            f"FLCHAIN_TESTNET_SUDO_ACCOUNT_ID={sudo}",
            "-e",
            f"FLCHAIN_TESTNET_VALIDATORS_JSON={json.dumps(validators)}",
            "-e",
            f"FLCHAIN_BOOTNODES={boot}",
        ]
        plain_args = ("run", "--rm", "--network", "none", *flags)
        command = (image, "build-spec", "--chain", "testnet")
        if governed:
            document = json.loads(docker(*plain_args, *command).stdout)
            plain = evidence / "governed-spec-input.json"
            plain.write_text(json.dumps(governed_spec(document, council, safety)))
            plain_args = (
                "run",
                "--rm",
                "--network",
                "none",
                "-v",
                f"{plain}:/spec/input.json:ro",
            )
            command = (image, "build-spec", "--chain", "/spec/input.json")
        raw = docker(*plain_args, *command, "--raw").stdout
        if raw != docker(*plain_args, *command, "--raw").stdout:
            raise RuntimeError(
                "raw genesis differs across builds with the same public inputs"
            )
        parsed = json.loads(raw)
        if parsed["chainType"] != "Live" or parsed["bootNodes"] != [boot]:
            raise RuntimeError(
                "raw spec does not bind the expected Live chain and bootnode"
            )
        invalid = docker(
            "run",
            "--rm",
            "--network",
            "none",
            *flags,
            "-e",
            "FLCHAIN_TESTNET_SUDO_SEED=unused",
            image,
            "build-spec",
            "--chain",
            "testnet",
            "--raw",
            check=False,
        )
        if invalid.returncode == 0 or "must not be combined" not in invalid.stderr:
            raise RuntimeError("public and legacy identity inputs did not fail closed")

        spec.write_text(raw)
        checker = Path(__file__).with_name("check_prod_spec.py")
        strict = subprocess.run(
            [sys.executable, str(checker), str(spec)], capture_output=True, text=True
        )
        (evidence / "genesis-check.log").write_text(strict.stdout + strict.stderr)
        if (
            strict.returncode == 0
            or "seed provenance placeholder" not in strict.stdout + strict.stderr
        ):
            raise RuntimeError(
                "strict genesis check did not reject the uncalibrated seed policy"
            )
        if governed:
            if (
                "activation requires separate production governance approval"
                not in strict.stdout + strict.stderr
            ):
                raise RuntimeError(
                    "production genesis check did not reject rehearsal governance"
                )
        else:
            subprocess.run(
                [sys.executable, str(checker), "--allow-seed-audit-policy", str(spec)],
                check=True,
            )

        for volume, key_pair in zip(volumes[1:], secrets, strict=True):
            for (scheme, kind), phrase in zip(
                (("sr25519", "aura"), ("ed25519", "gran")), key_pair, strict=True
            ):
                docker(
                    "run",
                    "--rm",
                    "-i",
                    "--network",
                    "none",
                    "-v",
                    f"{volume}:/data",
                    "--entrypoint",
                    "sh",
                    image,
                    "-ec",
                    "umask 077; cat > /data/session.suri",
                    data=phrase,
                )
                try:
                    utility(
                        volume,
                        "key",
                        "insert",
                        "--base-path",
                        "/data",
                        "--chain",
                        "/spec/chain-raw.json",
                        "--scheme",
                        scheme,
                        "--key-type",
                        kind,
                        "--suri",
                        "/data/session.suri",
                        mount_spec=True,
                    )
                finally:
                    docker(
                        "run",
                        "--rm",
                        "--network",
                        "none",
                        "-v",
                        f"{volume}:/data",
                        "--entrypoint",
                        "rm",
                        image,
                        "-f",
                        "/data/session.suri",
                    )

        for index, (container, volume) in enumerate(
            zip(containers, volumes, strict=True)
        ):
            start(container, volume, authority=index != 0)
        first = wait_for_finality(containers, minimum=2, expected_peers=3)
        if [rpc(container, "system_localPeerId") for container in containers] != peers:
            raise RuntimeError("running nodes did not use their provisioned P2P keys")
        for index, container in enumerate(containers):
            uid = docker(
                "exec", "--user", "flchain", container, "id", "-u"
            ).stdout.strip()
            status = docker("exec", container, "cat", "/proc/1/status").stdout
            process_uid = next(
                line.split()[1]
                for line in status.splitlines()
                if line.startswith("Uid:")
            )
            if uid == "0" or process_uid != uid:
                raise RuntimeError("node is not running as the unprivileged image user")
            files = ["/data/p2p.key"]
            if index != 0:
                key_path = f"/data/chains/{parsed['id']}/keystore"
                validator = validators[index - 1]
                files.extend(
                    [
                        f"{key_path}/61757261{validator['aura_public_key'][2:].lower()}",
                        f"{key_path}/6772616e{validator['grandpa_public_key'][2:].lower()}",
                    ]
                )
            for mode in docker(
                "exec", container, "stat", "-c", "%a", *files
            ).stdout.splitlines():
                if int(mode, 8) & 0o077:
                    raise RuntimeError("key file grants group or world access")

        # Recreate the bootnode with the same data volume, then require fresh finality.
        docker("rm", "-f", containers[0])
        start(containers[0], volumes[0])
        after = wait_for_finality(
            containers,
            minimum=max(item["height"] for item in first) + 2,
            expected_peers=3,
        )
        if rpc(containers[0], "system_localPeerId") != peers[0]:
            raise RuntimeError("bootnode peer identity changed on restart")
        address = docker(
            "inspect",
            "--format",
            "{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}",
            containers[0],
        ).stdout.strip()
        checks = GovernanceChecks(f"ws://{address}:9944")
        try:
            transactions = (
                checks.governed(old_sudo, council, safety)
                if governed
                else checks.baseline(old_sudo)
            )
        finally:
            (evidence / "governance-transactions.json").write_text(
                json.dumps(checks.transactions, indent=2) + "\n"
            )
            checks.api.close()
        (evidence / "result.json").write_text(
            json.dumps(
                {
                    "scope": "isolated testnet rehearsal with disposable identities",
                    "raw_spec_sha256": hashlib.sha256(raw.encode()).hexdigest(),
                    "strict_calibrated_genesis": "BLOCKED: seed audit policy",
                    "bootnode": boot,
                    "governance_active": governed,
                    "finalized_governance_checks": len(transactions),
                    "peer_ids": peers,
                    "initial_finality": first,
                    "post_restart_finality": after,
                    "image_id": docker(
                        "image", "inspect", "--format", "{{.Id}}", image
                    ).stdout.strip(),
                },
                indent=2,
            )
            + "\n"
        )
    finally:
        for container in containers:
            log = docker("logs", "--tail", "180", container, check=False)
            if log.returncode == 0:
                (evidence / f"{container}.log").write_text(log.stdout + log.stderr)
        docker("rm", "-f", *containers, check=False)
        docker("volume", "rm", *volumes, check=False)
        docker("network", "rm", prefix, check=False)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("image")
    parser.add_argument("evidence", type=Path)
    options = parser.parse_args()
    try:
        evidence = options.evidence.resolve()
        sudo = new_signer()
        rehearse(options.image, evidence / "sudo-baseline", sudo)
        rehearse(
            options.image,
            evidence / "governed-genesis",
            sudo,
            council=[new_signer() for _ in range(4)],
            safety=[new_signer() for _ in range(4)],
        )
    except subprocess.CalledProcessError as exc:
        # Subcommand output can contain key material.
        print(
            f"Preflight subprocess failed with exit {exc.returncode}: {exc.cmd[0]}",
            file=sys.stderr,
        )
        raise SystemExit(1) from None
