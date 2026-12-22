"""Multi-machine devnet deployment bundles (M1).

Generates everything each physical host needs to join a private multi-machine
devnet with `docker/docker-compose.host.yml`:

- a unique libp2p node key per host (ed25519), with the peer id derived
  locally so every host's ``.env`` can list the *other* hosts as bootnode
  *and* reserved-node multiaddrs — no chicken-and-egg "start once to learn
  the peer id" step, and the fixed set is redialed persistently so a dropped
  link self-heals;
- the authority flag mapping onto the ``local`` chain spec's genesis Aura set
  (Alice / Bob / Charlie) for validator hosts;
- role wiring: which host runs the aggregator, where workers point, and a
  shared aggregator auth token; verifier sidecars use their co-located
  validator's dev account while worker accounts are allocated without nonce
  collisions.

This targets the *devnet* milestone: dev Aura authorities on a private
network with unique node keys and real addresses. A public testnet replaces
the dev authorities with a custom chain spec + keystore provisioning
(documented in docs/DEPLOYMENT.md as the M2 follow-up).
"""

from __future__ import annotations

import hashlib
import ipaddress
import json
import os
import re
import secrets
from dataclasses import dataclass, field
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

# The `local` chain spec's genesis Aura authority set, in slot order. A
# private devnet host claims one of these; more validators than genesis
# authorities cannot author blocks and is a configuration error.
LOCAL_SPEC_AUTHORITY_FLAGS = ("--alice", "--bob", "--charlie")

# Funded dev accounts assigned to worker hosts in order (devnet only): each
# worker needs its own chain identity to bond stake and sign commitments.
# //Alice is deliberately NOT a worker signer: it is the devnet sudo key and
# the operator loop's default signer (auditor_settle_loop.py), and a worker
# sharing it produces constant nonce-collision noise ("Priority is too low")
# — observed live during the M1 soak (docs/SOAK_M1_RESULTS.md §7.5).
DEV_WORKER_SIGNER_URIS = ("//Bob", "//Charlie", "//Dave", "//Eve", "//Ferdie")
DEV_VALIDATOR_SIGNER_BY_FLAG = {
    "--alice": "//Alice",
    "--bob": "//Bob",
    "--charlie": "//Charlie",
}

DEFAULT_P2P_PORT = 30333
DEFAULT_RPC_PORT = 9944
DEFAULT_AGGREGATOR_PORT = 8080

_HOST_NAME_RE = re.compile(r"^[a-z0-9][a-z0-9-]{0,62}$")
_ENV_KEY_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")

_BASE58_ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"


def _base58_encode(data: bytes) -> str:
    value = int.from_bytes(data, "big")
    encoded = ""
    while value:
        value, remainder = divmod(value, 58)
        encoded = _BASE58_ALPHABET[remainder] + encoded
    # Leading zero bytes map to leading '1's.
    for byte in data:
        if byte != 0:
            break
        encoded = "1" + encoded
    return encoded or "1"


def generate_node_key() -> str:
    """A fresh 32-byte ed25519 libp2p node key, hex-encoded (no 0x prefix)."""
    return secrets.token_bytes(32).hex()


def derive_peer_id(node_key_hex: str) -> str:
    """Derive the libp2p peer id for a hex-encoded ed25519 node key.

    Matches Substrate's node identity: the peer id is the identity multihash
    of the protobuf-encoded ed25519 public key, base58btc-encoded
    (the familiar ``12D3KooW...`` form).
    """
    raw = bytes.fromhex(node_key_hex.removeprefix("0x"))
    if len(raw) != 32:
        raise ValueError("node key must be exactly 32 bytes of hex")
    public = (
        Ed25519PrivateKey.from_private_bytes(raw)
        .public_key()
        .public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    )
    # libp2p protobuf PublicKey{ Type: Ed25519 (field 1), Data (field 2) }
    protobuf = b"\x08\x01\x12\x20" + public
    # identity multihash: code 0x00, length, digest = the protobuf itself
    multihash = bytes([0x00, len(protobuf)]) + protobuf
    return _base58_encode(multihash)


@dataclass(frozen=True)
class HostSpec:
    """One physical machine in the devnet."""

    name: str
    address: str  # public IP or DNS name reachable by the other hosts
    validator: bool = True
    aggregator: bool = False
    worker: bool = False
    verifier: bool = False
    p2p_port: int = DEFAULT_P2P_PORT
    rpc_port: int = DEFAULT_RPC_PORT

    def __post_init__(self) -> None:
        if not _HOST_NAME_RE.match(self.name):
            raise ValueError(
                f"host name {self.name!r} must be lowercase alphanumeric/hyphen (DNS-safe)"
            )
        if not self.address:
            raise ValueError(f"host {self.name}: address is required")
        if any(ch.isspace() or ord(ch) < 32 or ord(ch) == 127 for ch in self.address):
            raise ValueError(
                f"host {self.name}: address must not contain whitespace or control characters"
            )
        if not (0 < self.p2p_port < 65536 and 0 < self.rpc_port < 65536):
            raise ValueError(f"host {self.name}: port out of range")
        if self.verifier and not self.validator:
            raise ValueError(
                f"host {self.name}: the devnet verifier role requires a co-located "
                "validator identity"
            )
        if not (self.validator or self.aggregator or self.worker or self.verifier):
            raise ValueError(f"host {self.name}: at least one role is required")


@dataclass
class HostBundle:
    """Everything one host needs: its secrets and its ``.env``."""

    spec: HostSpec
    node_key: str
    peer_id: str
    authority_flag: str | None
    env: dict[str, str] = field(default_factory=dict)


def _bootnode_multiaddr(spec: HostSpec, peer_id: str) -> str:
    try:
        ip = ipaddress.ip_address(spec.address)
        protocol = "ip6" if ip.version == 6 else "ip4"
    except ValueError:
        protocol = "dns"
    return f"/{protocol}/{spec.address}/tcp/{spec.p2p_port}/p2p/{peer_id}"


def _format_host_port(address: str, port: int) -> str:
    try:
        if ipaddress.ip_address(address).version == 6:
            return f"[{address}]:{port}"
    except ValueError:
        pass
    return f"{address}:{port}"


def build_deployment(
    hosts: list[HostSpec],
    *,
    chain_spec: str = "local",
    aggregator_port: int = DEFAULT_AGGREGATOR_PORT,
    aggregator_auth_token: str | None = None,
    task_id: int = 0,
) -> list[HostBundle]:
    """Generate per-host bundles for a private multi-machine devnet."""
    if chain_spec != "local":
        raise ValueError(
            f"unsupported chain_spec {chain_spec!r}: devnet deployment bundles "
            "only support chain_spec='local'"
        )
    if not hosts:
        raise ValueError("at least one host is required")
    names = [host.name for host in hosts]
    if len(set(names)) != len(names):
        raise ValueError("host names must be unique")
    validators = [host for host in hosts if host.validator]
    if len(validators) > len(LOCAL_SPEC_AUTHORITY_FLAGS):
        raise ValueError(
            f"the `local` chain spec has {len(LOCAL_SPEC_AUTHORITY_FLAGS)} genesis "
            f"authorities but {len(validators)} validator hosts were requested; "
            "extra hosts must join as non-validators (validator=False)"
        )
    aggregators = [host for host in hosts if host.aggregator]
    if len(aggregators) != 1:
        raise ValueError("exactly one host must run the aggregator")
    aggregator_host = aggregators[0]
    verifier_signer_by_host: dict[str, str] = {}
    authority_index = 0
    for host in hosts:
        if not host.validator:
            continue
        authority_flag = LOCAL_SPEC_AUTHORITY_FLAGS[authority_index]
        authority_index += 1
        if host.verifier:
            verifier_signer_by_host[host.name] = DEV_VALIDATOR_SIGNER_BY_FLAG[
                authority_flag
            ]

    # A worker and verifier using the same dev account from different
    # processes race the account nonce. Allocate workers only from the funded
    # dev identities that are not already assigned to a verifier sidecar.
    worker_signer_pool = tuple(
        signer
        for signer in DEV_WORKER_SIGNER_URIS
        if signer not in set(verifier_signer_by_host.values())
    )
    workers = [host for host in hosts if host.worker]
    if len(workers) > len(worker_signer_pool):
        raise ValueError(
            f"at most {len(worker_signer_pool)} worker hosts are supported with this "
            "verifier topology (one non-colliding funded dev account each)"
        )
    worker_signer_by_host = {
        host.name: worker_signer_pool[index] for index, host in enumerate(workers)
    }

    # Devnet ONLY: one shared aggregator auth token is embedded in every host's
    # .env so workers can reach the aggregator. This is a private-devnet
    # convenience; production must issue per-worker credentials over a secure
    # channel (docs/DEPLOYMENT.md M2) — a leaked devnet token would expose the
    # aggregator to any host that reads a .env.
    auth_token = aggregator_auth_token or secrets.token_urlsafe(32)
    if any(ch in auth_token for ch in ("\n", "\r", "\x00")):
        raise ValueError("aggregator_auth_token must not contain newlines or NUL bytes")

    bundles: list[HostBundle] = []
    authority_index = 0
    for host in hosts:
        node_key = generate_node_key()
        authority_flag = None
        if host.validator:
            authority_flag = LOCAL_SPEC_AUTHORITY_FLAGS[authority_index]
            authority_index += 1
        bundles.append(
            HostBundle(
                spec=host,
                node_key=node_key,
                peer_id=derive_peer_id(node_key),
                authority_flag=authority_flag,
            )
        )

    for bundle in bundles:
        spec = bundle.spec
        peer_multiaddrs = [
            _bootnode_multiaddr(other.spec, other.peer_id)
            for other in bundles
            if other.spec.name != spec.name
        ]
        # ``--bootnodes`` only seeds initial peer discovery; Substrate does not
        # keep redialing a bootnode whose link later drops. On a small fixed
        # devnet a link lost to a transient ban (e.g. the clock-skew bans seen
        # on the heterogeneous macOS+Windows fleet) or a partition then never
        # re-forms, leaving the node stuck at a reduced peer count. Declaring
        # every other host ``--reserved-nodes`` as well marks them PERSISTENT
        # peers that Substrate continuously redials and exempts from peer-slot
        # limits, so the fixed mesh self-heals. Reserved is ADDITIVE to
        # bootnodes and we intentionally do NOT set ``--reserved-only`` (that
        # would disable generic discovery and break if an address changes).
        bootnodes = " ".join(f"--bootnodes {addr}" for addr in peer_multiaddrs)
        reserved = " ".join(f"--reserved-nodes {addr}" for addr in peer_multiaddrs)
        extra_args = "--node-key-file /keys/node.key"
        if bundle.authority_flag:
            extra_args = f"{bundle.authority_flag} {extra_args}"
        if bootnodes:
            extra_args = f"{extra_args} {bootnodes}"
        if reserved:
            extra_args = f"{extra_args} {reserved}"

        profiles = []
        if spec.aggregator:
            profiles.append("aggregator")
        if spec.worker:
            profiles.append("worker")
        if spec.verifier:
            profiles.append("verifier")

        env: dict[str, str] = {
            "FLCHAIN_HOST_NAME": spec.name,
            "FLCHAIN_CHAIN_SPEC": chain_spec,
            "FLCHAIN_NODE_NAME": f"flchain-{spec.name}",
            # Dev Aura authorities on a private network: this is the devnet
            # milestone, not production; the node entrypoint's production
            # preflight intentionally rejects this configuration.
            "FLCHAIN_DEPLOYMENT_MODE": "devnet",
            "FLCHAIN_NODE_EXTRA_ARGS": extra_args,
            "FLCHAIN_P2P_PORT": str(spec.p2p_port),
            "FLCHAIN_RPC_PORT": str(spec.rpc_port),
            # Multi-machine hosts must accept peers from the network; the
            # deployment guide requires a firewall in front of these binds.
            "FLCHAIN_P2P_BIND_HOST": "0.0.0.0",
            "FLCHAIN_RPC_BIND_HOST": "127.0.0.1",
            "FLCHAIN_ALLOW_PUBLIC_BIND": "1",
            "COMPOSE_PROFILES": ",".join(profiles) if profiles else "",
            "AGGREGATOR_AUTH_TOKEN": auth_token,
            "AGGREGATOR_URL": _format_host_port(
                aggregator_host.address, aggregator_port
            ),
            "CHAIN_RPC_URL": "ws://node:9944",
            "TASK_ID": str(task_id),
            "WORKER_ID": f"worker-{spec.name}",
            # The generated bundle is explicitly a private devnet. Keeping
            # this opt-in in the generated secret env (rather than as a
            # compose default) prevents accidental production dev-key use.
            "CHAIN_ALLOW_DEV_KEYS": "1",
            "FLCHAIN_ALLOW_INSECURE_GRPC": "1",
        }
        if spec.worker:
            env["CHAIN_SIGNER_URI"] = worker_signer_by_host[spec.name]
            # Devnet ONLY: //Alice is the `local` chain spec's well-known dev
            # sudo key. The production entrypoint refuses public dev-phrase
            # keys (CHAIN_ALLOW_DEV_KEYS != 1) and requires a real
            # mnemonic/seed CHAIN_SUDO_URI — never write a dev phrase into a
            # production .env.
            env["CHAIN_SUDO_URI"] = "//Alice"
        if spec.verifier:
            env["VERIFIER_SIGNER_URI"] = verifier_signer_by_host[spec.name]
        if spec.aggregator:
            env["FLCHAIN_AGGREGATOR_PORT"] = str(aggregator_port)
            env["FLCHAIN_AGGREGATOR_BIND_HOST"] = "0.0.0.0"
        bundle.env = env
    return bundles


def _render_env(env: dict[str, str]) -> str:
    lines = [
        "# Generated by scripts/gen_deployment.py — per-host devnet config.",
        "# Contains the shared aggregator auth token: keep private (mode 0600).",
    ]
    for key, value in env.items():
        if not isinstance(key, str) or not _ENV_KEY_RE.match(key):
            raise ValueError(f"invalid .env key: {key!r}")
        if not isinstance(value, str) or any(ch in value for ch in ("\n", "\r", "\x00")):
            raise ValueError(
                f"invalid .env value for {key}: newlines and NUL bytes are forbidden"
            )
        lines.append(f"{key}={value}")
    return "\n".join(lines) + "\n"


def _write_private_text(path: Path, content: str) -> None:
    """Create or truncate a secret file atomically with mode 0600."""
    flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    fd = os.open(path, flags, 0o600)
    try:
        if os.name != "nt":
            os.fchmod(fd, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as handle:
            fd = -1
            handle.write(content)
    finally:
        if fd != -1:
            os.close(fd)


def write_deployment(bundles: list[HostBundle], out_dir: str | Path) -> Path:
    """Write one directory per host plus a deployment manifest.

    Layout::

        <out>/<host>/node.key   # ed25519 node key (0600)
        <out>/<host>/.env       # compose env for docker-compose.host.yml (0600)
        <out>/manifest.json     # names, addresses, peer ids, roles (no secrets)
    """
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    manifest = []
    for bundle in bundles:
        host_dir = out / bundle.spec.name
        host_dir.mkdir(parents=True, exist_ok=True)
        key_path = host_dir / "node.key"
        # No trailing newline: substrate reads --node-key-file as hex text.
        _write_private_text(key_path, bundle.node_key)
        env_path = host_dir / ".env"
        _write_private_text(env_path, _render_env(bundle.env))
        manifest.append(
            {
                "name": bundle.spec.name,
                "address": bundle.spec.address,
                "peer_id": bundle.peer_id,
                "validator": bundle.spec.validator,
                "authority_flag": bundle.authority_flag,
                "aggregator": bundle.spec.aggregator,
                "worker": bundle.spec.worker,
                "verifier": bundle.spec.verifier,
                "p2p_port": bundle.spec.p2p_port,
                "node_key_sha256": hashlib.sha256(bundle.node_key.encode()).hexdigest(),
            }
        )
    manifest_path = out / "manifest.json"
    manifest_path.write_text(json.dumps(manifest, indent=2) + "\n")
    return out


def parse_host_arg(raw: str) -> HostSpec:
    """Parse ``name=address[:roles]`` where roles ⊆ {v,a,w,r} (default v).

    Examples: ``machine-a=10.0.0.1:vawr`` (validator+aggregator+worker+verifier),
    ``machine-c=devnet-c.example.com:vwr``, ``machine-d=[2001:db8::a]:vawr``,
    ``machine-e=2001:db8::a``.
    """
    if "=" not in raw:
        raise ValueError(f"host spec {raw!r} must look like name=address[:roles]")
    name, rest = raw.split("=", 1)
    rest = rest.strip()
    roles = "v"
    address = rest
    if rest.startswith("["):
        closing = rest.find("]")
        if closing == -1:
            raise ValueError(f"host spec {raw!r} has an unclosed '['")
        address = rest[1:closing]
        tail = rest[closing + 1 :]
        if tail:
            if (
                not tail.startswith(":")
                or not tail[1:]
                or not set(tail[1:]) <= {"v", "a", "w", "r"}
            ):
                raise ValueError(
                    f"host spec {raw!r} has invalid roles suffix {tail!r}"
                )
            roles = tail[1:]
    else:
        is_bare_ip = False
        try:
            ipaddress.ip_address(rest)
            is_bare_ip = True
        except ValueError:
            is_bare_ip = False
        if not is_bare_ip and ":" in rest:
            candidate_address, candidate_roles = rest.rsplit(":", 1)
            if candidate_roles and set(candidate_roles) <= {"v", "a", "w", "r"}:
                if ":" not in candidate_address:
                    address, roles = candidate_address, candidate_roles
                else:
                    try:
                        ipaddress.ip_address(candidate_address)
                        address, roles = candidate_address, candidate_roles
                    except ValueError:
                        pass
    return HostSpec(
        name=name.strip(),
        address=address.strip(),
        validator="v" in roles,
        aggregator="a" in roles,
        worker="w" in roles,
        verifier="r" in roles,
    )
