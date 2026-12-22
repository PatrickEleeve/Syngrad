"""Bounded Docker OCI adapter for admitted, trusted-provider CPU and exclusive GPU workloads.

Docker containers are not a strong sandbox for arbitrary hostile code. The
operator must attest backend capabilities; no automatic daemon discovery or
ambient credentials are passed into workloads. Chain authorization/fencing is
checked by the control plane before constructing ExecutionLease.

GPU allocation is whole-device exclusive among FLChain processes sharing the
same canonical workspace_root and journal on one host. All worker instances on
that host MUST share that root; this does not exclude unrelated host processes
or provide hard per-process VRAM partitions. MIG and GPU sharing are rejected.
"""

from __future__ import annotations

from dataclasses import dataclass, field
import hashlib
import fcntl
import os
from contextlib import contextmanager, nullcontext
import csv
import io
import ipaddress
import platform
import json
import math
from pathlib import Path
import re
import subprocess
import stat
import sqlite3
import threading
import time
from typing import Callable


def _architecture(value: str) -> str:
    normalized = {"x86_64": "amd64", "aarch64": "arm64"}.get(value, value)
    if normalized not in {"amd64", "arm64"}:
        raise ValueError("unsupported CPU architecture")
    return normalized


def _gpu_uuid(value: str) -> str:
    if not isinstance(value, str) or not re.fullmatch(
        r"GPU-[0-9a-fA-F]{8}(?:-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}", value
    ):
        raise ValueError(
            "explicit physical NVIDIA GPU UUID required; MIG/sharing unsupported"
        )
    return "GPU-" + value[4:].lower()


@dataclass(frozen=True)
class GPUDevice:
    index: int
    uuid: str
    model: str
    memory_mib: int
    driver_version: str
    mig_enabled: bool = False

    def __post_init__(self):
        object.__setattr__(self, "uuid", _gpu_uuid(self.uuid))
        if (
            type(self.index) is not int
            or self.index < 0
            or type(self.memory_mib) is not int
            or self.memory_mib <= 0
        ):
            raise ValueError("invalid measured GPU index or memory")
        if (
            not self.model
            or not self.driver_version
            or type(self.mig_enabled) is not bool
        ):
            raise ValueError("GPU model, driver and sharing state must be measured")


@dataclass(frozen=True)
class DockerCapabilities:
    linux: bool
    resource_limits: bool
    rootless: bool
    admitted_provider: bool
    architecture: str = field(default_factory=lambda: _architecture(platform.machine()))
    gpu_runtime: bool = False
    gpus: tuple[GPUDevice, ...] = ()
    measured_at: float = 0
    gpu_measurement_ttl: int = 30

    @classmethod
    def probe(
        cls,
        *,
        admitted_provider: bool,
        runner: Callable = subprocess.run,
        include_gpus: bool = False,
    ):
        result = runner(
            [
                "docker",
                "--host=unix:///var/run/docker.sock",
                "info",
                "--format",
                "{{json .}}",
            ],
            timeout=10,
            check=True,
            capture_output=True,
            text=True,
            env={"PATH": "/usr/local/bin:/usr/bin:/bin"},
        )
        info = json.loads(result.stdout)
        security = info.get("SecurityOptions", [])
        limits = all(
            info.get(name) is True
            for name in ("MemoryLimit", "SwapLimit", "CpuCfsQuota", "PidsLimit")
        )
        seccomp_options = [
            option
            for option in security
            if isinstance(option, str) and "seccomp" in option.lower()
        ]
        if (
            not seccomp_options
            or any("unconfined" in option.lower() for option in seccomp_options)
            or any(
                isinstance(option, str)
                and (
                    "seccomp=unconfined" in option.lower()
                    or "profile=unconfined" in option.lower()
                )
                for option in security
            )
        ):
            raise RuntimeError("Docker default seccomp profile required")
        devices = []
        gpu_runtime = "nvidia" in info.get("Runtimes", {})
        if include_gpus:
            if not gpu_runtime:
                raise RuntimeError(
                    "Docker NVIDIA runtime/toolkit unavailable; CPU fallback forbidden"
                )
            measured = runner(
                [
                    "nvidia-smi",
                    "--query-gpu=index,uuid,name,memory.total,driver_version,mig.mode.current",
                    "--format=csv,noheader,nounits",
                ],
                timeout=10,
                check=True,
                capture_output=True,
                text=True,
                env={"PATH": "/usr/local/bin:/usr/bin:/bin"},
            )
            for row in csv.reader(io.StringIO(measured.stdout)):
                if len(row) != 6:
                    raise RuntimeError("unrecognized NVIDIA measurement")
                index, uuid, model, memory, driver, mig = (item.strip() for item in row)
                if mig not in {"Enabled", "Disabled", "[N/A]", "N/A", "Not Supported"}:
                    raise RuntimeError("GPU sharing mode unavailable")
                devices.append(
                    GPUDevice(
                        int(index), uuid, model, int(memory), driver, mig == "Enabled"
                    )
                )
            if (
                not devices
                or len({device.uuid for device in devices}) != len(devices)
                or len({device.index for device in devices}) != len(devices)
            ):
                raise RuntimeError("unique measured physical GPU inventory required")
        return cls(
            info.get("OSType") == "linux",
            limits,
            any("rootless" in option for option in security),
            admitted_provider,
            _architecture(info.get("Architecture", "")),
            gpu_runtime,
            tuple(devices),
            time.time(),
        )

    def require_supported(self):
        if not all((self.linux, self.resource_limits, self.admitted_provider)):
            raise RuntimeError(
                "requires admitted Linux Docker with enforced cgroup limits"
            )


@dataclass(frozen=True)
class ExecutionLease:
    reservation_id: str
    generation: int
    expires_at: float
    deadline: float
    finalized: bool
    attempt: int = 0
    coordinator_epoch: int = 0
    architecture: str | None = None
    cpus: int | None = None
    memory_mib: int | None = None
    gpu_devices: tuple[str, ...] = ()
    gpu_memory_mib: int = 0
    gpu_model: str = ""
    node_id: str = ""

    def remaining(self, now: float) -> float:
        if (
            type(self.finalized) is not bool
            or not self.finalized
            or any(
                type(v) is not int or v < 0
                for v in (self.generation, self.attempt, self.coordinator_epoch)
            )
        ):
            raise ValueError("finalized authorization with valid generation required")
        if self.node_id and (
            not isinstance(self.node_id, str)
            or not re.fullmatch(r"[A-Za-z0-9_-]{1,64}", self.node_id)
        ):
            raise ValueError("bounded execution node identity required")
        if self.architecture is not None and self.architecture not in {
            "amd64",
            "arm64",
        }:
            raise ValueError("unsupported lease architecture")
        for value in (self.cpus, self.memory_mib):
            if value is not None and (type(value) is not int or value <= 0):
                raise ValueError("positive explicit lease resource caps required")
        if type(self.gpu_devices) is not tuple or len(set(self.gpu_devices)) != len(
            self.gpu_devices
        ):
            raise ValueError("unique immutable GPU lease identities required")
        for device in self.gpu_devices:
            _gpu_uuid(device)
        if not isinstance(self.gpu_model, str):
            raise ValueError("invalid leased GPU model")
        if type(self.gpu_memory_mib) is not int or self.gpu_memory_mib < 0:
            raise ValueError("invalid leased per-device GPU memory")
        if any(
            type(value) not in (int, float) or not math.isfinite(value)
            for value in (self.expires_at, self.deadline, now)
        ):
            raise ValueError("finite execution lease, deadline and clock required")
        remaining = min(self.expires_at, self.deadline) - now
        if not math.isfinite(remaining) or remaining <= 0:
            raise ValueError("execution lease or deadline expired")
        return remaining


@dataclass(frozen=True)
class PrivateIslandNetwork:
    """Operator-installed exception; never reconstructed from task parameters."""

    network_name: str
    allowed_subnets: tuple[str, ...]
    island_id: str
    evidence_sha256: str
    measured_at: int
    measurement_ttl: int
    rendezvous_address: str
    driver: str = "bridge"
    network_id: str = ""
    local_address: str = ""

    def validate(self, now):
        if (
            not re.fullmatch(r"[A-Za-z][A-Za-z0-9_-]{0,63}", self.network_name)
            or self.network_name in {"host", "bridge", "none", "default"}
            or not self.island_id
            or not re.fullmatch(r"[0-9a-f]{64}", self.evidence_sha256)
        ):
            raise ValueError("reviewed named private island network required")
        if (
            type(self.measured_at) is not int
            or type(self.measurement_ttl) is not int
            or self.measurement_ttl <= 0
            or self.measured_at > now
            or now >= self.measured_at + self.measurement_ttl
        ):
            raise PermissionError("private island network qualification expired")
        if type(self.allowed_subnets) is not tuple or not self.allowed_subnets:
            raise ValueError("immutable private island subnets required")
        if self.driver not in {"bridge", "overlay"}:
            raise PermissionError("only isolated bridge or encrypted overlay supported")
        if self.driver == "overlay" and not re.fullmatch(
            r"[A-Za-z0-9]{12,64}", self.network_id
        ):
            raise PermissionError("operator-pinned overlay network identity required")
        private = [
            ipaddress.ip_network(cidr)
            for cidr in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "fc00::/7")
        ]
        networks = [
            ipaddress.ip_network(cidr, strict=True) for cidr in self.allowed_subnets
        ]
        if any(
            not any(
                net.version == allowed.version and net.subnet_of(allowed)
                for allowed in private
            )
            for net in networks
        ):
            raise PermissionError("public/WAN container networks forbidden")
        if self.local_address and not any(
            ipaddress.ip_address(self.local_address) in network for network in networks
        ):
            raise PermissionError("assigned node address outside approved island")
        address = ipaddress.ip_address(self.rendezvous_address)
        if not any(address in network for network in networks):
            raise PermissionError("rendezvous outside approved private island")
        return networks


@dataclass(frozen=True)
class ExecutionSpec:
    image: str
    argv: tuple[str, ...]
    cpus: int
    memory_mib: int
    input_dir: Path
    output_dir: Path
    max_seconds: int = 300
    architecture: str | None = None
    gpu_devices: tuple[str, ...] = ()
    gpu_memory_mib: int = 0
    gpu_model: str = ""
    environment: tuple[tuple[str, str], ...] = ()
    network_policy: PrivateIslandNetwork | None = None

    def validate(self):
        if not re.fullmatch(
            r"[a-zA-Z0-9][a-zA-Z0-9._/:\-]*@sha256:[0-9a-f]{64}", self.image
        ):
            raise ValueError("OCI image must be digest pinned")
        if not self.argv or any(not isinstance(a, str) or "\0" in a for a in self.argv):
            raise ValueError("explicit argv required")
        if any(
            type(v) is not int or v <= 0
            for v in (self.cpus, self.memory_mib, self.max_seconds)
        ):
            raise ValueError("positive CPU, memory and runtime limits required")
        if self.architecture is not None and self.architecture not in {
            "amd64",
            "arm64",
        }:
            raise ValueError("unsupported requested architecture")
        if type(self.gpu_devices) is not tuple or len(set(self.gpu_devices)) != len(
            self.gpu_devices
        ):
            raise ValueError("unique immutable GPU device selectors required")
        for selector in self.gpu_devices:
            if not isinstance(selector, str) or not (
                re.fullmatch(r"0|[1-9][0-9]*", selector)
                or re.fullmatch(r"GPU-[0-9a-fA-F-]+", selector)
            ):
                raise ValueError(
                    "explicit GPU index/UUID required; all and MIG unsupported"
                )
        if type(self.gpu_memory_mib) is not int or (
            self.gpu_memory_mib <= 0 if self.gpu_devices else self.gpu_memory_mib != 0
        ):
            raise ValueError("GPU devices require a positive per-device memory minimum")
        if not isinstance(self.gpu_model, str) or (
            not self.gpu_devices and self.gpu_model
        ):
            raise ValueError("GPU model requires explicitly selected devices")
        if type(self.environment) is not tuple:
            raise ValueError("immutable explicit environment required")
        names = set()
        for pair in self.environment:
            if type(pair) is not tuple or len(pair) != 2:
                raise ValueError("environment must contain name/value pairs")
            key, value = pair
            if (
                not isinstance(key, str)
                or not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", key)
                or not isinstance(value, str)
                or "\0" in value
                or key in names
                or key.startswith("NVIDIA_")
                or key == "CUDA_VISIBLE_DEVICES"
                or key
                in {
                    "FLCHAIN_EXECUTOR_ENVIRONMENT_DIGEST",
                    "FLCHAIN_EXECUTOR_COMPATIBILITY_DIGEST",
                }
                or key.lower() in {"http_proxy", "https_proxy", "no_proxy", "all_proxy"}
            ):
                raise ValueError("unsafe, duplicate or backend-reserved environment")
            names.add(key)
        for path in (self.input_dir, self.output_dir):
            path = Path(path)
            if (
                not path.is_absolute()
                or not path.is_dir()
                or path.is_symlink()
                or path.resolve() != path
            ):
                raise ValueError("mounts must be existing canonical directories")
            if any(c in str(path) for c in (",", "\n", "\r")):
                raise ValueError("unsafe mount path")
            for entry in path.rglob("*"):
                mode = entry.lstat().st_mode
                if stat.S_ISLNK(mode) or not (stat.S_ISREG(mode) or stat.S_ISDIR(mode)):
                    raise ValueError(
                        "mount trees cannot contain links, devices or sockets"
                    )
                if stat.S_ISREG(mode) and entry.stat().st_nlink != 1:
                    raise ValueError("mount trees cannot contain host hardlinks")
        if (
            self.input_dir == self.output_dir
            or self.input_dir in self.output_dir.parents
            or self.output_dir in self.input_dir.parents
        ):
            raise ValueError("input and output directories must be disjoint")


@dataclass(frozen=True)
class ExecutionResult:
    status: str
    returncode: int | None
    evidence: str
    architecture: str = ""
    gpu_devices: tuple[str, ...] = ()
    environment_digest: str = ""


class DockerOCIBackend:
    def __init__(
        self,
        capabilities: DockerCapabilities,
        *,
        workspace_root: Path,
        runner: Callable = subprocess.run,
        clock: Callable = time.time,
    ):
        capabilities.require_supported()
        if runner is subprocess.run:
            capabilities = DockerCapabilities.probe(
                admitted_provider=capabilities.admitted_provider
            )
            capabilities.require_supported()
        self.capabilities = capabilities
        self.workspace_root = Path(workspace_root).resolve(strict=True)
        self.runner, self.clock = runner, clock
        self._journal_lock = threading.Lock()
        journal_path = self.workspace_root / ".execution-journal.sqlite"
        if journal_path.is_symlink():
            raise ValueError("executor journal cannot be a symlink")
        lock_dir = self.workspace_root / ".execution-locks"
        if lock_dir.is_symlink():
            raise ValueError("execution lock directory cannot be a symlink")
        self.journal = sqlite3.connect(journal_path, check_same_thread=False)
        with self._journal_lock:
            self.journal.execute(
                "CREATE TABLE IF NOT EXISTS executions (name TEXT PRIMARY KEY, deadline REAL NOT NULL, output_dir TEXT NOT NULL, state TEXT NOT NULL)"
            )
            self.journal.execute(
                "CREATE TABLE IF NOT EXISTS gpu_allocations(uuid TEXT PRIMARY KEY,name TEXT NOT NULL,deadline REAL NOT NULL)"
            )
            self.journal.execute(
                "CREATE TABLE IF NOT EXISTS cancellations(name TEXT PRIMARY KEY)"
            )
            self.journal.execute(
                "CREATE TABLE IF NOT EXISTS cancellation_stops(name TEXT PRIMARY KEY)"
            )
            self.journal.commit()
        lock_dir.mkdir(exist_ok=True, mode=0o700)

    @contextmanager
    def _launch_lock(self, name, *, blocking=True):
        lock_dir = self.workspace_root / ".execution-locks"
        if lock_dir.is_symlink():
            raise ValueError("execution lock directory cannot be a symlink")
        path = lock_dir / name
        fd = os.open(path, os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
        locked = False
        try:
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | (0 if blocking else fcntl.LOCK_NB))
                locked = True
            except BlockingIOError:
                pass
            yield locked
        finally:
            if locked:
                fcntl.flock(fd, fcntl.LOCK_UN)
            os.close(fd)

    def _cancelled(self, name):
        with self._journal_lock:
            return (
                self.journal.execute(
                    "SELECT 1 FROM cancellations WHERE name=?", (name,)
                ).fetchone()
                is not None
            )

    @staticmethod
    def container_name(lease: ExecutionLease) -> str:
        value = json.dumps(
            [
                lease.reservation_id,
                lease.generation,
                lease.attempt,
                lease.coordinator_epoch,
            ],
            separators=(",", ":"),
        )
        if lease.node_id:
            value = json.dumps(
                [json.loads(value), lease.node_id], separators=(",", ":")
            )
        return "flchain-" + hashlib.sha256(value.encode()).hexdigest()[:40]

    def resolve_gpu_devices(self, selectors: tuple[str, ...]) -> tuple[GPUDevice, ...]:
        """Resolve leased indices to measured UUIDs, without sharing/MIG promises."""
        if not self.capabilities.gpu_runtime:
            raise RuntimeError("NVIDIA runtime unavailable; CPU fallback forbidden")
        if (
            type(self.capabilities.gpu_measurement_ttl) is not int
            or self.capabilities.gpu_measurement_ttl <= 0
            or type(self.capabilities.measured_at) not in (int, float)
            or not math.isfinite(self.capabilities.measured_at)
        ):
            raise RuntimeError("GPU measurement freshness is unverifiable")
        age = self.clock() - self.capabilities.measured_at
        if age < 0 or age > self.capabilities.gpu_measurement_ttl:
            raise RuntimeError("GPU measurement expired")
        by_uuid = {device.uuid: device for device in self.capabilities.gpus}
        by_index = {str(device.index): device for device in self.capabilities.gpus}
        if len(by_uuid) != len(self.capabilities.gpus) or len(by_index) != len(
            self.capabilities.gpus
        ):
            raise RuntimeError("ambiguous GPU inventory")
        selected = []
        for selector in selectors:
            device = (
                by_index.get(selector)
                if re.fullmatch(r"0|[1-9][0-9]*", selector)
                else by_uuid.get(_gpu_uuid(selector))
            )
            if device is None or device.mig_enabled:
                raise ValueError("GPU absent or MIG sharing enabled")
            selected.append(device)
        if len({device.uuid for device in selected}) != len(selected):
            raise ValueError("multiple selectors identify the same physical GPU")
        return tuple(selected)

    def _validate_resources(self, spec, lease):
        if self.runner is subprocess.run and spec.gpu_devices:
            self.capabilities = DockerCapabilities.probe(
                admitted_provider=self.capabilities.admitted_provider, include_gpus=True
            )
            self.capabilities.require_supported()
        architecture = _architecture(self.capabilities.architecture)
        if (spec.architecture is not None and spec.architecture != architecture) or (
            lease.architecture is not None and lease.architecture != architecture
        ):
            raise ValueError(
                "requested/leased CPU architecture differs from measured Docker host"
            )
        if lease.cpus is not None and spec.cpus > lease.cpus:
            raise ValueError("CPU request exceeds lease")
        if lease.memory_mib is not None and spec.memory_mib > lease.memory_mib:
            raise ValueError("memory request exceeds lease")
        if self.runner is subprocess.run:
            result = self.runner(
                [
                    "docker",
                    "--host=unix:///var/run/docker.sock",
                    "image",
                    "inspect",
                    "--format",
                    "{{json .}}",
                    spec.image,
                ],
                timeout=10,
                check=True,
                capture_output=True,
                text=True,
                env={"PATH": "/usr/local/bin:/usr/bin:/bin"},
            )
            image = json.loads(result.stdout)
            if (
                image.get("Os") != "linux"
                or _architecture(image.get("Architecture", "")) != architecture
            ):
                raise ValueError(
                    "pinned image architecture differs from native Docker host"
                )
        if not spec.gpu_devices:
            if lease.gpu_devices or lease.gpu_memory_mib or lease.gpu_model:
                raise ValueError("GPU lease cannot silently execute CPU-only workload")
            return architecture, ()
        if (
            lease.architecture is None
            or lease.cpus is None
            or lease.memory_mib is None
            or not lease.gpu_devices
            or lease.gpu_memory_mib <= 0
        ):
            raise ValueError(
                "GPU execution requires explicit finalized device and resource lease caps"
            )
        selected = self.resolve_gpu_devices(spec.gpu_devices)
        leased = self.resolve_gpu_devices(lease.gpu_devices)
        if {d.uuid for d in selected} != {d.uuid for d in leased}:
            raise ValueError("GPU request exceeds explicit leased devices")
        if (
            not spec.gpu_model
            or spec.gpu_model != lease.gpu_model
            or any(d.model != spec.gpu_model for d in selected)
        ):
            raise ValueError("GPU model differs from measured explicit lease")
        if spec.gpu_memory_mib > lease.gpu_memory_mib or any(
            d.memory_mib < lease.gpu_memory_mib for d in leased
        ):
            raise ValueError("per-device VRAM request exceeds measured lease capacity")
        return architecture, selected

    def _allocate_gpus(self, devices, lease):
        with self._journal_lock:
            self.journal.execute("BEGIN IMMEDIATE")
            try:
                for device in devices:
                    self.journal.execute(
                        "INSERT INTO gpu_allocations VALUES(?,?,?)",
                        (
                            device.uuid,
                            self.container_name(lease),
                            min(lease.expires_at, lease.deadline),
                        ),
                    )
                self.journal.commit()
            except sqlite3.IntegrityError as exc:
                self.journal.rollback()
                raise RuntimeError(
                    "physical GPU already reserved; stop/reap prior execution before reuse"
                ) from exc
            except BaseException:
                self.journal.rollback()
                raise

    def _release_gpus(self, name):
        with self._journal_lock, self.journal:
            self.journal.execute("DELETE FROM gpu_allocations WHERE name=?", (name,))

    def _confirm_stopped(self, name):
        try:
            result = self.runner(
                [
                    "docker",
                    "--host=unix:///var/run/docker.sock",
                    "ps",
                    "--all",
                    "--filter",
                    f"name=^/{name}$",
                    "--format",
                    "{{json .}}",
                ],
                timeout=10,
                check=True,
                capture_output=True,
                text=True,
                env={"PATH": "/usr/local/bin:/usr/bin:/bin"},
            )
            records = [
                json.loads(line) for line in result.stdout.splitlines() if line.strip()
            ]
            return all(record.get("State") in {"exited", "dead"} for record in records)
        except (OSError, subprocess.SubprocessError, ValueError, AttributeError):
            return False

    def environment_fingerprint(self, spec, devices=(), *, compatibility=False):
        metadata = {
            "image": spec.image,
            "architecture": self.capabilities.architecture,
            "argv": spec.argv,
            "environment": tuple(
                (key, value)
                for key, value in spec.environment
                if not compatibility
                or key
                not in {"FLCHAIN_DISTRIBUTED_POLICY", "FLCHAIN_DISTRIBUTED_DESCRIPTOR"}
            ),
            "cpus": spec.cpus,
            "memory_mib": spec.memory_mib,
            "gpus": [
                {
                    "uuid": d.uuid,
                    "model": d.model,
                    "driver": d.driver_version,
                    "memory_mib": d.memory_mib,
                }
                for d in devices
            ],
        }
        if spec.network_policy is not None:
            policy = spec.network_policy
            metadata["network"] = {
                "name": policy.network_name,
                "subnets": policy.allowed_subnets,
                "island": policy.island_id,
                "driver": policy.driver,
                "network_id": policy.network_id,
            }
            if not compatibility:
                metadata["network"].update(
                    evidence=policy.evidence_sha256,
                    measured_at=policy.measured_at,
                    local_address=policy.local_address,
                )
        return (
            "sha256:"
            + hashlib.sha256(
                json.dumps(metadata, sort_keys=True, separators=(",", ":")).encode()
            ).hexdigest()
        )

    def _network(self, spec):
        policy = spec.network_policy
        if policy is None:
            return "none"
        if not isinstance(policy, PrivateIslandNetwork):
            raise ValueError("trusted typed network policy required")
        approved = policy.validate(self.clock())
        if self.runner is subprocess.run:
            result = self.runner(
                [
                    "docker",
                    "--host=unix:///var/run/docker.sock",
                    "network",
                    "inspect",
                    "--format",
                    "{{json .}}",
                    policy.network_name,
                ],
                timeout=10,
                check=True,
                capture_output=True,
                text=True,
                env={"PATH": "/usr/local/bin:/usr/bin:/bin"},
            )
            observed = json.loads(result.stdout)
            subnets = [
                ipaddress.ip_network(item["Subnet"], strict=True)
                for item in observed.get("IPAM", {}).get("Config", [])
                if item.get("Subnet")
            ]
            options = observed.get("Options")
            encrypted = (
                options.get("encrypted") if isinstance(options, dict) else None
            )
            if policy.driver == "overlay" and (
                observed.get("Id") != policy.network_id
                or observed.get("Scope") != "swarm"
                or observed.get("Attachable") is not True
                or encrypted not in ("true", "")
            ):
                raise PermissionError(
                    "overlay must be pinned, encrypted, attachable and Swarm-scoped"
                )
            if policy.driver == "bridge" and observed.get("Scope") not in (
                None,
                "local",
            ):
                raise PermissionError("bridge must be local to its qualified host")
            if policy.local_address and not any(
                ipaddress.ip_address(policy.local_address) in subnet
                for subnet in subnets
            ):
                raise PermissionError("node address outside observed network IPAM")
            if (
                observed.get("Name") != policy.network_name
                or observed.get("Internal") is not True
                or observed.get("Driver") != policy.driver
                or not subnets
                or any(
                    not any(
                        net.version == allow.version and net.subnet_of(allow)
                        for allow in approved
                    )
                    for net in subnets
                )
                or not any(
                    ipaddress.ip_address(policy.rendezvous_address) in subnet
                    for subnet in subnets
                )
            ):
                raise PermissionError(
                    "Docker network is not the reviewed isolated private island bridge"
                )
        return policy.network_name

    def build_command(self, spec: ExecutionSpec, lease: ExecutionLease) -> list[str]:
        spec.validate()
        lease.remaining(self.clock())
        architecture, devices = self._validate_resources(spec, lease)
        for path in (spec.input_dir, spec.output_dir):
            if self.workspace_root not in Path(path).parents:
                raise ValueError("mount outside dedicated job workspace")
        network = self._network(spec)
        stop_at = min(lease.expires_at, lease.deadline, self.clock() + spec.max_seconds)
        command = [
            "docker",
            "--host=unix:///var/run/docker.sock",
            "run",
            "--rm",
            "--restart=no",
            "--label",
            "flchain.managed=true",
            "--label",
            f"flchain.deadline={stop_at}",
            "--platform",
            "linux/" + architecture,
            "--pull=never",
            "--name",
            self.container_name(lease),
            "--env",
            "HTTP_PROXY=",
            "--env",
            "HTTPS_PROXY=",
            "--env",
            "NO_PROXY=",
            "--env",
            "http_proxy=",
            "--env",
            "https_proxy=",
            "--env",
            "no_proxy=",
            "--env",
            "ALL_PROXY=",
            "--env",
            "all_proxy=",
            "--network=" + network,
            "--read-only",
            "--cap-drop=ALL",
            "--security-opt=no-new-privileges:true",
            "--user=65534:65534",
            "--pids-limit=64",
            "--cpus",
            str(spec.cpus),
            "--memory",
            f"{spec.memory_mib}m",
            "--memory-swap",
            f"{spec.memory_mib}m",
            "--ulimit",
            "nofile=256:256",
            "--log-driver=none",
            "--tmpfs",
            "/tmp:rw,noexec,nosuid,nodev,size=64m",
            "--mount",
            f"type=bind,src={spec.input_dir},dst=/inputs,readonly",
            "--mount",
            f"type=bind,src={spec.output_dir},dst=/outputs",
            "--workdir=/outputs",
        ]
        if spec.network_policy is not None and spec.network_policy.local_address:
            address = spec.network_policy.local_address
            command.extend(
                [
                    "--ip6" if ipaddress.ip_address(address).version == 6 else "--ip",
                    address,
                ]
            )
        command.extend(
            [
                "--env",
                "FLCHAIN_EXECUTOR_ENVIRONMENT_DIGEST="
                + self.environment_fingerprint(spec, devices),
                "--env",
                "FLCHAIN_EXECUTOR_COMPATIBILITY_DIGEST="
                + self.environment_fingerprint(spec, devices, compatibility=True),
            ]
        )
        for key, value in spec.environment:
            command.extend(["--env", f"{key}={value}"])
        if devices:
            identifiers = ",".join(device.uuid for device in devices)
            command.extend(
                [
                    "--runtime=nvidia",
                    "--gpus",
                    '"device=' + identifiers + '"',
                    "--env",
                    "NVIDIA_VISIBLE_DEVICES=" + identifiers,
                    "--env",
                    "CUDA_VISIBLE_DEVICES=" + identifiers,
                    "--env",
                    "NVIDIA_DRIVER_CAPABILITIES=compute,utility",
                ]
            )
        else:
            command.extend(
                [
                    "--env",
                    "NVIDIA_VISIBLE_DEVICES=void",
                    "--env",
                    "CUDA_VISIBLE_DEVICES=",
                ]
            )
        command.extend(
            [
                "--entrypoint",
                spec.argv[0],
                spec.image,
                *spec.argv[1:],
            ]
        )
        return command

    def reap_expired(self) -> tuple[str, ...]:
        """Supervisor startup/periodic recovery after executor process loss.

        An independent supervisor must call this; Docker itself has no absolute
        workload TTL. An unavailable supervisor is an explicit availability
        boundary, not a guarantee of immediate remote process termination.
        """
        options = dict(
            timeout=10,
            check=True,
            capture_output=True,
            text=True,
            env={"PATH": "/usr/local/bin:/usr/bin:/bin"},
        )
        prefix = ["docker", "--host=unix:///var/run/docker.sock"]
        result = self.runner(
            prefix
            + [
                "ps",
                "--all",
                "--filter",
                "label=flchain.managed=true",
                "--format",
                "{{.ID}}",
            ],
            **options,
        )
        removed = []
        for identifier in result.stdout.splitlines():
            if not re.fullmatch(r"[a-f0-9]{12,64}", identifier):
                raise ValueError("invalid container inventory")
            details = self.runner(prefix + ["inspect", identifier], **options)
            labels = json.loads(details.stdout)[0]["Config"]["Labels"]
            deadline = float(labels["flchain.deadline"])
            if not math.isfinite(deadline):
                raise ValueError("invalid managed execution deadline")
            name = json.loads(details.stdout)[0].get("Name", "").lstrip("/")
            if self.clock() >= deadline or self._cancelled(name):
                stopped = self._cancel_name(name)
                if stopped.status == "CANCELLED":
                    with self._journal_lock, self.journal:
                        self.journal.execute(
                            "UPDATE executions SET state='expired' WHERE name=?",
                            (name,),
                        )
                    removed.append(identifier)
        # Recover a crash between durable allocation and Docker launch. Expiry
        # alone is insufficient: the local daemon must confirm no live process.
        with self._journal_lock:
            records = list(
                self.journal.execute(
                    "SELECT DISTINCT name FROM gpu_allocations WHERE deadline<=?",
                    (self.clock(),),
                )
            )
        for (name,) in records:
            self._cancel_name(name)
        with self._journal_lock:
            pending_cancellations = list(
                self.journal.execute(
                    "SELECT name FROM cancellations WHERE name NOT IN (SELECT name FROM cancellation_stops)"
                )
            )
        for (name,) in pending_cancellations:
            self._cancel_name(name)
        return tuple(removed)

    def _cancel_name(self, name, *, locked: bool = False):
        # The shared GPU ledger also contains native CUDA references. Docker
        # absence cannot establish that a native process stopped. Only its
        # pidfd supervisor/recovery may release this reserved owner namespace.
        if name.startswith("cuda-reference-"):
            return ExecutionResult(
                "INCONCLUSIVE",
                None,
                "native CUDA reference requires process supervision",
            )
        # Commit before touching Docker: absence is not evidence that a delayed
        # launch cannot still create the container.
        with self._journal_lock, self.journal:
            self.journal.execute("INSERT OR IGNORE INTO cancellations VALUES(?)", (name,))
        try:
            self.runner(
                ["docker", "--host=unix:///var/run/docker.sock", "rm", "--force", name],
                timeout=10,
                check=True,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                env={"PATH": "/usr/local/bin:/usr/bin:/bin"},
            )
            removed = True
        except (OSError, subprocess.SubprocessError):
            removed = False
        lock_ctx = nullcontext(True) if locked else self._launch_lock(name, blocking=False)
        with lock_ctx as quiescent:
            if not quiescent or (not removed and not self._confirm_stopped(name)):
                return ExecutionResult(
                    "INCONCLUSIVE",
                    None,
                    "cancellation durable; launch/termination unconfirmed",
                )
            self._release_gpus(name)
            with self._journal_lock, self.journal:
                self.journal.execute(
                    "INSERT OR IGNORE INTO cancellation_stops VALUES(?)", (name,)
                )
            return ExecutionResult(
                "CANCELLED",
                None,
                "launch fenced and container stopped; obligations remain",
            )

    def cancel(self, lease: ExecutionLease) -> ExecutionResult:
        return self._cancel_name(self.container_name(lease))

    def run(self, spec: ExecutionSpec, lease: ExecutionLease) -> ExecutionResult:
        command = self.build_command(spec, lease)
        name = self.container_name(lease)
        with self._launch_lock(name):
            if self._cancelled(name):
                return ExecutionResult(
                    "CANCELLED", None, "durable cancellation prevents OCI launch"
                )
            return self._run_locked(spec, lease, command)

    def _run_locked(self, spec, lease, command):
        timeout = min(spec.max_seconds, lease.remaining(self.clock()))
        devices = self.resolve_gpu_devices(spec.gpu_devices) if spec.gpu_devices else ()
        if devices:
            self._allocate_gpus(devices, lease)
        name = self.container_name(lease)
        with self._journal_lock, self.journal:
            self.journal.execute(
                "INSERT OR REPLACE INTO executions VALUES (?, ?, ?, 'running')",
                (
                    name,
                    self.clock() + timeout,
                    str(spec.output_dir),
                ),
            )

        def finish(status, returncode, evidence):
            if self._cancelled(name):
                status = (
                    "CANCELLED"
                    if self._confirm_stopped(name)
                    else "INCONCLUSIVE"
                )
                evidence = "durable cancellation; output rejected"
            if devices:
                if self._confirm_stopped(name):
                    self._release_gpus(name)
                else:
                    status = "INCONCLUSIVE"
                    evidence = "GPU execution stop unconfirmed; device allocation remains locked"
                evidence += "; whole-device GPUs=" + ",".join(d.uuid for d in devices)
                evidence += "; gpu-model=" + spec.gpu_model
                evidence += "; gpu-memory-min-mib=" + str(spec.gpu_memory_mib)
                evidence += "; drivers=" + ",".join(
                    sorted({d.driver_version for d in devices})
                )
            evidence += "; architecture=" + self.capabilities.architecture
            with self._journal_lock, self.journal:
                self.journal.execute(
                    "UPDATE executions SET state=? WHERE name=?",
                    (status.lower(), name),
                )
            return ExecutionResult(
                status,
                returncode,
                evidence,
                self.capabilities.architecture,
                tuple(d.uuid for d in devices),
                self.environment_fingerprint(spec, devices),
            )

        def _cleanup_created():
            try:
                self.runner(
                    [
                        "docker",
                        "--host=unix:///var/run/docker.sock",
                        "rm",
                        "--force",
                        name,
                    ],
                    timeout=10,
                    check=False,
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                    env={"PATH": "/usr/local/bin:/usr/bin:/bin"},
                )
            except (OSError, subprocess.SubprocessError):
                pass

        # A private job directory is essential: mounts must never contain host
        # keys, Docker sockets, tenant credentials or unrelated tenant data.
        # Allocation/database contention cannot extend an execution authority.
        try:
            timeout = min(spec.max_seconds, lease.remaining(self.clock()))
        except ValueError:
            return finish("EXPIRED", None, "lease expired before OCI launch")
        container_created = False
        try:
            # A detached/late Docker CLI after executor death may create only a
            # STOPPED container. Removal then fences any delayed start request;
            # unlike `docker run`, one RPC cannot recreate-and-start after rm.
            create_command = list(command)
            create_command[2] = "create"
            created = self.runner(
                create_command,
                timeout=min(10, timeout),
                check=False,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                env={"PATH": "/usr/local/bin:/usr/bin:/bin"},
            )
            if created.returncode != 0:
                return finish(
                    "INCONCLUSIVE", created.returncode, "OCI container creation failed"
                )
            container_created = True
            if self._cancelled(name):
                self._cancel_name(name, locked=True)
                return finish(
                    "CANCELLED", None, "durable cancellation prevents OCI start"
                )
            timeout = min(spec.max_seconds, lease.remaining(self.clock()))
            result = self.runner(
                [
                    "docker",
                    "--host=unix:///var/run/docker.sock",
                    "start",
                    "--attach",
                    name,
                ],
                timeout=timeout,
                check=False,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                env={"PATH": "/usr/local/bin:/usr/bin:/bin"},
            )
        except subprocess.TimeoutExpired:
            try:
                self.runner(
                    [
                        "docker",
                        "--host=unix:///var/run/docker.sock",
                        "rm",
                        "--force",
                        name,
                    ],
                    timeout=10,
                    check=True,
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                    env={"PATH": "/usr/local/bin:/usr/bin:/bin"},
                )
            except (OSError, subprocess.SubprocessError):
                return finish(
                    "INCONCLUSIVE",
                    None,
                    "deadline reached; container termination unconfirmed",
                )
            return finish(
                "EXPIRED", None, "bounded lease/deadline reached; container removed"
            )
        except ValueError:
            if container_created:
                self._cancel_name(name, locked=True)
            return finish("EXPIRED", None, "lease expired before OCI start")
        except (OSError, subprocess.SubprocessError):
            if container_created:
                _cleanup_created()
            return finish("INCONCLUSIVE", None, "OCI infrastructure unavailable")
        if result.returncode in (125, 126, 127):
            _cleanup_created()
            return finish(
                "INCONCLUSIVE",
                result.returncode,
                "OCI launch or entrypoint unavailable",
            )
        if self.clock() >= min(lease.expires_at, lease.deadline):
            return finish(
                "EXPIRED", result.returncode, "completion outside authorized window"
            )
        return finish(
            "COMPLETED" if result.returncode == 0 else "EXECUTION_ERROR",
            result.returncode,
            "process exit is not computation verification",
        )


class OutputCommitter:
    """Durable unique output pointer; control plane supplies current generation.

    SQLite transactions serialize competing attempts on a single host. This is
    an adapter foundation, not a distributed coordinator or chain receipt store.
    """

    def __init__(self, database: Path):
        import sqlite3

        self.db = sqlite3.connect(database)
        self.db.execute(
            "CREATE TABLE IF NOT EXISTS outputs (unit TEXT PRIMARY KEY, generation INTEGER NOT NULL, manifest TEXT NOT NULL)"
        )
        self.db.commit()

    def commit(
        self,
        unit: str,
        generation: int,
        manifest_hash: str,
        *,
        authorized_generation: int,
    ) -> str:
        if (
            type(generation) is not int
            or generation < 0
            or generation != authorized_generation
        ):
            raise ValueError("stale reservation generation")
        if not re.fullmatch(r"[0-9a-f]{64}", manifest_hash):
            raise ValueError("invalid output manifest digest")
        with self.db:
            self.db.execute(
                "INSERT OR IGNORE INTO outputs VALUES (?, ?, ?)",
                (unit, generation, manifest_hash),
            )
            row = self.db.execute(
                "SELECT generation, manifest FROM outputs WHERE unit=?", (unit,)
            ).fetchone()
            if row != (generation, manifest_hash):
                raise ValueError("authoritative output already committed")
        return manifest_hash


def main():
    """Independent supervisor: python -m flchain_fl.compute_executor ROOT.

    Run separately from workers under the operator service manager with restart
    always and a bounded polling interval. Startup reconciliation uses Docker
    deadline labels and the durable journal; it never deletes output/checkpoints.
    """
    import argparse

    parser = argparse.ArgumentParser(description="Reap expired FLChain OCI executions")
    parser.add_argument("workspace_root", type=Path)
    parser.add_argument("--once", action="store_true")
    parser.add_argument("--interval", type=int, default=5)
    args = parser.parse_args()
    if not 1 <= args.interval <= 60:
        parser.error("interval must be between 1 and 60 seconds")
    capability = DockerCapabilities.probe(admitted_provider=True)
    backend = DockerOCIBackend(capability, workspace_root=args.workspace_root)
    while True:
        backend.reap_expired()
        if args.once:
            break
        time.sleep(args.interval)


if __name__ == "__main__":
    main()
