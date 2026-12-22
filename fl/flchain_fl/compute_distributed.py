"""Qualified-island torchrun DDP/FSDP with supervised, atomic checkpoints.

The built-in transport runs logical node agents on this host only. The typed
transport port also permits an authenticated island agent to launch/collect
operator-approved commands; this module never opens SSH or connects to user
machines. Loopback tests prove actual Gloo/DDP control and recovery, not physical
multi-host, NCCL, FSDP or network performance qualification.
"""

from __future__ import annotations

import argparse
import base64
from dataclasses import dataclass
from datetime import timedelta
import hashlib
import ipaddress
import json
import math
import os
from pathlib import Path
import random
import re
import signal
import sqlite3
import stat
import subprocess
import sys
import sysconfig
import time
from typing import Protocol
import uuid
import zipfile

DISTRIBUTED_WORKLOADS = frozenset({"byte-lm-ddp-train-v1", "byte-lm-fsdp-train-v1"})
POLICY_ENV = "FLCHAIN_DISTRIBUTED_POLICY"


class NativeRankDependencyError(RuntimeError):
    """The selected native rank interpreter cannot load approved dependencies."""


def _loaded_python_libraries():
    """Inspect loaded interpreter libraries, without consulting ambient loader vars."""
    try:
        mappings = Path("/proc/self/maps").read_text().splitlines()
    except OSError:
        return ()
    expected = sysconfig.get_config_var("INSTSONAME")
    libraries = set()
    for mapping in mappings:
        fields = mapping.split(maxsplit=5)
        if len(fields) == 6 and Path(fields[5]).name == expected:
            path = Path(fields[5])
            if path.is_file():
                libraries.add(str(path.resolve(strict=True)))
    return tuple(sorted(libraries))


def native_python_runtime_library_dirs(python_executable=None):
    """Preserve only the selected current interpreter's verified libpython dirs.

    setup-python may require its toolchain libpython rather than a same-ABI
    system library with a different compiled installation prefix. Ambient
    LD_LIBRARY_PATH/LD_PRELOAD are never copied. Alternate interpreter binaries
    require their own installed loader configuration, not this process's libs.
    """
    executable = python_executable or sys.executable
    try:
        if not os.path.samefile(executable, sys.executable):
            return ()
    except OSError:
        return ()
    trusted = [
        Path(base).resolve() / "lib" for base in (sys.base_prefix, sys.base_exec_prefix)
    ]
    result = set()
    for value in _loaded_python_libraries():
        library = Path(value)
        if any(library.is_relative_to(root) for root in trusted):
            result.add(str(library.parent))
        else:
            raise NativeRankDependencyError(
                "loaded libpython is outside the selected interpreter installation"
            )
    return tuple(sorted(result))


def native_interpreter_diagnostics():
    """Bounded import-free interpreter evidence; no environment variable dump."""
    import importlib.util

    origins = {}
    for name in ("torch", "numpy"):
        try:
            spec = importlib.util.find_spec(name)
            origins[name] = str(spec.origin)[:1024] if spec is not None else None
        except (ImportError, ValueError, AttributeError) as exc:
            origins[name] = {"error": type(exc).__name__}
    return {
        "executable": str(sys.executable)[:1024],
        "prefix": str(sys.prefix)[:1024],
        "base_prefix": str(sys.base_prefix)[:1024],
        "base_exec_prefix": str(sys.base_exec_prefix)[:1024],
        "sys_path": [str(value)[:1024] for value in sys.path[:64]],
        "torch_spec_origin": origins["torch"],
        "numpy_spec_origin": origins["numpy"],
        "loaded_libpython": list(_loaded_python_libraries()),
    }


def native_rank_environment(
    environment=None, *, dependency_paths=(), python_executable=None
):
    """Build native rank env from reviewed values, never parent sys.path/env.

    Extra dependency roots are a local operator installation choice, not funded
    workload parameters. The default requires Torch installed for the selected
    interpreter; user-site and incidental parent PYTHONPATH are excluded.
    """
    roots = [str(Path(__file__).resolve().parents[1])]
    for value in dependency_paths:
        path = Path(value)
        if not path.is_absolute() or not path.is_dir():
            raise ValueError(
                "native dependency roots must be installed absolute directories"
            )
        canonical = str(path.resolve(strict=True))
        if canonical not in roots:
            roots.append(canonical)
    result = dict(environment or {})
    # Even reviewed workload values cannot select an interpreter loader. Only
    # the operator-selected interpreter layout determines this native setting.
    result.pop("LD_LIBRARY_PATH", None)
    result.pop("LD_PRELOAD", None)
    libraries = native_python_runtime_library_dirs(python_executable)
    if libraries:
        result["LD_LIBRARY_PATH"] = os.pathsep.join(libraries)
    result.update(
        PATH=os.environ.get("PATH", "/usr/local/bin:/usr/bin:/bin"),
        PYTHONPATH=os.pathsep.join(roots),
        PYTHONNOUSERSITE="1",
        PYTHONUNBUFFERED="1",
        OMP_NUM_THREADS="1",
        OPENBLAS_NUM_THREADS="1",
        MKL_NUM_THREADS="1",
        NUMEXPR_NUM_THREADS="1",
        VECLIB_MAXIMUM_THREADS="1",
    )
    return result


def preflight_native_rank(
    environment, *, python_executable=None, backend="gloo", timeout=30
):
    """Import with the exact rank interpreter/environment before any launch.

    Validate code origins as well as imports: an unrelated installed flchain_fl
    must not satisfy a preflight for this reviewed workload implementation.
    """
    executable = python_executable or sys.executable
    if not os.path.isabs(executable) or not os.access(executable, os.X_OK):
        raise ValueError(
            "native rank interpreter must be an installed absolute executable"
        )
    if not math.isfinite(timeout) or timeout <= 0:
        raise ValueError("native preflight requires positive bounded timeout")
    if backend not in ("gloo", "nccl"):
        raise ValueError("unsupported native rank backend")
    expected = {
        "flchain_fl.compute_distributed": str(Path(__file__).resolve()),
        "flchain_fl.compute_workloads": str(
            Path(__file__).with_name("compute_workloads.py").resolve()
        ),
        "flchain_fl.pretraining": str(
            Path(__file__).with_name("pretraining.py").resolve()
        ),
    }
    script = r"""
import hashlib, importlib, importlib.util, json, pathlib, sys
import sysconfig
spec = importlib.util.find_spec('torch')
numpy_spec = importlib.util.find_spec('numpy')
loaded = []
try:
    expected_library = sysconfig.get_config_var('INSTSONAME')
    for mapping in pathlib.Path('/proc/self/maps').read_text().splitlines():
        fields = mapping.split(maxsplit=5)
        if len(fields) == 6 and pathlib.Path(fields[5]).name == expected_library:
            loaded.append(str(pathlib.Path(fields[5]).resolve()))
except OSError:
    pass
before = {'executable': str(sys.executable)[:1024], 'prefix': str(sys.prefix)[:1024],
    'base_prefix': str(sys.base_prefix)[:1024], 'base_exec_prefix': str(sys.base_exec_prefix)[:1024],
    'sys_path': [str(value)[:1024] for value in sys.path[:64]],
    'torch_spec_origin': str(spec.origin)[:1024] if spec else None,
    'numpy_spec_origin': str(numpy_spec.origin)[:1024] if numpy_spec else None,
    'loaded_libpython': sorted(set(loaded))}
print('FLCHAIN_NATIVE_INTERPRETER=' + json.dumps(before, sort_keys=True), flush=True)
import torch
import torch.distributed as dist
import torch.distributed.run
import numpy as np
# Check the actual CPU byte conversion used by distributed object collectives
# and checkpoint hashing, including NumPy/Torch ABI compatibility.
if torch.tensor([1, 2, 3], dtype=torch.uint8).numpy().tobytes() != bytes([1, 2, 3]):
    raise RuntimeError('Torch/NumPy checkpoint byte bridge failed')
expected = json.loads(sys.argv[1])
origins = {}
for name, source in expected.items():
    actual = pathlib.Path(importlib.util.find_spec(name).origin if name.endswith('.pretraining') else importlib.import_module(name).__file__).resolve()
    if actual != pathlib.Path(source):
        raise RuntimeError('native workload code origin mismatch: ' + name)
    origins[name] = {'path': str(actual), 'sha256': hashlib.sha256(actual.read_bytes()).hexdigest()}
backend = sys.argv[2]
if not dist.is_available() or not getattr(dist, 'is_' + backend + '_available')():
    raise RuntimeError('native distributed backend unavailable: ' + backend)
print(json.dumps({'executable': sys.executable, 'prefix': sys.prefix,
    'torch_version': str(torch.__version__), 'torch_origin': str(pathlib.Path(torch.__file__).resolve()),
    'numpy_version': str(np.__version__), 'numpy_origin': str(pathlib.Path(np.__file__).resolve()),
    'checkpoint_numpy_bridge': '010203',
    'backend': backend, 'code': origins}, sort_keys=True))
"""
    parent_diagnostics = native_interpreter_diagnostics()
    try:
        result = subprocess.run(
            [executable, "-c", script, json.dumps(expected), backend],
            env=dict(environment),
            capture_output=True,
            text=True,
            timeout=min(30, timeout),
            check=False,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        raise NativeRankDependencyError(
            f"native rank dependency preflight failed ({type(exc).__name__}); install CPU Torch and NumPy with the selected interpreter"
        ) from exc
    lines = result.stdout.splitlines()
    child_diagnostics = None
    for line in lines:
        if line.startswith("FLCHAIN_NATIVE_INTERPRETER="):
            try:
                child_diagnostics = json.loads(line.split("=", 1)[1])
            except ValueError:
                pass
    diagnostic_report = json.dumps(
        {"parent": parent_diagnostics, "child": child_diagnostics}, sort_keys=True
    )
    if result.returncode:
        # Only bounded interpreter evidence and import traceback, never env.
        detail = result.stderr[-8192:]
        raise NativeRankDependencyError(
            f"native rank dependency preflight failed (exit={result.returncode}, interpreter={executable}): {detail}\ninterpreter_diagnostics={diagnostic_report}"
        )
    try:
        report = json.loads(lines[-1])
        report["interpreter_diagnostics"] = {
            "parent": parent_diagnostics,
            "child": child_diagnostics,
        }
        if child_diagnostics is None:
            raise ValueError("missing pre-import interpreter diagnostics")
    except ValueError as exc:
        raise NativeRankDependencyError(
            "invalid native dependency preflight report"
        ) from exc
    for name, source in expected.items():
        if report["code"][name]["sha256"] != _hash(Path(source)):
            raise NativeRankDependencyError(
                "native workload code changed during dependency preflight"
            )
    return report


def collective_timeout_seconds(group):
    """Bound rendezvous and process-group waits inside the total execution window."""
    maximum = group["timeout_seconds"]
    return _integer(
        group.get("collective_timeout_seconds", maximum),
        "collective_timeout_seconds",
        5,
        maximum,
    )


def static_rendezvous_timeout(configured, expires_at, now):
    remaining = int(expires_at - now)
    if remaining < 1:
        raise PermissionError(
            "rank lease expired or insufficient for bounded rendezvous"
        )
    return min(configured, remaining)


def _canonical(value):
    return json.dumps(
        value, sort_keys=True, separators=(",", ":"), allow_nan=False
    ).encode()


def _hash(path, check=None):
    value = hashlib.sha256()
    with Path(path).open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            if check is not None:
                check()
            value.update(chunk)
    return value.hexdigest()


def rendezvous_endpoint(policy):
    address = policy.rendezvous_address
    return (
        f"[{address}]:{policy.rendezvous_port}"
        if ipaddress.ip_address(address).version == 6
        else f"{address}:{policy.rendezvous_port}"
    )


def _integer(value, name, low, high):
    if type(value) is not int or not low <= value <= high:
        raise ValueError(f"{name} outside supported bounds")
    return value


@dataclass(frozen=True)
class IslandTrainingPolicy:
    """Trusted operator's measured placement and gang reservation observation.

    This is not remote hardware attestation. It must originate from the island
    controller/installed descriptor, never arbitrary submitted job parameters.
    """

    island_id: str
    node_ids: tuple[str, ...]
    node_islands: tuple[str, ...]
    gang_id: str
    gang_expires_at: int
    measured_at: int
    measurement_ttl: int
    rtt_ms: float
    bandwidth_mbps: float
    evidence_sha256: str
    rendezvous_address: str = "127.0.0.1"
    rendezvous_port: int = 29500
    network_scope: str = "loopback"
    allowed_private_cidrs: tuple[str, ...] = ()
    docker_network: str = ""
    interface: str = "lo"
    max_rtt_ms: float = 5.0
    min_bandwidth_mbps: float = 1000.0
    node_gpu_devices: tuple[tuple[str, ...], ...] = ()
    docker_network_driver: str = "bridge"
    docker_network_id: str = ""
    node_data_addresses: tuple[str, ...] = ()
    communication_budget: dict | None = None

    @classmethod
    def parse(cls, value):
        if isinstance(value, str):
            value = json.loads(value)
        if type(value) is not dict:
            raise ValueError("operator island policy mapping required")
        data = dict(value)
        for field in (
            "node_ids",
            "node_islands",
            "allowed_private_cidrs",
            "node_data_addresses",
        ):
            if field in data:
                data[field] = tuple(data[field])
        if "node_gpu_devices" in data:
            data["node_gpu_devices"] = tuple(
                tuple(devices) for devices in data["node_gpu_devices"]
            )
        return cls(**data)

    def rank_bindings(self, config):
        group = config["distributed"]
        device = config.get("device", "cpu")
        if device == "cuda":
            if len(self.node_gpu_devices) != group["nodes"] or any(
                len(devices) != group["ranks_per_node"]
                for devices in self.node_gpu_devices
            ):
                raise ValueError(
                    "explicit per-node leased CUDA UUID partition required"
                )
            identifiers = [
                device for devices in self.node_gpu_devices for device in devices
            ]
            if len(set(identifiers)) != len(identifiers) or any(
                not re.fullmatch(
                    r"GPU-[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}", device
                )
                for device in identifiers
            ):
                raise ValueError(
                    "distributed GPU UUID allocations must be immutable and globally disjoint"
                )
        elif self.node_gpu_devices:
            raise ValueError("CPU training cannot inherit CUDA devices")
        return [
            {
                "rank": node * group["ranks_per_node"] + local,
                "node": self.node_ids[node],
                "local_rank": local,
                "gpu_uuid": self.node_gpu_devices[node][local]
                if device == "cuda"
                else None,
            }
            for node in range(group["nodes"])
            for local in range(group["ranks_per_node"])
        ]

    def validate(self, *, nodes: int, now: int):
        if (
            not self.island_id
            or not self.gang_id
            or type(self.node_ids) is not tuple
            or len(self.node_ids) != nodes
            or len(set(self.node_ids)) != nodes
            or any(
                not isinstance(node, str)
                or not re.fullmatch(r"[A-Za-z0-9_-]{1,64}", node)
                for node in self.node_ids
            )
            or tuple(self.node_islands) != (self.island_id,) * nodes
        ):
            raise ValueError(
                "all-or-none gang must contain distinct nodes in one approved island"
            )
        for value, name in (
            (self.measured_at, "measured_at"),
            (self.gang_expires_at, "gang_expires_at"),
            (self.measurement_ttl, "measurement_ttl"),
            (now, "clock"),
        ):
            _integer(value, name, 0, 2**63 - 1)
        if (
            self.measurement_ttl <= 0
            or self.measured_at > now
            or now >= min(self.gang_expires_at, self.measured_at + self.measurement_ttl)
        ):
            raise PermissionError("island measurement or gang reservation expired")
        if not re.fullmatch(r"[0-9a-f]{64}", self.evidence_sha256):
            raise ValueError("measured topology evidence digest required")
        for value in (
            self.rtt_ms,
            self.bandwidth_mbps,
            self.max_rtt_ms,
            self.min_bandwidth_mbps,
        ):
            if type(value) not in (int, float) or not math.isfinite(value) or value < 0:
                raise ValueError("finite topology measurements required")
        if self.communication_budget is not None:
            from .training_admission import CommunicationBudget

            budget = CommunicationBudget(**self.communication_budget)
            if budget.mode != "ddp":
                raise PermissionError("only DDP budgets can authorize a gang")
            budget.assess(
                upload_mbps=self.bandwidth_mbps,
                download_mbps=self.bandwidth_mbps,
                rtt_ms=self.rtt_ms,
                measured_at=self.measured_at,
                measurement_ttl=self.measurement_ttl,
                now=now,
                lease_until=self.gang_expires_at,
            )
        elif (
            self.max_rtt_ms <= 0
            or self.min_bandwidth_mbps <= 0
            or self.rtt_ms > self.max_rtt_ms
            or self.bandwidth_mbps < self.min_bandwidth_mbps
        ):
            raise PermissionError(
                "measured island network does not qualify for training"
            )
        _integer(self.rendezvous_port, "rendezvous_port", 1024, 65535)
        address = ipaddress.ip_address(self.rendezvous_address)
        if not re.fullmatch(r"[A-Za-z0-9_-]{1,32}", self.interface):
            raise ValueError("operator-approved network interface required")
        if self.network_scope == "loopback":
            if (
                not address.is_loopback
                or self.docker_network
                or self.allowed_private_cidrs
            ):
                raise PermissionError(
                    "loopback policy cannot connect to another network"
                )
        elif self.network_scope == "private-island":
            if self.docker_network_driver not in {"bridge", "overlay"}:
                raise PermissionError("reviewed private network driver required")
            if self.docker_network_driver == "overlay" and not re.fullmatch(
                r"[A-Za-z0-9]{12,64}", self.docker_network_id
            ):
                raise PermissionError("pinned encrypted overlay identity required")
            if (
                address.is_loopback
                or not self.docker_network
                or not self.allowed_private_cidrs
            ):
                raise PermissionError(
                    "explicit reviewed private island network required"
                )
            approved = tuple(
                ipaddress.ip_network(cidr, strict=True)
                for cidr in self.allowed_private_cidrs
            )
            private = tuple(
                ipaddress.ip_network(cidr)
                for cidr in (
                    "10.0.0.0/8",
                    "172.16.0.0/12",
                    "192.168.0.0/16",
                    "fc00::/7",
                )
            )
            if any(
                not any(
                    net.version == allowed.version and net.subnet_of(allowed)
                    for allowed in private
                )
                for net in approved
            ):
                raise PermissionError("public/WAN training networks are not supported")
            if (
                len(self.node_data_addresses) != nodes
                or len(set(self.node_data_addresses)) != nodes
                or self.node_data_addresses[0] != self.rendezvous_address
            ):
                raise PermissionError(
                    "approved per-node static data addresses and rank-zero rendezvous required"
                )
            if any(
                not any(ipaddress.ip_address(value) in network for network in approved)
                for value in self.node_data_addresses
            ):
                raise PermissionError(
                    "node data address outside qualified private island"
                )
            if not any(address in network for network in approved):
                raise PermissionError(
                    "rendezvous outside operator-approved private island"
                )
        else:
            raise PermissionError("training network scope must be explicitly reviewed")
        return self

    def validate_training(self, config, *, now):
        self.validate(nodes=config["distributed"]["nodes"], now=now)
        if self.communication_budget is not None:
            from .training_admission import CommunicationBudget

            budget = CommunicationBudget(**self.communication_budget)
            budget.validate_ddp(config)
            budget.assess(
                upload_mbps=self.bandwidth_mbps,
                download_mbps=self.bandwidth_mbps,
                rtt_ms=self.rtt_ms,
                measured_at=self.measured_at,
                measurement_ttl=self.measurement_ttl,
                now=now,
                lease_until=min(
                    self.gang_expires_at, now + config["distributed"]["timeout_seconds"]
                ),
            )
        return self


def validate_distributed_params(
    config, *, expected_workload=None, expected_device=None
):
    from .compute_workloads import _keys, _safe_relative, _hex_digest, _model_config

    _keys(
        config,
        ("workload", "dataset", "model", "training", "distributed"),
        ("device", "resume"),
    )
    workload = config["workload"]
    device = config.get("device", "cpu")
    if (
        workload not in DISTRIBUTED_WORKLOADS
        or expected_workload is not None
        and workload != expected_workload
    ):
        raise ValueError("distributed workload differs from installed adapter")
    if (
        device not in ("cpu", "cuda")
        or expected_device is not None
        and device != expected_device
    ):
        raise ValueError("distributed device differs from installed adapter")
    for field in ("dataset", "resume"):
        if field in config:
            _keys(config[field], ("name", "sha256"))
            _safe_relative(config[field]["name"])
            _hex_digest(config[field]["sha256"])
    _model_config(config["model"])
    train = config["training"]
    _keys(train, ("steps", "batch_size", "learning_rate", "max_grad_norm"))
    _integer(train["steps"], "steps", 1, 100000)
    _integer(train["batch_size"], "batch_size", 1, 256)
    for name in ("learning_rate", "max_grad_norm"):
        if (
            type(train[name]) not in (int, float)
            or not math.isfinite(train[name])
            or train[name] <= 0
        ):
            raise ValueError("positive finite training values required")
    group = config["distributed"]
    _keys(
        group,
        (
            "nodes",
            "ranks_per_node",
            "world_size",
            "backend",
            "parallelism",
            "timeout_seconds",
        ),
        ("collective_timeout_seconds",),
    )
    nodes = _integer(group["nodes"], "nodes", 1, 16)
    ranks = _integer(group["ranks_per_node"], "ranks_per_node", 1, 8)
    world = _integer(group["world_size"], "world_size", 2, 32)
    if nodes * ranks != world:
        raise ValueError("world size must exactly match the full node gang")
    _integer(group["timeout_seconds"], "timeout_seconds", 5, 600)
    if "collective_timeout_seconds" in group:
        if (
            device != "cpu"
            or group["backend"] != "gloo"
            or group["parallelism"] != "ddp"
        ):
            raise ValueError("separate collective timeout requires CPU/Gloo DDP")
        collective_timeout_seconds(group)
    expected = "fsdp" if workload == "byte-lm-fsdp-train-v1" else "ddp"
    if group["parallelism"] != expected or group["backend"] != (
        "gloo" if device == "cpu" else "nccl"
    ):
        raise ValueError("backend/parallelism differs from approved device workload")
    if expected == "fsdp" and device != "cuda":
        raise ValueError("FSDP requires actual CUDA devices; CPU fallback forbidden")
    return json.loads(_canonical(config))


class NodeProcess(Protocol):
    def poll(self) -> int | None: ...
    def terminate(self) -> None: ...
    def kill(self) -> None: ...
    def wait(self, timeout: float | None = None) -> int: ...


class GangTransport(Protocol):
    def start(
        self,
        node_id: str,
        command: list[str],
        environment: dict[str, str],
        log_path: Path,
    ) -> NodeProcess: ...
    def collect(self, node_id: str, stage: Path) -> None:
        """Authenticated rank-zero checkpoint transfer, after all node exits."""
        ...


def _session_processes(session):
    """Find this reviewed workload's ranks even across the fork/journal gap.

    Only current-user processes with exact installed module and session tokens
    qualify. No command lines are logged or returned; PID/start identities are
    retained to prevent signaling reused PIDs.
    """
    found = {}
    if not isinstance(session, str) or not re.fullmatch(r"[0-9a-f]{32}", session):
        raise ValueError("bounded immutable gang session required")
    for entry in Path("/proc").iterdir():
        if not entry.name.isdigit():
            continue
        try:
            if entry.stat().st_uid != os.getuid():
                continue
            before = LocalNodeProcess._identity(int(entry.name))
            with (entry / "cmdline").open("rb") as stream:
                args = stream.read(65536).split(b"\0")
            marker = session.encode()
            reviewed = (
                b"flchain_fl.compute_distributed" in args
                and b"--session" in args
                and args[args.index(b"--session") + 1] == marker
                or b"torch.distributed.run" in args
                and b"--rdzv_id" in args
                and args[args.index(b"--rdzv_id") + 1] == marker
            )
            after = LocalNodeProcess._identity(int(entry.name))
            if reviewed and before and before == after:
                found[int(entry.name)] = before[0]
        except (OSError, IndexError):
            continue
    return found


class LocalNodeProcess:
    """Own the torchrun agent and its rank descendants, including stopped ranks."""

    def __init__(self, process, session=None):
        self.process = process
        self.descendants = {}
        self.session = session

    @staticmethod
    def _identity(pid):
        try:
            fields = Path(f"/proc/{pid}/stat").read_text().rsplit(")", 1)[1].split()
            return fields[19], fields[0]
        except (OSError, IndexError):
            return None

    def _refresh(self):
        if self.session:
            self.descendants.update(_session_processes(self.session))
        pending = [self.process.pid]
        while pending:
            parent = pending.pop()
            try:
                children = list(
                    map(
                        int,
                        Path(f"/proc/{parent}/task/{parent}/children")
                        .read_text()
                        .split(),
                    )
                )
            except OSError:
                children = []
            for pid in children:
                identity = self._identity(pid)
                if identity and pid not in self.descendants:
                    self.descendants[pid] = identity[0]
                    pending.append(pid)

    def _alive(self):
        return [
            pid
            for pid, start in self.descendants.items()
            if (actual := self._identity(pid))
            and actual[0] == start
            and actual[1] != "Z"
        ]

    def _signal(self, kind):
        self._refresh()
        for pid in self._alive():
            try:
                os.kill(pid, kind)
            except ProcessLookupError:
                pass
        if self.process.poll() is None:
            try:
                os.killpg(self.process.pid, kind)
            except ProcessLookupError:
                pass

    def failure_code(self):
        code = self.process.poll()
        return code if code is not None and code != 0 else None

    def poll(self):
        # Exit is a stop proof only after every session rank is quiescent.
        self._refresh()
        code = self.process.poll()
        if code is None or self._alive():
            return None
        time.sleep(0.02)
        self._refresh()
        return code if not self._alive() else None

    def recovery_identity(self):
        self._refresh()
        current = self._identity(self.process.pid)
        return {
            "backend": "local",
            "session": self.session,
            "pid": self.process.pid,
            "starttime": current[0] if current else "",
            "descendants": list(self.descendants.items()),
        }

    def terminate(self):
        self._signal(signal.SIGTERM)

    def kill(self):
        self._signal(signal.SIGKILL)

    def wait(self, timeout=None):
        deadline = time.monotonic() + (timeout if timeout is not None else 3600)
        code = self.process.wait(timeout=timeout)
        while self.poll() is None:
            if time.monotonic() >= deadline:
                raise subprocess.TimeoutExpired("torchrun ranks", timeout)
            time.sleep(0.01)
        return code


class RecoveredLocalProcess:
    """PID reuse-safe shutdown handle reconstructed from the durable journal."""

    def __init__(self, identity):
        self.session = identity["session"]
        self.identities = {int(identity["pid"]): identity["starttime"]}
        self.identities.update(
            {int(pid): start for pid, start in identity["descendants"]}
        )

    def _alive(self):
        self.identities.update(_session_processes(self.session))
        return [
            pid
            for pid, start in self.identities.items()
            if (actual := LocalNodeProcess._identity(pid))
            and actual[0] == start
            and actual[1] != "Z"
        ]

    def poll(self):
        if self._alive():
            return None
        time.sleep(0.02)
        return None if self._alive() else 0

    def _signal(self, kind):
        for pid in self._alive():
            try:
                os.kill(pid, kind)
            except ProcessLookupError:
                pass

    def terminate(self):
        self._signal(signal.SIGTERM)

    def kill(self):
        self._signal(signal.SIGKILL)

    def wait(self, timeout=None):
        end = time.monotonic() + (timeout or 5)
        while self.poll() is None:
            if time.monotonic() >= end:
                raise subprocess.TimeoutExpired("recovered rank group", timeout)
            time.sleep(0.01)
        return 0


class LocalGangTransport:
    """Logical-node test/development transport; never pretends separate hosts."""

    def start(self, node_id, command, environment, log_path):
        with log_path.open("xb") as log:
            return LocalNodeProcess(
                subprocess.Popen(
                    command,
                    env=environment,
                    stdout=log,
                    stderr=subprocess.STDOUT,
                    start_new_session=True,
                ),
                command[command.index("--session") + 1],
            )

    def collect(self, node_id, stage):
        return None

    def recover_agent(self, identity):
        if identity.get("backend") != "local":
            raise PermissionError("unknown local recovery backend")
        return RecoveredLocalProcess(identity)


class GangFailure(RuntimeError):
    pass


class GangSessionStore:
    def __init__(self, path: Path):
        self.db = sqlite3.connect(path)
        self.db.execute(
            "CREATE TABLE IF NOT EXISTS training_sessions(gang TEXT PRIMARY KEY,session TEXT NOT NULL,generation INTEGER NOT NULL,expires INTEGER NOT NULL,state TEXT NOT NULL)"
        )
        self.db.execute(
            "CREATE TABLE IF NOT EXISTS training_nodes(node TEXT PRIMARY KEY,session TEXT NOT NULL)"
        )
        self.db.execute(
            "CREATE TABLE IF NOT EXISTS training_agents(session TEXT,node TEXT,identity TEXT,PRIMARY KEY(session,node))"
        )
        self.db.commit()

    def acquire(self, policy, session):
        self.db.execute("BEGIN IMMEDIATE")
        try:
            previous = self.db.execute(
                "SELECT generation,state FROM training_sessions WHERE gang=?",
                (policy.gang_id,),
            ).fetchone()
            if previous and previous[1] not in ("complete", "failed"):
                raise PermissionError(
                    "prior gang must be confirmed stopped before takeover"
                )
            generation = 1 if previous is None else previous[0] + 1
            for node in policy.node_ids:
                self.db.execute(
                    "INSERT INTO training_nodes VALUES(?,?)", (node, session)
                )
            self.db.execute(
                "INSERT INTO training_sessions VALUES(?,?,?,?,?) ON CONFLICT(gang) DO UPDATE SET session=excluded.session,generation=excluded.generation,expires=excluded.expires,state=excluded.state",
                (
                    policy.gang_id,
                    session,
                    generation,
                    policy.gang_expires_at,
                    "running",
                ),
            )
            self.db.commit()
            return generation
        except BaseException:
            self.db.rollback()
            raise

    def launch_intent(self, session, node, identity=None):
        with self.db:
            self.db.execute(
                "INSERT INTO training_agents VALUES(?,?,?)",
                (
                    session,
                    node,
                    _canonical(identity).decode() if identity is not None else None,
                ),
            )

    def record_agent(self, session, node, handle):
        identity = getattr(handle, "recovery_identity", None)
        if identity is not None:
            with self.db:
                self.db.execute(
                    "UPDATE training_agents SET identity=? WHERE session=? AND node=?",
                    (_canonical(identity()).decode(), session, node),
                )

    def recover_expired(self, gang, transport, *, now):
        row = self.db.execute(
            "SELECT session,generation,expires,state FROM training_sessions WHERE gang=?",
            (gang,),
        ).fetchone()
        if row is None or row[3] in ("complete", "failed"):
            return False
        if now < row[2]:
            raise PermissionError("prior gang lease has not expired")
        identities = list(
            self.db.execute(
                "SELECT identity FROM training_agents WHERE session=?", (row[0],)
            )
        )
        if any(identity[0] is None for identity in identities):
            raise PermissionError(
                "launch outcome unconfirmed; authenticated backend stop proof required"
            )
        recover = getattr(transport, "recover_agent", None)
        if recover is None:
            raise PermissionError("authenticated backend recovery unavailable")
        handles = [recover(json.loads(identity[0])) for identity in identities]
        _terminate_group(handles)
        with self.db:
            current = self.db.execute(
                "SELECT session,generation,state FROM training_sessions WHERE gang=?",
                (gang,),
            ).fetchone()
            if current != (row[0], row[1], "running"):
                raise PermissionError("gang changed during recovery")
            self.db.execute(
                "UPDATE training_sessions SET state=? WHERE gang=?", ("failed", gang)
            )
            self.db.execute("DELETE FROM training_nodes WHERE session=?", (row[0],))
        return True

    def commit(self, policy, session, generation, stage, destination, now):
        self.db.execute("BEGIN IMMEDIATE")
        try:
            self.fence(policy, session, generation, now)
            os.rename(stage, destination)
            _fsync_directory(destination.parent)
            self.db.execute(
                "UPDATE training_sessions SET state=? WHERE gang=?",
                ("complete", policy.gang_id),
            )
            self.db.execute("DELETE FROM training_nodes WHERE session=?", (session,))
            self.db.commit()
        except BaseException:
            self.db.rollback()
            raise

    def fence(self, policy, session, generation, now):
        row = self.db.execute(
            "SELECT session,generation,expires,state FROM training_sessions WHERE gang=?",
            (policy.gang_id,),
        ).fetchone()
        if (
            row is None
            or row != (session, generation, policy.gang_expires_at, "running")
            or now >= row[2]
        ):
            raise PermissionError("stale or expired distributed gang session")

    def terminal(self, policy, session, generation, state):
        with self.db:
            cursor = self.db.execute(
                "UPDATE training_sessions SET state=? WHERE gang=? AND session=? AND generation=? AND state=?",
                (state, policy.gang_id, session, generation, "running"),
            )
            if cursor.rowcount != 1:
                raise PermissionError("stale distributed completion")
            self.db.execute("DELETE FROM training_nodes WHERE session=?", (session,))


def _terminate_group(handles):
    for handle in handles:
        try:
            handle.terminate()
        except Exception:
            pass
    deadline = time.monotonic() + 5
    for handle in handles:
        try:
            handle.wait(timeout=max(0.01, deadline - time.monotonic()))
        except (subprocess.TimeoutExpired, TimeoutError):
            try:
                handle.kill()
                handle.wait(timeout=5)
            except Exception:
                pass
        except Exception:
            pass
    for handle in handles:
        try:
            stopped = handle.poll() is not None
        except Exception:
            stopped = False
        if not stopped:
            raise GangFailure("node stop unconfirmed; gang reservation remains locked")


def _identity(config, policy=None):
    import torch

    source = hashlib.sha256(
        Path(__file__).read_bytes()
        + Path(__file__).with_name("pretraining.py").read_bytes()
    ).hexdigest()
    binding = (
        policy.rank_bindings(config)
        if policy is not None
        else json.loads(os.environ["FLCHAIN_DISTRIBUTED_RANK_BINDING"])
    )
    return {
        "version": 1,
        "implementation_sha256": source,
        "descriptor_execution_digest": os.environ.get(
            "FLCHAIN_DISTRIBUTED_IMPLEMENTATION", "native-local-reviewed-v1"
        ),
        "image": os.environ.get("FLCHAIN_DISTRIBUTED_IMAGE", "native-local"),
        "rank_binding": binding,
        "torch_cuda_build": torch.version.cuda,
        "model": config["model"],
        "dataset_sha256": config["dataset"]["sha256"],
        "training": {
            key: value for key, value in config["training"].items() if key != "steps"
        },
        "distributed": {
            key: value
            for key, value in config["distributed"].items()
            if key not in {"timeout_seconds", "collective_timeout_seconds"}
        },
        "device": config.get("device", "cpu"),
        "precision": "float32",
        "framework": str(torch.__version__),
        "scheduler": {"kind": "StepLR", "step_size": 5, "gamma": 0.9},
    }


def _fsync_directory(path):
    descriptor = os.open(path, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(descriptor)
    finally:
        os.close(descriptor)


def _write_metadata(path, value):
    with path.open("xb") as stream:
        stream.write(_canonical(value))
        stream.flush()
        os.fsync(stream.fileno())
    path.chmod(0o444)


def _expected_identity(config, policy, transport):
    identity = _identity(config, policy)
    reader = getattr(transport, "runtime_identity", None)
    if reader is not None:
        expected = reader()
        if type(expected) is not dict or set(expected) - {
            "descriptor_execution_digest",
            "image",
            "framework",
            "torch_cuda_build",
            "implementation_sha256",
        }:
            raise ValueError("installed runtime profile required")
        identity.update(expected)
    return identity


def _save_torch(value, path):
    import torch

    with path.open("xb") as output:
        torch.save(value, output)
        output.flush()
        os.fsync(output.fileno())
    path.chmod(0o444)


def bound_checkpoint(root, binding, *, maximum=1024**4, check=None):
    from .compute_workloads import _keys, _safe_relative, _hex_digest

    _keys(binding, ("name", "sha256"))
    name = _safe_relative(binding["name"])
    _hex_digest(binding["sha256"])
    root = Path(root).resolve(strict=True)
    relative = Path(name)
    path = root / relative
    if (
        any(
            root.joinpath(*relative.parts[:index]).is_symlink()
            for index in range(1, len(relative.parts) + 1)
        )
        or not path.is_file()
        or path.stat().st_size > maximum
    ):
        raise ValueError("ordinary bounded checkpoint path required")
    if _hash(path, check) != binding["sha256"]:
        raise ValueError("checkpoint content binding mismatch")
    return path


_MAX_CHECKPOINT_ZIP_BYTES = 512 * 1024 * 1024
_MAX_RANK_METADATA_BYTES = 1024 * 1024


def _validate_checkpoint_zip(path: Path, max_bytes: int = _MAX_CHECKPOINT_ZIP_BYTES):
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    fd = os.open(path, flags)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_size > max_bytes:
            raise ValueError("bounded regular checkpoint archive required")
        with os.fdopen(fd, "rb") as stream:
            fd = -1
            try:
                with zipfile.ZipFile(stream, "r") as archive:
                    entries = archive.infolist()
                    if (
                        len(entries) > 1024
                        or sum(e.file_size for e in entries) > max_bytes
                        or any(e.compress_type != zipfile.ZIP_STORED for e in entries)
                    ):
                        raise ValueError("unsupported or compressed checkpoint archive")
            except zipfile.BadZipFile as exc:
                raise ValueError("checkpoint must be a valid stored zip archive") from exc
    finally:
        if fd >= 0:
            os.close(fd)


def _encode_rank_local(local: dict) -> bytes:
    cpu_rng = local["cpu_rng"].detach().cpu().contiguous().view(-1)
    cuda_rng = (
        None
        if local["cuda_rng"] is None
        else local["cuda_rng"].detach().cpu().contiguous().view(-1)
    )
    py_ver, py_state, py_gauss = local["python_rng"]
    payload = {
        "runtime_digest": local["runtime_digest"],
        "rank": local["rank"],
        "node_rank": local["node_rank"],
        "node": local["node"],
        "local_rank": local["local_rank"],
        "world_size": local["world_size"],
        "step": local["step"],
        "epoch": local["epoch"],
        "cursor": local["cursor"],
        "cpu_rng": base64.b64encode(bytes(cpu_rng.tolist())).decode("ascii"),
        "python_rng": [int(py_ver), [int(v) for v in py_state], py_gauss],
        "cuda_rng": None
        if cuda_rng is None
        else base64.b64encode(bytes(cuda_rng.tolist())).decode("ascii"),
    }
    encoded = json.dumps(
        payload, sort_keys=True, separators=(",", ":"), allow_nan=False
    ).encode("utf-8")
    if len(encoded) > _MAX_RANK_METADATA_BYTES:
        raise ValueError("rank metadata exceeds bounded exchange size")
    return encoded


def _decode_rank_local(raw: bytes) -> dict:
    import torch

    if len(raw) > _MAX_RANK_METADATA_BYTES:
        raise ValueError("rank metadata exceeds bounded exchange size")
    item = json.loads(raw.decode("utf-8"))
    if type(item) is not dict:
        raise ValueError("invalid rank metadata mapping")
    pr = item["python_rng"]
    if (
        type(pr) is not list
        or len(pr) != 3
        or type(pr[0]) is not int
        or type(pr[1]) is not list
        or any(type(v) is not int for v in pr[1])
        or (pr[2] is not None and (type(pr[2]) not in (int, float) or not math.isfinite(pr[2])))
    ):
        raise ValueError("invalid rank python RNG state")
    cpu_bytes = base64.b64decode(item["cpu_rng"], validate=True)
    cuda_raw = item["cuda_rng"]
    cuda_tensor = (
        None
        if cuda_raw is None
        else torch.tensor(
            list(base64.b64decode(cuda_raw, validate=True)), dtype=torch.uint8
        )
    )
    return {
        "runtime_digest": str(item["runtime_digest"]),
        "rank": int(item["rank"]),
        "node_rank": int(item["node_rank"]),
        "node": str(item["node"]),
        "local_rank": int(item["local_rank"]),
        "world_size": int(item["world_size"]),
        "step": int(item["step"]),
        "epoch": int(item["epoch"]),
        "cursor": int(item["cursor"]),
        "cpu_rng": torch.tensor(list(cpu_bytes), dtype=torch.uint8),
        "python_rng": (pr[0], tuple(pr[1]), None if pr[2] is None else float(pr[2])),
        "cuda_rng": cuda_tensor,
    }


def _all_gather_bounded_bytes(
    payload: bytes, *, world: int, device, max_bytes: int
) -> list[bytes]:
    import torch
    import torch.distributed as dist

    if not 0 < len(payload) <= max_bytes:
        raise ValueError("collective payload outside allowed byte bounds")
    length = torch.tensor([len(payload)], dtype=torch.int64, device=device)
    lengths = [torch.zeros(1, dtype=torch.int64, device=device) for _ in range(world)]
    dist.all_gather(lengths, length)
    parsed_lengths = [int(item.item()) for item in lengths]
    if any(not 0 < size <= max_bytes for size in parsed_lengths):
        raise ValueError("peer collective payload outside allowed byte bounds")
    width = max(parsed_lengths)
    send = torch.zeros(width, dtype=torch.uint8, device=device)
    send[: len(payload)] = torch.tensor(list(payload), dtype=torch.uint8, device=device)
    received = [torch.zeros(width, dtype=torch.uint8, device=device) for _ in range(world)]
    dist.all_gather(received, send)
    return [
        bytes(buf[:size].cpu().tolist())
        for buf, size in zip(received, parsed_lengths)
    ]


def _load_complete(path, identity):
    import torch

    _validate_checkpoint_zip(Path(path))
    saved = torch.load(path, map_location="cpu", weights_only=True, mmap=True)
    if (
        type(saved) is not dict
        or set(saved) != {"version", "identity", "state", "completion"}
        or saved["version"] != 1
        or saved["identity"] != identity
    ):
        raise ValueError(
            "distributed checkpoint configuration/environment/world binding mismatch"
        )
    completion = saved["completion"]
    state = saved["state"]
    world = identity["distributed"]["world_size"]
    if (
        completion.get("world_size") != world
        or completion.get("rank_ids") != list(range(world))
        or completion.get("node_exit_codes") != [0] * identity["distributed"]["nodes"]
        or len(state.get("ranks", [])) != world
    ):
        raise ValueError("checkpoint is incomplete or has mixed ranks")
    for rank, entry in enumerate(state["ranks"]):
        if (
            entry["rank"] != rank
            or entry["world_size"] != world
            or entry["step"] != state["step"]
        ):
            raise ValueError("checkpoint rank/step mismatch")
    return state


def _rank_main(config, input_dir, stage, session):
    import torch
    import torch.distributed as dist
    from torch.nn.parallel import DistributedDataParallel
    from torch.utils.data.distributed import DistributedSampler
    from .pretraining import ByteLM, LMConfig
    from .compute_workloads import _bound_file

    config = validate_distributed_params(config)
    group = config["distributed"]
    world = group["world_size"]
    rank = int(os.environ["RANK"])
    local_rank = int(os.environ["LOCAL_RANK"])
    node_rank = int(os.environ["GROUP_RANK"])
    if (
        int(os.environ["WORLD_SIZE"]) != world
        or not 0 <= rank < world
        or not 0 <= local_rank < group["ranks_per_node"]
        or rank != node_rank * group["ranks_per_node"] + local_rank
    ):
        raise ValueError("torchrun rank/world differs from funded group")
    torch.set_num_threads(1)
    torch.set_num_interop_threads(1)
    if config.get("device", "cpu") == "cuda":
        if (
            not torch.cuda.is_available()
            or torch.cuda.device_count() != group["ranks_per_node"]
        ):
            raise RuntimeError(
                "exact CUDA rank/device mapping unavailable; fallback forbidden"
            )
        torch.cuda.set_device(local_rank)
        device = torch.device("cuda", local_rank)
    else:
        device = torch.device("cpu")
    dist.init_process_group(
        group["backend"], timeout=timedelta(seconds=collective_timeout_seconds(group))
    )
    try:
        _, raw = _bound_file(input_dir, config["dataset"])
        raw.decode("utf-8")
        context = config["model"]["context"]
        count = (len(raw) - 1) // context
        batch = config["training"]["batch_size"]
        if count < world * batch:
            raise ValueError("dataset too short for complete distributed batches")
        torch.manual_seed(config["model"]["seed"])
        random.seed(config["model"]["seed"])
        model = ByteLM(LMConfig(**config["model"])).to(device)
        fsdp = group["parallelism"] == "fsdp"
        if fsdp:
            from torch.distributed.fsdp import FullyShardedDataParallel as FSDP

            model = FSDP(
                model, device_id=device, use_orig_params=True, sync_module_states=True
            )
        else:
            model = DistributedDataParallel(
                model, device_ids=[local_rank] if device.type == "cuda" else None
            )
        optimizer = torch.optim.SGD(
            model.parameters(), lr=config["training"]["learning_rate"], momentum=0.9
        )
        scheduler = torch.optim.lr_scheduler.StepLR(optimizer, step_size=5, gamma=0.9)
        identity = _identity(config)
        for name, field in (
            ("FLCHAIN_DISTRIBUTED_TORCH_VERSION", "framework"),
            ("FLCHAIN_DISTRIBUTED_SOURCE_SHA256", "implementation_sha256"),
        ):
            if name in os.environ and identity[field] != os.environ[name]:
                raise ValueError("actual rank runtime differs from installed profile")
        if "FLCHAIN_DISTRIBUTED_CUDA_BUILD" in os.environ and identity[
            "torch_cuda_build"
        ] != (
            None
            if os.environ["FLCHAIN_DISTRIBUTED_CUDA_BUILD"] == "none"
            else os.environ["FLCHAIN_DISTRIBUTED_CUDA_BUILD"]
        ):
            raise ValueError("actual CUDA build differs from approved image profile")
        completed = epoch = cursor = 0
        if "resume" in config:
            resume = bound_checkpoint(input_dir, config["resume"])
            state = _load_complete(resume, identity)
            if fsdp:
                from torch.distributed.fsdp import StateDictType, FullStateDictConfig

                with FSDP.state_dict_type(
                    model,
                    StateDictType.FULL_STATE_DICT,
                    FullStateDictConfig(offload_to_cpu=True, rank0_only=False),
                ):
                    model.load_state_dict(state["model"])
                optimizer.load_state_dict(
                    FSDP.optim_state_dict_to_load(model, optimizer, state["optimizer"])
                )
            else:
                model.module.load_state_dict(state["model"], strict=True)
                optimizer.load_state_dict(state["optimizer"])
            scheduler.load_state_dict(state["scheduler"])
            local = state["ranks"][rank]
            completed = _integer(state["step"], "saved step", 1, 2**63 - 1)
            epoch = _integer(local["epoch"], "sampler epoch", 0, 2**63 - 1)
            cursor = _integer(local["cursor"], "sampler cursor", 0, count // world)
            if cursor % batch:
                raise ValueError("sampler cursor is not a complete batch boundary")
            if local.get("runtime_digest") != os.environ.get(
                "FLCHAIN_EXECUTOR_COMPATIBILITY_DIGEST", "native-local-reviewed-v1"
            ):
                raise ValueError("rank runtime environment/driver binding mismatch")
            torch.set_rng_state(local["cpu_rng"])
            random.setstate(local["python_rng"])
            if device.type == "cuda":
                torch.cuda.set_rng_state(local["cuda_rng"], device)
        else:
            torch.manual_seed(config["model"]["seed"] + rank)
            random.seed(config["model"]["seed"] + rank)
        tokens = torch.tensor(list(raw), dtype=torch.long, device=device)
        sampler = DistributedSampler(
            range(count),
            num_replicas=world,
            rank=rank,
            shuffle=True,
            seed=config["model"]["seed"],
            drop_last=True,
        )
        model.train()
        for _ in range(config["training"]["steps"]):
            sampler.set_epoch(epoch)
            indices = list(iter(sampler))
            if cursor + batch > len(indices):
                epoch += 1
                cursor = 0
                sampler.set_epoch(epoch)
                indices = list(iter(sampler))
            selected = indices[cursor : cursor + batch]
            cursor += batch
            x = torch.stack([tokens[i * context : (i + 1) * context] for i in selected])
            y = torch.stack(
                [tokens[i * context + 1 : (i + 1) * context + 1] for i in selected]
            )
            optimizer.zero_grad(set_to_none=True)
            loss = torch.nn.functional.cross_entropy(
                model(x).reshape(-1, 256), y.reshape(-1)
            )
            if not torch.isfinite(loss):
                raise RuntimeError("nonfinite distributed loss")
            loss.backward()
            if fsdp:
                model.clip_grad_norm_(config["training"]["max_grad_norm"])
            else:
                torch.nn.utils.clip_grad_norm_(
                    model.parameters(),
                    config["training"]["max_grad_norm"],
                    error_if_nonfinite=True,
                )
            optimizer.step()
            scheduler.step()
        loss = loss.detach()
        dist.all_reduce(loss)
        loss /= world
        local = {
            "runtime_digest": os.environ.get(
                "FLCHAIN_EXECUTOR_COMPATIBILITY_DIGEST", "native-local-reviewed-v1"
            ),
            "rank": rank,
            "node_rank": node_rank,
            "node": identity["rank_binding"][rank]["node"],
            "local_rank": local_rank,
            "world_size": world,
            "step": completed + config["training"]["steps"],
            "epoch": epoch,
            "cursor": cursor,
            "cpu_rng": torch.get_rng_state(),
            "python_rng": random.getstate(),
            "cuda_rng": torch.cuda.get_rng_state(device).cpu()
            if device.type == "cuda"
            else None,
        }
        gathered_raw = _all_gather_bounded_bytes(
            _encode_rank_local(local),
            world=world,
            device=device,
            max_bytes=_MAX_RANK_METADATA_BYTES,
        )
        ranks = [_decode_rank_local(raw_item) for raw_item in gathered_raw] if rank == 0 else None
        if fsdp:
            from torch.distributed.fsdp import (
                StateDictType,
                FullStateDictConfig,
                FullOptimStateDictConfig,
            )

            with FSDP.state_dict_type(
                model,
                StateDictType.FULL_STATE_DICT,
                FullStateDictConfig(offload_to_cpu=True, rank0_only=True),
                FullOptimStateDictConfig(offload_to_cpu=True, rank0_only=True),
            ):
                weights = model.state_dict()
                optim = FSDP.optim_state_dict(model, optimizer)
        else:
            weights = {
                name: value.detach().cpu()
                for name, value in model.module.state_dict().items()
            }
            optim = optimizer.state_dict()
            # All DDP replicas must agree before a global checkpoint is formed.
            digest = hashlib.sha256(
                b"".join(
                    value.contiguous().view(torch.uint8).numpy().tobytes()
                    for value in weights.values()
                )
            ).hexdigest()
            digest_payload = json.dumps(
                {"digest": digest}, sort_keys=True, separators=(",", ":")
            ).encode("utf-8")
            gathered_digests = _all_gather_bounded_bytes(
                digest_payload, world=world, device=device, max_bytes=256
            )
            hashes = [json.loads(item.decode("utf-8"))["digest"] for item in gathered_digests]
            if len(set(hashes)) != 1:
                raise RuntimeError("DDP replicas diverged")
        if rank == 0:
            for item in ranks:
                _save_torch(item, stage / f"rank-{item['rank']}.pt")
            state = {
                "model": weights,
                "optimizer": optim,
                "scheduler": scheduler.state_dict(),
                "step": completed + config["training"]["steps"],
                "ranks": ranks,
                "loss": float(loss.cpu()),
            }
            _save_torch(
                {"version": 1, "identity": identity, "state": state},
                stage / "training.pt",
            )
            records = {
                name: _hash(stage / name)
                for name in ["training.pt"] + [f"rank-{i}.pt" for i in range(world)]
            }
            _write_metadata(
                stage / "candidate.json",
                {"session": session, "world_size": world, "files": records},
            )
            _fsync_directory(stage)
        dist.barrier()
    finally:
        dist.destroy_process_group()


def run_distributed(
    config,
    input_dir,
    output_dir,
    policy: IslandTrainingPolicy,
    *,
    transport: GangTransport | None = None,
    clock=time.time,
    session_store=None,
):
    """Supervise every node agent and atomically commit only a complete gang.

    Local agents are real independent torchrun processes with exact node ranks.
    A remote transport must authenticate node IDs, confine commands/network and
    collect rank-zero staging bytes; no generic SSH transport is included.
    """
    import torch
    from .compute_workloads import _bound_file

    config = validate_distributed_params(config)
    group = config["distributed"]
    policy.validate_training(config, now=int(clock()))
    rank_binding = policy.rank_bindings(config)
    root = Path(input_dir).resolve(strict=True)
    output = Path(output_dir)
    if output.is_symlink():
        raise ValueError("checkpoint output cannot be a symlink")
    output.mkdir(parents=True, exist_ok=True)
    output = output.resolve()
    if output == root or root in output.parents or output in root.parents:
        raise ValueError("training input/output must be disjoint")
    if (output / "checkpoint").exists() or (output / "result.json").exists():
        raise ValueError("immutable distributed output already exists")
    _bound_file(root, config["dataset"])
    if "resume" in config:
        path = bound_checkpoint(root, config["resume"])
        _load_complete(path, _expected_identity(config, policy, transport))
    if (
        group["parallelism"] == "fsdp"
        and isinstance(transport or LocalGangTransport(), LocalGangTransport)
        and (not torch.cuda.is_available() or group["backend"] != "nccl")
    ):
        raise RuntimeError("FSDP requires actual CUDA/NCCL; no CPU acceptance")
    transport = transport or LocalGangTransport()
    if isinstance(transport, LocalGangTransport) and policy.network_scope != "loopback":
        raise PermissionError(
            "local test transport only uses reviewed loopback endpoints"
        )
    session = uuid.uuid4().hex
    stage = output / (".candidate-" + session)
    stage.mkdir(mode=0o700)
    (stage / "config.json").write_bytes(_canonical(config))
    control_dir = output / ".control"
    control_dir.mkdir(mode=0o700, exist_ok=True)
    journal = session_store or GangSessionStore(control_dir / "gang.sqlite")
    previous = journal.db.execute(
        "SELECT expires,state FROM training_sessions WHERE gang=?", (policy.gang_id,)
    ).fetchone()
    if previous and previous[1] == "running" and previous[0] <= int(clock()):
        journal.recover_expired(policy.gang_id, transport, now=int(clock()))
    generation = journal.acquire(policy, session)
    handles = []
    confirmed = False
    deadline = min(
        time.monotonic() + group["timeout_seconds"],
        time.monotonic() + policy.gang_expires_at - clock(),
    )
    try:
        bind = getattr(transport, "bind_session", None)
        if bind is not None:
            bind(session, generation, policy, config)
        for node_rank, node in enumerate(policy.node_ids):
            journal.fence(policy, session, generation, int(clock()))
            command = [
                sys.executable,
                "-m",
                "torch.distributed.run",
                "--nnodes",
                str(group["nodes"]),
                "--nproc_per_node",
                str(group["ranks_per_node"]),
                "--node_rank",
                str(node_rank),
                "--local_addr",
                policy.rendezvous_address
                if policy.network_scope == "loopback"
                else policy.node_data_addresses[node_rank],
                "--rdzv_backend",
                "static",
                "--rdzv_endpoint",
                rendezvous_endpoint(policy),
                "--rdzv_id",
                session,
                "--rdzv_conf",
                f"timeout={static_rendezvous_timeout(collective_timeout_seconds(group), policy.gang_expires_at, clock())}",
                "--max_restarts",
                "0",
                "--monitor_interval",
                "0.1",
                "--module",
                "flchain_fl.compute_distributed",
                "rank",
                "--config",
                str(stage / "config.json"),
                "--input",
                str(root),
                "--stage",
                str(stage),
                "--session",
                session,
            ]
            environment = {
                "PATH": os.environ.get("PATH", "/usr/local/bin:/usr/bin:/bin"),
                "PYTHONPATH": str(Path(__file__).resolve().parents[1]),
                "OMP_NUM_THREADS": "1",
                "OPENBLAS_NUM_THREADS": "1",
                "MKL_NUM_THREADS": "1",
                "NUMEXPR_NUM_THREADS": "1",
                "VECLIB_MAXIMUM_THREADS": "1",
                "GLOO_SOCKET_IFNAME": policy.interface,
                "NCCL_SOCKET_IFNAME": policy.interface,
                "NCCL_IB_DISABLE": "1",
                "TORCH_NCCL_ASYNC_ERROR_HANDLING": "1",
                "PYTHONUNBUFFERED": "1",
                "FLCHAIN_DISTRIBUTED_RANK_BINDING": _canonical(rank_binding).decode(),
            }
            environment = native_rank_environment(environment)
            for name in (
                "FLCHAIN_DISTRIBUTED_IMPLEMENTATION",
                "FLCHAIN_DISTRIBUTED_IMAGE",
                "FLCHAIN_EXECUTOR_ENVIRONMENT_DIGEST",
                "FLCHAIN_EXECUTOR_COMPATIBILITY_DIGEST",
            ):
                if name in os.environ:
                    environment[name] = os.environ[name]
            if config.get("device", "cpu") == "cuda":
                # OCI already exposes exactly the assigned node GPUs. No host
                # UUID/index substitution and no implicit CPU fallback occurs.
                assigned = policy.node_gpu_devices[node_rank]
                if isinstance(transport, LocalGangTransport):
                    visible = tuple(
                        os.environ.get("CUDA_VISIBLE_DEVICES", "").split(",")
                    )
                    if not set(assigned) <= set(visible):
                        raise PermissionError(
                            "node UUID partition exceeds leased CUDA visibility"
                        )
                environment["CUDA_VISIBLE_DEVICES"] = ",".join(assigned)
            if isinstance(transport, LocalGangTransport):
                report = preflight_native_rank(
                    environment,
                    backend=group["backend"],
                    timeout=deadline - time.monotonic(),
                )
                (stage / f"node-{node_rank}-python.json").write_text(
                    json.dumps(report, sort_keys=True)
                )
            journal.fence(policy, session, generation, int(clock()))
            if time.monotonic() >= deadline:
                raise TimeoutError(
                    "distributed gang deadline reached during dependency preflight"
                )
            checker = getattr(transport, "check_fence", None)
            if checker is not None:
                checker()
            prepare = getattr(transport, "prepare_launch", None)
            intent = (
                prepare(node, command, environment, stage / f"node-{node_rank}.log")
                if prepare is not None
                else None
            )
            journal.launch_intent(session, node, intent)
            handle = transport.start(
                node, command, environment, stage / f"node-{node_rank}.log"
            )
            handles.append(handle)
            journal.record_agent(session, node, handle)
        while True:
            failures = [
                getattr(handle, "failure_code", lambda: None)() for handle in handles
            ]
            if any(code is not None for code in failures):
                raise GangFailure("rank/node failed; stop proof still required")
            statuses = [handle.poll() for handle in handles]
            for node, handle in zip(policy.node_ids, handles):
                journal.record_agent(session, node, handle)
            if any(code is not None and code != 0 for code in statuses):
                raise GangFailure("rank/node failed; no checkpoint completion")
            if all(code == 0 for code in statuses):
                break
            if time.monotonic() >= deadline:
                raise TimeoutError("distributed gang exceeded its execution deadline")
            journal.fence(policy, session, generation, int(clock()))
            checker = getattr(transport, "check_fence", None)
            if checker is not None:
                checker()
            time.sleep(0.05)
        confirmed = True
        checker = getattr(transport, "check_fence", None)
        if checker is not None:
            checker()
        transport.collect(policy.node_ids[0], stage)
        if checker is not None:
            checker()
        journal.fence(policy, session, generation, int(clock()))
        candidate = json.loads((stage / "candidate.json").read_text())
        expected = {"training.pt"} | {
            f"rank-{rank}.pt" for rank in range(group["world_size"])
        }
        if (
            candidate.get("session") != session
            or candidate.get("world_size") != group["world_size"]
            or set(candidate.get("files", {})) != expected
        ):
            raise ValueError("incomplete/mixed distributed checkpoint candidate")
        for name, digest in candidate["files"].items():
            path = stage / name
            if path.is_symlink() or not path.is_file() or _hash(path) != digest:
                raise ValueError("distributed checkpoint shard integrity mismatch")
        max_zip = getattr(transport, "maximum", _MAX_CHECKPOINT_ZIP_BYTES)
        _validate_checkpoint_zip(stage / "training.pt", max_bytes=max_zip)
        raw = torch.load(stage / "training.pt", map_location="cpu", weights_only=True)
        if raw["identity"] != _expected_identity(config, policy, transport):
            raise ValueError("checkpoint training identity differs")
        state = raw["state"]
        world = group["world_size"]
        if len(state.get("ranks", [])) != world:
            raise ValueError("missing global rank state")
        for rank, item in enumerate(state["ranks"]):
            shard_path = stage / f"rank-{rank}.pt"
            _validate_checkpoint_zip(shard_path, max_bytes=max_zip)
            shard = torch.load(
                shard_path, map_location="cpu", weights_only=True
            )
            if (
                shard["rank"] != rank
                or item["rank"] != rank
                or shard["step"] != state["step"]
                or shard["world_size"] != world
            ):
                raise ValueError("rank checkpoint/world/step mismatch")
        complete = {
            "version": 1,
            "identity": raw["identity"],
            "state": state,
            "completion": {
                "session": session,
                "generation": generation,
                "world_size": world,
                "rank_ids": list(range(world)),
                "node_exit_codes": [0] * group["nodes"],
                "candidate_sha256": hashlib.sha256(_canonical(candidate)).hexdigest(),
            },
        }
        _save_torch(complete, stage / "checkpoint.pt")
        _write_metadata(stage / "COMPLETE.json", complete["completion"])
        stage.chmod(0o755)
        _fsync_directory(stage)
        journal.fence(policy, session, generation, int(clock()))
        journal.commit(
            policy, session, generation, stage, output / "checkpoint", int(clock())
        )
        result = {
            "workload": config["workload"],
            "config_sha256": hashlib.sha256(_canonical(config)).hexdigest(),
            "dataset_sha256": config["dataset"]["sha256"],
            "device": config.get("device", "cpu"),
            "steps": state["step"],
            "world_size": world,
            "nodes": group["nodes"],
            "parallelism": group["parallelism"],
            "loss": state["loss"],
            "precision": raw["identity"]["precision"],
            "framework": raw["identity"]["framework"],
            "rank_cursors": [
                {
                    name: rank[name]
                    for name in ("rank", "world_size", "epoch", "cursor", "step")
                }
                for rank in state["ranks"]
            ],
            "checkpoint_sha256": _hash(output / "checkpoint" / "checkpoint.pt"),
            "checkpoint": "checkpoint/checkpoint.pt",
            "verification": "UNVERIFIED",
            "session": session,
            "topology": "logical-local-agents"
            if isinstance(transport, LocalGangTransport)
            else getattr(transport, "topology_scope", "operator-qualified-island"),
        }
        with (output / "result.json").open("x") as stream:
            json.dump(result, stream, sort_keys=True, allow_nan=False)
            stream.flush()
            os.fsync(stream.fileno())
        (output / "result.json").chmod(0o444)
        _fsync_directory(output)
        return result
    except BaseException as failure:
        # Preserve the original observations before cancellation rewrites agent
        # states. Diagnostics never turn a failed gang into a successful result.
        try:
            agents = []
            for node, handle in zip(policy.node_ids, handles):
                item = {"node": node}
                try:
                    item["exit_code"] = handle.poll()
                    item["parent_failure_code"] = getattr(
                        handle, "failure_code", lambda: None
                    )()
                except Exception as diagnostic_error:
                    item["status_error"] = type(diagnostic_error).__name__
                agents.append(item)
            directory = output / ".control" / "diagnostics" / session
            directory.mkdir(parents=True, exist_ok=True)
            for log in stage.glob("node-*.log"):
                with log.open("rb") as stream:
                    stream.seek(max(0, log.stat().st_size - 256 * 1024))
                    (directory / log.name).write_bytes(stream.read())
            (directory / "failure.json").write_text(
                json.dumps(
                    {
                        "session": session,
                        "error": type(failure).__name__,
                        "agents": agents,
                        "thread_limits": 1,
                    },
                    sort_keys=True,
                    indent=2,
                )
            )
            print(f"Gang failure diagnostics: {directory}", flush=True)
        except OSError:
            pass
        try:
            records = list(
                journal.db.execute(
                    "SELECT node,identity FROM training_agents WHERE session=?",
                    (session,),
                )
            )
            known = {node for node in policy.node_ids[: len(handles)]}
            unknown = False
            for node, identity in records:
                if node in known:
                    continue
                recover = getattr(transport, "recover_agent", None)
                if identity is None or recover is None:
                    unknown = True
                    continue
                try:
                    handles.append(recover(json.loads(identity)))
                except Exception:
                    unknown = True
            _terminate_group(handles)
            if unknown:
                raise GangFailure(
                    "launch outcome unconfirmed; retain entire gang reservation"
                )
            confirmed = True
        finally:
            if confirmed:
                journal.terminal(policy, session, generation, "failed")
        raise


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser(
        "preflight-native", help="check actual sanitized native CPU rank dependencies"
    )
    rank = sub.add_parser("rank")
    for name in ("config", "input", "stage"):
        rank.add_argument("--" + name, type=Path, required=True)
    rank.add_argument("--session", required=True)
    args = parser.parse_args()
    if args.command == "preflight-native":
        print(
            json.dumps(
                preflight_native_rank(native_rank_environment()),
                sort_keys=True,
                indent=2,
            )
        )
        return
    _rank_main(
        json.loads(args.config.read_text()),
        args.input.resolve(strict=True),
        args.stage.resolve(strict=True),
        args.session,
    )


if __name__ == "__main__":
    main()
