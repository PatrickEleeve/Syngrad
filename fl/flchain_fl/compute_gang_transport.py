"""Version-2 private mTLS rank transport; existing remote v1 wire is unchanged.

Only funded manifest references and typed rank placement cross the wire. Agents
independently authorize finalized funding/fences and derive installed torchrun
commands, environment, inputs and image locally. No SSH, uploaded Python, remote
argv/environment, host path or arbitrary URL is accepted from a task.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass
import base64
import hashlib
import fcntl
import http.client
import ipaddress
import json
import os
from pathlib import Path
import re
import sqlite3
import ssl
import stat
import threading
import time
from urllib.parse import urlsplit

from .compute_distributed import (
    IslandTrainingPolicy,
    LocalGangTransport,
    RecoveredLocalProcess,
    _canonical,
    rendezvous_endpoint,
    bound_checkpoint,
    native_rank_environment,
    preflight_native_rank,
    NativeRankDependencyError,
    collective_timeout_seconds,
    static_rendezvous_timeout,
)
from .compute_executor import ExecutionLease, ExecutionResult
from .compute_remote import IDENTITY_FIELDS, validate_identity
from .compute_workloads import WorkloadDescriptor, WorkloadManifest, _bound_file

MAX_REQUEST = 65536
CHUNK_BYTES = 131072
MAX_CHECKPOINT = 512 * 1024 * 1024


def _digest(value):
    if not isinstance(value, str) or not re.fullmatch(r"sha256:[0-9a-f]{64}", value):
        raise ValueError("SHA256 commitment required")
    return value


@dataclass(frozen=True)
class GangRankTask:
    version: int
    job_id: str
    unit_id: str
    reservation_id: str
    generation: int
    coordinator_epoch: int
    attempt: int
    session: str
    session_generation: int
    node_id: str
    node_rank: int
    nodes: int
    ranks_per_node: int
    world_size: int
    lease_until: int
    spec_hash: str
    quote_hash: str
    image_digest: str
    input_manifest_hash: str
    workload_manifest_sha256: str
    descriptor_digest: str
    policy_sha256: str
    device_uuids: tuple[str, ...]

    @property
    def identity(self):
        return {name: getattr(self, name) for name in IDENTITY_FIELDS}

    @classmethod
    def parse(cls, value):
        if type(value) is not dict or set(value) != set(cls.__dataclass_fields__):
            raise ValueError(
                "exact versioned gang rank fields required; argv/env forbidden"
            )
        data = dict(value)
        if type(data["device_uuids"]) is not list:
            raise ValueError("immutable GPU UUID allocation required")
        data["device_uuids"] = tuple(data["device_uuids"])
        task = cls(**data)
        task.validate()
        return task

    def validate(self):
        validate_identity(self.identity)
        if (
            self.version != 2
            or type(self.version) is not int
            or not re.fullmatch(r"[0-9a-f]{32}", self.session)
        ):
            raise ValueError("version-2 immutable session required")
        for name in (
            "session_generation",
            "nodes",
            "ranks_per_node",
            "world_size",
            "lease_until",
        ):
            value = getattr(self, name)
            if type(value) is not int or not 1 <= value < 2**63:
                raise ValueError("positive bounded gang allocation required")
        if (
            self.nodes > 16
            or self.ranks_per_node > 8
            or self.world_size != self.nodes * self.ranks_per_node
            or not 2 <= self.world_size <= 32
        ):
            raise ValueError("exact bounded rank world required")
        if (
            type(self.node_rank) is not int
            or not 0 <= self.node_rank < self.nodes
            or not re.fullmatch(r"[A-Za-z0-9_-]{1,64}", self.node_id)
        ):
            raise ValueError("approved node and rank required")
        for name in (
            "spec_hash",
            "image_digest",
            "input_manifest_hash",
            "workload_manifest_sha256",
            "descriptor_digest",
            "policy_sha256",
        ):
            _digest(getattr(self, name))
        if not re.fullmatch(r"0x[0-9a-f]{64}", self.quote_hash):
            raise ValueError("canonical quote hash required")
        if len(set(self.device_uuids)) != len(self.device_uuids) or any(
            not re.fullmatch(r"GPU-[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}", item)
            for item in self.device_uuids
        ):
            raise ValueError("explicit disjoint physical GPU UUIDs required")
        if len(_canonical(asdict(self))) > MAX_REQUEST:
            raise ValueError("rank task size bound")
        return self

    @property
    def task_id(self):
        return "sha256:" + hashlib.sha256(_canonical(asdict(self))).hexdigest()


@dataclass(frozen=True)
class GangRankApproval:
    """Trusted local ports, never deserialized from coordinator JSON."""

    authorization: object
    binding: object
    descriptor: WorkloadDescriptor
    manifest: WorkloadManifest
    policy: IslandTrainingPolicy
    input_dir: Path
    lease: ExecutionLease
    max_checkpoint_bytes: int = MAX_CHECKPOINT

    def validate(self, task, now):
        from .compute.scheduler import FinalizedAuthorization
        from .compute_chain import AuthorizationBinding

        if not isinstance(self.authorization, FinalizedAuthorization) or not isinstance(
            self.binding, AuthorizationBinding
        ):
            raise PermissionError("independent finalized chain authorization required")
        self.authorization.require_executable(now, 30)
        auth = self.authorization
        job = self.binding.spec
        if (
            task.job_id,
            task.unit_id,
            task.reservation_id,
            task.generation,
            task.spec_hash,
            task.quote_hash,
        ) != (
            auth.job_id,
            auth.unit_id,
            auth.reservation_id,
            auth.generation,
            auth.job_spec_hash,
            auth.quote_hash,
        ):
            raise PermissionError("gang rank differs from finalized job/quote")
        if (
            task.image_digest != job.image_digest
            or task.input_manifest_hash
            != "sha256:" + self.binding.input_manifest_hash.removeprefix("0x")
        ):
            raise PermissionError("gang image/input differs from funded contract")
        if (
            task.workload_manifest_sha256 != "sha256:" + self.manifest.content_hash
            or task.descriptor_digest != self.descriptor.digest
        ):
            raise PermissionError("installed workload/funded manifest binding mismatch")
        workload = self.manifest.workload
        if (
            workload["version"] != self.descriptor.version
            or "sha256:" + self.descriptor.image.split("sha256:")[1]
            != task.image_digest
        ):
            raise PermissionError(
                "funded workload version/image differs from installed descriptor"
            )
        if (
            workload["id"] != self.descriptor.workload_id
            or workload["digest"] != self.descriptor.digest
        ):
            raise PermissionError(
                "funded manifest references another installed adapter"
            )
        config = self.descriptor.validate_params(self.manifest.params)
        group = config["distributed"]
        self.policy.validate_training(config, now=now)
        rank_binding = self.policy.rank_bindings(config)
        if (
            self.policy.island_id != auth.island_id
            or task.policy_sha256
            != "sha256:" + hashlib.sha256(_canonical(asdict(self.policy))).hexdigest()
        ):
            raise PermissionError("unqualified or changed island placement")
        if (task.nodes, task.ranks_per_node, task.world_size, task.node_id) != (
            group["nodes"],
            group["ranks_per_node"],
            group["world_size"],
            self.policy.node_ids[task.node_rank],
        ):
            raise PermissionError(
                "rank partition differs from funded world and approved nodes"
            )
        expected = tuple(
            item["gpu_uuid"]
            for item in rank_binding
            if item["node"] == task.node_id and item["gpu_uuid"] is not None
        )
        if task.device_uuids != expected or self.lease.gpu_devices != expected:
            raise PermissionError("node GPU partition differs from exclusive lease")
        if (
            len(self.lease.gpu_devices) != job.resource_profile.gpu_count
            or self.lease.gpu_memory_mib < job.resource_profile.gpu_memory_mib
        ):
            raise PermissionError("GPU allocation differs from funded resource profile")
        if task.input_manifest_hash not in job.inputs:
            raise PermissionError(
                "rank input root was not committed in funded JobSpec inputs"
            )
        self.lease.remaining(now)
        if (
            task.lease_until != int(min(self.lease.expires_at, self.lease.deadline))
            or task.lease_until > auth.submit_until
            or self.lease.reservation_id != task.reservation_id
            or self.lease.generation != task.generation
            or self.lease.attempt != task.attempt
            or self.lease.coordinator_epoch != task.coordinator_epoch
            or self.lease.architecture != job.resource_profile.architecture
            or self.lease.cpus != job.resource_profile.cpus
            or self.lease.memory_mib != job.resource_profile.ram_mib
            or self.lease.node_id != task.node_id
        ):
            raise PermissionError(
                "rank lease/resource/fence differs from authorized contract"
            )
        if (
            type(self.max_checkpoint_bytes) is not int
            or not 1 <= self.max_checkpoint_bytes <= 1024**4
        ):
            raise ValueError("bounded approved checkpoint delivery required")
        return config


def rank_command(
    config,
    policy,
    task,
    *,
    python="python",
    inputs="/inputs",
    stage="/outputs/candidate",
    recover_general_gpu=False,
):
    """Only this installed fixed adapter creates executable arguments."""
    group = config["distributed"]
    if recover_general_gpu and policy.rendezvous_port == 65535:
        raise ValueError("recovery requires an adjacent rendezvous port")
    rendezvous_wait = collective_timeout_seconds(group)
    if hasattr(task, "lease_until"):
        rendezvous_wait = static_rendezvous_timeout(
            rendezvous_wait, min(policy.gang_expires_at, task.lease_until), time.time()
        )
    command = [
        python,
        "-m",
        "torch.distributed.run",
        "--nnodes",
        str(group["nodes"]),
        "--nproc_per_node",
        str(group["ranks_per_node"]),
        "--node_rank",
        str(task.node_rank),
        "--local_addr",
        policy.rendezvous_address
        if policy.network_scope == "loopback"
        else policy.node_data_addresses[task.node_rank],
        "--rdzv_backend",
        "static",
        "--rdzv_endpoint",
        rendezvous_endpoint(policy),
        "--rdzv_id",
        task.session,
        "--rdzv_conf",
        f"timeout={rendezvous_wait}",
        "--max_restarts",
        "1" if recover_general_gpu else "0",
        "--monitor_interval",
        "0.1",
        "--module",
        "flchain_fl.compute_distributed",
        "rank",
        "--config",
        str(Path(inputs) / "config.json"),
        "--input",
        str(inputs),
        "--stage",
        str(stage),
        "--session",
        task.session,
    ]

    if config.get("workload", "").startswith("general-lm-"):
        command = command[:command.index("--module") + 1] + ["flchain_fl.compute_general_gpu"]
    return command


def rank_environment(approval, config):
    spec = approval.descriptor
    implementation = asdict(spec)
    implementation["environment"] = tuple(
        (key, value)
        for key, value in spec.environment
        if key != "FLCHAIN_DISTRIBUTED_POLICY"
    )
    from .compute_workloads import canonical_digest

    environment = dict(spec.environment)
    environment.update(
        OMP_NUM_THREADS="1",
        OPENBLAS_NUM_THREADS="1",
        MKL_NUM_THREADS="1",
        NUMEXPR_NUM_THREADS="1",
        VECLIB_MAXIMUM_THREADS="1",
        GLOO_SOCKET_IFNAME=approval.policy.interface,
        NCCL_SOCKET_IFNAME=approval.policy.interface,
        NCCL_IB_DISABLE="1",
        TORCH_NCCL_ASYNC_ERROR_HANDLING="1",
        FLCHAIN_DISTRIBUTED_IMPLEMENTATION="sha256:" + canonical_digest(implementation),
        FLCHAIN_DISTRIBUTED_IMAGE=spec.image,
        FLCHAIN_DISTRIBUTED_RANK_BINDING=_canonical(
            approval.policy.rank_bindings(config)
        ).decode(),
    )
    return environment


class DockerGangRankRuntime:
    """Actual bounded OCI adapter; network and physical GPU checks remain local."""

    kind = "oci"

    def __init__(self, backend, *, general_mode="replay"):
        if general_mode not in ("replay", "resume"):
            raise ValueError("installed general execution mode required")
        self.backend = backend
        self.general_mode = general_mode

    def run(self, task, approval, inputs, outputs, record):
        from .compute_executor import ExecutionSpec, PrivateIslandNetwork

        config = approval.manifest.params
        network = None
        if approval.policy.network_scope == "private-island":
            policy = approval.policy
            network = PrivateIslandNetwork(
                policy.docker_network,
                policy.allowed_private_cidrs,
                policy.island_id,
                policy.evidence_sha256,
                policy.measured_at,
                policy.measurement_ttl,
                policy.rendezvous_address,
                policy.docker_network_driver,
                policy.docker_network_id,
                policy.node_data_addresses[task.node_rank],
            )
        elif task.nodes > 1:
            # Separate containers cannot share a loopback rendezvous. Native
            # logical-node acceptance uses the explicit development runtime.
            raise PermissionError(
                "multi-node OCI rank agents require a reviewed private-island network"
            )
        environment = rank_environment(approval, config)
        from .compute_general_gpu import GeneralGPUDescriptor
        general_gpu = isinstance(approval.descriptor, GeneralGPUDescriptor)
        if general_gpu:
            environment["FLCHAIN_GENERAL_RUN_MODE"] = self.general_mode
        spec = ExecutionSpec(
            approval.descriptor.image,
            tuple(rank_command(
                config, approval.policy, task,
                recover_general_gpu=general_gpu and self.general_mode == "resume",
            )),
            approval.lease.cpus,
            approval.lease.memory_mib,
            inputs,
            outputs,
            config["distributed"]["timeout_seconds"],
            architecture=approval.lease.architecture,
            gpu_devices=approval.lease.gpu_devices,
            gpu_memory_mib=approval.lease.gpu_memory_mib,
            gpu_model=approval.lease.gpu_model,
            environment=tuple(sorted(environment.items())),
            network_policy=network,
        )
        record(
            {"backend": "oci", "container": self.backend.container_name(approval.lease)}
        )
        return self.backend.run(spec, approval.lease)

    def stop(self, task, lease, identity):
        result = self.backend.cancel(lease)
        if result.status == "CANCELLED":
            return True
        if self.backend._confirm_stopped(self.backend.container_name(lease)):
            self.backend._release_gpus(self.backend.container_name(lease))
            return True
        return False


class NativeDevelopmentRankRuntime:
    """Explicit local-only acceptance runtime; not a substitute for OCI isolation."""

    kind = "native-development"

    def __init__(self, *, python_executable=None, dependency_paths=()):
        import sys

        self.python_executable = python_executable or sys.executable
        self.dependency_paths = tuple(dependency_paths)
        self.handles = {}
        self.cancelled = set()
        self.lock = threading.RLock()

    def run(self, task, approval, inputs, outputs, record, *, before_launch=None):
        if (
            approval.policy.network_scope != "loopback"
            or approval.manifest.params.get("device", "cpu") != "cpu"
        ):
            raise PermissionError("native development ranks are loopback CPU only")
        config = approval.manifest.params
        environment = native_rank_environment(
            rank_environment(approval, config),
            dependency_paths=self.dependency_paths,
            python_executable=self.python_executable,
        )
        try:
            remaining = (
                min(
                    task.lease_until, approval.lease.expires_at, approval.lease.deadline
                )
                - time.time()
            )
            if remaining <= 0:
                raise PermissionError(
                    "native rank lease expired before dependency preflight"
                )
            report = preflight_native_rank(
                environment, python_executable=self.python_executable, timeout=remaining
            )
        except NativeRankDependencyError as exc:
            (outputs / "agent.log").write_text(str(exc) + "\n")
            raise
        (outputs / "native-python.json").write_text(json.dumps(report, sort_keys=True))
        command = rank_command(
            config,
            approval.policy,
            task,
            python=self.python_executable,
            inputs=str(inputs),
            stage=str(outputs / "candidate"),
        )
        if before_launch is not None:
            before_launch()
        with self.lock:
            if task.task_id in self.cancelled or time.time() >= min(
                task.lease_until, approval.lease.expires_at, approval.lease.deadline
            ):
                raise PermissionError(
                    "native rank cancelled or expired during dependency preflight"
                )
            handle = LocalGangTransport().start(
                task.node_id, command, environment, outputs / "agent.log"
            )
            self.handles[task.task_id] = handle
        record(handle.recovery_identity())
        deadline = min(
            task.lease_until, time.time() + config["distributed"]["timeout_seconds"]
        )
        while handle.poll() is None:
            if handle.failure_code() is not None:
                code = handle.failure_code()
                self.stop(task, approval.lease, handle.recovery_identity())
                return ExecutionResult(
                    "EXECUTION_ERROR",
                    code,
                    "native rank failure; stopped entire owned session",
                )
            record(handle.recovery_identity())
            if time.time() >= deadline:
                handle.terminate()
                try:
                    handle.wait(timeout=3)
                except Exception:
                    handle.kill()
                    handle.wait(timeout=5)
                return ExecutionResult(
                    "EXPIRED",
                    None,
                    "native rank gang deadline; no completed global checkpoint",
                )
            time.sleep(0.05)
        code = handle.wait(timeout=5)
        return ExecutionResult(
            "COMPLETED" if code == 0 else "EXECUTION_ERROR",
            code,
            "native logical-node training evidence; UNVERIFIED",
        )

    def stop(self, task, lease, identity):
        with self.lock:
            self.cancelled.add(task.task_id)
            handle = self.handles.get(task.task_id)
        if handle is None:
            if not identity:
                identity = {
                    "backend": "local",
                    "session": task.session,
                    "pid": 0,
                    "starttime": "",
                    "descendants": [],
                }
            handle = RecoveredLocalProcess(identity)
        handle.terminate()
        try:
            handle.wait(timeout=3)
        except Exception:
            handle.kill()
            handle.wait(timeout=5)
        return handle.poll() is not None


class GangNodeAPI:
    """Private daemon with durable immutable rank requests and certificate scope.

    authorizer(task) must independently read finalized funding plus the current
    coordinator/attempt fence and return a local GangRankApproval. This trusted
    port is mandatory; there is no permissive/default authorization callback.
    """

    def __init__(
        self,
        *,
        node_id,
        root,
        authorizer,
        fence_check,
        runtime,
        coordinators,
        clock=time.time,
        evidence_window=3600,
        stop_scope=None,
    ):
        self.node_id = node_id
        self.root = Path(root).resolve()
        self.root.mkdir(parents=True, exist_ok=True, mode=0o700)
        self._daemon_lock = os.open(
            self.root / ".agent.lock", os.O_CREAT | os.O_RDWR, 0o600
        )
        try:
            fcntl.flock(self._daemon_lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            os.close(self._daemon_lock)
            raise RuntimeError(
                "one durable gang daemon per canonical node root required"
            )
        if type(evidence_window) is not int or not 1 <= evidence_window <= 7 * 86400:
            raise ValueError("bounded evidence access window required")
        self.evidence_window = evidence_window
        self.stop_scope = stop_scope
        self.authorizer, self.fence_check, self.runtime, self.clock = (
            authorizer,
            fence_check,
            runtime,
            clock,
        )
        self.coordinators = dict(coordinators)
        self.lock = threading.RLock()
        if not self.coordinators or any(
            not re.fullmatch(r"[0-9a-f]{64}", key) for key in self.coordinators
        ):
            raise ValueError("pinned coordinator certificates required")
        self.db = sqlite3.connect(
            self.root / "gang-agent.sqlite", check_same_thread=False
        )
        self.db.row_factory = sqlite3.Row
        self.db.execute(
            "CREATE TABLE IF NOT EXISTS ranks(id TEXT PRIMARY KEY,task TEXT NOT NULL,principal TEXT NOT NULL,state TEXT NOT NULL,exit_code INTEGER,lease TEXT NOT NULL,identity TEXT,maximum INTEGER NOT NULL)"
        )
        self.db.execute(
            "CREATE TABLE IF NOT EXISTS rank_bindings(execution_key TEXT PRIMARY KEY,task_id TEXT NOT NULL)"
        )
        self.db.execute(
            "CREATE TABLE IF NOT EXISTS rank_access(task_id TEXT PRIMARY KEY,expires INTEGER NOT NULL)"
        )
        self.db.execute(
            "CREATE TABLE IF NOT EXISTS rank_manifests(task_id TEXT PRIMARY KEY,manifest TEXT NOT NULL)"
        )
        self.db.commit()
        self.threads = {}

    @staticmethod
    def request_limit(path):
        return MAX_REQUEST

    def _record(self, task, identity):
        with self.lock, self.db:
            self.db.execute(
                "UPDATE ranks SET identity=? WHERE id=?",
                (_canonical(identity).decode(), task.task_id),
            )

    def _status(self, row):
        state = row["state"]
        return {
            "version": 2,
            "task_id": row["id"],
            "state": state,
            "exit_code": row["exit_code"],
            "stopped": state in ("completed", "failed", "cancelled"),
            "verification": "UNVERIFIED",
            "runtime": self.runtime.kind,
        }

    def _row(self, task_id, principal):
        _digest(task_id)
        row = self.db.execute("SELECT * FROM ranks WHERE id=?", (task_id,)).fetchone()
        if row is None or row["principal"] != principal:
            raise PermissionError("unknown certificate-scoped rank task")
        return row

    def _start(self, task, principal):
        task.validate()
        if task.node_id != self.node_id:
            raise PermissionError("rank targets another installed node")
        with self.lock:
            old = self.db.execute(
                "SELECT * FROM ranks WHERE id=?", (task.task_id,)
            ).fetchone()
            if old is not None:
                if old["principal"] != principal:
                    raise PermissionError("rank owned by another coordinator")
                return self._status(old)
        approval = self.authorizer(task)
        if not isinstance(approval, GangRankApproval):
            raise PermissionError("trusted rank authorization required")
        approval.validate(task, int(self.clock()))
        if self.fence_check(task.identity) is not True:
            raise PermissionError("current coordinator/attempt fence required")
        with self.lock:
            self.db.execute("BEGIN IMMEDIATE")
            try:
                old = self.db.execute(
                    "SELECT * FROM ranks WHERE id=?", (task.task_id,)
                ).fetchone()
                if old is not None:
                    if old["principal"] != principal:
                        raise PermissionError("rank owned by another coordinator")
                    self.db.commit()
                    return self._status(old)
                if self.db.execute(
                    "SELECT 1 FROM ranks WHERE state IN ('intent','running','stopping')"
                ).fetchone():
                    raise PermissionError("node retains an active gang lease")
                execution_key = hashlib.sha256(
                    _canonical({**task.identity, "node_id": task.node_id})
                ).hexdigest()
                if self.db.execute(
                    "SELECT 1 FROM rank_bindings WHERE execution_key=?",
                    (execution_key,),
                ).fetchone():
                    raise PermissionError(
                        "execution identity already bound to one immutable gang session"
                    )
                self.db.execute(
                    "INSERT INTO rank_bindings VALUES(?,?)",
                    (execution_key, task.task_id),
                )
                self.db.execute(
                    "INSERT INTO rank_access VALUES(?,?)",
                    (task.task_id, task.lease_until + self.evidence_window),
                )
                self.db.execute(
                    "INSERT INTO ranks VALUES(?,?,?,?,?,?,?,?)",
                    (
                        task.task_id,
                        _canonical(asdict(task)).decode(),
                        principal,
                        "intent",
                        None,
                        _canonical(asdict(approval.lease)).decode(),
                        None,
                        approval.max_checkpoint_bytes,
                    ),
                )
                self.db.commit()
            except BaseException:
                self.db.rollback()
                raise
        thread = threading.Thread(target=self._run, args=(task, approval), daemon=True)
        with self.lock:
            self.threads[task.task_id] = thread
        thread.start()
        with self.lock:
            return self._status(self._row(task.task_id, principal))

    def _run(self, task, approval):
        outputs = self.root / task.task_id[7:] / "outputs"
        inputs = outputs.parent / "inputs"
        attempted = False
        last_staging_check = [0.0]

        def check_staging():
            if self.clock() >= task.lease_until:
                raise PermissionError("rank lease expired during input staging")
            with self.lock:
                current = self.db.execute(
                    "SELECT state FROM ranks WHERE id=?", (task.task_id,)
                ).fetchone()
            if current is None or current["state"] in ("cancelled", "stopping"):
                raise PermissionError("rank cancelled during input staging")
            if self.clock() - last_staging_check[0] >= 1:
                if self.fence_check(task.identity) is not True:
                    raise PermissionError("rank fence revoked during input staging")
                last_staging_check[0] = self.clock()

        stop_watch = threading.Event()
        try:
            config = approval.validate(task, int(self.clock()))
            if self.fence_check(task.identity) is not True:
                raise PermissionError("attempt expired before rank start")
            inputs.mkdir(parents=True, exist_ok=False, mode=0o755)
            inputs.chmod(0o755)
            outputs.mkdir(mode=0o777)
            outputs.chmod(0o777)
            (outputs / "candidate").mkdir(mode=0o777)
            (outputs / "candidate").chmod(0o777)
            from .compute_general_gpu import GeneralGPUDescriptor
            if isinstance(approval.descriptor, GeneralGPUDescriptor):
                for name, item in approval.manifest.files.items():
                    check_staging()
                    _, raw = _bound_file(approval.input_dir, {"name": name, "sha256": item["sha256"]})
                    destination = inputs / name
                    destination.parent.mkdir(parents=True, exist_ok=True, mode=0o755)
                    for parent in destination.relative_to(inputs).parents:
                        if str(parent) != ".":
                            (inputs / parent).chmod(0o755)
                    destination.write_bytes(raw)
                    destination.chmod(0o444)
            for field in ("dataset", "resume"):
                if field not in config:
                    continue
                source = (
                    bound_checkpoint(
                        approval.input_dir,
                        config[field],
                        maximum=approval.max_checkpoint_bytes,
                        check=check_staging,
                    )
                    if field == "resume"
                    else bound_checkpoint(
                        approval.input_dir,
                        config[field],
                        maximum=512 * 1024**2,
                        check=check_staging,
                    )
                )
                destination = inputs / config[field]["name"]
                destination.parent.mkdir(parents=True, exist_ok=True, mode=0o755)
                for parent in destination.relative_to(inputs).parents:
                    if str(parent) != ".":
                        (inputs / parent).chmod(0o755)
                with source.open("rb") as src, destination.open("xb") as dst:
                    while block := src.read(1024 * 1024):
                        check_staging()
                        dst.write(block)
                destination.chmod(0o444)
            (inputs / "config.json").write_bytes(_canonical(config))
            (inputs / "config.json").chmod(0o444)
            if self.fence_check(task.identity) is not True:
                raise PermissionError("attempt superseded while staging inputs")
            approval.validate(task, int(self.clock()))
            with self.lock, self.db:
                updated = self.db.execute(
                    "UPDATE ranks SET state=? WHERE id=? AND state='intent'",
                    ("running", task.task_id),
                )
                if updated.rowcount != 1:
                    self.db.execute(
                        "UPDATE ranks SET state=?,exit_code=? WHERE id=? AND state='stopping'",
                        ("cancelled", -15, task.task_id),
                    )
                    return
            attempted = True

            def watch():
                invalid = False
                last_chain = 0.0
                while not stop_watch.wait(1):
                    try:
                        if not invalid and (
                            self.clock() >= task.lease_until
                            or self.fence_check(task.identity) is not True
                        ):
                            invalid = True
                        if not invalid and self.clock() - last_chain >= 5:
                            fresh = self.authorizer(task)
                            if not isinstance(fresh, GangRankApproval):
                                raise PermissionError(
                                    "independent finality unavailable"
                                )
                            fresh.validate(task, int(self.clock()))
                            last_chain = self.clock()
                    except Exception:
                        invalid = True
                    if invalid:
                        with self.lock, self.db:
                            current = self.db.execute(
                                "SELECT * FROM ranks WHERE id=?", (task.task_id,)
                            ).fetchone()
                            if current["state"] in ("completed", "failed", "cancelled"):
                                return
                            self.db.execute(
                                "UPDATE ranks SET state=? WHERE id=? AND state IN ('intent','running')",
                                ("stopping", task.task_id),
                            )
                        try:
                            self.runtime.stop(
                                task,
                                approval.lease,
                                json.loads(current["identity"])
                                if current["identity"]
                                else None,
                            )
                        except Exception:
                            pass

            threading.Thread(target=watch, daemon=True).start()

            def before_native_launch():
                last_staging_check[0] = 0
                check_staging()
                fresh = self.authorizer(task)
                if not isinstance(fresh, GangRankApproval):
                    raise PermissionError("independent prelaunch finality unavailable")
                fresh.validate(task, int(self.clock()))
                last_staging_check[0] = 0
                check_staging()

            result = self.runtime.run(
                task,
                approval,
                inputs,
                outputs,
                lambda identity: self._record(task, identity),
                **(
                    {"before_launch": before_native_launch}
                    if isinstance(self.runtime, NativeDevelopmentRankRuntime)
                    else {}
                ),
            )
            with self.lock:
                row = self.db.execute(
                    "SELECT * FROM ranks WHERE id=?", (task.task_id,)
                ).fetchone()
            cancelling = row["state"] in ("cancelled", "stopping")
            code = (
                0
                if result.status == "COMPLETED" and result.returncode == 0
                else (result.returncode or 125)
            )
            if code == 0 and not cancelling:
                with self.lock, self.db:
                    updated = self.db.execute(
                        "UPDATE ranks SET state=?,exit_code=? WHERE id=? AND state='running'",
                        ("completed", 0, task.task_id),
                    )
                    if updated.rowcount == 1:
                        return
                    row = self.db.execute(
                        "SELECT * FROM ranks WHERE id=?", (task.task_id,)
                    ).fetchone()
                cancelling = row["state"] in ("cancelled", "stopping")
                if row["state"] in ("completed", "failed", "cancelled"):
                    return
            confirmed = self.runtime.stop(
                task,
                approval.lease,
                json.loads(row["identity"]) if row["identity"] else None,
            )
            with self.lock, self.db:
                current = self.db.execute(
                    "SELECT state FROM ranks WHERE id=?", (task.task_id,)
                ).fetchone()
                if current["state"] in ("completed", "failed", "cancelled"):
                    return
                cancelling = cancelling or current["state"] == "stopping"
                if cancelling:
                    if confirmed:
                        self.db.execute(
                            "UPDATE ranks SET state=?,exit_code=? WHERE id=? AND state='stopping'",
                            ("cancelled", -15, task.task_id),
                        )
                    else:
                        self.db.execute(
                            "UPDATE ranks SET state=?,exit_code=? WHERE id=? AND state IN ('intent','running','stopping')",
                            ("stopping", None, task.task_id),
                        )
                elif confirmed:
                    updated = self.db.execute(
                        "UPDATE ranks SET state=?,exit_code=? WHERE id=? AND state IN ('intent','running')",
                        ("failed", code, task.task_id),
                    )
                    if updated.rowcount == 0:
                        self.db.execute(
                            "UPDATE ranks SET state=?,exit_code=? WHERE id=? AND state='stopping'",
                            ("cancelled", -15, task.task_id),
                        )
                else:
                    self.db.execute(
                        "UPDATE ranks SET state=?,exit_code=? WHERE id=? AND state IN ('intent','running','stopping')",
                        ("stopping", None, task.task_id),
                    )
        except Exception:
            with self.lock:
                row = self.db.execute(
                    "SELECT * FROM ranks WHERE id=?", (task.task_id,)
                ).fetchone()
            try:
                confirmed = not attempted or self.runtime.stop(
                    task,
                    approval.lease,
                    json.loads(row["identity"]) if row["identity"] else None,
                )
            except Exception:
                confirmed = False
            with self.lock, self.db:
                current = self.db.execute(
                    "SELECT state FROM ranks WHERE id=?", (task.task_id,)
                ).fetchone()
                if current["state"] in ("completed", "failed", "cancelled"):
                    return
                cancelling = current["state"] == "stopping"
                if cancelling and confirmed:
                    self.db.execute(
                        "UPDATE ranks SET state=?,exit_code=? WHERE id=? AND state='stopping'",
                        ("cancelled", -15, task.task_id),
                    )
                elif confirmed:
                    updated = self.db.execute(
                        "UPDATE ranks SET state=?,exit_code=? WHERE id=? AND state IN ('intent','running')",
                        ("failed", 125, task.task_id),
                    )
                    if updated.rowcount == 0:
                        self.db.execute(
                            "UPDATE ranks SET state=?,exit_code=? WHERE id=? AND state='stopping'",
                            ("cancelled", -15, task.task_id),
                        )
                else:
                    self.db.execute(
                        "UPDATE ranks SET state=?,exit_code=? WHERE id=? AND state IN ('intent','running','stopping')",
                        ("stopping", None, task.task_id),
                    )
        finally:
            stop_watch.set()

    def _cancel_intent(self, task, principal):
        """A durable exact-task tombstone precedes any absence/stop proof."""
        task.validate()
        if task.node_id != self.node_id:
            raise PermissionError("wrong installed node")
        with self.lock:
            self.db.execute("BEGIN IMMEDIATE")
            try:
                old = self.db.execute(
                    "SELECT * FROM ranks WHERE id=?", (task.task_id,)
                ).fetchone()
                if old is not None:
                    if old["principal"] != principal:
                        raise PermissionError("wrong rank certificate scope")
                    self.db.commit()
                    return old
                if self.stop_scope is None or self.stop_scope(task) is not True:
                    raise PermissionError(
                        "unseen task requires an installed immutable stop scope"
                    )
                key = hashlib.sha256(
                    _canonical({**task.identity, "node_id": task.node_id})
                ).hexdigest()
                bound = self.db.execute(
                    "SELECT task_id FROM rank_bindings WHERE execution_key=?", (key,)
                ).fetchone()
                if bound is not None and bound["task_id"] != task.task_id:
                    raise PermissionError(
                        "execution belongs to another immutable session"
                    )
                lease = ExecutionLease(
                    task.reservation_id,
                    task.generation,
                    task.lease_until,
                    task.lease_until,
                    True,
                    task.attempt,
                    task.coordinator_epoch,
                    node_id=task.node_id,
                )
                self.db.execute(
                    "INSERT INTO rank_bindings VALUES(?,?) ON CONFLICT(execution_key) DO NOTHING",
                    (key, task.task_id),
                )
                self.db.execute(
                    "INSERT INTO rank_access VALUES(?,?)",
                    (task.task_id, task.lease_until + self.evidence_window),
                )
                self.db.execute(
                    "INSERT INTO ranks VALUES(?,?,?,?,?,?,?,?)",
                    (
                        task.task_id,
                        _canonical(asdict(task)).decode(),
                        principal,
                        "stopping",
                        None,
                        _canonical(asdict(lease)).decode(),
                        None,
                        MAX_CHECKPOINT,
                    ),
                )
                self.db.commit()
                return self.db.execute(
                    "SELECT * FROM ranks WHERE id=?", (task.task_id,)
                ).fetchone()
            except BaseException:
                self.db.rollback()
                raise

    def _stop(self, row):
        task = GangRankTask.parse(json.loads(row["task"]))
        lease = json.loads(row["lease"])
        lease["gpu_devices"] = tuple(lease["gpu_devices"])
        with self.lock, self.db:
            current = self.db.execute(
                "SELECT * FROM ranks WHERE id=?", (task.task_id,)
            ).fetchone()
            if current["state"] in ("completed", "failed", "cancelled"):
                return self._status(current)
            self.db.execute(
                "UPDATE ranks SET state=? WHERE id=? AND state IN ('intent','running')",
                ("stopping", task.task_id),
            )
            identity = json.loads(current["identity"]) if current["identity"] else None
            thread = self.threads.get(task.task_id)
        confirmed = self.runtime.stop(
            task,
            ExecutionLease(**lease),
            identity,
        )
        if thread is not None and thread.is_alive():
            thread.join(timeout=5)
        if thread is not None and thread.is_alive():
            confirmed = False
        with self.lock, self.db:
            current = self.db.execute(
                "SELECT * FROM ranks WHERE id=?", (task.task_id,)
            ).fetchone()
            if current["state"] in ("completed", "failed", "cancelled"):
                return self._status(current)
            if not confirmed:
                raise PermissionError(
                    "rank/container stop unconfirmed; retain gang reservation"
                )
            self.db.execute(
                "UPDATE ranks SET state=?,exit_code=? WHERE id=? AND state='stopping'",
                ("cancelled", -15, task.task_id),
            )
            return self._status(
                self.db.execute(
                    "SELECT * FROM ranks WHERE id=?", (task.task_id,)
                ).fetchone()
            )

    def _candidate(self, row):
        task = GangRankTask.parse(json.loads(row["task"]))
        if row["state"] != "completed" or row["exit_code"] != 0 or task.node_rank != 0:
            raise PermissionError(
                "successful rank-zero provisional checkpoint required"
            )
        root = self.root / task.task_id[7:] / "outputs/candidate"
        if root.is_symlink() or root.resolve() != root:
            raise PermissionError(
                "checkpoint staging escaped the approved job directory"
            )
        expected = {"candidate.json", "training.pt"} | {
            f"rank-{rank}.pt" for rank in range(task.world_size)
        }
        from .compute_general_gpu import GeneralGPUDescriptor, output_names
        descriptor = getattr(self.authorizer, "descriptor", None)
        if isinstance(descriptor, GeneralGPUDescriptor):
            expected = output_names(descriptor)
        with self.lock:
            access = self.db.execute(
                "SELECT expires FROM rank_access WHERE task_id=?", (task.task_id,)
            ).fetchone()
            if access is None or self.clock() >= access["expires"]:
                raise PermissionError("scoped evidence access window expired")
            cached = self.db.execute(
                "SELECT manifest FROM rank_manifests WHERE task_id=?", (task.task_id,)
            ).fetchone()
        if cached is not None:
            return root, json.loads(cached["manifest"])
        entries = []
        total = 0
        for name in sorted(expected):
            path = root / name
            if path.is_symlink() or path.resolve() != path:
                raise ValueError("ordinary rank checkpoint file required")
            flags = os.O_RDONLY | os.O_NOFOLLOW | getattr(os, "O_NONBLOCK", 0)
            fd = os.open(path, flags)
            try:
                st = os.fstat(fd)
                if not stat.S_ISREG(st.st_mode) or st.st_nlink != 1:
                    raise ValueError("ordinary rank checkpoint file required")
                size = st.st_size
                total += size
                if total > row["maximum"]:
                    raise ValueError("checkpoint exceeds funded aggregate delivery bound")
                hasher = hashlib.sha256()
                with os.fdopen(fd, "rb") as stream:
                    fd = -1
                    while block := stream.read(1024 * 1024):
                        hasher.update(block)
            finally:
                if fd >= 0:
                    os.close(fd)
            entries.append({"name": name, "size": size, "sha256": hasher.hexdigest()})
        with self.lock, self.db:
            self.db.execute(
                "INSERT INTO rank_manifests VALUES(?,?) ON CONFLICT(task_id) DO NOTHING",
                (task.task_id, _canonical(entries).decode()),
            )
        return root, entries

    def handle(self, method, path, headers, body=None):
        try:
            principal = self.coordinators.get(headers.get("tls-peer-sha256"))
            if principal is None:
                return 401, {"error": "pinned coordinator certificate required"}
            if method != "POST" or path not in {
                "/v2/gang/start",
                "/v2/gang/status",
                "/v2/gang/stop",
                "/v2/gang/manifest",
                "/v2/gang/read",
            }:
                return 404, {"error": "route not found"}
            if (
                type(body) is not dict
                or len(_canonical(body)) > MAX_REQUEST
                or type(body.get("version")) is not int
                or body["version"] != 2
            ):
                raise ValueError("bounded version-2 JSON required")
            if path == "/v2/gang/start":
                if set(body) != {"version", "task"}:
                    raise ValueError("invalid rank request")
                return 200, self._start(GangRankTask.parse(body["task"]), principal)
            expected = (
                {"version", "task_id"}
                | ({"task"} if path == "/v2/gang/stop" and "task" in body else set())
                | ({"name", "offset", "length"} if path == "/v2/gang/read" else set())
            )
            if set(body) != expected:
                raise ValueError("invalid scoped rank request")
            if path == "/v2/gang/stop" and "task" in body:
                task = GangRankTask.parse(body["task"])
                if task.task_id != body["task_id"]:
                    raise PermissionError("stop intent digest mismatch")
                row = self._cancel_intent(task, principal)
            else:
                with self.lock:
                    row = self._row(body["task_id"], principal)
            if path == "/v2/gang/status":
                return 200, self._status(row)
            if path == "/v2/gang/stop":
                return 200, self._stop(row)
            root, entries = self._candidate(row)
            if path == "/v2/gang/manifest":
                return 200, {
                    "version": 2,
                    "task_id": row["id"],
                    "files": entries,
                    "checkpoint_complete": False,
                    "verification": "UNVERIFIED",
                }
            member = next(
                (item for item in entries if item["name"] == body["name"]), None
            )
            if (
                member is None
                or type(body["offset"]) is not int
                or type(body["length"]) is not int
                or not 0 <= body["offset"] <= member["size"]
                or not 1 <= body["length"] <= CHUNK_BYTES
            ):
                raise ValueError("bounded committed checkpoint member required")
            descriptor = os.open(
                root / member["name"],
                os.O_RDONLY | os.O_NOFOLLOW | getattr(os, "O_NONBLOCK", 0),
            )
            try:
                st = os.fstat(descriptor)
                if not stat.S_ISREG(st.st_mode) or st.st_nlink != 1:
                    raise ValueError("ordinary regular checkpoint file required")
                with os.fdopen(descriptor, "rb") as stream:
                    descriptor = -1
                    stream.seek(body["offset"])
                    chunk = stream.read(
                        min(body["length"], member["size"] - body["offset"])
                    )
            finally:
                if descriptor >= 0:
                    os.close(descriptor)
            return 200, {
                "version": 2,
                "task_id": row["id"],
                "name": member["name"],
                "offset": body["offset"],
                "data": base64.b64encode(chunk).decode(),
                "sha256": hashlib.sha256(chunk).hexdigest(),
            }
        except PermissionError:
            return 403, {"error": "rank lease, identity or placement unauthorized"}
        except (ValueError, TypeError, KeyError):
            return 400, {"error": "invalid bounded rank request"}
        except Exception:
            return 503, {"error": "rank dependency unavailable; reconcile before retry"}


class GangHTTPSClient:
    def __init__(
        self,
        origin,
        *,
        cert_file,
        key_file,
        ca_file,
        server_sha256,
        allowed_cidrs,
        timeout=10,
    ):
        url = urlsplit(origin)
        if (
            url.scheme != "https"
            or not url.hostname
            or url.username
            or url.password
            or url.path not in ("", "/")
            or url.query
            or url.fragment
        ):
            raise ValueError("operator-installed HTTPS node origin required")
        address = ipaddress.ip_address(url.hostname)
        networks = [ipaddress.ip_network(cidr, strict=True) for cidr in allowed_cidrs]
        private = [
            ipaddress.ip_network(cidr)
            for cidr in (
                "127.0.0.0/8",
                "::1/128",
                "10.0.0.0/8",
                "172.16.0.0/12",
                "192.168.0.0/16",
                "fc00::/7",
                "100.64.0.0/10",
            )
        ]
        if (
            not networks
            or any(
                not any(
                    net.version == allowed.version and net.subnet_of(allowed)
                    for allowed in private
                )
                for net in networks
            )
            or not any(address in net for net in networks)
        ):
            raise PermissionError(
                "node endpoint outside reviewed private/loopback island"
            )
        if (
            not re.fullmatch(r"[0-9a-f]{64}", server_sha256)
            or type(timeout) is not int
            or not 1 <= timeout <= 30
        ):
            raise ValueError("pinned node certificate and bounded timeout required")
        self.host, self.port, self.timeout = url.hostname, url.port or 443, timeout
        self.server_sha256 = server_sha256
        self.context = ssl.create_default_context(cafile=ca_file)
        self.context.minimum_version = ssl.TLSVersion.TLSv1_2
        self.context.load_cert_chain(cert_file, key_file)

    def post(self, route, body, *, timeout=None):
        payload = _canonical(body)
        if len(payload) > MAX_REQUEST:
            raise ValueError("rank request bound")
        effective_timeout = self.timeout if timeout is None else timeout
        connection = http.client.HTTPSConnection(
            self.host, self.port, context=self.context, timeout=effective_timeout
        )
        try:
            connection.connect()
            if (
                hashlib.sha256(
                    connection.sock.getpeercert(binary_form=True)
                ).hexdigest()
                != self.server_sha256
            ):
                raise PermissionError("node certificate binding mismatch")
            connection.request(
                "POST",
                route,
                body=payload,
                headers={"Content-Type": "application/json"},
            )
            response = connection.getresponse()
            if response.status != 200:
                raise PermissionError(
                    f"authenticated rank request rejected (HTTP {response.status})"
                )
            expected_length = response.length
            if expected_length is not None and expected_length >= CHUNK_BYTES * 2 + 65536:
                raise ValueError("rank response bound")
            raw = response.read(CHUNK_BYTES * 2 + 65536)
            if len(raw) >= CHUNK_BYTES * 2 + 65536:
                raise ValueError("rank response bound")
            # HTTPResponse.read(amt) does not raise IncompleteRead on a
            # premature EOF. Distinguish truncation from a complete invalid
            # JSON response without treating protocol errors as retryable.
            if expected_length is not None and len(raw) < expected_length:
                raise http.client.IncompleteRead(b"", expected_length - len(raw))
            result = json.loads(raw)
            if result.get("version") != 2:
                raise ValueError("rank response version mismatch")
            return result
        finally:
            connection.close()


def _status_response(result, task_id):
    if type(result) is not dict or set(result) != {
        "version",
        "task_id",
        "state",
        "exit_code",
        "stopped",
        "verification",
        "runtime",
    }:
        raise ValueError("exact versioned node status required")
    if (
        type(result["version"]) is not int
        or result["version"] != 2
        or result["task_id"] != task_id
        or result["verification"] != "UNVERIFIED"
    ):
        raise PermissionError("node status identity/verification mismatch")
    state = result["state"]
    if (
        state
        not in {"intent", "running", "stopping", "completed", "failed", "cancelled"}
        or type(result["stopped"]) is not bool
    ):
        raise ValueError("unknown node execution state")
    terminal = state in {"completed", "failed", "cancelled"}
    if terminal != result["stopped"] or (
        type(result["exit_code"]) is not int
        if terminal
        else result["exit_code"] is not None
    ):
        raise ValueError("node stop/exit evidence inconsistent")
    if state == "completed" and result["exit_code"] != 0:
        raise ValueError("completion requires successful actual node exit")
    return result


class HTTPSNodeProcess:
    def __init__(self, node, client, task_id, task=None):
        self.node, self.client, self.task_id = node, client, task_id
        self.task = task

    def _request(self, path):
        body = {"version": 2, "task_id": self.task_id}
        if path == "/v2/gang/stop" and self.task is not None:
            body["task"] = self.task
        result = self.client.post(path, body)
        if result.get("task_id") != self.task_id:
            raise PermissionError("rank response identity mismatch")
        return _status_response(result, self.task_id)

    def poll(self):
        result = self._request("/v2/gang/status")
        if result.get("stopped") is not True:
            return None
        if type(result.get("exit_code")) is not int:
            raise ValueError("rank stop proof missing exit code")
        return result["exit_code"]

    def terminate(self):
        result = self._request("/v2/gang/stop")
        if result.get("stopped") is not True:
            raise PermissionError("remote group stop unconfirmed")

    def kill(self):
        self.terminate()

    def wait(self, timeout=None):
        deadline = time.monotonic() + (timeout or 10)
        while True:
            code = self.poll()
            if code is not None:
                return code
            if time.monotonic() >= deadline:
                raise TimeoutError("remote node stop timeout")
            time.sleep(0.05)

    def recovery_identity(self):
        return {
            "backend": "mtls-gang-v2",
            "node": self.node,
            "task_id": self.task_id,
            **({"task": self.task} if self.task is not None else {}),
        }


class HTTPSIslandGangTransport:
    """Concrete authenticated transport deriving v2 rank tasks from funded state."""

    def __init__(
        self,
        *,
        clients,
        identity,
        spec_hash,
        quote_hash,
        image_digest,
        input_manifest_hash,
        descriptor,
        manifest,
        policy,
        lease_until,
        max_checkpoint_bytes=MAX_CHECKPOINT,
        allow_native_development=False,
        fence_check=None,
    ):
        validate_identity(identity)
        self.clients = dict(clients)
        if not callable(fence_check):
            raise PermissionError("independent coordinator fence port required")
        self.fence_check = fence_check
        self.identity = dict(identity)
        self.spec_hash = spec_hash
        self.quote_hash = quote_hash
        self.image_digest, self.input_manifest_hash = image_digest, input_manifest_hash
        self.descriptor, self.manifest, self.policy = descriptor, manifest, policy
        self.lease_until = lease_until
        self.maximum = max_checkpoint_bytes
        self.session = None
        self.generation = None
        self.handles = {}
        self.allow_native_development = allow_native_development
        self.topology_scope = (
            "authenticated-logical-local-agents"
            if allow_native_development
            else "authenticated-private-island-agents"
        )
        if set(self.clients) != set(policy.node_ids):
            raise ValueError(
                "all approved node endpoints must be configured atomically"
            )
        if manifest.workload["digest"] != descriptor.digest:
            raise PermissionError("funded descriptor mismatch")
        descriptor.validate_params(manifest.params)

    def check_fence(self):
        if self.fence_check(self.identity) is not True:
            raise PermissionError(
                "coordinator/attempt fence lost during distributed execution"
            )

    def runtime_identity(self):
        from .compute_workloads import canonical_digest

        metadata = asdict(self.descriptor)
        metadata["environment"] = tuple(
            (key, value)
            for key, value in self.descriptor.environment
            if key != "FLCHAIN_DISTRIBUTED_POLICY"
        )
        expected = {
            "descriptor_execution_digest": "sha256:" + canonical_digest(metadata),
            "image": self.descriptor.image,
        }
        environment = dict(self.descriptor.environment)
        for name, field in (
            ("FLCHAIN_DISTRIBUTED_TORCH_VERSION", "framework"),
            ("FLCHAIN_DISTRIBUTED_SOURCE_SHA256", "implementation_sha256"),
        ):
            if name in environment:
                expected[field] = environment[name]
        if "FLCHAIN_DISTRIBUTED_CUDA_BUILD" in environment:
            expected["torch_cuda_build"] = (
                None
                if environment["FLCHAIN_DISTRIBUTED_CUDA_BUILD"] == "none"
                else environment["FLCHAIN_DISTRIBUTED_CUDA_BUILD"]
            )
        return expected

    def bind_session(self, session, generation, policy, config):
        if _canonical(asdict(policy)) != _canonical(asdict(self.policy)) or _canonical(
            config
        ) != _canonical(self.manifest.params):
            raise PermissionError(
                "supervisor differs from funded manifest/qualified gang"
            )
        self.check_fence()
        self.session, self.generation = session, generation

    def _task(self, node_id):
        # command/environment belong to the local supervisor API and are never
        # serialized. Every remote argument is independently derived by agents.
        if self.session is None:
            raise PermissionError("fenced supervisor session required")
        config = self.manifest.params
        group = config["distributed"]
        node_rank = self.policy.node_ids.index(node_id)
        devices = (
            self.policy.node_gpu_devices[node_rank]
            if config.get("device", "cpu") == "cuda"
            else ()
        )
        task = GangRankTask(
            2,
            **self.identity,
            session=self.session,
            session_generation=self.generation,
            node_id=node_id,
            node_rank=node_rank,
            nodes=group["nodes"],
            ranks_per_node=group["ranks_per_node"],
            world_size=group["world_size"],
            lease_until=self.lease_until,
            spec_hash=self.spec_hash,
            quote_hash=self.quote_hash,
            image_digest=self.image_digest,
            input_manifest_hash=self.input_manifest_hash,
            workload_manifest_sha256="sha256:" + self.manifest.content_hash,
            descriptor_digest=self.descriptor.digest,
            policy_sha256="sha256:"
            + hashlib.sha256(_canonical(asdict(self.policy))).hexdigest(),
            device_uuids=devices,
        ).validate()
        return task

    def prepare_launch(self, node_id, command, environment, log_path):
        task = self._task(node_id)
        return {
            "backend": "mtls-gang-v2",
            "node": node_id,
            "task_id": task.task_id,
            "task": asdict(task),
        }

    def start(self, node_id, command, environment, log_path):
        self.check_fence()
        task = self._task(node_id)
        result = self.clients[node_id].post(
            "/v2/gang/start", {"version": 2, "task": asdict(task)}
        )
        _status_response(result, task.task_id)
        if result.get("runtime") != "oci" and not (
            self.allow_native_development
            and result.get("runtime") == "native-development"
        ):
            raise PermissionError("unreviewed/non-OCI rank runtime refused")
        handle = HTTPSNodeProcess(
            node_id, self.clients[node_id], task.task_id, asdict(task)
        )
        self.handles[node_id] = handle
        return handle

    def recover_agent(self, identity):
        if (
            identity.get("backend") != "mtls-gang-v2"
            or identity.get("node") not in self.clients
        ):
            raise PermissionError("unknown remote recovery identity")
        return HTTPSNodeProcess(
            identity["node"],
            self.clients[identity["node"]],
            identity["task_id"],
            identity.get("task"),
        )

    def _checkpoint_read(self, client, route, body, retries):
        """Retry only immutable reads, with one shared collection retry budget.

        A lost response never authorizes another launch or payment. Each attempt
        rechecks the coordinator fence and original lease; a response arriving
        after expiry is discarded even when its bytes are valid.
        """
        initial_remaining = self.lease_until - time.time()
        if initial_remaining <= 0:
            raise TimeoutError("checkpoint collection lease expired")
        monotonic_deadline = time.monotonic() + initial_remaining
        while True:
            self.check_fence()
            remaining = min(
                monotonic_deadline - time.monotonic(),
                self.lease_until - time.time(),
            )
            if remaining <= 0:
                raise TimeoutError("checkpoint collection lease expired")
            try:
                if isinstance(client, GangHTTPSClient):
                    result = client.post(
                        route,
                        body,
                        timeout=max(0.01, min(client.timeout, remaining)),
                    )
                else:
                    result = client.post(route, body)
            except (
                ConnectionError,
                TimeoutError,
                http.client.IncompleteRead,
                ssl.SSLEOFError,
            ) as exc:
                if retries[0] >= 3:
                    raise
                retries[0] += 1
                # No TLS/authentication, JSON, digest or protocol error retry.
                # Backoff is shared across members; large checkpoints cannot
                # multiply the outage budget by their number of chunks.
                delay = 0.25 * 2 ** (retries[0] - 1)
                self.check_fence()
                remaining = min(
                    monotonic_deadline - time.monotonic(),
                    self.lease_until - time.time(),
                )
                if delay >= remaining:
                    raise TimeoutError("checkpoint collection lease expired") from exc
                time.sleep(delay)
                continue
            self.check_fence()
            if (
                time.monotonic() >= monotonic_deadline
                or time.time() >= self.lease_until
            ):
                raise TimeoutError("checkpoint collection lease expired")
            return result

    def collect(self, node_id, stage):
        handle = self.handles[node_id]
        client = self.clients[node_id]
        retries = [0]
        result = self._checkpoint_read(
            client, "/v2/gang/manifest", {"version": 2, "task_id": handle.task_id}, retries
        )
        if (
            result.get("task_id") != handle.task_id
            or result.get("checkpoint_complete") is not False
        ):
            raise PermissionError("rank cannot claim global checkpoint completion")
        files = result.get("files")
        world = self.manifest.params["distributed"]["world_size"]
        expected = {"training.pt", "candidate.json"} | {
            f"rank-{rank}.pt" for rank in range(world)
        }
        from .compute_general_gpu import GeneralGPUDescriptor, output_names
        if isinstance(self.descriptor, GeneralGPUDescriptor):
            expected = output_names(self.descriptor)
        if (
            type(files) is not list
            or {item.get("name") for item in files} != expected
            or len(files) != len(expected)
        ):
            raise ValueError("incomplete or unexpected checkpoint members")
        total = 0
        for member in files:
            size = member.get("size")
            name = member["name"]
            digest = member.get("sha256")
            if (
                type(size) is not int
                or size < 0
                or not isinstance(digest, str)
                or not re.fullmatch(r"[0-9a-f]{64}", digest)
            ):
                raise ValueError("invalid bounded member metadata")
            total += size
            if total > self.maximum:
                raise ValueError("checkpoint aggregate exceeds contract")
            path = stage / name
            path.parent.mkdir(parents=True, exist_ok=True)
            with path.open("xb") as output:
                offset = 0
                hasher = hashlib.sha256()
                while offset < size:
                    chunk = self._checkpoint_read(
                        client,
                        "/v2/gang/read",
                        {
                            "version": 2,
                            "task_id": handle.task_id,
                            "name": name,
                            "offset": offset,
                            "length": min(CHUNK_BYTES, size - offset),
                        },
                        retries,
                    )
                    raw = base64.b64decode(chunk.get("data", ""), validate=True)
                    if (
                        chunk.get("task_id") != handle.task_id
                        or chunk.get("name") != name
                        or chunk.get("offset") != offset
                        or not raw
                        or len(raw) > min(CHUNK_BYTES, size - offset)
                        or hashlib.sha256(raw).hexdigest() != chunk.get("sha256")
                    ):
                        raise ValueError("rank checkpoint transfer mismatch")
                    output.write(raw)
                    hasher.update(raw)
                    offset += len(raw)
                output.flush()
                os.fsync(output.fileno())
            if hasher.hexdigest() != digest:
                raise ValueError("rank checkpoint member digest mismatch")


class ConfiguredChainGangAuthorizer:
    """Actual chain + PostgreSQL attempt cutoff + immutable local manifest port."""

    def __init__(
        self,
        *,
        substrate,
        binding,
        descriptor,
        manifest,
        policy,
        input_dir,
        provider_account,
        control_dsn,
        backend,
        node_id,
        clock=time.time,
    ):
        from .compute_remote_worker import ChainWorkerAuthorizer

        self.substrate, self.binding, self.descriptor, self.manifest = (
            substrate,
            binding,
            descriptor,
            manifest,
        )
        (
            self.policy,
            self.input_dir,
            self.dsn,
            self.backend,
            self.node_id,
            self.clock,
        ) = policy, Path(input_dir), control_dsn, backend, node_id, clock
        self.chain = ChainWorkerAuthorizer(
            substrate,
            binding_reader=lambda reservation: (
                binding if reservation == binding.reservation_id else None
            ),
            provider_account=provider_account,
            clock=lambda: int(clock()),
        )

    def stop_scope(self, task):
        binding = self.binding
        job = binding.spec
        params = self.manifest.params
        return (
            task.node_id == self.node_id
            and task.job_id == job.job_id
            and task.unit_id == binding.unit_id
            and task.reservation_id == binding.reservation_id
            and task.generation == binding.generation
            and task.spec_hash == job.spec_hash
            and task.quote_hash == binding.quote_hash
            and task.image_digest == job.image_digest
            and task.input_manifest_hash in job.inputs
            and task.input_manifest_hash
            == "sha256:" + binding.input_manifest_hash.removeprefix("0x")
            and task.workload_manifest_sha256 == "sha256:" + self.manifest.content_hash
            and task.descriptor_digest == self.descriptor.digest
            and task.policy_sha256
            == "sha256:" + hashlib.sha256(_canonical(asdict(self.policy))).hexdigest()
            and task.node_id == self.policy.node_ids[task.node_rank]
            and task.nodes == params["distributed"]["nodes"]
            and task.world_size == params["distributed"]["world_size"]
            and task.ranks_per_node == params["distributed"]["ranks_per_node"]
        )

    def current_cutoff(self, identity):
        import psycopg
        from psycopg.rows import dict_row
        from .compute_service_remote import PostgreSQLFenceReader

        if (
            PostgreSQLFenceReader(self.dsn, clock=lambda: int(self.clock()))(identity)
            is not True
        ):
            raise PermissionError(
                "independent current PostgreSQL execution fence required"
            )
        with psycopg.connect(self.dsn, row_factory=dict_row) as conn:
            row = conn.execute(
                "SELECT lease_until,epoch,attempt FROM units WHERE job_id=%s AND unit_id=%s",
                (identity["job_id"], identity["unit_id"]),
            ).fetchone()
        if (
            not row
            or row["epoch"] != identity["coordinator_epoch"]
            or row["attempt"] != identity["attempt"]
        ):
            raise PermissionError("attempt changed during authorization")
        return int(row["lease_until"])

    def __call__(self, task):
        from .compute_executor import DockerCapabilities

        if task.node_id != self.node_id:
            raise PermissionError("node is not installed here")
        authorized = self.chain(asdict(task))
        auth = authorized.authorization
        cutoff = min(
            self.current_cutoff(task.identity),
            auth.submit_until,
            self.policy.gang_expires_at,
        )
        if task.lease_until != cutoff:
            raise PermissionError("rank cannot extend the current local/chain lease")
        resources = self.binding.spec.resource_profile
        devices = (
            self.policy.node_gpu_devices[task.node_rank]
            if self.descriptor.device == "cuda"
            else ()
        )
        gpu_memory = 0
        gpu_model = ""
        if devices:
            self.backend.capabilities = DockerCapabilities.probe(
                admitted_provider=True, include_gpus=True
            )
            measured = self.backend.resolve_gpu_devices(devices)
            if len({device.model for device in measured}) != 1:
                raise PermissionError("heterogeneous per-node GPU models unsupported")
            gpu_memory = min(device.memory_mib for device in measured)
            gpu_model = measured[0].model
            if (
                len(devices) != resources.gpu_count
                or gpu_memory < resources.gpu_memory_mib
            ):
                raise PermissionError(
                    "measured GPU allocation does not satisfy funded profile"
                )
        elif resources.gpu_count:
            raise PermissionError("funded GPU profile cannot fall back to CPU")
        lease = ExecutionLease(
            auth.reservation_id,
            auth.generation,
            cutoff,
            cutoff,
            True,
            task.attempt,
            task.coordinator_epoch,
            architecture=resources.architecture,
            cpus=resources.cpus,
            memory_mib=resources.ram_mib,
            gpu_devices=devices,
            gpu_memory_mib=gpu_memory,
            gpu_model=gpu_model,
            node_id=task.node_id,
        )
        maximum = (
            self.manifest.delivery["max_total_bytes"]
            if self.manifest.delivery
            else MAX_CHECKPOINT
        )
        return GangRankApproval(
            auth,
            self.binding,
            self.descriptor,
            self.manifest,
            self.policy,
            self.input_dir,
            lease,
            maximum,
        )


def _configured_common(config):
    """Read-only setup: no funding, wallet custody or network policy changes."""
    from flchain_fl._substrate import SubstrateInterface
    from .chain_client import SubstrateRPCClient
    from .compute import JobSpec
    from .compute_chain import AuthorizationBinding, hex32
    from .compute_artifacts import LocalArtifactStore
    from .compute_workloads import builtin_registry

    if config.get("version") != 2:
        raise ValueError("version-2 operator gang configuration required")
    from .compute_rpc import enable_read_reconnect

    rpc = enable_read_reconnect(
        SubstrateInterface(url=config["rpc_url"], ws_options={"timeout": 10})
    )
    rpc.init_runtime()
    if hex32(rpc.get_block_hash(0)) != hex32(config["expected_genesis_hash"]):
        raise PermissionError("chain genesis pin mismatch")
    finalized = rpc.get_chain_finalised_head()
    if not finalized:
        raise ConnectionError("finalized head unavailable")
    version = rpc.rpc_request("state_getRuntimeVersion", [finalized])["result"][
        "specVersion"
    ]
    if (
        version != config["expected_spec_version"]
        or not SubstrateRPCClient.MIN_SUPPORTED_SPEC_VERSION
        <= version
        <= SubstrateRPCClient.MAX_SUPPORTED_SPEC_VERSION
    ):
        raise PermissionError("unsupported/unpinned chain runtime")
    policy = IslandTrainingPolicy.parse(config["policy"])
    job = JobSpec.from_dict(config["job"])
    binding = AuthorizationBinding(job, **config["binding"])
    artifacts = LocalArtifactStore(Path(config["artifact_root"]))
    identifier = binding.input_manifest_hash.removeprefix("0x")
    if "sha256:" + identifier not in job.inputs:
        raise PermissionError(
            "accepted gang input root absent from funded JobSpec inputs"
        )
    raw = artifacts.read(
        identifier,
        tenant=job.tenant_id,
        principal=config.get("artifact_principal", "worker"),
    )
    manifest = WorkloadManifest.parse(raw)
    registry = builtin_registry(
        config["image"],
        device=config["device"],
        architecture=job.resource_profile.architecture,
        distributed_policy=policy,
        general_gpu_profiles=config.get("general_gpu_profiles", ()),
    )
    descriptor = registry.resolve_task(manifest.workload)
    if "sha256:" + config["image"].split("sha256:")[1] != job.image_digest:
        raise PermissionError("installed image differs from funded job")
    for field in ("dataset", "resume"):
        if field in manifest.params:
            (bound_checkpoint if field == "resume" else _bound_file)(
                Path(config["input_cache_root"]).resolve(strict=True),
                manifest.params[field],
            )
    name = config["control_dsn_env"]
    if not isinstance(name, str) or not re.fullmatch(r"[A-Z][A-Z0-9_]*", name):
        raise ValueError("private DSN environment selector required")
    from psycopg.conninfo import make_conninfo, conninfo_to_dict

    options = (
        conninfo_to_dict(os.environ[name]).get("options", "")
        + " -c statement_timeout=5000"
    )
    return (
        rpc,
        job,
        binding,
        manifest,
        descriptor,
        policy,
        make_conninfo(os.environ[name], connect_timeout=5, options=options),
    )


def configured_gang_agent(config):
    """Runnable agent using independently finalized chain and actual PG fence."""
    from .compute_executor import DockerCapabilities, DockerOCIBackend
    from .compute_service_remote import PostgreSQLFenceReader

    rpc, job, binding, manifest, descriptor, policy, dsn = _configured_common(config)
    node = config["node_id"]
    if node not in policy.node_ids:
        raise PermissionError("node not in approved island gang")
    workspace = Path(config["workspace_root"]).resolve(strict=True)
    backend = DockerOCIBackend(
        DockerCapabilities.probe(admitted_provider=True), workspace_root=workspace
    )
    authorizer = ConfiguredChainGangAuthorizer(
        substrate=rpc,
        binding=binding,
        descriptor=descriptor,
        manifest=manifest,
        policy=policy,
        input_dir=config["input_cache_root"],
        provider_account=config["provider_account"],
        control_dsn=dsn,
        backend=backend,
        node_id=node,
    )
    runtime = DockerGangRankRuntime(backend, general_mode=config.get("general_mode", "replay"))
    if config.get("native_development") is True:
        if (
            rpc.rpc_request("system_chainType", [])["result"] != "Development"
            or policy.network_scope != "loopback"
        ):
            raise PermissionError(
                "native development agent requires explicit Development chain and loopback"
            )
        runtime = NativeDevelopmentRankRuntime()
    return GangNodeAPI(
        node_id=node,
        root=workspace / ("gang-agent-" + node),
        authorizer=authorizer,
        fence_check=PostgreSQLFenceReader(dsn, clock=lambda: int(time.time())),
        runtime=runtime,
        coordinators=config["coordinator_certificates"],
        stop_scope=authorizer.stop_scope,
    )


def configured_gang_transport(config):
    """Actual funded controller composition; node URLs/credentials are installed."""
    import psycopg
    from psycopg.rows import dict_row
    from .compute_chain import FinalizedAuthorizationReader

    rpc, job, binding, manifest, descriptor, policy, dsn = _configured_common(config)
    auth = FinalizedAuthorizationReader(
        rpc, binding_reader=lambda _: binding, clock=lambda: int(time.time())
    )(binding.reservation_id)
    auth.require_executable(int(time.time()), 30)
    if config.get("native_development") is True and (
        rpc.rpc_request("system_chainType", [])["result"] != "Development"
        or policy.network_scope != "loopback"
    ):
        raise PermissionError(
            "native controller requires Development chain and loopback"
        )
    with psycopg.connect(dsn, row_factory=dict_row) as conn:
        row = conn.execute(
            "SELECT epoch,attempt,lease_until FROM units WHERE job_id=%s AND unit_id=%s",
            (job.job_id, binding.unit_id),
        ).fetchone()
    if row is None:
        raise PermissionError("control-plane gang attempt must already be leased")
    identity = dict(
        job_id=job.job_id,
        unit_id=binding.unit_id,
        reservation_id=binding.reservation_id,
        generation=auth.generation,
        coordinator_epoch=row["epoch"],
        attempt=row["attempt"],
    )
    from .compute_service_remote import PostgreSQLFenceReader

    if PostgreSQLFenceReader(dsn, clock=lambda: int(time.time()))(identity) is not True:
        raise PermissionError("current attempt unavailable")
    cutoff = min(row["lease_until"], auth.submit_until, policy.gang_expires_at)
    allowed = (
        config["control_allowed_cidrs"]
        if "control_allowed_cidrs" in config
        else (
            ("127.0.0.0/8", "::1/128")
            if policy.network_scope == "loopback"
            else policy.allowed_private_cidrs
        )
    )
    clients = {}
    for node, endpoint in config["nodes"].items():
        clients[node] = GangHTTPSClient(
            endpoint["origin"],
            cert_file=endpoint["client_cert_file"],
            key_file=endpoint["client_key_file"],
            ca_file=endpoint["ca_file"],
            server_sha256=endpoint["server_sha256"],
            allowed_cidrs=allowed,
        )
    maximum = (
        manifest.delivery["max_total_bytes"] if manifest.delivery else MAX_CHECKPOINT
    )
    transport = HTTPSIslandGangTransport(
        clients=clients,
        identity=identity,
        spec_hash=job.spec_hash,
        quote_hash=auth.quote_hash,
        image_digest=job.image_digest,
        input_manifest_hash="sha256:" + binding.input_manifest_hash.removeprefix("0x"),
        descriptor=descriptor,
        manifest=manifest,
        policy=policy,
        lease_until=cutoff,
        max_checkpoint_bytes=maximum,
        allow_native_development=config.get("native_development") is True,
        fence_check=PostgreSQLFenceReader(dsn, clock=lambda: int(time.time())),
    )
    return transport, manifest.params, policy


def main():
    import argparse
    from .compute_api import serve_mtls
    from .compute_distributed import run_distributed

    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("command", choices=("serve", "run"))
    parser.add_argument("--config", type=Path, required=True)
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    config = json.loads(args.config.read_text())
    if args.command == "run":
        if args.output is None:
            parser.error("--output is required for a controller run")
        transport, params, policy = configured_gang_transport(config)
        print(
            json.dumps(
                run_distributed(
                    params,
                    Path(config["input_cache_root"]),
                    args.output,
                    policy,
                    transport=transport,
                ),
                sort_keys=True,
            )
        )
        return
    api = configured_gang_agent(config)
    key = Path(config["tls_key_file"])
    if key.stat().st_mode & 0o077:
        raise PermissionError("owner-only node TLS key required")
    server = serve_mtls(
        api,
        host=config.get("host", "127.0.0.1"),
        port=config.get("port", 9443),
        cert_file=config["tls_cert_file"],
        key_file=key,
        ca_file=config["tls_ca_file"],
    )

    def reap():
        while True:
            try:
                with api.lock:
                    rows = api.db.execute(
                        "SELECT * FROM ranks WHERE state IN ('intent','running','stopping')"
                    ).fetchall()
                for row in rows:
                    try:
                        task = GangRankTask.parse(json.loads(row["task"]))
                        if task.lease_until <= api.clock():
                            api._stop(row)
                    except Exception:
                        pass
            except Exception:
                pass
            time.sleep(1)

    threading.Thread(target=reap, daemon=True).start()
    try:
        server.serve_forever()
    finally:
        server.server_close()
        with api.lock:
            rows = api.db.execute(
                "SELECT * FROM ranks WHERE state IN ('intent','running','stopping')"
            ).fetchall()
        for row in rows:
            try:
                api._stop(row)
            except Exception:
                pass
        api.db.close()
        os.close(api._daemon_lock)


if __name__ == "__main__":
    main()
