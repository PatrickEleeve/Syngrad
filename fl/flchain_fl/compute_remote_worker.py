"""Durable mTLS pull worker. Execution evidence never means verification PASS.

Remote commands are rejected: executable/image/parameters come from an installed
registry and a content-bound WorkloadManifest committed before chain funding.
An independent finalized-chain read is required before every new execution.
"""

from __future__ import annotations

import argparse
import base64
import fcntl
from dataclasses import asdict, dataclass
from contextlib import closing, nullcontext
import hashlib
import http.client
import json
import os
from pathlib import Path
import re
import socket
import sqlite3
import ssl
import threading
import time
import uuid

from .compute_artifacts import ArtifactManifest, LocalArtifactStore, digest
from .compute_artifact_transport import (
    ArtifactScope,
    HTTPSArtifactClient,
    MAX_ARTIFACT_BYTES,
    manifest_from_dict,
)
from .compute_checkpoint_store import (
    CHECKPOINT_FORMAT,
    CheckpointMetadata,
    checkpoint_from_bytes,
    materialize_file,
    publish_checkpoint,
)
from .compute_executor import ExecutionLease
from .compute_remote import (
    RemoteTransportError,
    canonical,
    execution_identity,
    validate_task,
)
from .compute_workloads import WorkloadManifest, delivery_members


def _json(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False)


def _atomic(path: Path, data: bytes):
    temporary = path.with_name(path.name + ".tmp-" + uuid.uuid4().hex)
    fd = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        with os.fdopen(fd, "wb") as target:
            target.write(data)
            target.flush()
            os.fsync(target.fileno())
        os.replace(temporary, path)
        directory = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(directory)
        finally:
            os.close(directory)
    finally:
        if temporary.exists():
            temporary.unlink()


def _relative(name):
    path = Path(name)
    if (
        not isinstance(name, str)
        or not name
        or path.is_absolute()
        or any(p in (".", "..") for p in path.parts)
        or "\\" in name
        or "\x00" in name
    ):
        raise ValueError("unsafe staged artifact path")
    return path


def artifact_scope(task, *, tenant, principal, tls_sha256):
    return ArtifactScope(
        tenant,
        principal,
        tls_sha256,
        task["job_id"],
        task["unit_id"],
        task["reservation_id"],
        task["generation"],
        f"{task['coordinator_epoch']}-{task['attempt']}",
    )


@dataclass(frozen=True)
class WorkerAuthorization:
    authorization: object
    binding: object


class ChainWorkerAuthorizer:
    """Read the configured network independently; never trust remote finality."""

    def __init__(self, substrate, *, binding_reader, provider_account, clock):
        from .compute_chain import FinalizedAuthorizationReader

        self.substrate, self.binding_reader, self.provider_account = (
            substrate,
            binding_reader,
            provider_account,
        )
        self.reader = FinalizedAuthorizationReader(
            substrate, binding_reader=binding_reader, clock=clock
        )
        self.clock = clock

    def __call__(self, task):
        from .compute_protocol import account_id_bytes, uint

        binding = self.binding_reader(task["reservation_id"])
        auth = self.reader(task["reservation_id"])
        auth.require_executable(self.clock(), 30)
        if account_id_bytes(auth.provider_id) != account_id_bytes(
            self.provider_account
        ):
            raise PermissionError("assignment belongs to another registered provider")
        block = auth.finalized_block_hash

        def query(name, params):
            value = self.substrate.query(
                "ComputeSettlement", name, params=params, block_hash=block
            )
            return value.value if hasattr(value, "value") else value

        unit = query("Units", [binding.spec.job_id, binding.chain_unit_id])
        ledger = query("Jobs", [binding.spec.job_id])
        liability = uint(
            query("Liabilities", [auth.provider_id]), 128, "provider liability"
        )
        bond = uint(query("Bonds", [auth.provider_id]), 128, "provider bond")
        gamma = self.substrate.get_constant(
            "ComputeSettlement", "Gamma", block_hash=block
        )
        gamma = uint(gamma.value if hasattr(gamma, "value") else gamma, 32, "Gamma")
        if (
            not isinstance(unit, dict)
            or not isinstance(ledger, dict)
            or ledger["locked"] < auth.maximum_raw
            or liability < unit["terms"]["liability"]
            or gamma > 1_000_000
            or bond < liability + (liability * gamma + 999_999) // 1_000_000
        ):
            raise PermissionError("funding or provider collateral not finalized")
        return WorkerAuthorization(auth, binding)


class RemoteWorker:
    def __init__(
        self,
        *,
        transport,
        authorizer,
        registry,
        backend,
        workspace_root,
        principal,
        tls_sha256,
        artifact_clients,
        worker_id=None,
        clock=time.time,
        heartbeat_seconds=1,
        heartbeat_retry_grace=3,
        max_checkpoint_bytes=8 * 1024**3,
        metrics=None,
    ):
        self.transport, self.authorizer, self.registry, self.backend = (
            transport,
            authorizer,
            registry,
            backend,
        )
        candidate = Path(workspace_root).absolute()
        if candidate.resolve() != candidate:
            raise ValueError(
                "canonical worker workspace without symlink aliases required"
            )
        self.root = candidate
        self.root.mkdir(parents=True, exist_ok=True, mode=0o700)
        if self.root.is_symlink():
            raise ValueError("canonical worker workspace required")
        self.principal, self.tls_sha256, self.artifact_clients = (
            principal,
            tls_sha256,
            dict(artifact_clients),
        )
        self.worker_id = worker_id or principal
        self.clock, self.heartbeat_seconds = clock, heartbeat_seconds
        if type(heartbeat_retry_grace) is not int or not 1 <= heartbeat_retry_grace <= 10:
            raise ValueError("bounded heartbeat retry grace required")
        self.heartbeat_retry_grace = heartbeat_retry_grace
        if (
            type(max_checkpoint_bytes) is not int
            or not 1 <= max_checkpoint_bytes <= 1024**4
        ):
            raise ValueError("bounded operator checkpoint quota required")
        self.max_checkpoint_bytes = max_checkpoint_bytes
        self.metrics = metrics
        self._owns_metrics = False
        if not 0 < heartbeat_seconds <= 30:
            raise ValueError("bounded heartbeat interval required")
        self.db = sqlite3.connect(
            self.root / "remote-worker.sqlite", isolation_level=None, timeout=10
        )
        os.chmod(self.root / "remote-worker.sqlite", 0o600)
        self.db.row_factory = sqlite3.Row
        self.db.executescript("""
        PRAGMA journal_mode=WAL;
        CREATE TABLE IF NOT EXISTS assignments(execution_id TEXT PRIMARY KEY,identity_hash TEXT UNIQUE NOT NULL,task TEXT NOT NULL,lease_id TEXT NOT NULL,expires BIGINT NOT NULL,state TEXT NOT NULL,result TEXT,manifest TEXT,output_path TEXT,last_error TEXT);
        CREATE TABLE IF NOT EXISTS worker_transfers(execution_id TEXT NOT NULL,manifest_hash TEXT NOT NULL,state TEXT NOT NULL,PRIMARY KEY(execution_id,manifest_hash));
        CREATE TABLE IF NOT EXISTS worker_visits(execution_id TEXT PRIMARY KEY,visits BIGINT NOT NULL DEFAULT 0);
        CREATE TABLE IF NOT EXISTS worker_meta(key TEXT PRIMARY KEY,value TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS worker_finality(block_hash TEXT PRIMARY KEY,height BIGINT NOT NULL,first_seen BIGINT NOT NULL);
        """)
        self._poll_id = None
        self.last_poll_error = None

    def close(self):
        self.db.close()
        if self._owns_metrics and self.metrics is not None:
            self.metrics.close()

    def _span(self, name):
        return self.metrics.span(name) if self.metrics is not None else nullcontext()

    def _client(self, origin):
        try:
            return self.artifact_clients[origin.rstrip("/")]
        except KeyError as exc:
            raise PermissionError(
                "artifact origin not configured by worker operator"
            ) from exc

    def _authorize(self, task):
        result = self.authorizer(task)
        if not isinstance(result, WorkerAuthorization):
            raise PermissionError("independent worker authorization required")
        auth, binding = result.authorization, result.binding
        auth.require_executable(int(self.clock()), 30)
        if (
            task["job_id"],
            task["unit_id"],
            task["reservation_id"],
            task["generation"],
            task["spec_hash"],
            task["quote_hash"],
        ) != (
            auth.job_id,
            auth.unit_id,
            auth.reservation_id,
            auth.generation,
            auth.job_spec_hash,
            auth.quote_hash,
        ):
            raise PermissionError("remote identity differs from finalized contract")
        if (
            task["image_digest"] != binding.spec.image_digest
            or task["input_manifest_hash"]
            != "sha256:" + binding.input_manifest_hash.removeprefix("0x")
            or task["input_manifest_hash"] not in binding.spec.inputs
        ):
            raise PermissionError("image or input manifest differs from funded job")
        profile = binding.spec.resource_profile
        resources = task["resources"]
        if (
            resources["architecture"],
            resources["cpus"],
            resources["ram_mib"],
            resources["gpu_count"],
            resources["gpu_memory_mib"],
        ) != (
            profile.architecture,
            profile.cpus,
            profile.ram_mib,
            profile.gpu_count,
            profile.gpu_memory_mib,
        ):
            raise PermissionError("remote resources differ from funded job")
        if task["lease_until"] > auth.submit_until:
            raise PermissionError("remote lease exceeds provider execution cutoff")
        now = int(self.clock())
        tip = self.db.execute("SELECT MAX(height) FROM worker_finality").fetchone()[0]
        if tip is not None and auth.finalized_head < tip:
            raise PermissionError("finalized head regressed")
        same = self.db.execute(
            "SELECT block_hash FROM worker_finality WHERE height=?",
            (auth.finalized_head,),
        ).fetchone()
        if same and same[0] != auth.finalized_block_hash:
            raise PermissionError("conflicting finalized head")
        row = self.db.execute(
            "SELECT first_seen FROM worker_finality WHERE block_hash=?",
            (auth.finalized_block_hash,),
        ).fetchone()
        if row and now - row[0] > 30:
            raise PermissionError("worker finalized head stopped advancing")
        self.db.execute(
            "INSERT OR IGNORE INTO worker_finality VALUES(?,?,?)",
            (
                auth.finalized_block_hash,
                auth.finalized_head,
                min(now, auth.observed_at),
            ),
        )
        return result

    def _accept(self, envelope):
        task = validate_task(envelope["task"])
        identity = execution_identity(task)
        execution_id = (
            "sha256:"
            + hashlib.sha256(
                canonical({"task": task, "worker": self.worker_id}).encode()
            ).hexdigest()
        )
        if (
            envelope.get("worker_id") != self.worker_id
            or envelope["execution_id"] != execution_id
            or type(envelope["expires_at"]) is not int
            or not self.clock() < envelope["expires_at"] <= task["lease_until"]
        ):
            raise PermissionError("invalid bounded assignment envelope")
        identity_hash = digest(canonical(identity).encode())
        self.db.execute("BEGIN IMMEDIATE")
        try:
            old = self.db.execute(
                "SELECT * FROM assignments WHERE identity_hash=?", (identity_hash,)
            ).fetchone()
            if old and (
                old["execution_id"] != execution_id or old["task"] != canonical(task)
            ):
                raise PermissionError("same attempt cannot change task or capabilities")
            if old and old["lease_id"] != envelope["lease_id"]:
                raise PermissionError("same attempt cannot replace worker lease")
            if old is None:
                self.db.execute(
                    "INSERT INTO assignments(execution_id,identity_hash,task,lease_id,expires,state) VALUES(?,?,?,?,?,?)",
                    (
                        execution_id,
                        identity_hash,
                        canonical(task),
                        envelope["lease_id"],
                        envelope["expires_at"],
                        "accepted",
                    ),
                )
            self.db.execute("COMMIT")
        except BaseException:
            self.db.execute("ROLLBACK")
            raise
        return self.db.execute(
            "SELECT * FROM assignments WHERE execution_id=?", (execution_id,)
        ).fetchone()

    def _lease(self, task, expires):
        resources = task["resources"]
        extra = {}
        # GPU/architecture limits are explicit in every remote lease. Older CPU
        # adapters are not used as a fallback for unsupported GPU allocations.
        supported = ExecutionLease.__dataclass_fields__
        proposed = {
            "architecture": resources["architecture"],
            "cpus": resources["cpus"],
            "memory_mib": resources["ram_mib"],
            "gpu_devices": tuple(resources["device_uuids"]),
            "gpu_memory_mib": resources["gpu_memory_mib"],
            "gpu_model": resources.get("gpu_model", ""),
        }
        for name, value in proposed.items():
            if name in supported:
                extra[name] = value
            elif resources["gpu_count"]:
                raise PermissionError("executor does not implement explicit GPU leases")
        return ExecutionLease(
            task["reservation_id"],
            task["generation"],
            min(expires, task["lease_until"]),
            task["lease_until"],
            True,
            task["attempt"],
            task["coordinator_epoch"],
            **extra,
        )

    def _scope(self, task, tenant):
        return artifact_scope(
            task, tenant=tenant, principal=self.principal, tls_sha256=self.tls_sha256
        )

    def _stage(self, task, binding, workdir, *, lease_id=None, execution_id=None):
        inputs = workdir / "inputs"
        outputs = workdir / "outputs"
        inputs.mkdir(mode=0o755, exist_ok=True)
        inputs.chmod(0o755)
        outputs.mkdir(mode=0o777, exist_ok=True)
        outputs.chmod(0o777)
        expected_scope = self._scope(task, binding.spec.tenant_id)
        descriptors = {}
        total_input_bytes = 0
        for item in task["input_artifacts"]:
            manifest = manifest_from_dict(item["manifest"])
            total_input_bytes += manifest.size
            if total_input_bytes > MAX_ARTIFACT_BYTES:
                raise ValueError(
                    "aggregate input artifacts exceed worker staging bound"
                )
            if (
                ArtifactScope(**item["scope"]) != expected_scope
                or manifest.tenant != binding.spec.tenant_id
            ):
                raise PermissionError(
                    "input scope differs from assigned worker/attempt"
                )
            if manifest.manifest_hash in descriptors:
                raise ValueError("duplicate input artifact descriptor")
            descriptors[manifest.manifest_hash] = item
        primary = task["workload"]["manifest_hash"].removeprefix("sha256:")
        if primary not in descriptors:
            raise PermissionError("funded workload manifest is unavailable")

        def download(identifier, destination):
            item = descriptors[identifier]
            manifest = manifest_from_dict(item["manifest"])
            if destination.exists():
                if destination.is_symlink() or not destination.is_file():
                    raise PermissionError("unsafe cached staged input")
                if (
                    destination.stat().st_size == manifest.size
                    and digest(destination.read_bytes()) == manifest.content_sha256
                ):
                    return manifest
                destination.unlink()
            with destination.open("xb") as target:
                with self._span("download"):
                    observed = self._client(item["artifact_url"]).download(
                        item["token"], target, scope=expected_scope
                    )
                target.flush()
                os.fsync(target.fileno())
            if (
                observed != manifest
                or digest(destination.read_bytes()) != manifest.content_sha256
            ):
                raise PermissionError("downloaded immutable manifest/content mismatch")
            destination.chmod(0o444)
            return manifest

        primary_path = workdir / "workload.json"
        primary_manifest = download(primary, primary_path)
        raw = primary_path.read_bytes()
        manifest = WorkloadManifest.parse(
            raw, expected_hash=primary_manifest.content_sha256
        )
        inline = {
            key: value
            for key, value in task["workload"].items()
            if key != "manifest_hash"
        }
        if inline != manifest.workload:
            raise PermissionError(
                "detached workload parameters differ from funded manifest"
            )
        descriptor, params, files = self.registry.resolve_manifest(
            raw, expected_hash=primary_manifest.content_sha256
        )
        if descriptor.image.split("@", 1)[1] != task["image_digest"]:
            raise PermissionError("installed workload image differs from funded image")
        materialized_total = 0
        for name, link in files.items():
            if link["manifest_hash"] not in descriptors:
                raise PermissionError("funded input artifact unavailable")
            relative = _relative(name)
            target = inputs / relative
            target.parent.mkdir(parents=True, exist_ok=True, mode=0o755)
            for directory in (target.parent, *target.parent.parents):
                if directory == inputs or inputs in directory.parents:
                    directory.chmod(0o755)
            source_manifest = manifest_from_dict(
                descriptors[link["manifest_hash"]]["manifest"]
            )
            if source_manifest.format == CHECKPOINT_FORMAT:
                indexes = workdir / "input-indexes"
                indexes.mkdir(exist_ok=True)
                index_path = indexes / link["manifest_hash"]
                download(link["manifest_hash"], index_path)
                checkpoint = checkpoint_from_bytes(index_path.read_bytes())
                entry = checkpoint.file(name)
                materialized_total += entry.size
                if (
                    entry.content_sha256 != link["sha256"]
                    or materialized_total > self.max_checkpoint_bytes
                ):
                    raise PermissionError(
                        "funded checkpoint file digest or operator quota differs"
                    )
                if lease_id is None or execution_id is None:
                    raise PermissionError("scoped checkpoint shard lease required")

                def fetch_shard(shard, destination):
                    request = "input-" + digest(
                        (execution_id + shard.manifest_hash).encode()
                    )
                    grant = self.transport.input_grant(
                        lease_id,
                        execution_identity(task),
                        "sha256:" + shard.manifest_hash,
                        request,
                    )
                    if (
                        ArtifactScope(**grant["scope"]) != expected_scope
                        or manifest_from_dict(grant["manifest"]) != shard
                    ):
                        raise PermissionError(
                            "checkpoint shard grant differs from funded index"
                        )
                    if grant["artifact_url"].rstrip("/") != descriptors[
                        link["manifest_hash"]
                    ]["artifact_url"].rstrip("/"):
                        raise PermissionError("checkpoint input origin changed")
                    with self._span("download"):
                        observed = self._client(grant["artifact_url"]).download(
                            grant["token"], destination, scope=expected_scope
                        )
                    if observed != shard:
                        raise PermissionError("checkpoint download manifest mismatch")

                materialize_file(
                    entry,
                    target,
                    fetch_shard=fetch_shard,
                    resume_dir=self.root / "checkpoint-download-cache",
                )
                target.chmod(0o444)
            else:
                materialized_total += source_manifest.size
                if materialized_total > self.max_checkpoint_bytes:
                    raise PermissionError("aggregate input quota exceeded")
                downloaded = download(link["manifest_hash"], target)
                if downloaded.content_sha256 != link["sha256"]:
                    raise PermissionError(
                        "input content digest differs from funded workload"
                    )
        if set(descriptors) != {primary} | {
            link["manifest_hash"] for link in files.values()
        }:
            raise PermissionError("unfunded extra artifact supplied")
        delivery = manifest.delivery
        policy = task["output_capability"]
        if delivery is None:
            if policy.get("protocol_version", 1) != 1:
                raise PermissionError("unfunded checkpoint delivery policy")
        elif (
            policy.get("protocol_version"),
            policy.get("max_total_bytes"),
            policy.get("shard_bytes"),
        ) != (2, delivery["max_total_bytes"], delivery["shard_bytes"]):
            raise PermissionError(
                "checkpoint delivery policy differs from funded manifest"
            )
        if delivery and delivery["max_total_bytes"] > self.max_checkpoint_bytes:
            raise PermissionError("funded output exceeds operator checkpoint quota")
        _atomic(inputs / "config.json", _json(params).encode())
        (inputs / "config.json").chmod(0o444)
        return descriptor, inputs, outputs

    def _output_paths(self, outputs, workload_id):
        from .compute_general_model import GeneralModelDescriptor

        if workload_id is not None and workload_id.startswith("general-lm-"):
            descriptor = self.registry.resolve(workload_id)
            if isinstance(descriptor, GeneralModelDescriptor):
                from .compute_general_model import delivery_members as general_members

                return general_members(outputs, descriptor)
        if workload_id in ("byte-lm-ddp-train-v1", "byte-lm-fsdp-train-v1"):
            selected = delivery_members(workload_id, outputs)
            for path in selected.values():
                if (
                    path.is_symlink()
                    or path.resolve() != path
                    or outputs not in path.parents
                    or not path.is_file()
                    or path.stat().st_nlink != 1
                ):
                    raise PermissionError("unsafe reviewed output member")
            return selected
        result = {}
        for path in outputs.rglob("*"):
            if path.is_symlink() or (not path.is_file() and not path.is_dir()):
                raise PermissionError("unsafe output object")
            if path.is_file():
                result[path.relative_to(outputs).as_posix()] = path
        return result

    def _bundle(self, outputs, execution, workload_id=None):
        files = {}
        size = 0
        for name, path in sorted(self._output_paths(outputs, workload_id).items()):
            if path.stat().st_nlink != 1:
                raise PermissionError("linked output object")
            size += path.stat().st_size
            if size > MAX_ARTIFACT_BYTES // 2 or len(files) >= 128:
                raise ValueError("output bundle exceeds bound")
            raw = path.read_bytes()
            files[name] = {
                "sha256": digest(raw),
                "data_base64": base64.b64encode(raw).decode(),
            }
        evidence = {
            "version": 1,
            "architecture": getattr(execution, "architecture", ""),
            "gpu_devices": list(getattr(execution, "gpu_devices", ())),
            "environment_digest": getattr(execution, "environment_digest", ""),
            "status": execution.status,
            "returncode": execution.returncode,
            "verification": "not_performed",
        }
        report = _json(evidence).encode()
        files["execution.json"] = {
            "sha256": digest(report),
            "data_base64": base64.b64encode(report).decode(),
        }
        return _json({"version": 1, "files": files}).encode(), digest(report)

    def _execute(self, row):
        # A staging row is resumable only after the old process has released its
        # OS lock. The lock spans transfer, launch, and immutable result commit.
        locks = self.root / "attempt-locks"
        locks.mkdir(exist_ok=True, mode=0o700)
        name = row["execution_id"].removeprefix("sha256:")
        if not re.fullmatch("[0-9a-f]{64}", name):
            raise ValueError("invalid attempt lock identity")
        fd = os.open(locks / name, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600)
        with os.fdopen(fd, "rb") as handle:
            try:
                fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError:
                return False
            current = self.db.execute(
                "SELECT * FROM assignments WHERE execution_id=?", (row["execution_id"],)
            ).fetchone()
            try:
                return self._execute_locked(current)
            except Exception as exc:
                self._execution_failure(current, exc)
                return True

    def _execution_failure(self, row, exc):
        """Only the OS attempt-lock owner can publish an execution failure."""
        current = self.db.execute(
            "SELECT state FROM assignments WHERE execution_id=?", (row["execution_id"],)
        ).fetchone()[0]
        if current in ("accepted", "preparing", "running"):
            failed = {
                "status": "INFRA_ERROR",
                "output_manifest_hash": None,
                "evidence_hash": None,
                "receipt": None,
                "provider_signature": None,
                "detail": type(exc).__name__,
            }
            self.db.execute(
                "UPDATE assignments SET state='uploaded',result=?,last_error=? WHERE execution_id=? AND state IN ('accepted','preparing','running')",
                (_json(failed), type(exc).__name__, row["execution_id"]),
            )
        else:
            self.db.execute(
                "UPDATE assignments SET last_error=? WHERE execution_id=?",
                (type(exc).__name__, row["execution_id"]),
            )

    def _execute_locked(self, row):
        # Commit an exclusive claim before RPC, staging, or process launch. A
        # preparing/running crash is ambiguous and never re-executes this attempt.
        claim = self.db.execute(
            "UPDATE assignments SET state='preparing' WHERE execution_id=? AND state IN ('accepted','staging')",
            (row["execution_id"],),
        )
        if claim.rowcount != 1:
            return False
        task = json.loads(row["task"])
        execution_id = row["execution_id"]
        auth = self._authorize(task)
        scope = self._scope(task, auth.binding.spec.tenant_id)
        lease = self._lease(task, row["expires"])
        lease.remaining(self.clock())
        workdir = self.root / execution_id.removeprefix("sha256:")
        if workdir.exists() and row["state"] != "staging":
            raise PermissionError(
                "attempt workspace already exists; no duplicate execution"
            )
        workdir.mkdir(mode=0o700, exist_ok=True)
        self.db.execute(
            "UPDATE assignments SET state='staging' WHERE execution_id=? AND state='preparing'",
            (execution_id,),
        )
        descriptor, inputs, outputs = self._stage(
            task,
            auth.binding,
            workdir,
            lease_id=row["lease_id"],
            execution_id=execution_id,
        )
        resources = task["resources"]
        specification = descriptor.execution_spec(
            input_dir=inputs,
            output_dir=outputs,
            cpus=resources["cpus"],
            memory_mib=resources["ram_mib"],
            max_seconds=max(
                1, int(min(row["expires"], task["lease_until"]) - self.clock())
            ),
            gpu_devices=tuple(resources["device_uuids"]),
            gpu_memory_mib=resources["gpu_memory_mib"],
            **(
                {"gpu_model": resources["gpu_model"]}
                if "gpu_model" in resources
                else {}
            ),
        )
        running = self.db.execute(
            "UPDATE assignments SET state='running' WHERE execution_id=? AND state='staging' AND expires>?",
            (execution_id, self.clock()),
        )
        if running.rowcount != 1:
            return False
        stop = threading.Event()
        cancelled = threading.Event()
        cancellation_database = self.db.execute("PRAGMA database_list").fetchone()[2]

        def heartbeat():
            transient_failures = 0
            while not stop.wait(self.heartbeat_seconds):
                try:
                    state = self.transport.heartbeat(
                        row["lease_id"], execution_identity(task)
                    )
                    transient_failures = 0
                    valid = state.get("state") == "leased" and self.clock() < min(
                        row["expires"], task["lease_until"]
                    )
                except (
                    ConnectionError,
                    TimeoutError,
                    http.client.IncompleteRead,
                    http.client.RemoteDisconnected,
                    http.client.BadStatusLine,
                    ssl.SSLEOFError,
                    socket.gaierror,
                    RemoteTransportError,
                ) as exc:
                    if isinstance(exc, RemoteTransportError) and exc.status < 500:
                        valid = False
                    else:
                        transient_failures += 1
                        if (
                            transient_failures < self.heartbeat_retry_grace
                            and self.clock() < min(row["expires"], task["lease_until"])
                        ):
                            continue
                        valid = False
                except Exception:
                    valid = False
                if not valid or cancelled.is_set():
                    cancelled.set()
                    try:
                        with (
                            closing(sqlite3.connect(cancellation_database)) as cancellation_db,
                            cancellation_db,
                        ):
                            cancellation_db.execute(
                                "UPDATE assignments SET state='cancelling' WHERE execution_id=? AND state NOT IN ('output','uploaded','acknowledged','completed')",
                                (execution_id,),
                            )
                    except sqlite3.Error:
                        # A contended worker journal must not skip the backend's
                        # independent durable cancellation or stop retry.
                        pass
                    try:
                        self.backend.cancel(lease)
                    except Exception:
                        pass
                    # Keep stopping while launch may still be in flight. Durable
                    # state also lets a replacement worker resume this duty.

        thread = threading.Thread(target=heartbeat, daemon=True)
        thread.start()
        try:
            with self._span("run"):
                result = self.backend.run(specification, lease)
        finally:
            stop.set()
            thread.join(timeout=min(5, self.heartbeat_seconds + 1))
        if cancelled.is_set() or self.clock() >= min(
            row["expires"], task["lease_until"]
        ):
            self.db.execute(
                "UPDATE assignments SET state='cancelling' WHERE execution_id=? AND state NOT IN ('output','uploaded','acknowledged','completed')",
                (execution_id,),
            )
            self.backend.cancel(lease)
            raise TimeoutError("remote lease cancelled or expired")
        if result.status != "COMPLETED":
            raise RuntimeError("execution infrastructure did not complete")
        policy = task["output_capability"]
        if set(policy) - {
            "artifact_url",
            "readers",
            "retain_until",
            "safety_period",
            "format",
            "max_bytes",
            "protocol_version",
            "max_total_bytes",
            "shard_bytes",
        } or not {"artifact_url", "retain_until", "safety_period"} <= set(policy):
            raise ValueError("bounded output policy required")
        if (
            type(policy["retain_until"]) is not int
            or policy["retain_until"] < auth.authorization.submit_until
            or type(policy["safety_period"]) is not int
            or policy["safety_period"] < 0
        ):
            raise PermissionError("output retention policy insufficient")
        if policy.get("protocol_version", 1) == 2:
            evidence_data = {
                "version": 1,
                "status": result.status,
                "returncode": result.returncode,
                "verification": "not_performed",
                "architecture": getattr(result, "architecture", ""),
                "gpu_devices": list(getattr(result, "gpu_devices", ())),
                "environment_digest": getattr(result, "environment_digest", ""),
            }
            report = _json(evidence_data).encode()
            evidence = digest(report)
            if (outputs / "execution.json").exists():
                raise PermissionError("reserved execution evidence output")
            _atomic(outputs / "execution.json", report)
            files = self._output_paths(outputs, task["workload"]["id"])
            files["execution.json"] = outputs / "execution.json"
            total = sum(p.stat().st_size for p in files.values())
            if total > min(policy["max_total_bytes"], self.max_checkpoint_bytes):
                raise PermissionError(
                    "output checkpoint exceeds funded aggregate quota"
                )
            local = LocalArtifactStore(workdir / "checkpoint-artifacts")
            try:
                checkpoint, manifest = publish_checkpoint(
                    local,
                    files,
                    metadata=CheckpointMetadata(
                        "output",
                        task["workload"]["digest"].removeprefix("sha256:"),
                        task["image_digest"].removeprefix("sha256:"),
                        0,
                        "flchain-output-v2",
                    ),
                    tenant=scope.tenant,
                    readers=tuple(
                        sorted(set(policy.get("readers", [self.principal, "verifier"])))
                    ),
                    obligations=("payment", "challenge"),
                    retain_until=policy["retain_until"],
                    safety_period=policy["safety_period"],
                    shard_size=policy["shard_bytes"],
                )
                output_path = local.root / manifest.manifest_hash
            finally:
                local.db.close()
        else:
            raw, evidence = self._bundle(outputs, result, task["workload"]["id"])
            if len(raw) > policy.get("max_bytes", MAX_ARTIFACT_BYTES):
                raise PermissionError("output artifact exceeds bound")
            chunk = 1024 * 1024
            manifest = manifest_from_dict(
                asdict(
                    ArtifactManifest(
                        digest(raw),
                        len(raw),
                        tuple(
                            digest(raw[i : i + chunk])
                            for i in range(0, len(raw), chunk)
                        ),
                        chunk,
                        policy.get(
                            "format", "application/vnd.flchain.output-bundle+json"
                        ),
                        task["image_digest"],
                        "sha256:" + digest(raw),
                        scope.tenant,
                        tuple(
                            sorted(
                                set(policy.get("readers", [self.principal, "verifier"]))
                            )
                        ),
                        policy["retain_until"],
                        policy["safety_period"],
                    )
                )
            )
            output_path = workdir / "output-bundle.json"
            _atomic(output_path, raw)
        response = {
            "status": "COMPLETED",
            "output_manifest_hash": "sha256:" + manifest.manifest_hash,
            "evidence_hash": "sha256:" + evidence,
            "receipt": None,
            "provider_signature": None,
            "detail": "execution completed; independent verification required",
        }
        # Exact bytes, manifest and result commit before grant/upload/ack.
        self.db.execute(
            "UPDATE assignments SET state='output',result=?,manifest=?,output_path=? WHERE execution_id=?",
            (_json(response), _json(asdict(manifest)), str(output_path), execution_id),
        )
        return True

    def _upload_one(self, row, manifest, path):
        prior = self.db.execute(
            "SELECT state FROM worker_transfers WHERE execution_id=? AND manifest_hash=?",
            (row["execution_id"], manifest.manifest_hash),
        ).fetchone()
        if prior and prior[0] == "uploaded":
            return
        task = json.loads(row["task"])
        identity = execution_identity(task)
        request = "upload-" + digest(
            (row["execution_id"] + manifest.manifest_hash).encode()
        )
        proposal = json.loads(_json(asdict(manifest)))
        if manifest.format == CHECKPOINT_FORMAT:
            proposal = {
                "artifact": proposal,
                "checkpoint": json.loads(path.read_bytes()),
            }
        grant = self.transport.output_grant(
            row["lease_id"], identity, proposal, request
        )
        if grant["artifact_url"].rstrip("/") != task["output_capability"][
            "artifact_url"
        ].rstrip("/"):
            raise PermissionError("output grant origin differs from assigned policy")
        scope = ArtifactScope(**grant["scope"])
        if (
            scope != self._scope(task, manifest.tenant)
            or manifest_from_dict(grant["manifest"]) != manifest
        ):
            raise PermissionError("output grant scope or manifest differs")
        with path.open("rb") as source:
            with self._span("upload"):
                observed = self._client(grant["artifact_url"]).upload(
                    grant["token"], source, manifest.size, scope=scope
                )
        if observed != manifest:
            raise PermissionError("uploaded manifest mismatch")
        self.db.execute(
            "INSERT INTO worker_transfers VALUES(?,?,'uploaded') ON CONFLICT(execution_id,manifest_hash) DO UPDATE SET state='uploaded'",
            (row["execution_id"], manifest.manifest_hash),
        )

    def _deliver(self, row):
        task = json.loads(row["task"])
        identity = execution_identity(task)
        if row["state"] == "output":
            manifest = manifest_from_dict(json.loads(row["manifest"]))
            self._upload_one(row, manifest, Path(row["output_path"]))
            if manifest.format == CHECKPOINT_FORMAT:
                checkpoint = checkpoint_from_bytes(
                    Path(row["output_path"]).read_bytes()
                )
                for shard in checkpoint.shard_manifests():
                    self._upload_one(
                        row,
                        shard,
                        Path(row["output_path"]).parent / shard.manifest_hash,
                    )
            self.db.execute(
                "UPDATE assignments SET state='uploaded' WHERE execution_id=?",
                (row["execution_id"],),
            )
        ack = self.transport.submit_result(
            row["lease_id"],
            identity,
            json.loads(row["result"]),
            row["execution_id"] + "-result",
        )
        if (
            not isinstance(ack, dict)
            or set(ack)
            != {
                "execution_id",
                "accepted",
                "verification",
                "payment_authorized",
                "result_digest",
            }
            or ack.get("verification") != "pending"
            or ack.get("result_digest")
            != "sha256:" + digest(canonical(json.loads(row["result"])).encode())
            or ack.get("execution_id") != row["execution_id"]
            or ack.get("accepted") is not True
            or ack.get("payment_authorized") is not False
        ):
            raise PermissionError("invalid result acknowledgement")
        self.db.execute(
            "UPDATE assignments SET state='acknowledged',last_error=NULL WHERE execution_id=?",
            (row["execution_id"],),
        )

    def run_once(self):
        # Retry durable uploads/results before pulling new work. A lost reply
        # cannot cause a new execution or a different output manifest.
        self.db.execute("BEGIN IMMEDIATE")
        try:
            pending = list(
                self.db.execute(
                    "SELECT a.* FROM assignments a LEFT JOIN worker_visits v ON a.execution_id=v.execution_id WHERE a.state IN ('output','uploaded') ORDER BY COALESCE(v.visits,0),a.execution_id LIMIT 16"
                )
            )
            for row in pending:
                self.db.execute(
                    "INSERT INTO worker_visits VALUES(?,1) ON CONFLICT(execution_id) DO UPDATE SET visits=worker_visits.visits+1",
                    (row["execution_id"],),
                )
            self.db.execute("COMMIT")
        except BaseException:
            self.db.execute("ROLLBACK")
            raise
        for row in pending:
            try:
                self._deliver(row)
            except Exception as exc:
                self.db.execute(
                    "UPDATE assignments SET last_error=? WHERE execution_id=?",
                    (type(exc).__name__, row["execution_id"]),
                )
        # Persist visits before external Docker I/O so unconfirmed old stops
        # cannot starve later cancellations, including after worker restart.
        self.db.execute("BEGIN IMMEDIATE")
        try:
            stopping = list(
                self.db.execute(
                    "SELECT a.* FROM assignments a LEFT JOIN worker_visits v ON a.execution_id=v.execution_id WHERE a.state='cancelling' OR (a.state IN ('accepted','staging','preparing','running') AND a.expires<=?) ORDER BY COALESCE(v.visits,0),a.expires,a.execution_id LIMIT 16",
                    (self.clock(),),
                )
            )
            for row in stopping:
                self.db.execute(
                    "INSERT INTO worker_visits VALUES(?,1) ON CONFLICT(execution_id) DO UPDATE SET visits=worker_visits.visits+1",
                    (row["execution_id"],),
                )
                self.db.execute(
                    "UPDATE assignments SET state='cancelling' WHERE execution_id=?",
                    (row["execution_id"],),
                )
            self.db.execute("COMMIT")
        except BaseException:
            self.db.execute("ROLLBACK")
            raise
        for row in stopping:
            try:
                stopped = self.backend.cancel(
                    self._lease(json.loads(row["task"]), row["expires"])
                )
            except Exception as exc:
                self.db.execute(
                    "UPDATE assignments SET last_error=? WHERE execution_id=?",
                    (type(exc).__name__, row["execution_id"]),
                )
                continue
            if getattr(stopped, "status", None) != "CANCELLED":
                continue
            self.db.execute(
                "UPDATE assignments SET state='expired',last_error='InterruptedExecution' WHERE execution_id=?",
                (row["execution_id"],),
            )
        accepted = self.db.execute(
            "SELECT * FROM assignments WHERE state IN ('accepted','staging') AND expires>? ORDER BY execution_id LIMIT 1",
            (self.clock(),),
        ).fetchone()
        if accepted is not None:
            return self._process(accepted)
        self.db.execute(
            "INSERT OR IGNORE INTO worker_meta VALUES('poll_request',?)",
            (uuid.uuid4().hex,),
        )
        request_id = self.db.execute(
            "SELECT value FROM worker_meta WHERE key='poll_request'"
        ).fetchone()[0]
        try:
            envelope = self.transport.lease(request_id)
        except Exception as exc:
            if getattr(exc, "status", None) == 403:
                self.db.execute("DELETE FROM worker_meta WHERE key='poll_request'")
                return False
            raise
        if envelope is None:
            self.db.execute("DELETE FROM worker_meta WHERE key='poll_request'")
            return False
        if envelope["expires_at"] <= self.clock():
            self.db.execute("DELETE FROM worker_meta WHERE key='poll_request'")
            return False
        row = self._accept(envelope)
        self.db.execute("DELETE FROM worker_meta WHERE key='poll_request'")
        if row["state"] in (
            "acknowledged",
            "expired",
            "cancelled",
            "cancelling",
            "preparing",
            "running",
        ):
            return False
        return self._process(row)

    def _process(self, row):
        try:
            if row["state"] in ("accepted", "staging"):
                if not self._execute(row):
                    return False
            current = self.db.execute(
                "SELECT * FROM assignments WHERE execution_id=?", (row["execution_id"],)
            ).fetchone()
            if current["state"] in ("output", "uploaded"):
                self._deliver(current)
        except Exception as exc:
            # Delivery errors cannot rewrite execution/result authority; execution
            # failures are committed while still owning the OS attempt lock.
            self.db.execute(
                "UPDATE assignments SET last_error=? WHERE execution_id=?",
                (type(exc).__name__, row["execution_id"]),
            )
        return True

    def run_forever(self, *, poll_seconds=1, stop=None):
        """Keep polling after transient I/O loss without changing durable scope.

        run_once retains the lease request ID until its result is known and
        reconciles pending outputs/stops before polling. Never retry certificate,
        protocol or authorization failures as transient transport outages.
        """
        if not 0 < poll_seconds <= 30:
            raise ValueError("poll interval must be in (0,30]")
        stop = stop if stop is not None else threading.Event()
        delay = poll_seconds
        while not stop.is_set():
            try:
                self.run_once()
            except (
                ConnectionError,
                TimeoutError,
                http.client.IncompleteRead,
                http.client.RemoteDisconnected,
                http.client.BadStatusLine,
                ssl.SSLEOFError,
                socket.gaierror,
                RemoteTransportError,
            ) as exc:
                if isinstance(exc, RemoteTransportError) and exc.status < 500:
                    raise
                self.last_poll_error = type(exc).__name__
                pause = delay
                delay = min(30, delay * 2)
            else:
                self.last_poll_error = None
                pause = delay = poll_seconds
            stop.wait(pause)


def require_supported_chain(rpc, *, genesis_hash, expected_spec_version):
    """Pin genesis and exact supported runtime before creating worker ports."""
    from .compute_protocol import fixed_bytes, uint
    from .chain_client import SubstrateRPCClient

    uint(expected_spec_version, 32, "expected_spec_version")
    if fixed_bytes(rpc.get_block_hash(0), 32, "genesis") != fixed_bytes(
        genesis_hash, 32, "configured genesis"
    ):
        raise PermissionError("worker RPC network differs from configured genesis")
    finalized = rpc.get_chain_finalised_head()
    if not finalized:
        raise PermissionError("worker requires a finalized chain head")
    version = rpc.get_block_runtime_version(finalized)["specVersion"]
    uint(version, 32, "runtime spec version")
    if (
        version != expected_spec_version
        or not SubstrateRPCClient.MIN_SUPPORTED_SPEC_VERSION
        <= version
        <= SubstrateRPCClient.MAX_SUPPORTED_SPEC_VERSION
    ):
        raise PermissionError("worker runtime is unpinned or unsupported")
    return finalized


def configured_worker(config):
    from flchain_fl._substrate import SubstrateInterface
    from .compute import JobSpec
    from .compute_chain import AuthorizationBinding
    from .compute_executor import DockerCapabilities, DockerOCIBackend
    from .compute_remote import RemoteClient
    from .compute_rpc import enable_read_reconnect
    from .compute_workloads import builtin_registry

    if config.get("version") != 1:
        raise ValueError("unsupported remote worker configuration")
    context = ssl.create_default_context(cafile=config["ca_file"])
    context.load_cert_chain(config["cert_file"], config["key_file"])
    pem = Path(config["cert_file"]).read_text()
    certificate = re.search(
        r"-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----", pem, re.S
    )
    if certificate is None:
        raise ValueError("worker certificate required")
    fingerprint = digest(ssl.PEM_cert_to_DER_cert(certificate.group()))
    rpc = enable_read_reconnect(SubstrateInterface(url=config["rpc_url"]))
    require_supported_chain(
        rpc,
        genesis_hash=config["genesis_hash"],
        expected_spec_version=config["expected_spec_version"],
    )
    stored = json.loads(Path(config["contracts_file"]).read_text())
    spec = JobSpec.from_dict(stored["job"])
    bindings = {}
    for item in stored["bindings"]:
        binding = AuthorizationBinding(spec, **item)
        bindings[binding.reservation_id] = binding
    registry = builtin_registry(
        config["registry_image"],
        device=config.get("device", "cpu"),
        architecture=config.get("architecture"),
        general_profiles=config.get("general_profiles", ()),
    )
    root = Path(config["workspace_root"]).resolve()
    root.mkdir(parents=True, exist_ok=True, mode=0o700)
    if config.get("device", "cpu") == "cuda" and "host_workspace_root" not in config:
        raise ValueError("GPU workers require a shared canonical host workspace ledger")
    host_root = Path(config.get("host_workspace_root", root)).absolute()
    if host_root.resolve() != host_root or (
        root != host_root and host_root not in root.parents
    ):
        raise ValueError(
            "worker workspace must be inside the shared canonical executor root"
        )
    host_root.mkdir(parents=True, exist_ok=True, mode=0o700)
    backend = DockerOCIBackend(
        DockerCapabilities.probe(admitted_provider=True), workspace_root=host_root
    )
    worker = RemoteWorker(
        transport=RemoteClient(
            config["coordinator_url"],
            cert_file=config["cert_file"],
            key_file=config["key_file"],
            ca_file=config["ca_file"],
        ),
        authorizer=ChainWorkerAuthorizer(
            rpc,
            binding_reader=bindings.__getitem__,
            provider_account=config["provider_account"],
            clock=lambda: int(time.time()),
        ),
        registry=registry,
        backend=backend,
        workspace_root=root,
        principal=config["principal"],
        worker_id=config.get("worker_id", config["principal"]),
        tls_sha256=fingerprint,
        artifact_clients={
            origin.rstrip("/"): HTTPSArtifactClient(origin, context)
            for origin in config["artifact_origins"]
        },
        clock=time.time,
        max_checkpoint_bytes=config.get("max_checkpoint_bytes", 8 * 1024**3),
    )
    if config.get("metrics_file"):
        from .compute.metrics import MetricsJournal

        try:
            worker.metrics = MetricsJournal(config["metrics_file"])
            worker._owns_metrics = True
        except Exception:
            worker.metrics = None
    return worker


def main():
    parser = argparse.ArgumentParser(
        description="Durable independently authorized mTLS compute worker"
    )
    parser.add_argument("--config", required=True)
    parser.add_argument("--once", action="store_true")
    args = parser.parse_args()
    worker = configured_worker(json.loads(Path(args.config).read_text()))
    try:
        if args.once:
            worker.run_once()
        else:
            worker.run_forever()
    finally:
        worker.close()


if __name__ == "__main__":
    main()
