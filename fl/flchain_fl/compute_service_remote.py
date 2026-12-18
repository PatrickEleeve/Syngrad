"""Concrete private-network coordinator: funded manifests, mTLS pull workers,
scoped artifacts, independent verification and durable provider receipt signing.
Configuration selects installed builtins only; no submitted commands/imports.
"""

from __future__ import annotations

import argparse
import base64
import hashlib
from dataclasses import asdict
import json
import os
from pathlib import Path
import re
import ssl
import stat
import tempfile
import threading
import time
from types import SimpleNamespace

from .compute import (
    JobSpec,
    PostgreSQLControlPlane,
    DurableInventory,
    GangRequest,
    VerificationObservation,
)
from .compute.admission import FinalizedAdmissionCache, ServiceCapacity
from .compute.inventory import NodeProfile
from .compute.service import WorkerLoop
from .compute_artifact_transport import (
    ArtifactScope,
    GrantAuthority,
    MAX_ARTIFACT_BYTES,
    make_artifact_server,
    manifest_from_dict,
)
from .compute_checkpoint_store import (
    CHECKPOINT_FORMAT,
    checkpoint_from_bytes,
    close_checkpoint_obligation,
    materialize_checkpoint,
    materialize_file,
    pin_checkpoint_obligations,
)
from .compute_artifacts import LocalArtifactStore, digest
from .compute_chain import AuthorizationBinding, FinalizedAuthorizationReader, hex32
from .compute_protocol import account_id_bytes
from .compute_receipt_signer import ReceiptSignerJournal
from .compute_remote import (
    RemoteTaskQueue,
    execution_identity,
    make_remote_server,
    validate_result,
    validate_task,
)
from .compute_service_oci import ConfiguredOCIPort
from .compute_workloads import WorkloadManifest, builtin_registry, verify_builtin_output


MAX_EXECUTION_METADATA_BYTES = 16 * 1024
_MAX_EXECUTION_METADATA_BASE64 = ((MAX_EXECUTION_METADATA_BYTES + 2) // 3) * 4
_EXECUTION_METADATA_FIELDS = {
    "version",
    "status",
    "returncode",
    "verification",
    "architecture",
    "gpu_devices",
    "environment_digest",
}


def _bare(value):
    value = value.removeprefix("sha256:").removeprefix("0x")
    if not re.fullmatch("[0-9a-f]{64}", value):
        raise ValueError("32-byte lowercase commitment required")
    return value


def _validate_execution_metadata(value):
    if type(value) is not dict or set(value) != _EXECUTION_METADATA_FIELDS:
        raise ValueError("invalid execution metadata fields")
    if type(value["version"]) is not int or value["version"] != 1:
        raise ValueError("invalid execution metadata version")
    if (
        value["status"] != "COMPLETED"
        or type(value["returncode"]) is not int
        or value["returncode"] != 0
        or value["verification"] != "not_performed"
    ):
        raise ValueError("execution evidence missing")
    architecture = value["architecture"]
    if type(architecture) is not str or len(architecture.encode()) > 32:
        raise ValueError("invalid execution architecture")
    devices = value["gpu_devices"]
    if type(devices) is not list or len(devices) > 64:
        raise ValueError("invalid execution GPU devices")
    if any(
        type(device) is not str or not 1 <= len(device.encode()) <= 128
        for device in devices
    ) or len(set(devices)) != len(devices):
        raise ValueError("invalid execution GPU devices")
    environment = value["environment_digest"]
    if type(environment) is not str or (
        environment
        and re.fullmatch(r"sha256:[0-9a-f]{64}", environment) is None
    ):
        raise ValueError("invalid execution environment digest")
    return value


def load_execution_metadata(path):
    """Read only the small, exact worker evidence schema from a regular file."""
    fd = os.open(Path(path), os.O_RDONLY | os.O_NOFOLLOW)
    with os.fdopen(fd, "rb") as source:
        metadata = os.fstat(source.fileno())
        if (
            not stat.S_ISREG(metadata.st_mode)
            or not 1 <= metadata.st_size <= MAX_EXECUTION_METADATA_BYTES
        ):
            raise ValueError("execution metadata exceeds independent limit")
        raw = source.read(MAX_EXECUTION_METADATA_BYTES + 1)
        if len(raw) != metadata.st_size:
            raise ValueError("execution metadata changed while reading")
    try:
        value = json.loads(raw)
    except (UnicodeDecodeError, json.JSONDecodeError, RecursionError) as exc:
        raise ValueError("invalid execution metadata JSON") from exc
    return _validate_execution_metadata(value)


def _require_bounded_execution_member(index):
    try:
        execution = index.file("execution.json")
    except FileNotFoundError as exc:
        raise ValueError("output checkpoint lacks execution metadata") from exc
    if not 1 <= execution.size <= MAX_EXECUTION_METADATA_BYTES:
        raise ValueError("execution metadata exceeds independent limit")
    return execution


def stream_artifact(store, identifier, destination, *, tenant, principal):
    """ACL-checked bounded streaming with content and chunk verification."""
    manifest = store.manifest(identifier)
    if manifest.tenant != tenant or principal not in manifest.readers:
        raise PermissionError("artifact access denied")
    total = 0
    whole = hashlib.sha256()
    chunk = hashlib.sha256()
    used = 0
    chunks = []
    with store._path(identifier).open("rb") as source:
        while part := source.read(64 * 1024):
            destination.write(part)
            whole.update(part)
            total += len(part)
            view = memoryview(part)
            while view:
                take = min(len(view), manifest.chunk_size - used)
                chunk.update(view[:take])
                used += take
                view = view[take:]
                if used == manifest.chunk_size:
                    chunks.append(chunk.hexdigest())
                    chunk = hashlib.sha256()
                    used = 0
    if used:
        chunks.append(chunk.hexdigest())
    if (
        total != manifest.size
        or whole.hexdigest() != manifest.content_sha256
        or tuple(chunks) != manifest.chunks
    ):
        raise ValueError("artifact integrity failure")
    return manifest


def materialize_funded_inputs(
    store, files, destination, *, tenant, principal, resume_dir
):
    """Whole-file digests stay funded while checkpoint roots address shards."""
    for name, link in files.items():
        source = store.manifest(link["manifest_hash"])
        target = destination / name
        target.parent.mkdir(parents=True, exist_ok=True)
        if source.format == CHECKPOINT_FORMAT:
            index = checkpoint_from_bytes(
                store.read(source.manifest_hash, tenant=tenant, principal=principal)
            )
            entry = index.file(name)
            if entry.content_sha256 != link["sha256"]:
                raise ValueError("funded checkpoint input hash differs")

            def fetch(shard, out):
                if (
                    stream_artifact(
                        store,
                        shard.manifest_hash,
                        out,
                        tenant=tenant,
                        principal=principal,
                    )
                    != shard
                ):
                    raise ValueError("checkpoint shard manifest differs")

            materialize_file(entry, target, fetch_shard=fetch, resume_dir=resume_dir)
        else:
            if source.content_sha256 != link["sha256"]:
                raise ValueError("funded input digest differs")
            with target.open("xb") as out:
                stream_artifact(
                    store, source.manifest_hash, out, tenant=tenant, principal=principal
                )


def materialize_remote_output(
    store, identifier, destination, *, tenant, principal, resume_dir
):
    root = store.manifest(identifier)
    raw = store.read(identifier, tenant=tenant, principal=principal)
    if root.format == CHECKPOINT_FORMAT:
        index = checkpoint_from_bytes(raw)
        _require_bounded_execution_member(index)

        def fetch(shard, out):
            if (
                stream_artifact(
                    store, shard.manifest_hash, out, tenant=tenant, principal=principal
                )
                != shard
            ):
                raise ValueError("output checkpoint shard manifest differs")

        materialize_checkpoint(
            index, destination, fetch_shard=fetch, resume_dir=resume_dir
        )
        load_execution_metadata(destination / "execution.json")
        return index
    bundle = json.loads(raw)
    if (
        set(bundle) != {"version", "files"}
        or type(bundle["version"]) is not int
        or bundle["version"] != 1
        or type(bundle["files"]) is not dict
        or len(bundle["files"]) > 256
    ):
        raise ValueError("invalid output bundle")
    execution_entry = bundle["files"].get("execution.json")
    if (
        type(execution_entry) is not dict
        or set(execution_entry) != {"sha256", "data_base64"}
        or type(execution_entry["data_base64"]) is not str
        or len(execution_entry["data_base64"]) > _MAX_EXECUTION_METADATA_BASE64
    ):
        raise ValueError("execution metadata exceeds independent limit")
    destination.mkdir()
    total = 0
    for name, entry in bundle["files"].items():
        if (
            not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._/-]*", name)
            or any(p in ("", "..", ".") for p in name.split("/"))
            or type(entry) is not dict
            or set(entry) != {"sha256", "data_base64"}
        ):
            raise ValueError("unsafe output entry")
        data = base64.b64decode(entry["data_base64"], validate=True)
        total += len(data)
        if total > MAX_ARTIFACT_BYTES or digest(data) != entry["sha256"]:
            raise ValueError("output digest mismatch")
        target = destination / name
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(data)
    load_execution_metadata(destination / "execution.json")
    return None


def _fenced_row(control, identity, now):
    row = control._unit(identity["job_id"], identity["unit_id"])
    coordinator = control.db.execute("SELECT * FROM coordinator WHERE id=1").fetchone()
    state = control.db.execute(
        "SELECT state FROM jobs WHERE job_id=?", (identity["job_id"],)
    ).fetchone()
    auth = json.loads(row["auth"]) if row["auth"] else {}
    return bool(
        coordinator
        and state
        and state[0] == "active"
        and coordinator["epoch"] == identity["coordinator_epoch"]
        and coordinator["expires"] > now
        and row["epoch"] == identity["coordinator_epoch"]
        and row["attempt"] == identity["attempt"]
        and row["lease_until"] > now
        and auth.get("reservation_id") == identity["reservation_id"]
        and auth.get("generation") == identity["generation"]
        and auth.get("submit_until", 0) > now
        and not row["output"]
    )


class PostgreSQLFenceReader:
    """Separate read connection per API request; never shares a writer transaction."""

    def __init__(self, dsn, *, clock):
        self.dsn, self.clock = dsn, clock

    def __call__(self, identity):
        import psycopg
        from psycopg.rows import dict_row

        try:
            with psycopg.connect(self.dsn, row_factory=dict_row) as connection:
                row = connection.execute(
                    "SELECT u.*,c.epoch AS coordinator_epoch,c.expires AS coordinator_expires,j.state AS job_state FROM units u CROSS JOIN coordinator c JOIN jobs j ON j.job_id=u.job_id WHERE c.id=1 AND u.job_id=%s AND u.unit_id=%s",
                    (identity["job_id"], identity["unit_id"]),
                ).fetchone()
            if not row:
                return False
            auth = json.loads(row["auth"]) if row["auth"] else {}
            now = self.clock()
            return (
                row["job_state"] == "active"
                and row["coordinator_epoch"]
                == identity["coordinator_epoch"]
                == row["epoch"]
                and row["coordinator_expires"] > now
                and row["lease_until"] > now
                and row["attempt"] == identity["attempt"]
                and auth.get("generation") == identity["generation"]
                and auth.get("reservation_id") == identity["reservation_id"]
                and auth.get("submit_until", 0) > now
                and not row["output"]
            )
        except Exception:
            return False


class RemoteCoordinatorPort:
    def __init__(
        self,
        control,
        base_port,
        queue,
        task_builder,
        worker_for,
        *,
        clock=time.time,
        poll_seconds=0.05,
        sleep=time.sleep,
        fence_reader=None,
        coordinator_ttl=60,
    ):
        if not 0 < poll_seconds <= 5:
            raise ValueError("bounded polling interval required")
        if type(coordinator_ttl) is not int or coordinator_ttl <= 0:
            raise ValueError("positive coordinator TTL required")
        self.coordinator_ttl = coordinator_ttl
        self.control, self.base, self.queue = control, base_port, queue
        self.task_builder, self.worker_for = task_builder, worker_for
        self.clock, self.poll_seconds, self.sleep = clock, poll_seconds, sleep
        self.fence_reader = fence_reader or (
            lambda identity: _fenced_row(control, identity, clock())
        )
        self.owner = self.epoch = None
        self.journals = []

    def set_context(self, owner, epoch):
        self.owner, self.epoch = owner, epoch
        if hasattr(self.base, "set_context"):
            self.base.set_context(owner, epoch)

    def prepare(self, owner, epoch, job_id, unit_id):
        return self.base.prepare(owner, epoch, job_id, unit_id)

    def _validate_task(self, task, job, unit, attempt, cutoff):
        validate_task(task)
        with self.control._tx():
            self.control._fence(self.owner, self.epoch)
            row = self.control._unit(job, unit)
            auth = json.loads(row["auth"]) if row["auth"] else {}
            spec = JobSpec.from_dict(
                json.loads(
                    self.control.db.execute(
                        "SELECT spec FROM jobs WHERE job_id=?", (job,)
                    ).fetchone()[0]
                )
            )
            expected = (
                job,
                unit,
                self.epoch,
                attempt,
                auth.get("generation"),
                auth.get("reservation_id"),
                cutoff,
                spec.spec_hash,
                auth.get("quote_hash"),
                spec.image_digest,
            )
            actual = tuple(
                task[k]
                for k in (
                    "job_id",
                    "unit_id",
                    "coordinator_epoch",
                    "attempt",
                    "generation",
                    "reservation_id",
                    "lease_until",
                    "spec_hash",
                    "quote_hash",
                    "image_digest",
                )
            )
            if (
                actual != expected
                or row["attempt"] != attempt
                or row["lease_until"] != cutoff
                or row["epoch"] != self.epoch
            ):
                raise PermissionError(
                    "task differs from authoritative execution attempt"
                )
            p = spec.resource_profile
            r = task["resources"]
            if (
                r["architecture"],
                r["cpus"],
                r["ram_mib"],
                r["gpu_count"],
                r["gpu_memory_mib"],
            ) != (
                p.architecture,
                p.cpus,
                p.ram_mib,
                p.gpu_count,
                p.gpu_memory_mib,
            ) or task["input_manifest_hash"] not in spec.inputs:
                raise PermissionError(
                    "task resources or inputs differ from funded contract"
                )
            if task["finalized"] != {
                "block_hash": auth.get("finalized_block_hash"),
                "height": auth.get("finalized_head"),
            }:
                raise PermissionError("task finalized reference mismatch")
        if not self.fence_reader(execution_identity(task)):
            raise PermissionError("authoritative execution fence unavailable")

    def _renew_coordinator(self):
        with self.control._tx():
            self.control._fence(self.owner, self.epoch)
            self.control.db.execute(
                "UPDATE coordinator SET expires=? WHERE id=1 AND owner=? AND epoch=?",
                (int(self.clock()) + self.coordinator_ttl, self.owner, self.epoch),
            )

    def execute(self, job_id, unit_id, attempt, lease_until):
        task = self.task_builder(job_id, unit_id, attempt, lease_until)
        self._validate_task(task, job_id, unit_id, attempt, lease_until)
        worker = self.worker_for(job_id, unit_id)
        execution_id = self.queue.publish(task, worker)
        while self.clock() < lease_until:
            self._renew_coordinator()
            if not self.fence_reader(execution_identity(task)):
                self.queue.cancel(execution_id)
                raise PermissionError("remote attempt superseded or cancelled")
            result = self.queue.result(execution_id)
            if result is not None:
                validate_result(result)
                if result["status"] != "COMPLETED":
                    raise RuntimeError("remote infrastructure did not complete")
                binding = self.base._binding(job_id, unit_id)
                identifier = _bare(result["output_manifest_hash"])
                # A worker ACK or result digest alone is never an accepted artifact.
                self.base.artifacts.read(
                    identifier, tenant=binding.spec.tenant_id, principal="verifier"
                )
                manifest = self.base.artifacts.manifest(identifier)
                if manifest.environment_digest not in (
                    binding.spec.image_digest,
                    binding.spec.image_digest.removeprefix("sha256:"),
                ):
                    raise PermissionError(
                        "remote output environment differs from contract"
                    )
                if manifest.format == CHECKPOINT_FORMAT:
                    primary = WorkloadManifest.parse(
                        self.base.artifacts.read(
                            _bare(binding.input_manifest_hash),
                            tenant=binding.spec.tenant_id,
                            principal="verifier",
                        )
                    )
                    delivery = primary.delivery
                    index = checkpoint_from_bytes(
                        self.base.artifacts.read(
                            identifier,
                            tenant=binding.spec.tenant_id,
                            principal="verifier",
                        )
                    )
                    if (
                        delivery is None
                        or index.metadata.workload_digest
                        != primary.workload["digest"].removeprefix("sha256:")
                        or index.metadata.environment_digest
                        != binding.spec.image_digest.removeprefix("sha256:")
                        or sum(f.size for f in index.files)
                        > delivery["max_total_bytes"]
                    ):
                        raise PermissionError(
                            "checkpoint exceeds funded delivery contract"
                        )
                    with tempfile.TemporaryDirectory(
                        prefix="remote-complete-",
                        dir=Path(tempfile.gettempdir()).resolve(),
                    ) as directory:
                        materialize_remote_output(
                            self.base.artifacts,
                            identifier,
                            Path(directory) / "output",
                            tenant=binding.spec.tenant_id,
                            principal="verifier",
                            resume_dir=Path(self.base.artifacts.root)
                            / ".checkpoint-verification-cache",
                        )
                self.base._track_artifact(binding, identifier)
                return result["output_manifest_hash"]
            self.sleep(min(self.poll_seconds, max(0, lease_until - self.clock())))
        self.queue.cancel(execution_id)
        raise TimeoutError("remote attempt reached its immutable lease cutoff")

    def verify(self, job_id, unit_id, output_hash):
        row = self.control._unit(job_id, unit_id)
        if row["output"] != output_hash:
            raise PermissionError("verification requires committed output CAS")
        return self.base.verify(job_id, unit_id, output_hash)

    def receipt_intent(self, job_id, unit_id, output_hash):
        row = self.control._unit(job_id, unit_id)
        if row["output"] != output_hash or row["verification"] != "accepted":
            raise PermissionError(
                "signing requires committed output and independent acceptance"
            )
        return self.base.receipt_intent(job_id, unit_id, output_hash)

    def deliver_receipt(self, intent):
        return self.base.deliver_receipt(intent)

    def reconcile_settlement(self, job, unit):
        return self.base.reconcile_settlement(job, unit)

    def maintenance(self):
        return self.base.maintenance()

    def install_signer_journals(self, root):
        root = Path(root)
        root.mkdir(parents=True, exist_ok=True)
        raw = dict(self.base.provider_signers)
        # Extrinsic signing remains distinct from receipt-only journal adapters.
        if self.base.beneficiary_signers is self.base.provider_signers:
            self.base.beneficiary_signers = dict(raw)
        grouped = {}
        for unit_id, signer in raw.items():
            key = account_id_bytes(signer.public_key)
            if key not in grouped:
                journal = ReceiptSignerJournal(
                    root / (key.hex() + ".sqlite"),
                    signer,
                    acceptance=self._signing_acceptance,
                )
                grouped[key] = journal
                self.journals.append(journal)
            self.base.provider_signers[unit_id] = grouped[key].signer_adapter()

    def _signing_acceptance(self, receipt):
        try:
            binding = next(
                b
                for b in self.base.bindings.values()
                if account_id_bytes(b.spec.job_id) == receipt.job_id
                and account_id_bytes(b.chain_unit_id) == receipt.unit_id
                and account_id_bytes(b.reservation_id) == receipt.reservation_id
            )
            row = self.control._unit(binding.spec.job_id, binding.unit_id)
            if receipt.nonce != 0 or receipt.usage_counter != 0:
                return False
            if (
                row["verification"] != "accepted"
                or row["output"] != "sha256:" + receipt.output_manifest_hash.hex()
            ):
                return False
            auth = self.control.authorization_reader(binding.reservation_id)
            auth.require_executable(int(self.clock()), self.control.max_finality_age)
            unit = self.base._chain_unit(binding)
            terms = unit["terms"]
            if (
                receipt.genesis_hash,
                receipt.provider_key,
                receipt.generation,
                receipt.quote_hash,
                receipt.image_digest,
                receipt.input_manifest_hash,
                receipt.charge_raw,
            ) != (
                account_id_bytes(self.base.substrate.get_block_hash(0)),
                account_id_bytes(terms["signing_key"]),
                auth.generation,
                account_id_bytes(terms["quote_hash"]),
                account_id_bytes(terms["image_digest"]),
                account_id_bytes(terms["input_manifest_hash"]),
                int(terms["price"]),
            ):
                return False
            observation = self.base.verify(
                binding.spec.job_id, binding.unit_id, row["output"]
            )
            if (
                observation.decision != "accepted"
                or observation.policy_id != binding.spec.verification_policy_id
                or receipt.evidence_hash
                != bytes.fromhex(_bare(observation.report_digest))
            ):
                return False
            self.base.artifacts.read(
                receipt.output_manifest_hash.hex(),
                tenant=binding.spec.tenant_id,
                principal="verifier",
            )
            return True
        except Exception:
            return False

    def close(self):
        for journal in self.journals:
            journal.close()
        reference = getattr(self.base, "general_reference", None)
        if reference is not None:
            reference.close()
        self.queue.close()


class FundedManifestDispatcher:
    """Build scoped task capabilities exclusively from funded immutable inputs."""

    def __init__(
        self,
        port,
        registry,
        authority,
        workers,
        unit_workers,
        *,
        artifact_url,
        output_retention=600,
        safety_period=7,
        max_input_bytes=8 * 1024**3,
    ):
        if type(max_input_bytes) is not int or not 1 <= max_input_bytes <= 1024**4:
            raise ValueError("operator input quota required")
        self.max_input_bytes = max_input_bytes
        self.port, self.registry, self.authority = port, registry, authority
        self.workers, self.unit_workers = workers, unit_workers
        self.artifact_url = artifact_url.rstrip("/")
        self.output_retention = output_retention
        self.safety_period = safety_period

    def worker_for(self, job, unit):
        return self.unit_workers[unit]

    def __call__(self, job, unit, attempt, cutoff):
        base = self.port.base
        b = base._binding(job, unit)
        row = self.port.control._unit(job, unit)
        auth = json.loads(row["auth"])
        worker_id = self.worker_for(job, unit)
        worker = self.workers[worker_id]
        primary = _bare(b.input_manifest_hash)
        m = base.artifacts.manifest(primary)
        raw = base.artifacts.read(
            primary, tenant=b.spec.tenant_id, principal="verifier"
        )
        descriptor, params, files = self.registry.resolve_manifest(
            raw, expected_hash=m.content_sha256
        )
        manifest = WorkloadManifest.parse(raw)
        total_input = 0
        for name, link in files.items():
            source = base.artifacts.manifest(link["manifest_hash"])
            if source.format == CHECKPOINT_FORMAT:
                index = checkpoint_from_bytes(
                    base.artifacts.read(
                        source.manifest_hash,
                        tenant=b.spec.tenant_id,
                        principal="verifier",
                    )
                )
                entry = index.file(name)
                if entry.content_sha256 != link["sha256"]:
                    raise PermissionError("funded checkpoint input digest differs")
                total_input += entry.size
            else:
                if source.content_sha256 != link["sha256"]:
                    raise PermissionError("funded input digest differs")
                total_input += source.size
        if total_input > self.max_input_bytes:
            raise PermissionError("funded input exceeds operator aggregate quota")
        from .compute_general_model import GeneralModelDescriptor

        if (
            isinstance(descriptor, GeneralModelDescriptor)
            and total_input > descriptor.profile["max_bytes"]
        ):
            raise PermissionError(
                "funded input exceeds installed general profile quota"
            )
        if (
            b.spec.image_digest != "sha256:" + descriptor.image.split("@sha256:")[1]
            or "sha256:" + primary not in b.spec.inputs
        ):
            raise PermissionError("workload image or manifest is not funded")
        p = b.spec.resource_profile
        task = {
            "version": 1,
            "job_id": job,
            "unit_id": unit,
            "reservation_id": auth["reservation_id"],
            "generation": auth["generation"],
            "coordinator_epoch": row["epoch"],
            "attempt": attempt,
            "lease_until": cutoff,
            "spec_hash": b.spec.spec_hash,
            "quote_hash": auth["quote_hash"],
            "image_digest": b.spec.image_digest,
            "input_manifest_hash": "sha256:" + primary,
            "workload": dict(manifest.workload, manifest_hash="sha256:" + primary),
            "resources": {
                "architecture": p.architecture,
                "cpus": p.cpus,
                "ram_mib": p.ram_mib,
                "gpu_count": p.gpu_count,
                "gpu_memory_mib": p.gpu_memory_mib,
                "gpu_model": worker.get("gpu_model", "") if p.gpu_count else "",
                "device_uuids": list(worker.get("gpu_devices", ()))
                if p.gpu_count
                else [],
            },
            "input_artifacts": [],
            "output_capability": {
                "artifact_url": self.artifact_url,
                "readers": sorted({worker_id, "verifier"}),
                "retain_until": b.submit_until + self.output_retention,
                "safety_period": self.safety_period,
                "format": "application/vnd.flchain.output-bundle+json",
                "max_bytes": MAX_ARTIFACT_BYTES,
            },
            "finalized": {
                "block_hash": auth["finalized_block_hash"],
                "height": auth["finalized_head"],
            },
        }
        if manifest.delivery is not None:
            if manifest.delivery["max_total_bytes"] > self.max_input_bytes:
                raise PermissionError("funded output exceeds operator checkpoint quota")
            task["output_capability"].update(
                protocol_version=2,
                max_total_bytes=manifest.delivery["max_total_bytes"],
                shard_bytes=manifest.delivery["shard_bytes"],
                format=CHECKPOINT_FORMAT,
            )
        if descriptor.device != (
            "cuda" if p.gpu_count else "cpu"
        ) or descriptor.architecture not in (None, p.architecture):
            raise PermissionError("installed descriptor resource binding differs")
        scope = ArtifactScope(
            b.spec.tenant_id,
            worker_id,
            worker["tls_sha256"],
            job,
            unit,
            auth["reservation_id"],
            auth["generation"],
            f"{row['epoch']}-{attempt}",
        )
        identifiers = [primary] + [link["manifest_hash"] for link in files.values()]
        for identifier in dict.fromkeys(identifiers):
            source = base.artifacts.manifest(identifier)
            expected_contents = [
                link["sha256"]
                for link in files.values()
                if link["manifest_hash"] == identifier
            ]
            if source.format == CHECKPOINT_FORMAT:
                index = checkpoint_from_bytes(
                    base.artifacts.read(
                        identifier, tenant=b.spec.tenant_id, principal="verifier"
                    )
                )
                matches = [
                    (name, link)
                    for name, link in files.items()
                    if link["manifest_hash"] == identifier
                ]
                if any(
                    index.file(name).content_sha256 != link["sha256"]
                    for name, link in matches
                ):
                    raise PermissionError("funded checkpoint file digest differs")
                expected_contents = []
            if any(value != source.content_sha256 for value in expected_contents):
                raise PermissionError(
                    "funded file content differs from artifact manifest"
                )
            if source.tenant != b.spec.tenant_id or worker_id not in source.readers:
                raise PermissionError("worker not admitted to bound input artifact")
            token = self.authority.issue(
                scope,
                "download",
                source,
                expires_at=cutoff,
                max_bytes=source.size,
                obligations=base._obligations(b),
            )
            base._track_artifact(b, identifier)
            task["input_artifacts"].append(
                {
                    "artifact_url": self.artifact_url,
                    "token": token,
                    "manifest": asdict(source),
                    "scope": asdict(scope),
                }
            )
        validate_task(task)
        return task

    def grant_output(self, assignment, value):
        task = assignment["task"]
        worker_id = assignment["worker_id"]
        worker = self.workers[worker_id]
        if not self.port.fence_reader(execution_identity(task)):
            raise PermissionError("output grant requires a live authoritative attempt")
        if assignment["worker_tls_sha256"] != worker["tls_sha256"]:
            raise PermissionError("worker certificate pin mismatch")
        proposed = None
        if type(value) is dict and set(value) == {"artifact", "checkpoint"}:
            raw_index = json.dumps(
                value["checkpoint"],
                sort_keys=True,
                separators=(",", ":"),
                allow_nan=False,
            ).encode()
            proposed = checkpoint_from_bytes(raw_index)
            manifest = manifest_from_dict(value["artifact"])
            if (
                manifest.format != CHECKPOINT_FORMAT
                or manifest.content_sha256 != digest(raw_index)
                or manifest.size != len(raw_index)
            ):
                raise PermissionError("checkpoint grant proposal content differs")
        else:
            manifest = manifest_from_dict(value)
        b = self.port.base._binding(task["job_id"], task["unit_id"])
        policy = task["output_capability"]
        if (
            manifest.tenant != b.spec.tenant_id
            or manifest.environment_digest
            not in (task["image_digest"], task["image_digest"].removeprefix("sha256:"))
            or (
                policy.get("protocol_version", 1) == 1
                and manifest.format != policy["format"]
            )
            or manifest.retain_until != policy["retain_until"]
            or manifest.safety_period != policy["safety_period"]
            or set(manifest.readers) != set(policy["readers"])
            or manifest.size > policy["max_bytes"]
        ):
            raise PermissionError("output manifest violates funded task policy")
        obligations = self.port.base._obligations(b)
        if policy.get("protocol_version", 1) == 1:
            # This ledger is shared by all grant-serving processes. A request-id
            # cache alone cannot prevent different requests choosing new outputs.
            store = LocalArtifactStore(Path(self.port.base.artifacts.root))
            try:
                store.db.execute(
                    "CREATE TABLE IF NOT EXISTS output_plans(execution_id TEXT PRIMARY KEY,reservation_id TEXT NOT NULL,manifest_hash TEXT NOT NULL,manifest TEXT NOT NULL,lease_until BIGINT NOT NULL)"
                )
                encoded = json.dumps(
                    asdict(manifest), sort_keys=True, separators=(",", ":")
                )
                store.db.execute("BEGIN IMMEDIATE")
                prior = store.db.execute(
                    "SELECT reservation_id,manifest_hash,manifest FROM output_plans WHERE execution_id=?",
                    (assignment["execution_id"],),
                ).fetchone()
                if prior and tuple(prior) != (
                    b.reservation_id,
                    manifest.manifest_hash,
                    encoded,
                ):
                    raise PermissionError(
                        "execution already has an immutable output plan"
                    )
                store.db.execute(
                    "INSERT OR IGNORE INTO output_plans VALUES(?,?,?,?,?)",
                    (
                        assignment["execution_id"],
                        b.reservation_id,
                        manifest.manifest_hash,
                        encoded,
                        task["lease_until"],
                    ),
                )
                store.db.commit()
            finally:
                if store.db.in_transaction:
                    store.db.rollback()
                store.db.close()
        if policy.get("protocol_version", 1) == 2:
            # Persist a single root plan before issuing its grant. Root bytes are
            # uploaded first but never count as a complete accepted checkpoint.
            store = LocalArtifactStore(Path(self.port.base.artifacts.root))
            try:
                store.db.execute(
                    "CREATE TABLE IF NOT EXISTS checkpoint_output_plans(execution_id TEXT PRIMARY KEY,reservation_id TEXT NOT NULL,root_hash TEXT NOT NULL)"
                )
                store.db.execute(
                    "CREATE TABLE IF NOT EXISTS checkpoint_output_indexes(root_hash TEXT PRIMARY KEY,proposal TEXT NOT NULL,lease_until BIGINT NOT NULL)"
                )
                execution_id = assignment["execution_id"]
                if manifest.format == CHECKPOINT_FORMAT:
                    if (
                        proposed is None
                        or proposed.metadata.kind != "output"
                        or sum(f.size for f in proposed.files)
                        > policy["max_total_bytes"]
                        or proposed.metadata.workload_digest
                        != task["workload"]["digest"].removeprefix("sha256:")
                        or proposed.metadata.environment_digest
                        != task["image_digest"].removeprefix("sha256:")
                    ):
                        raise PermissionError(
                            "checkpoint root proposal violates funded aggregate contract"
                        )
                    if (
                        proposed.tenant,
                        proposed.readers,
                        proposed.retain_until,
                        proposed.safety_period,
                    ) != (
                        manifest.tenant,
                        manifest.readers,
                        manifest.retain_until,
                        manifest.safety_period,
                    ) or any(
                        m.size > policy["shard_bytes"]
                        or m.environment_digest != proposed.metadata.environment_digest
                        for m in proposed.shard_manifests()
                    ):
                        raise PermissionError(
                            "checkpoint proposal shard policy differs"
                        )
                    store.db.execute("BEGIN IMMEDIATE")
                    prior = store.db.execute(
                        "SELECT root_hash FROM checkpoint_output_plans WHERE execution_id=?",
                        (execution_id,),
                    ).fetchone()
                    if prior and prior[0] != manifest.manifest_hash:
                        raise PermissionError("checkpoint root plan is immutable")
                    store.db.execute(
                        "INSERT OR IGNORE INTO checkpoint_output_plans VALUES(?,?,?)",
                        (execution_id, b.reservation_id, manifest.manifest_hash),
                    )
                    store.db.execute(
                        "INSERT OR IGNORE INTO checkpoint_output_indexes VALUES(?,?,?)",
                        (
                            manifest.manifest_hash,
                            json.dumps(value, sort_keys=True, separators=(",", ":")),
                            task["lease_until"],
                        ),
                    )
                    store.db.commit()
                    obligations = obligations + ("root-" + manifest.content_sha256,)
                else:
                    plan = store.db.execute(
                        "SELECT root_hash FROM checkpoint_output_plans WHERE execution_id=?",
                        (execution_id,),
                    ).fetchone()
                    if not plan:
                        raise PermissionError(
                            "checkpoint root upload must precede shards"
                        )
                    index = checkpoint_from_bytes(
                        store.read(
                            plan[0], tenant=b.spec.tenant_id, principal="verifier"
                        )
                    )
                    if (
                        sum(f.size for f in index.files) > policy["max_total_bytes"]
                        or index.metadata.workload_digest
                        != task["workload"]["digest"].removeprefix("sha256:")
                        or index.metadata.environment_digest
                        != task["image_digest"].removeprefix("sha256:")
                    ):
                        raise PermissionError(
                            "checkpoint root violates funded aggregate contract"
                        )
                    if (
                        manifest not in index.shard_manifests()
                        or manifest.size > policy["shard_bytes"]
                    ):
                        raise PermissionError(
                            "chunk is not reachable from immutable checkpoint root"
                        )
                    obligations = obligations + ("root-" + index.content_sha256,)
            finally:
                if store.db.in_transaction:
                    store.db.rollback()
                store.db.close()
        scope = ArtifactScope(
            b.spec.tenant_id,
            worker_id,
            worker["tls_sha256"],
            task["job_id"],
            task["unit_id"],
            task["reservation_id"],
            task["generation"],
            f"{task['coordinator_epoch']}-{task['attempt']}",
        )
        token = self.authority.issue(
            scope,
            "upload",
            manifest,
            expires_at=task["lease_until"],
            max_bytes=manifest.size,
            obligations=obligations,
        )
        return {
            "artifact_url": self.artifact_url,
            "token": token,
            "manifest": asdict(manifest),
            "scope": asdict(scope),
        }

    def grant_input(self, assignment, artifact_id):
        task = assignment["task"]
        worker_id = assignment["worker_id"]
        worker = self.workers[worker_id]
        if (
            not self.port.fence_reader(execution_identity(task))
            or assignment["worker_tls_sha256"] != worker["tls_sha256"]
        ):
            raise PermissionError(
                "input shard requires current certified execution fence"
            )
        b = self.port.base._binding(task["job_id"], task["unit_id"])
        store = LocalArtifactStore(Path(self.port.base.artifacts.root))
        try:
            primary = WorkloadManifest.parse(
                store.read(
                    _bare(b.input_manifest_hash),
                    tenant=b.spec.tenant_id,
                    principal="verifier",
                )
            )
            allowed = {}
            total_input = 0
            for name, link in primary.files.items():
                root = store.manifest(link["manifest_hash"])
                if root.format == CHECKPOINT_FORMAT:
                    index = checkpoint_from_bytes(
                        store.read(
                            root.manifest_hash,
                            tenant=b.spec.tenant_id,
                            principal="verifier",
                        )
                    )
                    entry = index.file(name)
                    if entry.content_sha256 != link["sha256"]:
                        raise PermissionError("funded checkpoint file digest differs")
                    total_input += entry.size
                    allowed.update(
                        {s.manifest.manifest_hash: s.manifest for s in entry.shards}
                    )
                else:
                    total_input += root.size
            if total_input > self.max_input_bytes:
                raise PermissionError("funded input exceeds operator aggregate quota")
            requested = _bare(artifact_id)
            if requested not in allowed:
                raise PermissionError(
                    "input shard is not reachable from funded checkpoint"
                )
            manifest = store.manifest(requested)
            if (
                manifest != allowed[requested]
                or manifest.tenant != b.spec.tenant_id
                or worker_id not in manifest.readers
            ):
                raise PermissionError("input shard ACL or identity differs")
            scope = ArtifactScope(
                b.spec.tenant_id,
                worker_id,
                worker["tls_sha256"],
                task["job_id"],
                task["unit_id"],
                task["reservation_id"],
                task["generation"],
                f"{task['coordinator_epoch']}-{task['attempt']}",
            )
            token = self.authority.issue(
                scope,
                "download",
                manifest,
                expires_at=task["lease_until"],
                max_bytes=manifest.size,
                obligations=self.port.base._obligations(b),
            )
            return {
                "artifact_url": self.artifact_url,
                "token": token,
                "manifest": asdict(manifest),
                "scope": asdict(scope),
            }
        finally:
            store.db.close()


class ConfiguredRemoteBase(ConfiguredOCIPort):
    """Settlement paths reused; preparation and verification are workload-aware."""

    def _track_artifact(self, binding, identifier):
        manifest = self.artifacts.manifest(identifier)
        if manifest.format == CHECKPOINT_FORMAT:
            pin_checkpoint_obligations(
                self.artifacts,
                identifier,
                self._obligations(binding),
                tenant=binding.spec.tenant_id,
                principal="verifier",
            )
            index = checkpoint_from_bytes(
                self.artifacts.read(
                    identifier, tenant=binding.spec.tenant_id, principal="verifier"
                )
            )
            for shard in index.shard_manifests():
                super()._track_artifact(binding, shard.manifest_hash)
        return super()._track_artifact(binding, identifier)

    def _checkpoint_plans(self, binding):
        if not self.artifacts.db.execute(
            "SELECT 1 FROM sqlite_master WHERE type='table' AND name='checkpoint_output_plans'"
        ).fetchone():
            return []
        self.artifacts.db.execute(
            "CREATE TABLE IF NOT EXISTS checkpoint_plan_cursor(reservation_id TEXT PRIMARY KEY,value TEXT NOT NULL)"
        )
        self.artifacts.db.execute("BEGIN IMMEDIATE")
        try:
            current = self.artifacts.db.execute(
                "SELECT value FROM checkpoint_plan_cursor WHERE reservation_id=?",
                (binding.reservation_id,),
            ).fetchone()
            cursor = current[0] if current else ""
            query = "SELECT p.root_hash,i.proposal,p.execution_id FROM checkpoint_output_plans p JOIN checkpoint_output_indexes i ON p.root_hash=i.root_hash WHERE p.reservation_id=? AND p.execution_id>? ORDER BY p.execution_id LIMIT 128"
            rows = list(
                self.artifacts.db.execute(query, (binding.reservation_id, cursor))
            )
            if not rows and cursor:
                rows = list(
                    self.artifacts.db.execute(query, (binding.reservation_id, ""))
                )
            self.artifacts.db.execute(
                "INSERT INTO checkpoint_plan_cursor VALUES(?,?) ON CONFLICT(reservation_id) DO UPDATE SET value=excluded.value",
                (binding.reservation_id, rows[-1][2] if rows else ""),
            )
            self.artifacts.db.commit()
            return rows
        except BaseException:
            self.artifacts.db.rollback()
            raise

    def _related_checkpoint_rights_closed(self, binding):
        block = self.substrate.get_chain_finalised_head()
        if not block:
            return False
        children = self.substrate.query(
            "ComputeSettlement",
            "AuditChildren",
            params=[binding.spec.job_id, binding.chain_unit_id],
            block_hash=block,
        ).value
        return all(
            (
                value := self.substrate.query(
                    "ComputeSettlement",
                    "Units",
                    params=[binding.spec.job_id, child],
                    block_hash=block,
                ).value
            )
            and value["state"] in ("Paid", "Refunded")
            for child in children
        )

    def _close_artifacts(self, binding):
        with self.control._tx():
            self.control._fence(self._owner, self._epoch)
            self.control.db.execute(
                "CREATE TABLE IF NOT EXISTS service_artifacts(reservation_id TEXT,manifest_hash TEXT,closed INTEGER NOT NULL DEFAULT 0,PRIMARY KEY(reservation_id,manifest_hash))"
            )
        # Plans precede grants, and therefore survive upload/report loss. Visit
        # them even after a previous closure: an unexpired PUT can arrive late.
        v1 = []
        if self.artifacts.db.execute(
            "SELECT 1 FROM sqlite_master WHERE type='table' AND name='output_plans'"
        ).fetchone():
            self.artifacts.db.execute(
                "CREATE TABLE IF NOT EXISTS output_plan_cursor(reservation_id TEXT PRIMARY KEY,value TEXT NOT NULL)"
            )
            self.artifacts.db.execute("BEGIN IMMEDIATE")
            try:
                prior = self.artifacts.db.execute(
                    "SELECT value FROM output_plan_cursor WHERE reservation_id=?",
                    (binding.reservation_id,),
                ).fetchone()
                cursor = prior[0] if prior else ""
                query = "SELECT manifest_hash,execution_id FROM output_plans WHERE reservation_id=? AND execution_id>? ORDER BY execution_id LIMIT 128"
                v1 = list(
                    self.artifacts.db.execute(query, (binding.reservation_id, cursor))
                )
                if not v1 and cursor:
                    v1 = list(
                        self.artifacts.db.execute(query, (binding.reservation_id, ""))
                    )
                self.artifacts.db.execute(
                    "INSERT INTO output_plan_cursor VALUES(?,?) ON CONFLICT(reservation_id) DO UPDATE SET value=excluded.value",
                    (binding.reservation_id, v1[-1][1] if v1 else ""),
                )
                self.artifacts.db.commit()
            except BaseException:
                self.artifacts.db.rollback()
                raise
        for row in v1:
            try:
                self.artifacts.manifest(row[0])
            except FileNotFoundError:
                continue
            tracked = self.control.db.execute(
                "SELECT 1 FROM service_artifacts WHERE reservation_id=? AND manifest_hash=?",
                (binding.reservation_id, row[0]),
            ).fetchone()
            if not tracked:
                super()._track_artifact(binding, row[0])
        plans = self._checkpoint_plans(binding)
        # Adopt every uploaded object of incomplete plans as well as complete
        # outputs. Future shard pins are closed from the durable typed plan.
        for row in plans:
            proposal = json.loads(row[1])
            index = checkpoint_from_bytes(
                json.dumps(
                    proposal["checkpoint"], sort_keys=True, separators=(",", ":")
                ).encode()
            )
            for identifier in (
                row[0],
                *(m.manifest_hash for m in index.shard_manifests()),
            ):
                try:
                    self.artifacts.manifest(identifier)
                except FileNotFoundError:
                    continue
                tracked = self.control.db.execute(
                    "SELECT 1 FROM service_artifacts WHERE reservation_id=? AND manifest_hash=?",
                    (binding.reservation_id, identifier),
                ).fetchone()
                if not tracked:
                    super()._track_artifact(binding, identifier)
        if super()._close_artifacts(binding) is False:
            return False
        if not self._related_checkpoint_rights_closed(binding):
            return False
        for row in v1:
            try:
                for obligation in self._obligations(binding):
                    self.artifacts.close_obligation(
                        row[0], obligation, now=int(self.clock())
                    )
            except FileNotFoundError:
                pass
        roots = {
            row[0]
            for row in self.control.db.execute(
                "SELECT manifest_hash FROM service_artifacts WHERE reservation_id=? AND closed=1",
                (binding.reservation_id,),
            )
        }
        for identifier in roots:
            try:
                manifest = self.artifacts.manifest(identifier)
            except FileNotFoundError:
                continue
            if manifest.format == CHECKPOINT_FORMAT:
                for obligation in self._obligations(binding):
                    close_checkpoint_obligation(
                        self.artifacts,
                        identifier,
                        obligation,
                        tenant=binding.spec.tenant_id,
                        principal="verifier",
                        now=int(self.clock()),
                    )
        # Plan-only roots can have pinned future shards before a failed rootPUT.
        from .compute_checkpoint_store import close_checkpoint_manifest_obligation

        for row in plans:
            proposal = json.loads(row[1])
            index = checkpoint_from_bytes(
                json.dumps(
                    proposal["checkpoint"], sort_keys=True, separators=(",", ":")
                ).encode()
            )
            for obligation in self._obligations(binding):
                close_checkpoint_manifest_obligation(
                    self.artifacts, index, row[0], obligation, now=int(self.clock())
                )
        return True

    def maintenance(self):
        reference = getattr(self, "general_reference", None)
        if reference is not None:
            reference.recover()
        if self.artifacts.db.execute(
            "SELECT 1 FROM sqlite_master WHERE type='table' AND name='output_plans'"
        ).fetchone():
            self.artifacts.db.execute(
                "CREATE TABLE IF NOT EXISTS output_plan_visits(execution_id TEXT PRIMARY KEY,visits BIGINT NOT NULL DEFAULT 0)"
            )
            self.artifacts.db.execute("BEGIN IMMEDIATE")
            try:
                plans = list(
                    self.artifacts.db.execute(
                        "SELECT p.execution_id,p.reservation_id FROM output_plans p LEFT JOIN output_plan_visits v ON p.execution_id=v.execution_id ORDER BY COALESCE(v.visits,0),p.execution_id LIMIT 16"
                    )
                )
                for plan in plans:
                    self.artifacts.db.execute(
                        "INSERT INTO output_plan_visits VALUES(?,1) ON CONFLICT(execution_id) DO UPDATE SET visits=output_plan_visits.visits+1",
                        (plan[0],),
                    )
                self.artifacts.db.commit()
            except BaseException:
                self.artifacts.db.rollback()
                raise
            self.artifacts.db.execute(
                "CREATE TABLE IF NOT EXISTS output_plan_errors(execution_id TEXT PRIMARY KEY,error_type TEXT NOT NULL)"
            )
            for plan in plans:
                try:
                    binding = self.bindings.get(plan[1])
                    if binding and self._chain_unit(binding)["state"] in (
                        "Paid",
                        "Refunded",
                    ):
                        self._close_artifacts(binding)
                except Exception as exc:
                    # A failed observation never closes financial duties, and
                    # must not prevent independent plans making progress. Store
                    # only its type: RPC errors can contain private credentials.
                    try:
                        with self.artifacts.db:
                            self.artifacts.db.execute(
                                "INSERT INTO output_plan_errors VALUES(?,?) ON CONFLICT(execution_id) DO UPDATE SET error_type=excluded.error_type",
                                (plan[0], type(exc).__name__),
                            )
                    except Exception:
                        pass  # Diagnostics cannot interrupt other cleanup.
                else:
                    with self.artifacts.db:
                        self.artifacts.db.execute(
                            "DELETE FROM output_plan_errors WHERE execution_id=?",
                            (plan[0],),
                        )
        if self.artifacts.db.execute(
            "SELECT 1 FROM sqlite_master WHERE type='table' AND name='checkpoint_output_plans'"
        ).fetchone():
            self.artifacts.db.execute(
                "CREATE TABLE IF NOT EXISTS checkpoint_plan_visits(execution_id TEXT PRIMARY KEY,visits BIGINT NOT NULL DEFAULT 0)"
            )
            self.artifacts.db.execute("BEGIN IMMEDIATE")
            try:
                plans = list(
                    self.artifacts.db.execute(
                        "SELECT p.execution_id,p.reservation_id FROM checkpoint_output_plans p LEFT JOIN checkpoint_plan_visits v ON p.execution_id=v.execution_id ORDER BY COALESCE(v.visits,0),p.execution_id LIMIT 16"
                    )
                )
                for plan in plans:
                    self.artifacts.db.execute(
                        "INSERT INTO checkpoint_plan_visits VALUES(?,1) ON CONFLICT(execution_id) DO UPDATE SET visits=checkpoint_plan_visits.visits+1",
                        (plan[0],),
                    )
                self.artifacts.db.commit()
            except BaseException:
                self.artifacts.db.rollback()
                raise
            for plan in plans:
                binding = self.bindings.get(plan[1])
                if binding and self._chain_unit(binding)["state"] in (
                    "Paid",
                    "Refunded",
                ):
                    self._close_artifacts(binding)
        return super().maintenance()

    def configure_remote(self, registry, workers, unit_workers):
        self.registry, self.workers, self.unit_workers = registry, workers, unit_workers

    def _require_compute(self, binding):
        terms = self._chain_unit(binding)["terms"]
        if (
            terms["service"] != "Compute"
            or terms.get("parent_unit") is not None
            or terms.get("required_audits", 0) != 0
        ):
            raise PermissionError(
                "remote builtin adapter supports standalone Compute contracts only"
            )
        raw = self.artifacts.read(
            _bare(binding.input_manifest_hash),
            tenant=binding.spec.tenant_id,
            principal="verifier",
        )
        descriptor, _, _ = self.registry.resolve_manifest(raw)
        from .compute_general_model import (
            GeneralModelDescriptor,
            POLICY_ID as GENERAL_POLICY,
        )

        from .compute_general_gpu import GeneralGPUDescriptor, POLICY_ID as GPU_POLICY
        if isinstance(descriptor, GeneralGPUDescriptor):
            profile = descriptor.profile
            resource = binding.spec.resource_profile
            if (binding.spec.verification_policy_id != GPU_POLICY
                or resource.architecture != "amd64"
                or resource.cpus != profile["cpus"]
                or resource.ram_mib != profile["memory_mib"]
                or resource.gpu_count != 1
                or resource.gpu_memory_mib <= 0
                or getattr(self, "general_gpu_reference", None) is None):
                raise PermissionError("exact installed GPU gang/replay resources required")
        elif isinstance(descriptor, GeneralModelDescriptor):
            profile = descriptor.profile
            resource = binding.spec.resource_profile
            if (
                binding.spec.verification_policy_id != GENERAL_POLICY
                or resource.architecture != "amd64"
                or resource.cpus != profile["cpus"]
                or resource.ram_mib != profile["memory_mib"]
                or resource.gpu_count != 0
                or getattr(self, "general_reference", None) is None
            ):
                raise PermissionError(
                    "general model requires installed replay and exact funded resources/policy"
                )
        if (
            binding.spec.image_digest
            != "sha256:" + descriptor.image.split("@sha256:")[1]
            or binding.spec.outputs_schema != "builtin-result-v1"
        ):
            raise PermissionError(
                "workload image/output schema differs from funded terms"
            )

    def prepare(self, owner, epoch, job_id, unit_id):
        self.set_context(owner, epoch)
        b = self._binding(job_id, unit_id)
        self._require_compute(b)
        for capacity in self.service_capacity:
            self.admission.register_service(owner, epoch, capacity)
        enabled = self.substrate.query(
            "ComputeSettlement",
            "Enabled",
            block_hash=self.substrate.get_chain_finalised_head(),
        )
        if (enabled.value if hasattr(enabled, "value") else enabled) is not True:
            raise PermissionError("new work admission disabled")
        self.admission.refresh(b.reservation_id)
        auth = self.control.authorization_reader(b.reservation_id)
        worker = self.workers[self.unit_workers[unit_id]]
        profile = worker["profile"]
        old = self.control.db.execute(
            "SELECT profile FROM compute_inventory WHERE node_id=?", (profile.node_id,)
        ).fetchone()
        if old is None or json.loads(old[0]) != json.loads(json.dumps(asdict(profile))):
            self.inventory.register_node(owner, epoch, profile)
        p = b.spec.resource_profile
        # Each worker is its own admitted island slice; allocation must actually
        # select the pinned worker node rather than another compatible host.
        request = GangRequest(
            job_id,
            unit_id,
            b.reservation_id,
            auth.provider_id,
            b.island_id,
            p.architecture,
            1,
            p.cpus,
            p.ram_mib,
            p.gpu_count,
            worker.get("gpu_model", "") if p.gpu_count else "",
            p.gpu_memory_mib,
            profile.region,
            profile.trust_level,
            b.spec.verification_policy_id,
            b.spec.tenant_id,
            b.spec.image_digest,
            auth.maximum_raw,
            b.submit_until,
            tightly_coupled=False,
            trust_policy=b.spec.trust_policy,
        )
        assignments = self.inventory.reserve_gang(
            owner, epoch, request, self.resource_lease_seconds
        )
        if assignments != {profile.node_id: 1}:
            raise PermissionError("allocation did not select configured remote worker")
        self.control.authorize_unit(owner, epoch, job_id, unit_id, b.reservation_id)

    def verify(self, job_id, unit_id, output_hash):
        b = self._binding(job_id, unit_id)
        self._require_compute(b)
        primary = self.artifacts.read(
            _bare(b.input_manifest_hash), tenant=b.spec.tenant_id, principal="verifier"
        )
        descriptor, params, files = self.registry.resolve_manifest(primary)
        result = {
            "status": "INCONCLUSIVE",
            "reason": "required independent workload evidence unavailable",
        }
        try:
            funded = WorkloadManifest.parse(primary)
            root = self.artifacts.manifest(_bare(output_hash))
            if root.format == CHECKPOINT_FORMAT:
                index = checkpoint_from_bytes(
                    self.artifacts.read(
                        root.manifest_hash,
                        tenant=b.spec.tenant_id,
                        principal="verifier",
                    )
                )
                if (
                    funded.delivery is None
                    or sum(f.size for f in index.files)
                    > funded.delivery["max_total_bytes"]
                    or index.metadata.workload_digest
                    != funded.workload["digest"].removeprefix("sha256:")
                    or index.metadata.environment_digest
                    != b.spec.image_digest.removeprefix("sha256:")
                ):
                    raise ValueError("output checkpoint violates funded contract")
            with tempfile.TemporaryDirectory(
                prefix="compute-verify-", dir=Path(tempfile.gettempdir()).resolve()
            ) as temporary:
                inputs = Path(temporary) / "inputs"
                outputs = Path(temporary) / "outputs"
                inputs.mkdir()
                materialize_funded_inputs(
                    self.artifacts,
                    files,
                    inputs,
                    tenant=b.spec.tenant_id,
                    principal="verifier",
                    resume_dir=Path(self.artifacts.root)
                    / ".checkpoint-verification-cache",
                )
                materialize_remote_output(
                    self.artifacts,
                    _bare(output_hash),
                    outputs,
                    tenant=b.spec.tenant_id,
                    principal="verifier",
                    resume_dir=Path(self.artifacts.root)
                    / ".checkpoint-verification-cache",
                )
                load_execution_metadata(outputs / "execution.json")
                from .compute_training_verifier import POLICY_ID, CUDA_POLICY_ID

                # Exact funded workload/policy pairs only. A readable checkpoint
                # or a worker's self-reported loss is never acceptance evidence.
                from .compute_ddp_verifier import (
                    POLICY_ID as DDP_POLICY_ID,
                    verify_ddp_output,
                )

                from .compute_general_model import (
                    GeneralModelDescriptor,
                    POLICY_ID as GENERAL_POLICY,
                )

                from .compute_general_gpu import GeneralGPUDescriptor, POLICY_ID as GPU_POLICY
                if isinstance(descriptor, GeneralGPUDescriptor) and b.spec.verification_policy_id == GPU_POLICY:
                    result = self.general_gpu_reference.verify(b, descriptor, outputs)
                elif (
                    isinstance(descriptor, GeneralModelDescriptor)
                    and b.spec.verification_policy_id == GENERAL_POLICY
                ):
                    self._require_compute(b)
                    result = self.general_reference.verify(
                        descriptor, inputs, outputs, deadline=b.submit_until
                    )
                elif (
                    params["workload"] == "byte-lm-ddp-train-v1"
                    and b.spec.verification_policy_id == DDP_POLICY_ID
                ):
                    result = verify_ddp_output(
                        params,
                        inputs,
                        outputs,
                        descriptor=descriptor,
                        policy_id=b.spec.verification_policy_id,
                    )
                elif (
                    params["workload"] == "cpu-batch-v1"
                    and b.spec.verification_policy_id == "cpu-batch-full-v1"
                ) or (
                    params["workload"] == "byte-lm-train-v1"
                    and b.spec.verification_policy_id in (POLICY_ID, CUDA_POLICY_ID)
                ):
                    if b.spec.verification_policy_id == CUDA_POLICY_ID:
                        result = verify_builtin_output(
                            params,
                            inputs,
                            outputs,
                            policy_id=CUDA_POLICY_ID,
                            cuda_reference=getattr(self, "cuda_reference", None),
                        )
                    else:
                        result = verify_builtin_output(params, inputs, outputs)
                else:
                    result = {
                        "status": "INCONCLUSIVE",
                        "reason": "no implemented verifier for the exact funded workload/policy pair",
                    }
        except (ValueError, KeyError, TypeError, OSError):
            pass
        report = json.dumps(
            {
                "job_id": job_id,
                "unit_id": unit_id,
                "output": output_hash,
                "policy": b.spec.verification_policy_id,
                **result,
            },
            sort_keys=True,
            separators=(",", ":"),
        ).encode()
        evidence = self.artifacts.publish(
            report,
            tenant=b.spec.tenant_id,
            readers=("verifier",),
            obligations=self._obligations(b),
            retain_until=b.submit_until + 600,
            safety_period=7,
            environment_digest=b.spec.image_digest,
            format="application/json",
        )
        self._track_artifact(b, evidence.manifest_hash)
        return VerificationObservation(
            job_id,
            unit_id,
            output_hash,
            b.spec.verification_policy_id,
            "sha256:" + evidence.manifest_hash,
            {"PASS": "accepted", "FAIL": "rejected", "INCONCLUSIVE": "inconclusive"}[
                result["status"]
            ],
        )


def configured_remote_port(config):
    """Static controlled-network composition; never imports submitted adapters."""
    if (
        type(config.get("version")) is not int
        or config["version"] != 1
        or config.get("deployment") not in ("local-dev", "controlled-network")
    ):
        raise ValueError("explicit version1 controlled deployment required")
    coordinator_ttl = config.get("coordinator_ttl", 60)
    attempt_ttl = config.get("attempt_ttl", 30)
    resource_ttl = config.get("resource_lease_seconds", max(120, attempt_ttl))
    if (
        any(
            type(v) is not int or v <= 0
            for v in (coordinator_ttl, attempt_ttl, resource_ttl)
        )
        or attempt_ttl > coordinator_ttl
        or resource_ttl < attempt_ttl
    ):
        raise ValueError(
            "positive TTLs with attempt<=coordinator and resource lease>=attempt required"
        )
    if (
        config.get("cuda_reference") is not None
        and min(coordinator_ttl, resource_ttl) < 600
    ):
        raise ValueError(
            "CUDA replay requires coordinator and resource leases of at least 600 seconds"
        )
    gang = config.get("gang")
    general_gpu_profiles = config.get("general_gpu_profiles", ())
    if general_gpu_profiles:
        if config["deployment"] != "local-dev":
            raise PermissionError("general GPU service is not yet physically qualified; local-dev only")
        from .compute_general_gpu import gpu_profile
        if gang is None or config.get("device") != "cuda":
            raise ValueError("general GPU admission requires configured CUDA gang")
        budget = max(2 * gpu_profile(p)["seconds"] + 120 for p in general_gpu_profiles)
        if min(coordinator_ttl, attempt_ttl, resource_ttl) < budget:
            raise ValueError("GPU lease must cover training, replay and settlement")
    general_profiles = config.get("general_profiles", ())
    if general_profiles:
        from .compute_general_model import validate_profile

        budget = max(2 * validate_profile(p)["seconds"] + 120 for p in general_profiles)
        if min(coordinator_ttl, attempt_ttl, resource_ttl) < budget:
            raise ValueError(
                "general training and OCI replay require complete execution/settlement lease budget"
            )
    if gang is not None and min(coordinator_ttl, attempt_ttl, resource_ttl) < 600:
        raise ValueError(
            "DDP execution and replay require leases of at least 600 seconds"
        )
    from flchain_fl._substrate import SubstrateInterface, Keypair
    from .chain_client import SubstrateRPCClient

    from .compute_rpc import enable_read_reconnect

    rpc = enable_read_reconnect(SubstrateInterface(url=config["rpc_url"]))
    rpc.init_runtime()
    if hex32(rpc.get_block_hash(0)) != hex32(config["genesis_hash"]):
        raise PermissionError("chain genesis mismatch")
    version = rpc.rpc_request("state_getRuntimeVersion", [])["result"]["specVersion"]
    if (
        type(config["expected_spec_version"]) is not int
        or version != config["expected_spec_version"]
        or not SubstrateRPCClient.MIN_SUPPORTED_SPEC_VERSION
        <= version
        <= SubstrateRPCClient.MAX_SUPPORTED_SPEC_VERSION
    ):
        raise PermissionError("unsupported or unexpected runtime")
    development = rpc.rpc_request("system_chainType", [])["result"] == "Development"

    def signer(selector):
        if set(selector) == {"uri_env"} and re.fullmatch(
            "[A-Z][A-Z0-9_]*", selector["uri_env"]
        ):
            uri = os.environ[selector["uri_env"]]
        elif (
            set(selector) == {"dev_uri"}
            and config["deployment"] == "local-dev"
            and config.get("allow_dev_keys") is True
            and development
            and selector["dev_uri"].startswith("//")
        ):
            uri = selector["dev_uri"]
        else:
            raise ValueError(
                "approved key environment selector or explicit Development dev key required"
            )
        return Keypair.create_from_uri(uri, ss58_format=rpc.ss58_format)

    dsn_name = config["dsn_env"]
    if not re.fullmatch("[A-Z][A-Z0-9_]*", dsn_name):
        raise ValueError("DSN environment selector required")
    dsn = os.environ[dsn_name]
    clock = lambda: int(time.time())
    contracts = json.loads(Path(config["contracts_file"]).read_text())
    job = JobSpec.from_dict(contracts["job"])
    bindings = {}
    for value in contracts["bindings"]:
        binding = AuthorizationBinding(job, **value)
        bindings[binding.reservation_id] = binding
    reader = FinalizedAuthorizationReader(
        rpc, binding_reader=lambda r: bindings[r], clock=clock
    )
    control = PostgreSQLControlPlane(dsn, clock=clock, authorization_reader=reader)
    admission = FinalizedAdmissionCache(
        control, rpc, binding_reader=lambda r: bindings[r], clock=clock, max_age=30
    )
    inventory = DurableInventory(control, admission_reader=admission)
    from .compute_distributed import IslandTrainingPolicy

    registry = builtin_registry(
        config["registry_image"],
        device=config.get("device", "cpu"),
        architecture=job.resource_profile.architecture,
        general_profiles=general_profiles,
        general_gpu_profiles=general_gpu_profiles,
        distributed_policy=IslandTrainingPolicy.parse(gang["policy"])
        if gang is not None
        else None,
    )
    workers = {}
    for name, value in config["workers"].items():
        value = dict(value)
        profile = dict(value["profile"])
        for field in (
            "verification_policies",
            "data_scopes",
            "image_digests",
            "trust_policies",
        ):
            if field in profile:
                profile[field] = tuple(profile[field])
        value["profile"] = NodeProfile(**profile)
        workers[name] = value
        if not re.fullmatch("[0-9a-f]{64}", value["tls_sha256"]):
            raise ValueError("worker certificate fingerprint required")
    secret_path = Path(config["grant_secret_file"])
    if (
        secret_path.is_symlink()
        or not secret_path.is_file()
        or secret_path.stat().st_mode & 0o077
    ):
        raise PermissionError("stable private grant secret file mode0600 required")
    authority = GrantAuthority(secret_path.read_bytes(), clock=clock)
    artifacts = LocalArtifactStore(Path(config["artifact_root"]))
    # No Docker daemon or workload execution is required on the coordinator.
    base = ConfiguredRemoteBase(
        control,
        substrate=rpc,
        artifacts=artifacts,
        backend=SimpleNamespace(workspace_root=Path(config["workspace_root"])),
        bindings=bindings,
        inventory=inventory,
        admission=admission,
        provider_signers={u: signer(k) for u, k in config["provider_keys"].items()},
        beneficiary_signers={
            u: signer(k) for u, k in config["beneficiary_keys"].items()
        },
        relayer=signer(config["relayer_key"]),
        verifier=signer(config["verifier_key"]),
        service_capacity=[ServiceCapacity(**c) for c in config["service_capacity"]],
        clock=clock,
        api_journal_db=config.get("api_journal_db"),
    )
    base.configure_remote(registry, workers, config["unit_workers"])
    if config.get("cuda_reference") is not None:
        from .compute_cuda_reference import CUDAReference

        # Local operator configuration only; never accepted from jobs, workload
        # manifests, worker reports, or unsigned output metadata.
        base.cuda_reference = CUDAReference(**config["cuda_reference"])
    base.resource_lease_seconds = resource_ttl
    if general_profiles:
        from .compute_executor import DockerCapabilities, DockerOCIBackend
        from .compute_general_model import OCIReference

        reference_root = Path(config["general_reference_workspace"]).resolve()
        reference_root.mkdir(parents=True, exist_ok=True, mode=0o700)
        base.general_reference = OCIReference(
            DockerOCIBackend(
                DockerCapabilities.probe(admitted_provider=True),
                workspace_root=reference_root,
            )
        )
    if general_gpu_profiles:
        from .compute_general_gpu_service import GPUReferenceStore
        base.general_gpu_reference = GPUReferenceStore(config["general_gpu_reference_workspace"])
    fence = PostgreSQLFenceReader(dsn, clock=clock)
    queue = RemoteTaskQueue(config["queue_db"], clock=clock, fence_check=fence)
    port_class = RemoteCoordinatorPort
    if gang is not None:
        from .compute_service_gang import GangCoordinatorPort

        port_class = GangCoordinatorPort
        if general_gpu_profiles:
            from .compute_general_gpu_service import GeneralGPUCoordinatorPort
            port_class = GeneralGPUCoordinatorPort
            gang = dict(gang, general_gpu_profiles=general_gpu_profiles)
    port = port_class(
        control,
        base,
        queue,
        None,
        None,
        clock=clock,
        fence_reader=fence,
        coordinator_ttl=coordinator_ttl,
    )
    if gang is not None:
        port.configure_gang(gang)
    dispatcher = FundedManifestDispatcher(
        port,
        registry,
        authority,
        workers,
        config["unit_workers"],
        artifact_url=config["artifact_url"],
        max_input_bytes=config.get("max_checkpoint_bytes", 8 * 1024**3),
    )
    port.task_builder = dispatcher
    port.worker_for = dispatcher.worker_for
    port.install_signer_journals(config["signer_journal_root"])
    pins = {value["tls_sha256"]: name for name, value in workers.items()}
    if len(pins) != len(workers):
        raise ValueError("one distinct pinned certificate per worker")
    tls = config["tls"]
    port.remote_server = make_remote_server(
        tuple(config["remote_bind"]),
        queue,
        workers=pins,
        cert_file=tls["cert_file"],
        key_file=tls["key_file"],
        ca_file=tls["ca_file"],
        grant_output=dispatcher.grant_output,
        grant_input=dispatcher.grant_input,
    )
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.load_cert_chain(tls["cert_file"], tls["key_file"])
    context.load_verify_locations(tls["ca_file"])
    context.verify_mode = ssl.CERT_REQUIRED
    port.artifact_server = make_artifact_server(
        tuple(config["artifact_bind"]),
        Path(config["artifact_root"]),
        authority,
        context,
    )
    control.submit_job(job, config["client_request_id"])
    return control, port


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--config", required=True, type=Path)
    parser.add_argument("--once", action="store_true")
    args = parser.parse_args(argv)
    config = json.loads(args.config.read_text())
    control, port = configured_remote_port(config)
    servers = (port.remote_server, port.artifact_server)
    for server in servers:
        threading.Thread(target=server.serve_forever, daemon=True).start()
    metrics = None
    try:
        options = {
            "coordinator_ttl": config.get("coordinator_ttl", 60),
            "attempt_ttl": config.get("attempt_ttl", 30),
        }
        if config.get("metrics_file"):
            from .compute.metrics import MetricsJournal

            try:
                metrics = MetricsJournal(config["metrics_file"])
                options["metrics"] = metrics
            except Exception:
                metrics = None
        loop = WorkerLoop(control, port, **options)
        if args.once:
            print(json.dumps(asdict(loop.run_once()), sort_keys=True))
        else:
            loop.run_forever()
    finally:
        for server in servers:
            server.shutdown()
            server.server_close()
        port.close()
        port.base.artifacts.db.close()
        control.close()
        if metrics is not None:
            metrics.close()


if __name__ == "__main__":
    main()
