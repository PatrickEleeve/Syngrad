"""Configured GPU gang service with a separate fresh replay gang.

Reference endpoints have separate pinned credentials, API journals and backend
workspaces. They receive only the funded initial inputs, never candidate state.
Both gangs complete before output CAS; the signer rechecks the immutable replay.
"""

from dataclasses import asdict
import hashlib
import json
import os
from pathlib import Path
import stat
import uuid

from .compute_service_gang import GangCoordinatorPort
from .compute_general_gpu import GeneralGPUDescriptor, POLICY_ID, output_names
from .compute_general_gang import run_general_gang
from .compute_workloads import WorkloadManifest
from .general_lm import sha256

_MAX_REFERENCE_RECORD_BYTES = 1024 * 1024


def _read_bounded_regular(path: Path, limit: int) -> bytes:
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    fd = os.open(path, flags)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_nlink != 1 or st.st_size > limit:
            raise ValueError("bounded ordinary file required")
        with os.fdopen(fd, "rb") as stream:
            fd = -1
            data = stream.read(limit + 1)
        if len(data) > limit:
            raise ValueError("file exceeds bound")
        return data
    finally:
        if fd >= 0:
            os.close(fd)


def _hash_bounded_regular(path: Path, limit: int) -> str:
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    fd = os.open(path, flags)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_nlink != 1 or st.st_size > limit:
            raise ValueError("bounded ordinary reference file required")
        digest = hashlib.sha256()
        total = 0
        with os.fdopen(fd, "rb") as stream:
            fd = -1
            for chunk in iter(lambda: stream.read(1024 * 1024), b""):
                total += len(chunk)
                if total > limit:
                    raise ValueError("reference file exceeds bound")
                digest.update(chunk)
        return digest.hexdigest()
    finally:
        if fd >= 0:
            os.close(fd)


class GPUReferenceStore:
    def __init__(self, root):
        self.root = Path(root).resolve()
        self.root.mkdir(parents=True, exist_ok=True, mode=0o700)

    def record(self, binding, descriptor, reference, attempt):
        reference = Path(reference).resolve()
        if self.root not in reference.parents:
            raise PermissionError("reference outside dedicated installed workspace")
        files = {name: sha256(reference / name) for name in output_names(descriptor)}
        value = {"reservation": binding.reservation_id, "attempt": attempt,
                 "manifest": binding.input_manifest_hash, "descriptor": descriptor.digest,
                 "reference": str(reference.relative_to(self.root)), "files": files}
        target = self.root / (binding.reservation_id.removeprefix("0x") + ".json")
        if target.exists() or target.is_symlink():
            raise FileExistsError("GPU reference already recorded")
        payload = json.dumps(value, sort_keys=True, allow_nan=False).encode("utf-8")
        temporary = target.with_name(target.name + ".tmp-" + uuid.uuid4().hex)
        fd = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        try:
            with os.fdopen(fd, "wb") as stream:
                fd = -1
                stream.write(payload)
                stream.flush()
                os.fsync(stream.fileno())
            os.replace(temporary, target)
            dir_fd = os.open(self.root, os.O_RDONLY | os.O_DIRECTORY)
            try:
                os.fsync(dir_fd)
            finally:
                os.close(dir_fd)
        finally:
            if fd >= 0:
                os.close(fd)
            if temporary.exists():
                temporary.unlink(missing_ok=True)

    def verify(self, binding, descriptor, outputs):
        from .general_lm_verifier import compare_completed

        unknown = {"status": "INCONCLUSIVE", "reason": "independent GPU replay unavailable"}
        try:
            record_path = self.root / (binding.reservation_id.removeprefix("0x") + ".json")
            if record_path.is_symlink():
                return unknown
            record = json.loads(
                _read_bounded_regular(record_path, _MAX_REFERENCE_RECORD_BYTES)
            )
            reference = self.root / record["reference"]
            max_bytes = descriptor.profile["max_bytes"]
            if (record["reservation"] != binding.reservation_id
                or record["manifest"] != binding.input_manifest_hash
                or record["descriptor"] != descriptor.digest
                or reference.is_symlink()
                or reference.resolve() != reference
                or self.root not in reference.parents
                or set(record["files"]) != output_names(descriptor)):
                return unknown
            for n, h in record["files"].items():
                member = reference / n
                if (
                    member.is_symlink()
                    or member.resolve() != member
                    or _hash_bounded_regular(member, max_bytes) != h
                ):
                    return unknown
            return compare_completed(descriptor.profile["spec"], outputs / "training",
                                     reference / "training", max_bytes=max_bytes)
        except (ValueError, KeyError, TypeError, OSError):
            return unknown


class GeneralGPUCoordinatorPort(GangCoordinatorPort):
    def configure_gang(self, config):
        super().configure_gang(config)
        references = config["reference_nodes"]
        if set(references) != set(config["nodes"]) or any(
            references[n]["origin"] == config["nodes"][n]["origin"]
            or references[n]["client_cert_file"] == config["nodes"][n]["client_cert_file"]
            for n in references
        ):
            raise PermissionError("separate installed reference endpoints and credentials required")

    def _contract(self, job, unit):
        b = self.base._binding(job, unit)
        self.base._require_compute(b)
        raw = self.base.artifacts.read(b.input_manifest_hash.removeprefix("0x"),
                                      tenant=b.spec.tenant_id, principal="verifier")
        descriptor, params, _ = self.base.registry.resolve_manifest(raw)
        manifest = WorkloadManifest.parse(raw)
        if (not isinstance(descriptor, GeneralGPUDescriptor)
            or b.spec.verification_policy_id != POLICY_ID or manifest.delivery is None
            or b.island_id != self.gang_policy.island_id):
            raise PermissionError("exact bounded general GPU gang policy required")
        self.gang_policy.validate_training(params, now=int(self.clock()))
        return b, manifest, descriptor

    def execute(self, job_id, unit_id, attempt, lease_until):
        from .compute_gang_transport import configured_gang_transport
        from .compute_service_remote import materialize_funded_inputs
        from .compute_checkpoint_store import CheckpointMetadata, publish_checkpoint

        b, manifest, descriptor = self._contract(job_id, unit_id)
        if min(lease_until, b.submit_until, self.gang_policy.gang_expires_at) - self.clock() < 2 * descriptor.profile["seconds"] + 60:
            raise PermissionError("lease must cover full training and fresh GPU replay")
        self._renew_coordinator()
        root = self.base.general_gpu_reference.root / b.reservation_id.removeprefix("0x") / str(attempt)
        root.mkdir(parents=True, exist_ok=False)
        inputs = root / "inputs"
        inputs.mkdir()
        materialize_funded_inputs(self.base.artifacts, manifest.files, inputs,
                                 tenant=b.spec.tenant_id, principal="verifier", resume_dir=root / "input-cache")
        config = {**self.gang_config, "version": 2,
                  "job": json.loads(b.spec.storage_json()),
                  "binding": {k: v for k, v in asdict(b).items() if k != "spec"},
                  "artifact_root": str(self.base.artifacts.root), "artifact_principal": "verifier",
                  "input_cache_root": str(inputs), "image": descriptor.image, "device": "cuda"}
        # Replay is generated first from the immutable initial model/data.
        # Its credentials cannot invoke the worker API or access candidate files.
        outputs = {}
        persistent_journal = self.base.general_gpu_reference.root / "gang.sqlite"
        for purpose, nodes in (("reference", self.gang_config["reference_nodes"]),
                               ("training", self.gang_config["nodes"])):
            transport, _, _ = configured_gang_transport(dict(config, nodes=nodes))
            expected = dict(job_id=job_id, unit_id=unit_id, reservation_id=b.reservation_id,
                            generation=b.generation, coordinator_epoch=self.epoch, attempt=attempt)
            if transport.identity != expected or transport.lease_until > lease_until:
                raise PermissionError("GPU gang differs from authoritative attempt fence")
            outputs[purpose] = run_general_gang(
                transport, root / purpose, journal_path=persistent_journal
            )
        self.base.general_gpu_reference.record(b, descriptor, outputs["reference"], attempt)
        completed = outputs["training"]
        (completed / "execution.json").write_text(json.dumps({"status": "COMPLETED", "returncode": 0,
                                                             "verification": "not_performed"}))
        names = output_names(descriptor) | {"execution.json"}
        members = {n: completed / n for n in names}
        spec = descriptor.profile["spec"]
        prefix = f"training/step-{spec['steps']:08d}"
        states = tuple(f"{prefix}/state-{r}.pt" for r in range(2))
        metadata = CheckpointMetadata("checkpoint", descriptor.digest.removeprefix("sha256:"),
                                      b.spec.image_digest.removeprefix("sha256:"), spec["steps"],
                                      "pytorch-general-ddp-v2", world_size=2,
                                      rank_cursors=(spec["steps"],) * 2,
                                      model_files=states, optimizer_files=states,
                                      rng_files=tuple(f"{prefix}/rank-{r}.pt" for r in range(2)),
                                      config_files=(f"{prefix}/manifest.json",))
        published = publish_checkpoint(self.base.artifacts, members, metadata=metadata,
                                       tenant=b.spec.tenant_id, readers=("verifier",),
                                       obligations=self.base._obligations(b), retain_until=b.submit_until + 600,
                                       safety_period=7, shard_size=manifest.delivery["shard_bytes"])
        self.base._track_artifact(b, published[1].manifest_hash)
        return "sha256:" + published[1].manifest_hash
