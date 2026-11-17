"""Configured GPU gang service with a separate fresh replay gang.

Reference endpoints have separate pinned credentials, API journals and backend
workspaces. They receive only the funded initial inputs, never candidate state.
Both gangs complete before output CAS; the signer rechecks the immutable replay.
"""

from dataclasses import asdict
import json
from pathlib import Path

from .compute_service_gang import GangCoordinatorPort
from .compute_general_gpu import GeneralGPUDescriptor, POLICY_ID, output_names
from .compute_general_gang import run_general_gang
from .compute_workloads import WorkloadManifest
from .general_lm import sha256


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
        with (self.root / (binding.reservation_id.removeprefix("0x") + ".json")).open("x") as stream:
            json.dump(value, stream, sort_keys=True)
            stream.flush()
            import os
            os.fsync(stream.fileno())

    def verify(self, binding, descriptor, outputs):
        from .general_lm_verifier import compare_completed

        unknown = {"status": "INCONCLUSIVE", "reason": "independent GPU replay unavailable"}
        try:
            record = json.loads((self.root / (binding.reservation_id.removeprefix("0x") + ".json")).read_text())
            reference = self.root / record["reference"]
            if (record["reservation"] != binding.reservation_id
                or record["manifest"] != binding.input_manifest_hash
                or record["descriptor"] != descriptor.digest
                or reference.resolve() != reference
                or self.root not in reference.parents
                or set(record["files"]) != output_names(descriptor)
                or any((reference / n).resolve() != reference / n
                       or sha256(reference / n) != h for n, h in record["files"].items())):
                return unknown
            return compare_completed(descriptor.profile["spec"], outputs / "training",
                                     reference / "training", max_bytes=descriptor.profile["max_bytes"])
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
        for purpose, nodes in (("reference", self.gang_config["reference_nodes"]),
                               ("training", self.gang_config["nodes"])):
            transport, _, _ = configured_gang_transport(dict(config, nodes=nodes))
            expected = dict(job_id=job_id, unit_id=unit_id, reservation_id=b.reservation_id,
                            generation=b.generation, coordinator_epoch=self.epoch, attempt=attempt)
            if transport.identity != expected or transport.lease_until > lease_until:
                raise PermissionError("GPU gang differs from authoritative attempt fence")
            outputs[purpose] = run_general_gang(transport, root / purpose)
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
