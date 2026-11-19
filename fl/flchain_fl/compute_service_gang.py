"""Funded two-host DDP orchestration using the existing authenticated gang API.

Only operator-installed endpoints/placement are used. Each node independently
checks finalized chain authorization and the PostgreSQL attempt fence. Signing
and financial reconciliation remain the ordinary RemoteCoordinatorPort paths.
"""

from dataclasses import asdict
import json
from pathlib import Path

from .compute_service_remote import RemoteCoordinatorPort
from .compute_ddp_verifier import POLICY_ID, TIMEOUT_SECONDS, supports
from .compute_distributed import IslandTrainingPolicy, run_distributed
from .compute.inventory import GangRequest
from .compute_workloads import WorkloadManifest, delivery_members
from .compute_checkpoint_store import CheckpointMetadata, publish_checkpoint


class GangCoordinatorPort(RemoteCoordinatorPort):
    def configure_gang(self, config):
        self.gang_config = dict(config)
        self.gang_policy = IslandTrainingPolicy.parse(config["policy"])

    def _contract(self, job, unit):
        binding = self.base._binding(job, unit)
        self.base._require_compute(binding)
        raw = self.base.artifacts.read(
            binding.input_manifest_hash.removeprefix("0x"),
            tenant=binding.spec.tenant_id,
            principal="verifier",
        )
        descriptor, params, _ = self.base.registry.resolve_manifest(raw)
        manifest = WorkloadManifest.parse(raw)
        if (
            binding.spec.verification_policy_id != POLICY_ID
            or not supports(params)
            or manifest.delivery is None
            or binding.island_id != self.gang_policy.island_id
        ):
            raise PermissionError("bounded funded DDP policy and v2 delivery required")
        self.gang_policy.validate_training(params, now=int(self.clock()))
        return binding, manifest, descriptor

    def prepare(self, owner, epoch, job_id, unit_id):
        self.set_context(owner, epoch)
        b, manifest, _ = self._contract(job_id, unit_id)
        for capacity in self.base.service_capacity:
            self.base.admission.register_service(owner, epoch, capacity)
        enabled = self.base.substrate.query(
            "ComputeSettlement",
            "Enabled",
            block_hash=self.base.substrate.get_chain_finalised_head(),
        )
        if (enabled.value if hasattr(enabled, "value") else enabled) is not True:
            raise PermissionError("new work admission disabled")
        self.base.admission.refresh(b.reservation_id)
        auth = self.control.authorization_reader(b.reservation_id)
        profiles = {
            w["profile"].node_id: w["profile"] for w in self.base.workers.values()
        }
        if set(profiles) != set(self.gang_policy.node_ids):
            raise PermissionError("exact measured two-host inventory required")
        for profile in profiles.values():
            old = self.control.db.execute(
                "SELECT profile FROM compute_inventory WHERE node_id=?",
                (profile.node_id,),
            ).fetchone()
            if old is None or json.loads(old[0]) != json.loads(
                json.dumps(asdict(profile))
            ):
                self.base.inventory.register_node(owner, epoch, profile)
        first = profiles[self.gang_policy.node_ids[0]]
        p = b.spec.resource_profile
        request = GangRequest(
            job_id,
            unit_id,
            b.reservation_id,
            auth.provider_id,
            b.island_id,
            p.architecture,
            2,
            p.cpus,
            p.ram_mib,
            p.gpu_count,
            first.gpu_model if p.gpu_count else "",
            p.gpu_memory_mib,
            first.region,
            first.trust_level,
            b.spec.verification_policy_id,
            b.spec.tenant_id,
            b.spec.image_digest,
            auth.maximum_raw,
            b.submit_until,
            tightly_coupled=True,
            trust_policy=b.spec.trust_policy,
        )
        assignments = self.base.inventory.reserve_gang(
            owner, epoch, request, self.base.resource_lease_seconds
        )
        if assignments != {n: 1 for n in self.gang_policy.node_ids}:
            self.base.inventory.release_gang(owner, epoch, b.reservation_id)
            raise PermissionError("allocation must select each approved node once")
        self.control.authorize_unit(owner, epoch, job_id, unit_id, b.reservation_id)

    def execute(self, job_id, unit_id, attempt, lease_until):
        from .compute_gang_transport import configured_gang_transport
        from .compute_service_remote import materialize_funded_inputs

        b, manifest, descriptor = self._contract(job_id, unit_id)
        remaining = (
            min(lease_until, b.submit_until, self.gang_policy.gang_expires_at)
            - self.clock()
        )
        # Include both verification passes (ordinary verifier and signer journal
        # recheck), rather than letting a training-only lease expire at signing.
        if (
            remaining
            < manifest.params["distributed"]["timeout_seconds"]
            + 2 * TIMEOUT_SECONDS
            + 60
        ):
            raise PermissionError(
                "DDP lease must cover training and independent replay"
            )
        self._renew_coordinator()
        root = (
            Path(self.base.backend.workspace_root)
            / "gang-attempts"
            / b.reservation_id.removeprefix("0x")
            / str(attempt)
        )
        inputs, outputs = root / "inputs", root / "outputs"
        inputs.mkdir(parents=True, exist_ok=True)
        materialize_funded_inputs(
            self.base.artifacts,
            manifest.files,
            inputs,
            tenant=b.spec.tenant_id,
            principal="verifier",
            resume_dir=root / "input-cache",
        )
        config = {
            **self.gang_config,
            "version": 2,
            "job": json.loads(b.spec.storage_json()),
            "binding": {k: v for k, v in asdict(b).items() if k != "spec"},
            "artifact_root": str(self.base.artifacts.root),
            "artifact_principal": "verifier",
            "input_cache_root": str(inputs),
            "image": descriptor.image,
            "device": "cpu",
        }
        transport, params, policy = configured_gang_transport(config)
        expected = dict(
            job_id=job_id,
            unit_id=unit_id,
            reservation_id=b.reservation_id,
            generation=b.generation,
            coordinator_epoch=self.epoch,
            attempt=attempt,
        )
        if transport.identity != expected or transport.lease_until > lease_until:
            raise PermissionError("gang attempt identity differs from service fence")
        result = run_distributed(params, inputs, outputs, policy, transport=transport)
        if not self.fence_reader(expected):
            raise PermissionError("gang completed after authoritative fence expired")
        execution = outputs / "execution.json"
        execution.write_text(
            json.dumps(
                {
                    "status": "COMPLETED",
                    "returncode": 0,
                    "verification": "not_performed",
                }
            )
        )
        members = delivery_members(params["workload"], outputs)
        members["execution.json"] = execution
        if (
            sum(p.stat().st_size for p in members.values())
            > manifest.delivery["max_total_bytes"]
        ):
            raise ValueError("output exceeds funded delivery bound")
        metadata = CheckpointMetadata(
            "checkpoint",
            descriptor.digest.removeprefix("sha256:"),
            b.spec.image_digest.removeprefix("sha256:"),
            result["steps"],
            "pytorch-ddp-v1",
            world_size=2,
            rank_cursors=tuple(r["cursor"] for r in result["rank_cursors"]),
            epoch=result["rank_cursors"][0]["epoch"],
            model_files=("checkpoint/checkpoint.pt",),
            optimizer_files=("checkpoint/checkpoint.pt",),
            rng_files=("checkpoint/rank-0.pt", "checkpoint/rank-1.pt"),
            config_files=("checkpoint/checkpoint.pt",),
        )
        published = publish_checkpoint(
            self.base.artifacts,
            members,
            metadata=metadata,
            tenant=b.spec.tenant_id,
            readers=("verifier",),
            obligations=self.base._obligations(b),
            retain_until=b.submit_until + 600,
            safety_period=7,
            shard_size=manifest.delivery["shard_bytes"],
        )
        # Publication is not acceptance: WorkerLoop CAS and independent verify
        # must succeed before the inherited signer journal can produce a receipt.
        self.base._track_artifact(b, published[1].manifest_hash)
        return "sha256:" + published[1].manifest_hash
