"""Concrete identified-provider integer batch service using the durable loop.

The built-in workload is a reviewed, digest-pinned Alpine integer sum fixture.
Configuration cannot import Python, choose shell commands, or turn a hash into
proof of arbitrary computation. CLI configuration is local-dev only; provider,
verifier and arbitrator roles/keys must already be enrolled and bonded on chain.
Run `python -m flchain_fl.compute.service --config CONFIG.json` alongside the
independent OCI deadline supervisor. Configuration contains public contracts and
explicit dev key URIs only (or environment variable names containing key URIs).
"""

from __future__ import annotations

from dataclasses import asdict, replace
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import time

from .compute import (
    JobSpec,
    PostgreSQLControlPlane,
    DurableInventory,
    GangRequest,
    VerificationObservation,
)
from .compute.admission import FinalizedAdmissionCache, ServiceCapacity
from .compute.inventory_probe import probe_local_node
from .compute_chain import (
    AuthorizationBinding,
    ComputeSettlementClient,
    FinalizedAuthorizationReader,
    hex32,
)
from .compute_protocol import ComputeReceipt, account_id_bytes
from .compute.control import Conflict
from .compute_artifacts import LocalArtifactStore, digest
from .compute_executor import (
    DockerCapabilities,
    DockerOCIBackend,
    ExecutionSpec,
    ExecutionLease,
)
from .compute_verification import VerificationPolicy, verify_deterministic

APPROVED_IMAGE = (
    "alpine@sha256:2e0b81d60597f449baa56dc25d355367869d2dca4cd57e866f1e2b52af3eb55f"
)
SUM_ARGV = (
    "/bin/sh",
    "-c",
    "awk '{for(i=1;i<=NF;i++) s+=$i} END{printf \"%d\",s}' /inputs/numbers > /outputs/result",
)


class ConfiguredOCIPort:
    """Actual chain/OCI/artifact ports; financial reconciliation never guesses."""

    def __init__(
        self,
        control,
        *,
        substrate,
        artifacts,
        backend,
        bindings,
        inventory,
        admission,
        provider_signers,
        relayer,
        verifier,
        beneficiary_signers=None,
        arbitrator=None,
        service_capacity=(),
        clock=time.time,
        api_journal_db=None,
        admission_source=None,
    ):
        self.control, self.substrate = control, substrate
        self.artifacts, self.backend = artifacts, backend
        self.bindings, self.inventory, self.admission = bindings, inventory, admission
        self.provider_signers = provider_signers
        self.beneficiary_signers = beneficiary_signers or provider_signers
        self.relayer = ComputeSettlementClient(substrate, relayer)
        self.verifier = ComputeSettlementClient(substrate, verifier)
        self.service_capacity, self.clock = tuple(service_capacity), clock
        grouped = {}
        for b in bindings.values():
            grouped.setdefault((b.spec.job_id, b.unit_id), []).append(b)
        self.units = {
            key: values[0] for key, values in grouped.items() if len(values) == 1
        }
        self._owner = self._epoch = None
        if api_journal_db is not None and admission_source is not None:
            raise ValueError("configure one admission source")
        if api_journal_db is not None:
            from .compute_api import IdempotencyJournal

            admission_source = IdempotencyJournal(api_journal_db)
        self.admission_source = admission_source

    def set_context(self, owner, epoch):
        self._owner, self._epoch = owner, epoch

    def _binding(self, job, unit):
        # Rehydrate exact immutable adopted bindings on demand, including already
        # acknowledged/admitted and settled histories after service restart.
        durable = list(
            self.control.db.execute(
                "SELECT payload FROM service_admissions WHERE job_id=? AND unit_id=? ORDER BY generation LIMIT 65",
                (job, unit),
            )
        )
        if len(durable) > 64:
            raise Conflict("adopted registry exceeds bounded native job contract count")
        payloads = [json.loads(r[0]) for r in durable]
        for payload in payloads:
            try:
                self._remember_admission_binding(payload)
            except PermissionError:
                if all(
                    payload[k] is None
                    for k in ("island_id", "island_hash", "submit_until")
                ):
                    continue
                raise
        candidates = {
            b.reservation_id: b
            for b in self.bindings.values()
            if (b.spec.job_id, b.unit_id) == (job, unit)
        }
        override = self.units.get((job, unit))
        if override is not None:
            candidates[override.reservation_id] = override
        row = self.control._unit(job, unit)
        if row["auth"]:
            current = json.loads(row["auth"])
            binding = candidates.get(current["reservation_id"])
            if binding is None or binding.generation != current["generation"]:
                raise Conflict("current authorization has no exact immutable binding")
            return binding
        if len(candidates) == 1 and not payloads:
            return next(iter(candidates.values()))
        if not candidates:
            raise KeyError((job, unit))
        keys = {b.chain_unit_id for b in candidates.values()} | {
            p["chain_unit_id"] for p in payloads
        }
        snapshot = self.relayer.snapshot(job, sorted(keys))
        if snapshot.get("finalized") is not True:
            raise PermissionError("finalized adopted registry snapshot unavailable")
        live = []
        references = {
            b.chain_unit_id: (b.generation, b.quote_hash, b.reservation_id)
            for b in candidates.values()
        }
        references.update(
            {
                p["chain_unit_id"]: (
                    p["generation"],
                    p["quote_hash"],
                    p["reservation_id"],
                )
                for p in payloads
            }
        )
        for key, (generation, quote_hash, reservation) in references.items():
            value = snapshot["units"].get(hex32(key))
            if (
                not value
                or value["terms"]["generation"] != generation
                or hex32(value["terms"]["quote_hash"]) != hex32(quote_hash)
            ):
                raise Conflict("adopted contract is not finalized with exact terms")
            if value["state"] not in ("Paid", "Refunded"):
                if reservation not in candidates:
                    raise PermissionError(
                        "live adopted contract lacks trusted execution metadata"
                    )
                live.append(candidates[reservation])
        if len(live) != 1:
            raise Conflict(
                "logical unit requires one finalized live contract after prior authorization drains"
            )
        return live[0]

    def _remember_admission_binding(self, payload):
        reservation = payload["reservation_id"]
        existing = self.bindings.get(reservation)
        if existing is not None:
            if (
                existing.spec.job_id,
                existing.unit_id,
                existing.chain_unit_id,
                existing.generation,
                existing.quote_hash,
                existing.input_manifest_hash,
            ) != (
                payload["job_id"],
                payload["unit_id"],
                payload["chain_unit_id"],
                payload["generation"],
                payload["quote_hash"],
                payload["input_manifest_hash"],
            ):
                raise Conflict("admission differs from configured immutable binding")
            return existing
        if any(
            payload[k] is None for k in ("island_id", "island_hash", "submit_until")
        ):
            raise PermissionError("trusted execution metadata unavailable")
        job = self.control.db.execute(
            "SELECT spec FROM jobs WHERE job_id=?", (payload["job_id"],)
        ).fetchone()
        binding = AuthorizationBinding(
            JobSpec.from_dict(json.loads(job[0])),
            payload["unit_id"],
            payload["chain_unit_id"],
            payload["generation"],
            payload["quote_hash"],
            payload["input_manifest_hash"],
            payload["island_id"],
            payload["island_hash"],
            payload["submit_until"],
        )
        if binding.reservation_id != reservation:
            raise PermissionError("admission reservation derivation mismatch")
        self.bindings[reservation] = binding
        return binding

    def _binding_for_scope(self, job, unit, reservation, generation):
        binding = self.bindings.get(reservation)
        if binding is None:
            row = self.control.db.execute(
                "SELECT payload,fingerprint FROM service_terminal_cleanups WHERE reservation_id=? AND generation=?",
                (reservation, generation),
            ).fetchone()
            if row:
                if hashlib.sha256(row[0].encode()).hexdigest() != row[1]:
                    raise Conflict("terminal cleanup binding integrity failure")
                value = json.loads(row[0])
                value["spec"] = JobSpec.from_dict(value["spec"])
                binding = AuthorizationBinding(**value)
                self.bindings[reservation] = binding
            else:
                row = self.control.db.execute(
                    "SELECT payload FROM service_admissions WHERE job_id=? AND unit_id=? AND reservation_id=? AND generation=?",
                    (job, unit, reservation, generation),
                ).fetchone()
                if row:
                    binding = self._remember_admission_binding(json.loads(row[0]))
        if binding is None or (
            binding.spec.job_id,
            binding.unit_id,
            binding.reservation_id,
            binding.generation,
        ) != (job, unit, reservation, generation):
            raise Conflict("exact terminal workflow binding unavailable")
        return binding

    def _settlement_binding(self, job, unit):
        # Financial reconciliation follows the captured durable workflow scope,
        # never the latest/live selector used to admit new execution.
        row = (
            self.control.db.execute(
                "SELECT 1 FROM information_schema.tables WHERE table_schema=current_schema() AND table_name='workflow_queue'"
            ).fetchone()
            if hasattr(self.control.db, "conn")
            else self.control.db.execute(
                "SELECT 1 FROM sqlite_master WHERE type='table' AND name='workflow_queue'"
            ).fetchone()
        )
        if row:
            queue = self.control.db.execute(
                "SELECT reservation_id,generation FROM workflow_queue WHERE job_id=? AND unit_id=?",
                (job, unit),
            ).fetchone()
            if queue and queue[0] is not None and queue[1] is not None:
                return self._binding_for_scope(job, unit, queue[0], queue[1])
        current = self.control._unit(job, unit)
        if current["auth"]:
            auth = json.loads(current["auth"])
            return self._binding_for_scope(
                job, unit, auth["reservation_id"], auth["generation"]
            )
        pending = list(
            self.control.db.execute(
                "SELECT reservation_id,generation FROM service_terminal_cleanups WHERE job_id=? AND unit_id=? AND state='pending' LIMIT 2",
                (job, unit),
            )
        )
        if len(pending) == 1:
            return self._binding_for_scope(job, unit, pending[0][0], pending[0][1])
        return self._binding(job, unit)

    def _record_terminal_cleanup(self, binding):
        payload = json.dumps(asdict(binding), sort_keys=True, separators=(",", ":"))
        fingerprint = hashlib.sha256(payload.encode()).hexdigest()
        with self.control._tx():
            self.control._fence(self._owner, self._epoch)
            old = self.control.db.execute(
                "SELECT fingerprint FROM service_terminal_cleanups WHERE reservation_id=? AND generation=?",
                (binding.reservation_id, binding.generation),
            ).fetchone()
            if old and old[0] != fingerprint:
                raise Conflict("immutable terminal cleanup binding changed")
            self.control.db.execute(
                "INSERT INTO service_terminal_cleanups(reservation_id,generation,job_id,unit_id,payload,fingerprint) VALUES(?,?,?,?,?,?) ON CONFLICT(reservation_id,generation) DO NOTHING",
                (
                    binding.reservation_id,
                    binding.generation,
                    binding.spec.job_id,
                    binding.unit_id,
                    payload,
                    fingerprint,
                ),
            )

    def _finish_terminal_cleanup(self, binding):
        # The durable intent is an identity, not proof. Recheck all native
        # financial rights at a fresh finalized head on every recovery attempt.
        auth = self.control.authorization_reader(binding.reservation_id)
        auth.require_fresh(self.clock(), self.control.max_finality_age)
        if (
            (
                auth.reservation_id,
                auth.generation,
                auth.job_id,
                auth.unit_id,
                auth.job_spec_hash,
                auth.quote_hash,
            )
            != (
                binding.reservation_id,
                binding.generation,
                binding.spec.job_id,
                binding.unit_id,
                binding.spec.spec_hash,
                binding.quote_hash,
            )
            or not auth.terminal
            or auth.pending_payment
            or auth.accepts_receipts
            or not auth.payment_rights_extinguished
        ):
            raise Conflict("terminal cleanup retains or mismatches finalized rights")
        with self.control._tx():
            self.control._fence(self._owner, self._epoch)
            self.control._observe_finality(auth)
            current = self.control._unit(binding.spec.job_id, binding.unit_id)
        if current["auth"]:
            active = json.loads(current["auth"])
            if (active["reservation_id"], active["generation"]) == (
                binding.reservation_id,
                binding.generation,
            ):
                self.control.drain_unit(
                    self._owner,
                    self._epoch,
                    binding.spec.job_id,
                    binding.unit_id,
                    expected_reservation_id=binding.reservation_id,
                    expected_generation=binding.generation,
                )
        lease = self.control.db.execute(
            "SELECT released FROM resource_leases WHERE reservation_id=?",
            (binding.reservation_id,),
        ).fetchone()
        if lease and not lease[0]:
            self.inventory.release_gang(
                self._owner, self._epoch, binding.reservation_id
            )
        self.admission.release_terminal(binding.reservation_id)
        closed = self._close_artifacts(binding)
        if closed is not False:
            with self.control._tx():
                self.control._fence(self._owner, self._epoch)
                self.control.db.execute(
                    "UPDATE service_terminal_cleanups SET state='done',last_error=NULL WHERE reservation_id=? AND generation=?",
                    (binding.reservation_id, binding.generation),
                )
        return True  # Financial closure may precede related evidence duties.

    def poll_terminal_cleanups(self, owner, epoch, limit=32):
        self.set_context(owner, epoch)
        records = list(
            self.control.db.execute(
                "SELECT * FROM service_terminal_cleanups WHERE state='pending' ORDER BY visits,reservation_id LIMIT ?",
                (limit,),
            )
        )
        for record in records:
            with self.control._tx():
                self.control._fence(owner, epoch)
                self.control.db.execute(
                    "UPDATE service_terminal_cleanups SET visits=visits+1 WHERE reservation_id=? AND generation=?",
                    (record["reservation_id"], record["generation"]),
                )
            try:
                binding = self._binding_for_scope(
                    record["job_id"],
                    record["unit_id"],
                    record["reservation_id"],
                    record["generation"],
                )
                self._finish_terminal_cleanup(binding)
            except Exception as exc:
                with self.control._tx():
                    self.control._fence(owner, epoch)
                    self.control.db.execute(
                        "UPDATE service_terminal_cleanups SET last_error=? WHERE reservation_id=? AND generation=?",
                        (
                            type(exc).__name__,
                            record["reservation_id"],
                            record["generation"],
                        ),
                    )

    def poll_admissions(self, owner, epoch, limit=32):
        self.poll_terminal_cleanups(owner, epoch, limit)
        source = getattr(self, "admission_source", None)
        if source is not None:
            try:
                source_events = source.pending_admissions(limit=limit)
                self.last_admission_source_error = None
            except Exception as exc:
                source_events = []
                self.last_admission_source_error = type(exc).__name__
            for item in source_events:
                try:
                    self.control.receive_admission(item["event_id"], item["payload"])
                    source.acknowledge_admission(item["event_id"])
                except Exception:
                    retry = getattr(source, "note_admission_retry", None)
                    if retry is not None:
                        try:
                            retry(item["event_id"])
                        except Exception as exc:
                            self.last_admission_source_error = type(exc).__name__
        # Bounded round-robin registry hydration also restores settled artifact
        # responsibilities, while _binding lazily restores an exact active scope.
        cursor = getattr(self, "_admission_binding_cursor", "")
        page = list(
            self.control.db.execute(
                "SELECT event_id,payload FROM service_admissions WHERE event_id>? ORDER BY event_id LIMIT ?",
                (cursor, limit),
            )
        )
        self._admission_binding_cursor = page[-1][0] if page else ""
        for item in page:
            try:
                self._remember_admission_binding(json.loads(item[1]))
            except Exception:
                pass
        records = list(
            self.control.db.execute(
                "SELECT * FROM service_admissions WHERE state='pending' ORDER BY visits,event_id LIMIT ?",
                (limit,),
            )
        )
        for record in records:
            with self.control._tx():
                self.control._fence(owner, epoch)
                self.control.db.execute(
                    "UPDATE service_admissions SET visits=visits+1 WHERE event_id=?",
                    (record["event_id"],),
                )
            error = None
            state = "pending"
            try:
                binding = self._remember_admission_binding(
                    json.loads(record["payload"])
                )
                with self.control._tx():
                    self.control._fence(owner, epoch)
                    current = self.control._unit(record["job_id"], record["unit_id"])
                    maximum = self.control.db.execute(
                        "SELECT MAX(generation) FROM service_admissions WHERE job_id=? AND unit_id=?",
                        (record["job_id"], record["unit_id"]),
                    ).fetchone()[0]
                    historical = self.control.db.execute(
                        "SELECT MAX(generation) FROM reservations WHERE job_id=? AND unit_id=?",
                        (record["job_id"], record["unit_id"]),
                    ).fetchone()[0]
                if record["generation"] < maximum or (
                    historical is not None and record["generation"] < historical
                ):
                    state = "superseded"
                elif current["auth"] and (
                    json.loads(current["auth"])["reservation_id"],
                    json.loads(current["auth"])["generation"],
                ) == (binding.reservation_id, binding.generation):
                    state = "admitted"
                else:
                    if current["output"] is not None:
                        raise Conflict("fixed output prevents rebooking")
                    if current["auth"]:
                        old = json.loads(current["auth"])
                        prior = self._binding_for_scope(
                            binding.spec.job_id,
                            binding.unit_id,
                            old["reservation_id"],
                            old["generation"],
                        )
                        self._record_terminal_cleanup(prior)
                        self._finish_terminal_cleanup(prior)
                    selected = self._binding(binding.spec.job_id, binding.unit_id)
                    if selected.reservation_id != binding.reservation_id:
                        raise Conflict(
                            "admission is not the unique finalized live binding"
                        )
                    # No authorization is inferred from a notification or txhash.
                    # Existing prepare verifies finalized contract, resources and
                    # inventory before calling authorize_unit under its target CAS.
                    self.prepare(owner, epoch, binding.spec.job_id, binding.unit_id)
                    actual = self.control._unit(binding.spec.job_id, binding.unit_id)
                    auth = json.loads(actual["auth"]) if actual["auth"] else {}
                    if (auth.get("reservation_id"), auth.get("generation")) != (
                        binding.reservation_id,
                        binding.generation,
                    ):
                        raise Conflict("prepare did not authorize exact admission")
                    state = "admitted"
            except Exception as exc:
                error = type(exc).__name__
            with self.control._tx():
                self.control._fence(owner, epoch)
                self.control.db.execute(
                    "UPDATE service_admissions SET state=?,last_error=? WHERE event_id=?",
                    (state, error, record["event_id"]),
                )

    def close(self):
        source = getattr(self, "admission_source", None)
        if source is not None:
            source.close()

    @staticmethod
    def _signer_for(signers, binding):
        for key in (
            binding.reservation_id,
            hex32(binding.chain_unit_id),
            binding.unit_id,
        ):
            if key in signers:
                return signers[key]
        raise PermissionError("no signer configured for exact reservation")

    def _chain_unit(self, binding):
        return self.relayer.snapshot(binding.spec.job_id, [binding.chain_unit_id])[
            "units"
        ][hex32(binding.chain_unit_id)]

    def _require_compute(self, binding):
        spec = binding.spec
        if (
            spec.image_digest != "sha256:" + APPROVED_IMAGE.split("sha256:")[1]
            or spec.resource_profile.gpu_count
            or spec.verification_policy_id not in {"integer-sum-v1", "sum-v0-v1"}
        ):
            raise ValueError(
                "only the reviewed CPU integer sum image and policy are enabled"
            )
        terms = self._chain_unit(binding)["terms"]
        if (
            terms["service"] != "Compute"
            or terms.get("parent_unit") is not None
            or terms.get("required_audits", 0) != 0
        ):
            raise PermissionError(
                "integer-sum verification does not implement this service kind"
            )

    def prepare(self, owner, epoch, job_id, unit_id):
        binding = self._binding(job_id, unit_id)
        spec = binding.spec
        self._owner, self._epoch = owner, epoch
        if (
            spec.image_digest != "sha256:" + APPROVED_IMAGE.split("sha256:")[1]
            or spec.resource_profile.gpu_count
            or spec.verification_policy_id not in {"integer-sum-v1", "sum-v0-v1"}
        ):
            raise ValueError("only the reviewed CPU integer sum image is enabled")
        self._require_compute(binding)
        for capacity in self.service_capacity:
            self.admission.register_service(owner, epoch, capacity)
        if (
            self.substrate.query(
                "ComputeSettlement",
                "Enabled",
                block_hash=self.substrate.get_chain_finalised_head(),
            ).value
            is not True
        ):
            raise PermissionError(
                "new work admission disabled; settlement remains available"
            )
        self.admission.refresh(binding.reservation_id)
        auth = self.control.authorization_reader(binding.reservation_id)
        node_id = "local-" + hashlib.sha256(binding.island_id.encode()).hexdigest()[:20]
        existing = self.control.db.execute(
            "SELECT profile FROM compute_inventory WHERE node_id=?", (node_id,)
        ).fetchone()
        stale = existing is None
        if existing is not None:
            previous = json.loads(existing[0])
            stale = previous["measured_at"] + previous["measurement_ttl"] <= int(
                self.clock()
            )
        if stale:
            profile, evidence = probe_local_node(
                node_id=node_id,
                island_id=binding.island_id,
                provider_id=auth.provider_id,
                region="local",
                trust_level=1,
                verification_policies=(spec.verification_policy_id,),
                data_scopes=(spec.tenant_id,),
                image_digests=(spec.image_digest,),
                ttl=600,
            )
            island_count = len({b.island_id for b in self.bindings.values()})
            cpus = profile.cpus // island_count
            ram = profile.ram_mib // island_count
            if cpus < spec.resource_profile.cpus or ram < spec.resource_profile.ram_mib:
                raise ValueError(
                    "local measured host cannot supply disjoint island shares"
                )
            # All configured islands share this one measured host. Never advertise
            # the full physical capacity independently for each logical island.
            profile = replace(profile, cpus=cpus, ram_mib=ram)
            (
                self.backend.workspace_root / ("inventory-" + node_id + ".json")
            ).write_text(
                json.dumps(
                    {"profile": asdict(profile), "evidence": evidence}, sort_keys=True
                )
            )
            self.inventory.register_node(owner, epoch, profile)
        request = GangRequest(
            job_id,
            unit_id,
            binding.reservation_id,
            auth.provider_id,
            binding.island_id,
            spec.resource_profile.architecture,
            1,
            spec.resource_profile.cpus,
            spec.resource_profile.ram_mib,
            0,
            "",
            0,
            "local",
            1,
            spec.verification_policy_id,
            spec.tenant_id,
            spec.image_digest,
            auth.maximum_raw,
            binding.submit_until,
            tightly_coupled=False,
            trust_policy=spec.trust_policy,
        )
        self.inventory.reserve_gang(owner, epoch, request, 120)
        self.control.authorize_unit(
            owner, epoch, job_id, unit_id, binding.reservation_id
        )

    def _obligations(self, binding):
        suffix = hashlib.sha256(binding.reservation_id.encode()).hexdigest()
        return ("payment-" + suffix, "challenge-" + suffix)

    def _track_artifact(self, binding, identifier):
        self.artifacts.add_obligations(identifier, self._obligations(binding))
        with self.control._tx():
            self.control._fence(self._owner, self._epoch)
            self.control.db.execute(
                "CREATE TABLE IF NOT EXISTS service_artifacts(reservation_id TEXT,manifest_hash TEXT,closed INTEGER NOT NULL DEFAULT 0,PRIMARY KEY(reservation_id,manifest_hash))"
            )
            self.control.db.execute(
                "INSERT INTO service_artifacts VALUES(?,?,0) ON CONFLICT(reservation_id,manifest_hash) DO NOTHING",
                (binding.reservation_id, identifier),
            )

    def _close_artifacts(self, binding):
        # A later child audit may still need these parent bytes. Only currently
        # finalized related duties are closable; a future contract must acquire
        # its own evidence access/retention before accepting work.
        block = self.substrate.get_chain_finalised_head()
        if not block:
            raise ConnectionError("finalized head unavailable; retain evidence")
        children = self.substrate.query(
            "ComputeSettlement",
            "AuditChildren",
            params=[binding.spec.job_id, binding.chain_unit_id],
            block_hash=block,
        ).value
        for child in children:
            related = self.substrate.query(
                "ComputeSettlement",
                "Units",
                params=[binding.spec.job_id, child],
                block_hash=block,
            ).value
            if not related or related["state"] not in ("Paid", "Refunded"):
                return False
        with self.control._tx():
            self.control._fence(self._owner, self._epoch)
            self.control.db.execute(
                "CREATE TABLE IF NOT EXISTS service_artifacts(reservation_id TEXT,manifest_hash TEXT,closed INTEGER NOT NULL DEFAULT 0,PRIMARY KEY(reservation_id,manifest_hash))"
            )
            records = list(
                self.control.db.execute(
                    "SELECT manifest_hash FROM service_artifacts WHERE reservation_id=? AND closed=0",
                    (binding.reservation_id,),
                )
            )
            for record in records:
                for obligation in self._obligations(binding):
                    self.artifacts.close_obligation(
                        record[0], obligation, now=int(self.clock())
                    )
            self.control.db.execute(
                "UPDATE service_artifacts SET closed=1 WHERE reservation_id=?",
                (binding.reservation_id,),
            )
        return True

    def maintenance(self):
        with self.control._tx():
            self.control._fence(self._owner, self._epoch)
            self.control.db.execute(
                "CREATE TABLE IF NOT EXISTS service_artifacts(reservation_id TEXT,manifest_hash TEXT,closed INTEGER NOT NULL DEFAULT 0,PRIMARY KEY(reservation_id,manifest_hash))"
            )
        bindings = list(self.bindings.values())
        with self.control._tx():
            self.control._fence(self._owner, self._epoch)
            self.control.db.execute(
                "CREATE TABLE IF NOT EXISTS service_cleanup_cursor(id INTEGER PRIMARY KEY,value TEXT NOT NULL)"
            )
            self.control.db.execute(
                "INSERT INTO service_cleanup_cursor VALUES(2,'0') ON CONFLICT(id) DO NOTHING"
            )
            start = int(
                self.control.db.execute(
                    "SELECT value FROM service_cleanup_cursor WHERE id=2"
                ).fetchone()[0]
            )
            count = min(10, len(bindings))
            self.control.db.execute(
                "UPDATE service_cleanup_cursor SET value=? WHERE id=2",
                (str((start + count) % len(bindings)) if bindings else "0",),
            )
        for offset in range(count):
            binding = bindings[(start + offset) % len(bindings)]
            pending = self.control.db.execute(
                "SELECT 1 FROM service_artifacts WHERE reservation_id=? AND closed=0",
                (binding.reservation_id,),
            ).fetchone()
            if pending and self._chain_unit(binding)["state"] in ("Paid", "Refunded"):
                self._close_artifacts(binding)
        # Retention and safety grace are enforced by the artifact catalog. Shared
        # bytes cannot be removed while another reservation still has obligations.
        with self.control._tx():
            self.control._fence(self._owner, self._epoch)
            self.control.db.execute(
                "CREATE TABLE IF NOT EXISTS service_cleanup_cursor(id INTEGER PRIMARY KEY,value TEXT NOT NULL)"
            )
            self.control.db.execute(
                "INSERT INTO service_cleanup_cursor VALUES(1,'') ON CONFLICT(id) DO NOTHING"
            )
            cursor = self.control.db.execute(
                "SELECT value FROM service_cleanup_cursor WHERE id=1"
            ).fetchone()[0]
            records = list(
                self.control.db.execute(
                    "SELECT DISTINCT manifest_hash FROM service_artifacts WHERE closed=1 AND manifest_hash>? ORDER BY manifest_hash LIMIT 100",
                    (cursor,),
                )
            )
            if not records:
                records = list(
                    self.control.db.execute(
                        "SELECT DISTINCT manifest_hash FROM service_artifacts WHERE closed=1 ORDER BY manifest_hash LIMIT 100"
                    )
                )
            self.control.db.execute(
                "UPDATE service_cleanup_cursor SET value=? WHERE id=1",
                (records[-1][0] if records else "",),
            )
        for record in records:
            try:
                removed = self.artifacts.cleanup(record[0], now=int(self.clock()))
            except FileNotFoundError:
                removed = True
            if removed:
                with self.control._tx():
                    self.control._fence(self._owner, self._epoch)
                    self.control.db.execute(
                        "DELETE FROM service_artifacts WHERE manifest_hash=? AND closed=1",
                        (record[0],),
                    )

    def _measured_image_digest(self, image_ref: str) -> str:
        if getattr(self.backend, "runner", None) is subprocess.run:
            result = self.backend.runner(
                [
                    "docker",
                    "--host=unix:///var/run/docker.sock",
                    "image",
                    "inspect",
                    "--format",
                    "{{json .RepoDigests}}",
                    image_ref,
                ],
                timeout=10,
                check=True,
                capture_output=True,
                text=True,
                env={"PATH": "/usr/local/bin:/usr/bin:/bin"},
            )
            repo_digests = json.loads(result.stdout)
            if isinstance(repo_digests, list):
                for entry in repo_digests:
                    if isinstance(entry, str) and "@sha256:" in entry:
                        measured = "sha256:" + entry.split("@sha256:", 1)[1]
                        if re.fullmatch(r"sha256:[0-9a-f]{64}", measured):
                            return measured
            raise RuntimeError("measured OCI image digest unavailable from docker inspect")
        if "@sha256:" not in image_ref:
            raise ValueError("pinned OCI image reference required")
        measured = "sha256:" + image_ref.split("@sha256:", 1)[1]
        if not re.fullmatch(r"sha256:[0-9a-f]{64}", measured):
            raise ValueError("invalid OCI image digest")
        return measured

    @staticmethod
    def _read_bounded_output(outputs: Path, name: str, limit: int = 16 * 1024 * 1024) -> bytes:
        if outputs.is_symlink() or not outputs.is_dir():
            raise ValueError("ordinary output directory required")
        path = outputs / name
        flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
        fd = os.open(path, flags)
        try:
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode) or st.st_nlink != 1 or st.st_size > limit:
                raise ValueError("bounded ordinary output file required")
            with os.fdopen(fd, "rb") as stream:
                fd = -1
                raw = stream.read(limit + 1)
            if len(raw) > limit:
                raise ValueError("output exceeds maximum supported size")
            return raw
        finally:
            if fd >= 0:
                os.close(fd)

    def execute(self, job_id, unit_id, attempt, lease_until):
        binding = self._binding(job_id, unit_id)
        self._require_compute(binding)
        source_hash = hex32(binding.input_manifest_hash)[2:]
        data = self.artifacts.read(
            source_hash, tenant=binding.spec.tenant_id, principal="worker"
        )
        self._track_artifact(binding, source_hash)
        name = hashlib.sha256(
            json.dumps([job_id, unit_id, attempt]).encode()
        ).hexdigest()
        task = self.backend.workspace_root / name
        inputs, outputs = task / "inputs", task / "outputs"
        task.mkdir(parents=True, exist_ok=True, mode=0o700)
        task.chmod(0o700)
        inputs.mkdir(parents=True, exist_ok=True, mode=0o700)
        inputs.chmod(0o700)
        outputs.mkdir(exist_ok=True, mode=0o700)
        outputs.chmod(0o700)
        (inputs / "numbers").write_bytes(data)
        (inputs / "numbers").chmod(0o444)
        row = self.control._unit(job_id, unit_id)
        auth = json.loads(row["auth"])
        lease = ExecutionLease(
            binding.reservation_id,
            binding.generation,
            lease_until,
            binding.submit_until,
            auth["finalized"],
            attempt,
            row["epoch"],
        )
        resources = binding.spec.resource_profile
        execution = self.backend.run(
            ExecutionSpec(
                APPROVED_IMAGE,
                SUM_ARGV,
                resources.cpus,
                resources.ram_mib,
                inputs,
                outputs,
                30,
            ),
            lease,
        )
        if execution.status != "COMPLETED":
            raise RuntimeError("OCI execution unavailable or lease ended")
        measured_image_digest = self._measured_image_digest(APPROVED_IMAGE)
        output_bytes = self._read_bounded_output(outputs, "result")
        manifest = self.artifacts.publish(
            output_bytes,
            tenant=binding.spec.tenant_id,
            readers=("verifier",),
            obligations=self._obligations(binding),
            retain_until=binding.submit_until + 600,
            safety_period=7,
            environment_digest=measured_image_digest,
        )
        self._track_artifact(binding, manifest.manifest_hash)
        return "sha256:" + manifest.manifest_hash

    def verify(self, job_id, unit_id, output_hash):
        binding = self._binding(job_id, unit_id)
        self._require_compute(binding)
        source = self.artifacts.read(
            hex32(binding.input_manifest_hash)[2:],
            tenant=binding.spec.tenant_id,
            principal="verifier",
        )
        output_id = output_hash.removeprefix("sha256:")
        output = self.artifacts.read(
            output_id,
            tenant=binding.spec.tenant_id,
            principal="verifier",
        )
        output_manifest = self.artifacts.manifest(output_id)
        measured_image_digest = output_manifest.environment_digest
        policy = VerificationPolicy(
            binding.spec.verification_policy_id,
            binding.spec.image_digest,
            digest(source),
            "integer-sum-v1",
        )
        result = verify_deterministic(
            policy,
            input_bytes=source,
            output_bytes=output,
            actual_image_digest=measured_image_digest,
            recompute=lambda data: str(sum(map(int, data.split()))).encode(),
        )
        report = json.dumps(
            asdict(result), sort_keys=True, separators=(",", ":")
        ).encode()
        evidence = self.artifacts.publish(
            report,
            tenant=binding.spec.tenant_id,
            readers=("verifier",),
            obligations=self._obligations(binding),
            retain_until=binding.submit_until + 600,
            safety_period=7,
            environment_digest=measured_image_digest,
            format="application/json",
        )
        self._track_artifact(binding, evidence.manifest_hash)
        decision = {
            "PASS": "accepted",
            "FAIL": "rejected",
            "INCONCLUSIVE": "inconclusive",
        }[result.status]
        return VerificationObservation(
            job_id,
            unit_id,
            output_hash,
            binding.spec.verification_policy_id,
            "sha256:" + evidence.manifest_hash,
            decision,
        )

    def receipt_intent(self, job_id, unit_id, output_hash):
        binding = self._binding(job_id, unit_id)
        self._require_compute(binding)
        unit = self._chain_unit(binding)
        terms = unit["terms"]
        signer = self._signer_for(self.provider_signers, binding)
        if account_id_bytes(signer.public_key) != bytes.fromhex(
            hex32(terms["signing_key"])[2:]
        ):
            raise PermissionError("provider signer differs from finalized contract")
        observation = self.verify(job_id, unit_id, output_hash)
        if observation.decision != "accepted":
            raise PermissionError("receipt lacks accepted deterministic verification")
        receipt = ComputeReceipt(
            self.substrate.get_block_hash(0),
            job_id,
            binding.chain_unit_id,
            binding.reservation_id,
            signer.public_key,
            binding.generation,
            terms["quote_hash"],
            terms["image_digest"],
            terms["input_manifest_hash"],
            "0x" + output_hash.removeprefix("sha256:"),
            int(terms["price"]),
            0,
            0,
            "0x" + observation.report_digest[7:],
        )
        return {
            "receipt": receipt.to_dict(),
            "signature": "0x" + receipt.sign(signer).hex(),
            "receipt_id": receipt.receipt_id,
        }

    def deliver_receipt(self, intent):
        receipt = ComputeReceipt.from_dict(intent["receipt"])
        if receipt.receipt_id != intent["receipt_id"]:
            raise ValueError("persisted receipt intent digest mismatch")
        unit = self.relayer.snapshot(receipt.job_id, [receipt.unit_id])["units"][
            hex32(receipt.unit_id)
        ]
        if unit["receipt_hash"] == receipt.receipt_id:
            return True
        if unit["receipt_hash"] != "0x" + "00" * 32:
            raise PermissionError("different authoritative receipt already finalized")
        binding = self.bindings[hex32(receipt.reservation_id)]
        self._write_once(
            binding.spec.job_id,
            binding.unit_id,
            "receipt",
            lambda: self.relayer.submit_receipt(
                receipt, bytes.fromhex(intent["signature"][2:])
            ),
            reservation_id=binding.reservation_id,
        )
        # Submission is deliberately not treated as finality. Reconciliation on
        # the next loop iteration queries the exact immutable receipt hash.
        return (
            self.relayer.snapshot(receipt.job_id, [receipt.unit_id])["units"][
                hex32(receipt.unit_id)
            ]["receipt_hash"]
            == receipt.receipt_id
        )

    def _write_once(self, job_id, unit_id, action, send, *, reservation_id=None):
        reservation_id = reservation_id or self._binding(job_id, unit_id).reservation_id
        # Old logical-only records remain intact. Automatically attach them only
        # when exactly one historical binding makes their scope unambiguous.
        with self.control._tx():
            self.control._fence(self._owner, self._epoch)
            self.control.db.execute(
                "CREATE TABLE IF NOT EXISTS service_writes(job_id TEXT,unit_id TEXT,action TEXT,submitted BIGINT NOT NULL,tx_hash TEXT,PRIMARY KEY(job_id,unit_id,action))"
            )
            self.control.db.execute(
                "CREATE TABLE IF NOT EXISTS service_writes_v2(job_id TEXT,unit_id TEXT,reservation_id TEXT,action TEXT,submitted BIGINT NOT NULL,tx_hash TEXT,PRIMARY KEY(job_id,unit_id,reservation_id,action))"
            )
            self.control.db.execute(
                "CREATE TABLE IF NOT EXISTS service_writes_legacy_scope(job_id TEXT,unit_id TEXT,reservation_id TEXT,PRIMARY KEY(job_id,unit_id))"
            )
            legacy = list(
                self.control.db.execute(
                    "SELECT action,submitted,tx_hash FROM service_writes WHERE job_id=? AND unit_id=?",
                    (job_id, unit_id),
                )
            )
            if legacy:
                scope = self.control.db.execute(
                    "SELECT reservation_id FROM service_writes_legacy_scope WHERE job_id=? AND unit_id=?",
                    (job_id, unit_id),
                ).fetchone()
                if scope is None:
                    bindings = {
                        b.reservation_id
                        for b in self.bindings.values()
                        if (b.spec.job_id, b.unit_id) == (job_id, unit_id)
                    }
                    if len(bindings) != 1:
                        raise Conflict(
                            "ambiguous legacy write intents require finalized transaction/reservation migration"
                        )
                    scope = (next(iter(bindings)),)
                    self.control.db.execute(
                        "INSERT INTO service_writes_legacy_scope VALUES(?,?,?)",
                        (job_id, unit_id, scope[0]),
                    )
                for old in legacy:
                    self.control.db.execute(
                        "INSERT INTO service_writes_v2 VALUES(?,?,?,?,?,?) ON CONFLICT(job_id,unit_id,reservation_id,action) DO NOTHING",
                        (job_id, unit_id, scope[0], old[0], old[1], old[2]),
                    )
            row = self.control.db.execute(
                "SELECT submitted FROM service_writes_v2 WHERE job_id=? AND unit_id=? AND reservation_id=? AND action=?",
                (job_id, unit_id, reservation_id, action),
            ).fetchone()
            now = int(self.clock())
            if row is not None and now - row[0] < 60:
                return
            self.control.db.execute(
                "INSERT INTO service_writes_v2 VALUES(?,?,?,?,?,NULL) ON CONFLICT(job_id,unit_id,reservation_id,action) DO UPDATE SET submitted=excluded.submitted,tx_hash=NULL",
                (job_id, unit_id, reservation_id, action, now),
            )
        result = send()
        with self.control._tx():
            self.control._fence(self._owner, self._epoch)
            self.control.db.execute(
                "UPDATE service_writes_v2 SET tx_hash=? WHERE job_id=? AND unit_id=? AND reservation_id=? AND action=?",
                (result.transaction_hash, job_id, unit_id, reservation_id, action),
            )

    def reconcile_settlement(self, job_id, unit_id):
        binding = self._settlement_binding(job_id, unit_id)
        snapshot = self.relayer.snapshot(job_id, [binding.chain_unit_id])
        unit = snapshot["units"][hex32(binding.chain_unit_id)]
        state = unit["state"]
        terms = unit["terms"]
        height = self.substrate.get_block_number(snapshot["block_hash"])
        expiry = {
            "Offered": terms["submit_by"],
            "Reserved": terms["submit_by"],
            "Pending": terms["verify_by"],
            "Disputed": terms["arbitrate_by"],
        }.get(state)
        if expiry is not None and height > int(expiry):
            self._write_once(
                job_id,
                unit_id,
                "finalize",
                lambda: self.relayer.finalize(job_id, binding.chain_unit_id),
                reservation_id=binding.reservation_id,
            )
        elif state == "Pending":
            output = self.control._unit(job_id, unit_id)["output"]
            if output is not None:
                observation = self.verify(job_id, unit_id, output)
                outcome = {
                    "accepted": "Pass",
                    "rejected": "Fail",
                    "inconclusive": "Inconclusive",
                }[observation.decision]
                self._write_once(
                    job_id,
                    unit_id,
                    "verify",
                    lambda: self.verifier.verify(
                        job_id,
                        binding.chain_unit_id,
                        outcome,
                        "0x" + observation.report_digest[7:],
                    ),
                    reservation_id=binding.reservation_id,
                )
        elif state == "Verified" and height > int(unit["challenge_until"]):
            self._write_once(
                job_id,
                unit_id,
                "finalize",
                lambda: self.relayer.finalize(job_id, binding.chain_unit_id),
                reservation_id=binding.reservation_id,
            )
        elif state == "Claimable":
            signer = self._signer_for(self.beneficiary_signers, binding)
            if account_id_bytes(terms["beneficiary"]) != signer.public_key:
                raise PermissionError(
                    "claim requires separate configured beneficiary signer"
                )
            self._write_once(
                job_id,
                unit_id,
                "claim",
                lambda: ComputeSettlementClient(self.substrate, signer).claim(
                    job_id, binding.chain_unit_id
                ),
                reservation_id=binding.reservation_id,
            )
        elif state in ("Paid", "Refunded"):
            if self._owner is None:
                raise PermissionError("active worker-loop fencing context required")
            self._record_terminal_cleanup(binding)
            return self._finish_terminal_cleanup(binding)
        return False


def configured_port(config):
    """Construct the static reviewed local-dev service from public JSON config.

    Required: version=1, deployment='local-dev', allow_dev_keys=true, url,
    dsn_env, workspace_root, artifact_root, job (JobSpec mapping), bindings[],
    provider_keys {unit: {'dev_uri': '//...'}}, relayer_key, verifier_key,
    service_capacity[] (ServiceCapacity mappings). Existing chain job/contracts
    must already be funded/accepted; the service never invents authorizations.
    Key selectors may instead use {'uri_env': 'ENVIRONMENT_VARIABLE_NAME'}.
    """
    if (
        config.get("version") != 1
        or config.get("deployment") != "local-dev"
        or config.get("allow_dev_keys") is not True
    ):
        raise ValueError("explicit local-dev configuration and dev-key opt-in required")
    url = config["url"]
    if not isinstance(url, str) or not url.startswith(
        ("ws://127.0.0.1:", "ws://localhost:")
    ):
        raise ValueError("local development RPC required")
    from flchain_fl._substrate import SubstrateInterface, Keypair

    from .compute_rpc import enable_read_reconnect

    rpc = enable_read_reconnect(SubstrateInterface(url=url))
    if rpc.rpc_request("system_chainType", [])["result"] != "Development":
        raise PermissionError("dev key service refuses non-Development chain")
    rpc.init_runtime()
    if hex32(rpc.get_block_hash(0)) != hex32(config["expected_genesis_hash"]):
        raise PermissionError("configured chain genesis mismatch")
    runtime = rpc.rpc_request("state_getRuntimeVersion", [])["result"]
    if (
        type(config["expected_spec_version"]) is not int
        or runtime["specVersion"] != config["expected_spec_version"]
    ):
        raise PermissionError("configured runtime version mismatch")
    from .chain_client import SubstrateRPCClient

    if (
        not SubstrateRPCClient.MIN_SUPPORTED_SPEC_VERSION
        <= runtime["specVersion"]
        <= SubstrateRPCClient.MAX_SUPPORTED_SPEC_VERSION
    ):
        raise PermissionError("runtime version unsupported by this client")

    def signer(selector):
        if set(selector) == {"dev_uri"}:
            uri = selector["dev_uri"]
            if not isinstance(uri, str) or not uri.startswith("//"):
                raise ValueError("explicit dev URI required")
        elif set(selector) == {"uri_env"}:
            name = selector["uri_env"]
            if not re.fullmatch(r"[A-Z][A-Z0-9_]*", name):
                raise ValueError("invalid key environment selector")
            uri = os.environ[name]
        else:
            raise ValueError(
                "key selector must name dev URI or private environment variable"
            )
        return Keypair.create_from_uri(uri, ss58_format=rpc.ss58_format)

    dsn_name = config["dsn_env"]
    if not isinstance(dsn_name, str) or not re.fullmatch(r"[A-Z][A-Z0-9_]*", dsn_name):
        raise ValueError("invalid DSN environment selector")
    job = JobSpec.from_dict(config["job"])
    bindings = {}
    for value in config["bindings"]:
        binding = AuthorizationBinding(job, **value)
        bindings[binding.reservation_id] = binding
    reader = FinalizedAuthorizationReader(
        rpc, binding_reader=lambda r: bindings[r], clock=lambda: int(time.time())
    )
    control = PostgreSQLControlPlane(
        os.environ[dsn_name],
        clock=lambda: int(time.time()),
        authorization_reader=reader,
    )
    admission = FinalizedAdmissionCache(
        control,
        rpc,
        binding_reader=lambda r: bindings[r],
        clock=lambda: int(time.time()),
        max_age=60,
    )
    inventory = DurableInventory(control, admission_reader=admission)
    workspace = Path(config["workspace_root"]).resolve(strict=True)
    backend = DockerOCIBackend(
        DockerCapabilities.probe(admitted_provider=True), workspace_root=workspace
    )
    port = ConfiguredOCIPort(
        control,
        substrate=rpc,
        artifacts=LocalArtifactStore(Path(config["artifact_root"])),
        backend=backend,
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
        api_journal_db=config.get("api_journal_db"),
    )
    control.submit_job(job, config["client_request_id"])
    return control, port
