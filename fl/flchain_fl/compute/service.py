"""Durable, fenced coordinator/provider workflow and outbox consumer.

The trusted port implements actual OCI/artifact/verification/chain operations.
Every outward signed receipt is persisted before delivery; delivery must first
reconcile its exact receipt ID at finalized storage, then idempotently submit.
A queue claim never extends an execution lease or grants payment authority.
"""

from dataclasses import dataclass
import hashlib
import json
import time
import uuid
from typing import Protocol
from .control import Conflict
from .job import identifier, integer
from .scheduler import VerificationObservation


class WorkflowPort(Protocol):
    def prepare(self, owner: str, epoch: int, job_id: str, unit_id: str) -> None: ...
    def execute(
        self, job_id: str, unit_id: str, attempt: int, lease_until: int
    ) -> str: ...
    def verify(
        self, job_id: str, unit_id: str, output_hash: str
    ) -> VerificationObservation: ...
    def receipt_intent(self, job_id: str, unit_id: str, output_hash: str) -> dict: ...
    def deliver_receipt(self, intent: dict) -> bool:
        """Reconcile finalized exact hash before every idempotent submission."""
        ...


@dataclass(frozen=True)
class LoopResult:
    queued: int
    progressed: int
    waiting: int


class WorkerLoop:
    def __init__(
        self,
        control,
        port,
        *,
        owner=None,
        coordinator_ttl=60,
        attempt_ttl=30,
        metrics=None,
    ):
        self.control, self.port = control, port
        self.metrics = metrics
        self.last_maintenance_error = None
        self.owner = owner or "compute-service-" + uuid.uuid4().hex
        identifier(self.owner, "owner")
        integer(coordinator_ttl, "coordinator_ttl", 1)
        integer(attempt_ttl, "attempt_ttl", 1)
        if attempt_ttl > coordinator_ttl:
            raise ValueError("coordinator lease must cover the bounded attempt")
        self.coordinator_ttl, self.attempt_ttl = coordinator_ttl, attempt_ttl
        with control._tx():
            control.db.execute(
                "CREATE TABLE IF NOT EXISTS workflow_queue(job_id TEXT NOT NULL,unit_id TEXT NOT NULL,phase TEXT NOT NULL DEFAULT 'queued',receipt TEXT,receipt_id TEXT,owner_epoch BIGINT NOT NULL DEFAULT 0,claim_until BIGINT NOT NULL DEFAULT 0,errors BIGINT NOT NULL DEFAULT 0,last_error TEXT,PRIMARY KEY(job_id,unit_id))"
            )

            control.db.execute(
                "CREATE TABLE IF NOT EXISTS workflow_visits(job_id TEXT NOT NULL,unit_id TEXT NOT NULL,visits BIGINT NOT NULL DEFAULT 0,PRIMARY KEY(job_id,unit_id))"
            )

    def _timed(self, stage, function, *args):
        if self.metrics is None:
            return function(*args)
        with self.metrics.span(stage):
            return function(*args)

    def _consume(self, epoch, batch_limit=128):
        """The queue intent and source outbox acknowledgement commit together."""
        count = 0
        with self.control._tx():
            self.control._fence(self.owner, epoch)
            events = list(
                self.control.db.execute(
                    "SELECT * FROM outbox WHERE delivered=0 ORDER BY id LIMIT ?",
                    (batch_limit,),
                )
            )
            for event in events:
                payload = json.loads(event["payload"])
                job = payload.get("job_id")
                if job:
                    for unit in self.control.db.execute(
                        "SELECT unit_id FROM units WHERE job_id=?", (job,)
                    ):
                        self.control.db.execute(
                            "INSERT INTO workflow_queue(job_id,unit_id) VALUES(?,?) ON CONFLICT(job_id,unit_id) DO NOTHING",
                            (job, unit[0]),
                        )
                        count += 1
                self.control.db.execute(
                    "UPDATE outbox SET delivered=1 WHERE id=?", (event["id"],)
                )
        return count

    def _phase(self, epoch, job, unit, phase, **fields):
        allowed = {"receipt", "receipt_id", "claim_until", "errors", "last_error"}
        if set(fields) - allowed:
            raise ValueError("unsupported workflow update")
        with self.control._tx():
            self.control._fence(self.owner, epoch)
            if "receipt" in fields:
                old = self.control.db.execute(
                    "SELECT receipt FROM workflow_queue WHERE job_id=? AND unit_id=?",
                    (job, unit),
                ).fetchone()
                if (
                    old is not None
                    and old[0] is not None
                    and old[0] != fields["receipt"]
                ):
                    raise Conflict("signed receipt intent is immutable")
            assignments = ["phase=?", "owner_epoch=?"] + [key + "=?" for key in fields]
            self.control.db.execute(
                "UPDATE workflow_queue SET "
                + ",".join(assignments)
                + " WHERE job_id=? AND unit_id=?",
                (phase, epoch, *fields.values(), job, unit),
            )

    def run_once(self, *, limit=32, outbox_limit=128):
        integer(limit, "limit", 1)
        integer(outbox_limit, "outbox_limit", 1)
        try:
            epoch = self.control.acquire_coordinator(self.owner, self.coordinator_ttl)
        except Conflict:
            return LoopResult(0, 0, 1)
        context = getattr(self.port, "set_context", None)
        if context is not None:
            context(self.owner, epoch)
        queued = self._consume(epoch, outbox_limit)
        # Count visits before external work so crashes and waiting items cannot
        # monopolize the next bounded batch. Persisted across worker takeover.
        with self.control._tx():
            self.control._fence(self.owner, epoch)
            work = list(
                self.control.db.execute(
                    "SELECT q.* FROM workflow_queue q LEFT JOIN workflow_visits v ON q.job_id=v.job_id AND q.unit_id=v.unit_id WHERE q.phase NOT IN ('settled','cancelled') ORDER BY COALESCE(v.visits,0),q.job_id,q.unit_id LIMIT ?",
                    (limit,),
                )
            )
            for item in work:
                self.control.db.execute(
                    "INSERT INTO workflow_visits(job_id,unit_id,visits) VALUES(?,?,1) ON CONFLICT(job_id,unit_id) DO UPDATE SET visits=workflow_visits.visits+1",
                    (item["job_id"], item["unit_id"]),
                )
        progressed = waiting = 0
        for item in work:
            job, unit = item["job_id"], item["unit_id"]
            try:
                epoch = self.control.acquire_coordinator(
                    self.owner, self.coordinator_ttl
                )
                if context is not None:
                    context(self.owner, epoch)
                settlement = getattr(self.port, "reconcile_settlement", None)
                if (
                    settlement is not None
                    and self._timed("settlement", settlement, job, unit) is True
                ):
                    self._phase(epoch, job, unit, "settled")
                    progressed += 1
                    continue
                # Recheck the authoritative epoch for each external operation.
                with self.control._tx():
                    self.control._fence(self.owner, epoch)
                    current = self.control._unit(job, unit)
                    state = self.control.db.execute(
                        "SELECT state FROM jobs WHERE job_id=?", (job,)
                    ).fetchone()[0]
                    spec = json.loads(
                        self.control.db.execute(
                            "SELECT spec FROM jobs WHERE job_id=?", (job,)
                        ).fetchone()[0]
                    )
                    dependencies = next(
                        t["dependencies"] for t in spec["tasks"] if t["task_id"] == unit
                    )
                    if any(
                        self.control._unit(job, dep)["verification"] != "accepted"
                        for dep in dependencies
                    ):
                        waiting += 1
                        continue
                    if (
                        state != "active"
                        and not current["auth"]
                        and not current["output"]
                    ):
                        self.control.db.execute(
                            "UPDATE workflow_queue SET phase='cancelled' WHERE job_id=? AND unit_id=?",
                            (job, unit),
                        )
                        progressed += 1
                        continue
                    # A restart/takeover never reuses a still-live execution.
                    if (
                        not current["output"]
                        and current["lease_until"] > self.control.clock()
                    ):
                        waiting += 1
                        continue
                if not current["output"]:
                    self._timed(
                        "prepare", self.port.prepare, self.owner, epoch, job, unit
                    )
                    attempt = self.control.start_attempt(
                        self.owner, epoch, job, unit, self.attempt_ttl
                    )
                    current = self.control._unit(job, unit)
                    self._phase(
                        epoch,
                        job,
                        unit,
                        "executing",
                        claim_until=current["lease_until"],
                    )
                    output = self._timed(
                        "execute",
                        self.port.execute,
                        job,
                        unit,
                        attempt,
                        current["lease_until"],
                    )
                    auth = json.loads(current["auth"])
                    self.control.publish_output(
                        self.owner,
                        epoch,
                        job,
                        unit,
                        attempt,
                        auth["generation"],
                        output,
                    )
                    self._phase(epoch, job, unit, "output")
                current = self.control._unit(job, unit)
                output = current["output"]
                if current["verification"] not in ("accepted", "rejected"):
                    observation = self._timed(
                        "verify", self.port.verify, job, unit, output
                    )
                    self.control.verify_output(
                        self.owner, epoch, job, unit, observation=observation
                    )
                    current = self.control._unit(job, unit)
                if current["verification"] == "rejected":
                    self._phase(epoch, job, unit, "verification_failed")
                    progressed += 1
                    continue
                if current["verification"] != "accepted":
                    self._phase(epoch, job, unit, "inconclusive")
                    waiting += 1
                    continue
                intent_row = self.control.db.execute(
                    "SELECT receipt FROM workflow_queue WHERE job_id=? AND unit_id=?",
                    (job, unit),
                ).fetchone()
                if intent_row[0] is None:
                    intent = self._timed(
                        "receipt", self.port.receipt_intent, job, unit, output
                    )
                    if not isinstance(intent, dict):
                        raise ValueError("signed receipt intent must be a JSON object")
                    encoded = json.dumps(intent, sort_keys=True, separators=(",", ":"))
                    self._phase(
                        epoch,
                        job,
                        unit,
                        "receipt_pending",
                        receipt=encoded,
                        receipt_id=hashlib.sha256(encoded.encode()).hexdigest(),
                    )
                else:
                    intent = json.loads(intent_row[0])
                if (
                    self._timed("receipt", self.port.deliver_receipt, intent)
                    is not True
                ):
                    self._phase(epoch, job, unit, "receipt_pending")
                    waiting += 1
                    continue
                self._phase(epoch, job, unit, "receipt_finalized")
                settlement = getattr(self.port, "reconcile_settlement", None)
                if (
                    settlement is not None
                    and self._timed("settlement", settlement, job, unit) is True
                ):
                    self._phase(epoch, job, unit, "settled")
                progressed += 1
            except Exception as exc:
                # Infrastructure inability remains retryable/inconclusive. Do not
                # store exception text, which may contain credentials/RPC URLs.
                try:
                    row = self.control.db.execute(
                        "SELECT errors,phase FROM workflow_queue WHERE job_id=? AND unit_id=?",
                        (job, unit),
                    ).fetchone()
                    self._phase(
                        epoch,
                        job,
                        unit,
                        row["phase"],
                        errors=row["errors"] + 1,
                        last_error=type(exc).__name__,
                    )
                except PermissionError:
                    pass
                waiting += 1
            finally:
                if self.metrics is not None:
                    try:
                        self.metrics.observe_unit(
                            job, unit, self.control._unit(job, unit)
                        )
                    except Exception:
                        # Observation failure never changes task or payment authority.
                        pass
        maintenance = getattr(self.port, "maintenance", None)
        if maintenance is not None:
            # Cleanup runs after core reconciliation, including empty queues.
            # Never hold the global SQL writer lock across object-store I/O.
            try:
                epoch = self.control.acquire_coordinator(
                    self.owner, self.coordinator_ttl
                )
                if context is not None:
                    context(self.owner, epoch)
                with self.control._tx():
                    self.control._fence(self.owner, epoch)
                maintenance()
                self.last_maintenance_error = None
            except Exception as exc:
                # Retention/infrastructure failure cannot prevent financial
                # progress or expose credential-bearing exception messages.
                self.last_maintenance_error = type(exc).__name__
        return LoopResult(queued, progressed, waiting)

    def run_forever(self, *, poll_seconds=1):
        if poll_seconds <= 0 or poll_seconds > 60:
            raise ValueError("poll interval must be in (0,60]")
        while True:
            self.run_once()
            time.sleep(poll_seconds)


def main():
    import argparse
    from pathlib import Path

    parser = argparse.ArgumentParser(
        description="Durable general compute coordinator/provider service"
    )
    parser.add_argument("--config", required=True)
    parser.add_argument("--once", action="store_true")
    args = parser.parse_args()
    # Explicit built-in composition only: configuration cannot import code.
    from ..compute_service_oci import configured_port

    config = json.loads(Path(args.config).read_text())
    control, port = configured_port(config)
    metrics = None
    try:
        if config.get("metrics_file"):
            from .metrics import MetricsJournal

            try:
                metrics = MetricsJournal(config["metrics_file"])
            except Exception:
                # Optional observability must not block financial recovery.
                metrics = None
        loop = WorkerLoop(control, port, metrics=metrics)
        if args.once:
            print(json.dumps(loop.run_once().__dict__, sort_keys=True))
        else:
            loop.run_forever()
    finally:
        if metrics is not None:
            metrics.close()
        control.close()


if __name__ == "__main__":
    main()
