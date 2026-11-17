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
                "CREATE TABLE IF NOT EXISTS workflow_queue(job_id TEXT NOT NULL,unit_id TEXT NOT NULL,phase TEXT NOT NULL DEFAULT 'queued',receipt TEXT,receipt_id TEXT,owner_epoch BIGINT NOT NULL DEFAULT 0,claim_until BIGINT NOT NULL DEFAULT 0,errors BIGINT NOT NULL DEFAULT 0,last_error TEXT,reservation_id TEXT,generation BIGINT,scope_status TEXT NOT NULL DEFAULT 'unbound',PRIMARY KEY(job_id,unit_id))"
            )

            # Additive migration: existing unscoped rows are quarantined until
            # their unique historical authorization can be established.
            if hasattr(control.db, "conn"):
                columns = {
                    row[0]
                    for row in control.db.execute(
                        "SELECT column_name FROM information_schema.columns WHERE table_schema=current_schema() AND table_name='workflow_queue'"
                    )
                }
            else:
                columns = {
                    row[1]
                    for row in control.db.execute("PRAGMA table_info(workflow_queue)")
                }
            for name, definition in (
                ("reservation_id", "TEXT"),
                ("generation", "BIGINT"),
                ("scope_status", "TEXT NOT NULL DEFAULT 'legacy'"),
            ):
                if name not in columns:
                    control.db.execute(
                        "ALTER TABLE workflow_queue ADD COLUMN "
                        + name
                        + " "
                        + definition
                    )
            # Identifiers are historically unbounded. A PostgreSQL HASH index
            # avoids btree's per-entry text-size ceiling; equality still verifies
            # the complete canonical payload, including any hash collision.
            index_kind = " USING hash" if hasattr(control.db, "conn") else ""
            control.db.execute(
                "CREATE INDEX IF NOT EXISTS workflow_unit_drained_payload ON outbox"
                + index_kind
                + " (payload) WHERE event='unit_drained'"
            )
            control.db.execute(
                "CREATE TABLE IF NOT EXISTS workflow_queue_history(job_id TEXT NOT NULL,unit_id TEXT NOT NULL,scope_key TEXT NOT NULL,reservation_id TEXT NOT NULL,generation BIGINT NOT NULL,snapshot TEXT NOT NULL,snapshot_hash TEXT NOT NULL,archived_at BIGINT NOT NULL,owner_epoch BIGINT NOT NULL,PRIMARY KEY(job_id,unit_id,scope_key))"
            )

            control.db.execute(
                "CREATE TABLE IF NOT EXISTS workflow_visits(job_id TEXT NOT NULL,unit_id TEXT NOT NULL,visits BIGINT NOT NULL DEFAULT 0,PRIMARY KEY(job_id,unit_id))"
            )

    @staticmethod
    def _row_scope(row):
        return (
            None
            if row["reservation_id"] is None or row["generation"] is None
            else (row["reservation_id"], row["generation"])
        )

    @staticmethod
    def _auth_scope(current):
        if not current["auth"]:
            return None
        auth = json.loads(current["auth"])
        return (auth["reservation_id"], auth["generation"])

    @staticmethod
    def _check_intent_scope(encoded, job, scope):
        value = json.loads(encoded)
        if not isinstance(value, dict):
            raise PermissionError("invalid durable receipt intent")
        receipt = value.get("receipt", value)
        if not isinstance(receipt, dict):
            raise PermissionError("invalid durable receipt scope")
        for key, expected in (
            ("reservation_id", scope[0]),
            ("generation", scope[1]),
            ("job_id", job),
        ):
            if key in receipt and receipt[key] != expected:
                raise PermissionError("receipt differs from workflow authorization")

    def _drained(self, job, unit, scope):
        if scope is None:
            return False
        payload = json.dumps(
            {
                "job_id": job,
                "unit_id": unit,
                "reservation_id": scope[0],
                "generation": scope[1],
            },
            sort_keys=True,
        )
        return (
            self.control.db.execute(
                "SELECT 1 FROM outbox WHERE event='unit_drained' AND payload=? LIMIT 1",
                (payload,),
            ).fetchone()
            is not None
        )

    def _scope_locked(self, job, unit, expected):
        row = self.control.db.execute(
            "SELECT * FROM workflow_queue WHERE job_id=? AND unit_id=?", (job, unit)
        ).fetchone()
        if (
            row is None
            or row["scope_status"] == "legacy"
            or self._row_scope(row) != expected
        ):
            raise PermissionError("workflow scope changed")
        actual = self._auth_scope(self.control._unit(job, unit))
        if actual != expected and not (
            actual is None and self._drained(job, unit, expected)
        ):
            raise PermissionError("authoritative workflow scope changed")
        return row

    def _sync_scope_locked(self, epoch, job, unit):
        row = self.control.db.execute(
            "SELECT * FROM workflow_queue WHERE job_id=? AND unit_id=?", (job, unit)
        ).fetchone()
        current = self.control._unit(job, unit)
        actual = self._auth_scope(current)
        old = self._row_scope(row)
        if row["scope_status"] == "legacy":
            previous = list(
                self.control.db.execute(
                    "SELECT reservation_id,generation FROM reservations WHERE job_id=? AND unit_id=? LIMIT 2",
                    (job, unit),
                )
            )
            if (
                not previous
                and actual is None
                and current["output"] is None
                and row["phase"] == "queued"
                and row["receipt"] is None
                and row["receipt_id"] is None
            ):
                self.control.db.execute(
                    "UPDATE workflow_queue SET scope_status='unbound' WHERE job_id=? AND unit_id=?",
                    (job, unit),
                )
                return None
            if len(previous) != 1:
                raise PermissionError("legacy workflow authorization is ambiguous")
            unique = (previous[0][0], previous[0][1])
            if actual != unique and not (
                actual is None and self._drained(job, unit, unique)
            ):
                raise PermissionError("legacy workflow authorization is unverifiable")
            if row["receipt"] is not None:
                self._check_intent_scope(row["receipt"], job, unique)
            # Preserve every legacy receipt byte; infer only a unique scope.
            self.control.db.execute(
                "UPDATE workflow_queue SET reservation_id=?,generation=?,scope_status='bound' WHERE job_id=? AND unit_id=?",
                (*unique, job, unit),
            )
            row = self.control.db.execute(
                "SELECT * FROM workflow_queue WHERE job_id=? AND unit_id=?", (job, unit)
            ).fetchone()
            old = unique
        if actual is None or actual == old:
            return old
        assigned = self.control.db.execute(
            "SELECT job_id,unit_id FROM reservations WHERE reservation_id=? AND generation=?",
            actual,
        ).fetchone()
        if assigned is None or (assigned[0], assigned[1]) != (job, unit):
            raise PermissionError("workflow authorization is not assigned")
        if old is not None:
            if not self._drained(job, unit, old) or current["output"] is not None:
                raise PermissionError("previous workflow rights or fixed output remain")
            snapshot = json.dumps(dict(row), sort_keys=True, separators=(",", ":"))
            key = hashlib.sha256(
                json.dumps(old, separators=(",", ":")).encode()
            ).hexdigest()
            self.control.db.execute(
                "INSERT INTO workflow_queue_history VALUES(?,?,?,?,?,?,?,?,?)",
                (
                    job,
                    unit,
                    key,
                    *old,
                    snapshot,
                    hashlib.sha256(snapshot.encode()).hexdigest(),
                    int(self.control.clock()),
                    epoch,
                ),
            )
            self.control.db.execute(
                "UPDATE workflow_queue SET phase='queued',receipt=NULL,receipt_id=NULL,owner_epoch=?,claim_until=0,errors=0,last_error=NULL,reservation_id=?,generation=?,scope_status='bound' WHERE job_id=? AND unit_id=?",
                (epoch, *actual, job, unit),
            )
            self.control.db.execute(
                "DELETE FROM workflow_visits WHERE job_id=? AND unit_id=?", (job, unit)
            )
        else:
            if row["receipt"] is not None:
                raise PermissionError("unbound workflow cannot adopt signed receipt")
            self.control.db.execute(
                "UPDATE workflow_queue SET reservation_id=?,generation=?,scope_status='bound',phase=CASE WHEN phase IN ('settled','cancelled') THEN 'queued' ELSE phase END WHERE job_id=? AND unit_id=?",
                (*actual, job, unit),
            )
        return actual

    def _sync_scope(self, epoch, job, unit):
        with self.control._tx():
            self.control._fence(self.owner, epoch)
            return self._sync_scope_locked(epoch, job, unit)

    def _assert_scope(self, epoch, job, unit, scope):
        with self.control._tx():
            self.control._fence(self.owner, epoch)
            return self._scope_locked(job, unit, scope)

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
                            "INSERT INTO workflow_queue(job_id,unit_id,scope_status) VALUES(?,?,'unbound') ON CONFLICT(job_id,unit_id) DO NOTHING",
                            (job, unit[0]),
                        )
                        try:
                            self._sync_scope_locked(epoch, job, unit[0])
                        except PermissionError:
                            pass  # Quarantined; run_once cannot perform external work.
                        count += 1
                self.control.db.execute(
                    "UPDATE outbox SET delivered=1 WHERE id=?", (event["id"],)
                )
        return count

    def _phase(self, epoch, job, unit, phase, *, expected_scope, **fields):
        allowed = {"receipt", "receipt_id", "claim_until", "errors", "last_error"}
        if set(fields) - allowed:
            raise ValueError("unsupported workflow update")
        with self.control._tx():
            self.control._fence(self.owner, epoch)
            self._scope_locked(job, unit, expected_scope)
            if "receipt" in fields:
                if expected_scope is None:
                    raise PermissionError(
                        "signed receipt requires bound workflow scope"
                    )
                self._check_intent_scope(fields["receipt"], job, expected_scope)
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
        poll = getattr(self.port, "poll_admissions", None)
        if poll is None:
            poll = getattr(getattr(self.port, "base", None), "poll_admissions", None)
        if poll is not None:
            # Adoption notifications wake even settled rows, but only the port's
            # finalized-chain prepare may create executable control authority.
            try:
                poll(self.owner, epoch)
            except Exception as exc:
                self.last_admission_error = type(exc).__name__
            else:
                self.last_admission_error = None
        queued = self._consume(epoch, outbox_limit)
        # Count visits before external work so crashes and waiting items cannot
        # monopolize the next bounded batch. Persisted across worker takeover.
        with self.control._tx():
            self.control._fence(self.owner, epoch)
            work = list(
                self.control.db.execute(
                    "SELECT q.* FROM workflow_queue q LEFT JOIN workflow_visits v ON q.job_id=v.job_id AND q.unit_id=v.unit_id WHERE q.phase!='settled' AND (q.phase!='cancelled' OR ?=1) ORDER BY COALESCE(v.visits,0),q.job_id,q.unit_id LIMIT ?",
                    (
                        int(getattr(self.port, "reconcile_settlement", None) is not None),
                        limit,
                    ),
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
            scope = self._row_scope(item)
            try:
                epoch = self.control.acquire_coordinator(
                    self.owner, self.coordinator_ttl
                )
                if context is not None:
                    context(self.owner, epoch)
                scope = self._sync_scope(epoch, job, unit)
                settlement = getattr(self.port, "reconcile_settlement", None)
                if item["phase"] == "cancelled" and settlement is not None:
                    # Old controllers could close this cursor before observing
                    # financial drain. Keep it nonterminal even if RPC is down.
                    self._phase(epoch, job, unit, "draining", expected_scope=scope)
                if (
                    settlement is not None
                    and self._timed("settlement", settlement, job, unit) is True
                ):
                    self._phase(epoch, job, unit, "settled", expected_scope=scope)
                    progressed += 1
                    continue
                # Recheck the authoritative epoch for each external operation.
                with self.control._tx():
                    self.control._fence(self.owner, epoch)
                    self._scope_locked(job, unit, scope)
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
                        # No local execution authority does not prove that a
                        # previously accepted chain reservation has drained.
                        # Keep calling the financial port until it confirms
                        # closure; never dispatch new work for this cancelled job.
                        if settlement is not None:
                            self.control.db.execute(
                                "UPDATE workflow_queue SET phase='draining' WHERE job_id=? AND unit_id=?",
                                (job, unit),
                            )
                            waiting += 1
                        else:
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
                    scope = self._sync_scope(epoch, job, unit)
                    if scope is None:
                        raise PermissionError("prepare did not authorize workflow")
                    attempt = self.control.start_attempt(
                        self.owner, epoch, job, unit, self.attempt_ttl
                    )
                    current = self.control._unit(job, unit)
                    self._phase(
                        epoch,
                        job,
                        unit,
                        "executing",
                        expected_scope=scope,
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
                    self._assert_scope(epoch, job, unit, scope)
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
                    self._phase(epoch, job, unit, "output", expected_scope=scope)
                self._assert_scope(epoch, job, unit, scope)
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
                    self._phase(
                        epoch, job, unit, "verification_failed", expected_scope=scope
                    )
                    progressed += 1
                    continue
                if current["verification"] != "accepted":
                    self._phase(epoch, job, unit, "inconclusive", expected_scope=scope)
                    waiting += 1
                    continue
                self._assert_scope(epoch, job, unit, scope)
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
                        expected_scope=scope,
                        receipt=encoded,
                        receipt_id=hashlib.sha256(encoded.encode()).hexdigest(),
                    )
                else:
                    intent = json.loads(intent_row[0])
                self._assert_scope(epoch, job, unit, scope)
                if (
                    self._timed("receipt", self.port.deliver_receipt, intent)
                    is not True
                ):
                    self._phase(
                        epoch, job, unit, "receipt_pending", expected_scope=scope
                    )
                    waiting += 1
                    continue
                self._phase(epoch, job, unit, "receipt_finalized", expected_scope=scope)
                settlement = getattr(self.port, "reconcile_settlement", None)
                if (
                    settlement is not None
                    and self._timed("settlement", settlement, job, unit) is True
                ):
                    self._phase(epoch, job, unit, "settled", expected_scope=scope)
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
                        expected_scope=scope,
                        errors=row["errors"] + 1,
                        last_error=type(exc).__name__,
                    )
                except (PermissionError, Conflict):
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
