import json
import pytest
from flchain_fl.compute import VerificationObservation, SQLiteControlPlane
from flchain_fl.compute.service import WorkerLoop
import test_compute_control as fixtures
from test_compute_control import spec, H, O


@pytest.fixture
def plane(tmp_path):
    yield from fixtures.plane.__wrapped__(tmp_path)


class Port:
    def __init__(self, control):
        self.control = control
        self.executions = []
        self.deliveries = []
        self.signatures = 0
        self.crash_execution = False
        self.crash_delivery = False
        self.remote_receipt = None
        self.prepare_calls = 0

    def prepare(self, owner, epoch, job, unit):
        self.prepare_calls += 1
        self.control.authorize_unit(owner, epoch, job, unit, "r")

    def execute(self, job, unit, attempt, lease_until):
        self.executions.append(attempt)
        if self.crash_execution:
            self.crash_execution = False
            raise SystemExit("killed after bounded execution began")
        return O

    def verify(self, job, unit, output):
        return VerificationObservation(job, unit, output, "verify-v1", H, "accepted")

    def receipt_intent(self, job, unit, output):
        self.signatures += 1
        auth = json.loads(self.control._unit(job, unit)["auth"])
        return {
            "receipt_id": "stable-receipt",
            "signature": "same-signed-bytes",
            "output": output,
            "reservation_id": auth["reservation_id"],
            "generation": auth["generation"],
            "job_id": job,
            "unit_id": unit,
        }

    def deliver_receipt(self, intent):
        self.deliveries.append(intent)
        if self.remote_receipt is not None:
            assert intent == self.remote_receipt
            return True
        self.remote_receipt = intent
        if self.crash_delivery:
            self.crash_delivery = False
            raise SystemExit("process killed after chain accepted but response lost")
        return False

    def reconcile_settlement(self, job, unit):
        return self.remote_receipt is not None and len(self.deliveries) > 1


def test_process_death_retries_with_new_attempt_and_replays_exact_receipt(plane):
    db, now, auth, path = plane
    db.submit_job(spec(), "request")
    port = Port(db)
    loop = WorkerLoop(db, port, owner="first", coordinator_ttl=10, attempt_ttl=3)
    port.crash_execution = True
    with pytest.raises(SystemExit):
        loop.run_once()
    assert port.executions == [1]
    assert (
        db.db.execute(
            "SELECT delivered FROM outbox WHERE event=?", ("job_submitted",)
        ).fetchone()[0]
        == 1
    )
    assert db.db.execute("SELECT COUNT(*) FROM workflow_queue").fetchone()[0] == 1
    now[0] = 111
    port.crash_delivery = True
    takeover = WorkerLoop(db, port, owner="second", coordinator_ttl=10, attempt_ttl=3)
    with pytest.raises(SystemExit):
        takeover.run_once()
    saved = json.loads(
        db.db.execute("SELECT receipt FROM workflow_queue").fetchone()[0]
    )
    assert saved == port.remote_receipt
    assert port.executions == [1, 2]
    assert port.signatures == 1
    now[0] = 122
    reopened = SQLiteControlPlane(
        path, clock=lambda: now[0], authorization_reader=lambda _: auth[0]
    )
    port.control = reopened
    restart = WorkerLoop(
        reopened, port, owner="third", coordinator_ttl=10, attempt_ttl=3
    )
    result = restart.run_once()
    assert result.progressed == 1
    assert port.executions == [1, 2]
    assert port.signatures == 1
    assert db.db.execute("SELECT phase FROM workflow_queue").fetchone()[0] == "settled"
    assert reopened.get_job("job")["units"][0]["output"] == O
    reopened.close()


def test_consume_ack_rolls_back_without_durable_intent(plane):
    db, now, auth, path = plane
    db.submit_job(spec(), "request")
    loop = WorkerLoop(db, Port(db), owner="worker")
    epoch = db.acquire_coordinator("worker", 60)
    original = db.db.execute

    class FailingDB:
        def execute(self, sql, params=()):
            if sql.startswith("INSERT INTO workflow_queue"):
                raise RuntimeError("write failed")
            return original(sql, params)

    real = db.db
    db.db = FailingDB()
    with pytest.raises(RuntimeError):
        loop._consume(epoch)
    db.db = real
    assert db.db.execute("SELECT COUNT(*) FROM workflow_queue").fetchone()[0] == 0
    assert len(db.pending_events()) == 1


def test_active_attempt_waits_and_cancelled_unfunded_job_never_dispatches(plane):
    db, now, auth, path = plane
    db.submit_job(spec(), "request")
    db.cancel_job("job")
    port = Port(db)
    # This case is explicitly unfunded and has no external settlement port.
    port.reconcile_settlement = None
    loop = WorkerLoop(db, port, owner="worker")
    loop.run_once()
    assert port.prepare_calls == 0
    assert port.executions == []
    assert (
        db.db.execute("SELECT phase FROM workflow_queue").fetchone()[0] == "cancelled"
    )


def test_abrupt_os_process_exit_preserves_queue_and_attempt_fence(plane, tmp_path):
    from dataclasses import asdict
    from pathlib import Path
    import os
    import subprocess
    import sys

    db, now, auth, path = plane
    db.submit_job(spec(), "request")
    child = tmp_path / "worker_crash.py"
    child.write_text("""import json,os,sys
from flchain_fl.compute import SQLiteControlPlane,FinalizedAuthorization
from flchain_fl.compute.service import WorkerLoop
class Port:
    def prepare(self,owner,epoch,job,unit):
        db.authorize_unit(owner,epoch,job,unit,'r')
    def execute(self,*args):
        os._exit(17)
db=SQLiteControlPlane(sys.argv[1],clock=lambda:100,authorization_reader=lambda _:FinalizedAuthorization(**json.loads(sys.argv[2])))
WorkerLoop(db,Port(),owner='crashed-process',coordinator_ttl=5,attempt_ttl=2).run_once()
""")
    environment = {**os.environ, "PYTHONPATH": str(Path(__file__).resolve().parents[1])}
    result = subprocess.run(
        [sys.executable, str(child), str(path), json.dumps(asdict(auth[0]))],
        env=environment,
        timeout=15,
        capture_output=True,
    )
    assert result.returncode == 17, result.stderr.decode()
    unit = db.get_job("job")["units"][0]
    assert unit["attempt"] == 1 and unit["output"] is None
    assert (
        db.db.execute("SELECT phase FROM workflow_queue").fetchone()[0] == "executing"
    )
    now[0] = 106
    port = Port(db)
    replacement = WorkerLoop(
        db, port, owner="replacement-process", coordinator_ttl=10, attempt_ttl=3
    )
    replacement.run_once()
    replacement.run_once()
    assert port.executions == [2]
    assert db.get_job("job")["units"][0]["output"] == O
    assert db.db.execute("SELECT phase FROM workflow_queue").fetchone()[0] == "settled"


def test_rejected_output_keeps_financial_reconciliation_until_rights_close(plane):
    from dataclasses import replace

    db, now, auth, path = plane
    db.submit_job(spec(), "request")

    class RejectedPort(Port):
        def set_context(self, owner, epoch):
            self.owner, self.epoch = owner, epoch

        def verify(self, job, unit, output):
            return VerificationObservation(
                job, unit, output, "verify-v1", H, "rejected"
            )

        def reconcile_settlement(self, job, unit):
            if now[0] <= 105:
                return False
            auth[0] = replace(
                auth[0],
                accepts_receipts=False,
                terminal=True,
                payment_rights_extinguished=True,
            )
            self.control.drain_unit(self.owner, self.epoch, job, unit)
            return True

    port = RejectedPort(db)
    loop = WorkerLoop(db, port, owner="worker", coordinator_ttl=10, attempt_ttl=3)
    loop.run_once()
    assert (
        db.db.execute("SELECT phase FROM workflow_queue").fetchone()[0]
        == "verification_failed"
    )
    assert port.signatures == 0 and port.deliveries == []
    now[0] = 106
    loop.run_once()
    assert db.db.execute("SELECT phase FROM workflow_queue").fetchone()[0] == "settled"
    assert db.get_job("job")["units"][0]["auth"] is None


def test_expired_unexecuted_quote_reconciles_without_dispatch(plane):
    db, now, auth, path = plane
    db.submit_job(spec(), "request")

    class ExpiredPort(Port):
        def prepare(self, *args):
            raise PermissionError("funding or execution deadline unavailable")

        def reconcile_settlement(self, job, unit):
            if now[0] <= 101:
                return False
            self.control.cancel_job(job)
            return True

    port = ExpiredPort(db)
    loop = WorkerLoop(db, port, owner="worker")
    loop.run_once()
    assert db.db.execute("SELECT phase FROM workflow_queue").fetchone()[0] == "queued"
    now[0] = 102
    loop.run_once()
    assert db.db.execute("SELECT phase FROM workflow_queue").fetchone()[0] == "settled"
    assert port.executions == [] and port.signatures == 0


def test_durable_fair_batches_do_not_starve_later_ready_job(plane):
    from flchain_fl.compute import LogicalTask

    db, now, auth, path = plane
    waiting = spec(
        job_id="a-waiting", tasks=tuple(LogicalTask(f"wait-{i:02d}") for i in range(35))
    )
    db.submit_job(waiting, "waiting-request")
    db.submit_job(spec(), "ready-request")

    class WaitingPort(Port):
        def prepare(self, owner, epoch, job, unit):
            if job == "a-waiting":
                raise PermissionError("waiting for an independent funded quote")
            super().prepare(owner, epoch, job, unit)

    port = WaitingPort(db)
    loop = WorkerLoop(db, port, owner="worker")
    assert loop.run_once(limit=32).progressed == 0
    assert port.executions == []
    assert db.db.execute("SELECT COUNT(*) FROM workflow_visits").fetchone()[0] == 32
    # Rebuild the loop object to prove fairness is durable, not an in-memory cursor.
    restarted = WorkerLoop(db, port, owner="worker")
    restarted.run_once(limit=32)
    assert port.executions == [1]
    assert db.get_job("job")["units"][0]["output"] == O
    assert (
        db.db.execute(
            "SELECT visits FROM workflow_visits WHERE job_id='job'"
        ).fetchone()[0]
        == 1
    )


def test_outbox_consumption_is_bounded_and_unvisited_events_stay_pending(plane):
    db, now, auth, path = plane
    db.submit_job(spec(), "request")
    with db._tx():
        for i in range(5):
            db._event("diagnostic", sequence=i)
    loop = WorkerLoop(db, Port(db), owner="worker")
    epoch = db.acquire_coordinator("worker", 60)
    loop._consume(epoch, batch_limit=2)
    assert len(db.pending_events()) == 4
    assert db.db.execute("SELECT COUNT(*) FROM workflow_queue").fetchone()[0] == 1


def test_maintenance_runs_with_active_fence_on_empty_and_settled_queues(plane):
    db, now, auth, path = plane

    class MaintainedPort(Port):
        def __init__(self, control):
            super().__init__(control)
            self.maintenance_calls = 0

        def set_context(self, owner, epoch):
            self.context = owner, epoch

        def maintenance(self):
            self.control._fence(*self.context)
            self.maintenance_calls += 1

    port = MaintainedPort(db)
    loop = WorkerLoop(db, port, owner="worker")
    loop.run_once()
    assert port.maintenance_calls == 1
    db.submit_job(spec(), "request")
    loop.run_once()
    loop.run_once()
    assert db.db.execute("SELECT phase FROM workflow_queue").fetchone()[0] == "settled"
    loop.run_once()
    assert port.maintenance_calls == 4
    assert loop.last_maintenance_error is None


def test_maintenance_infrastructure_exception_preserves_financial_progress(plane):
    db, now, auth, path = plane
    db.submit_job(spec(), "request")

    class FailedMaintenancePort(Port):
        def maintenance(self):
            raise RuntimeError("private-storage-credential-must-never-be-recorded")

    port = FailedMaintenancePort(db)
    loop = WorkerLoop(db, port, owner="worker")
    loop.run_once()
    loop.run_once()
    assert db.db.execute("SELECT phase FROM workflow_queue").fetchone()[0] == "settled"
    assert loop.last_maintenance_error == "RuntimeError"
    assert db.db.execute("SELECT last_error FROM workflow_queue").fetchone()[0] is None
    assert port.executions == [1]


def test_drained_generation_archives_queue_and_restarts_new_scope_without_old_errors(
    plane,
):
    from dataclasses import replace

    db, now, auth, path = plane
    db.submit_job(spec(), "request")
    port = Port(db)
    port.crash_execution = True
    loop = WorkerLoop(db, port, owner="worker", coordinator_ttl=10, attempt_ttl=3)
    with pytest.raises(SystemExit):
        loop.run_once()
    old = db.db.execute("SELECT * FROM workflow_queue").fetchone()
    assert (old["reservation_id"], old["generation"]) == ("r", 3)
    now[0] = 111
    epoch = db.acquire_coordinator("worker", 10)
    auth[0] = replace(
        auth[0], accepts_receipts=False, terminal=True, payment_rights_extinguished=True
    )
    db.drain_unit("worker", epoch, "job", "unit")
    loop._phase(
        epoch,
        "job",
        "unit",
        "settled",
        expected_scope=("r", 3),
        errors=4,
        last_error="OldPortFailure",
    )
    auth[0] = replace(
        auth[0],
        reservation_id="r-next",
        generation=4,
        accepts_receipts=True,
        terminal=False,
        payment_rights_extinguished=False,
        observed_at=111,
        finalized_head=901,
        finalized_block_hash="sha256:" + "c" * 64,
    )
    db.authorize_unit("worker", epoch, "job", "unit", "r-next")
    # Consume/rebind before execution, then restart: new queue identity and old
    # immutable history must survive independently of in-memory loop state.
    loop._consume(epoch)
    row = db.db.execute("SELECT * FROM workflow_queue").fetchone()
    assert (
        row["reservation_id"],
        row["generation"],
        row["phase"],
        row["errors"],
        row["receipt"],
    ) == ("r-next", 4, "queued", 0, None)
    history = dict(db.db.execute("SELECT * FROM workflow_queue_history").fetchone())
    archived = json.loads(history["snapshot"])
    assert (
        archived["reservation_id"],
        archived["generation"],
        archived["phase"],
        archived["errors"],
    ) == ("r", 3, "settled", 4)
    import hashlib

    assert (
        hashlib.sha256(history["snapshot"].encode()).hexdigest()
        == history["snapshot_hash"]
    )
    reopened = SQLiteControlPlane(
        path, clock=lambda: now[0], authorization_reader=lambda _: auth[0]
    )
    port.control = reopened

    def prepare(owner, epoch, job, unit):
        reopened.authorize_unit(owner, epoch, job, unit, "r-next")

    port.prepare = prepare
    restarted = WorkerLoop(
        reopened, port, owner="worker", coordinator_ttl=10, attempt_ttl=3
    )
    restarted.run_once()
    restarted.run_once()
    assert port.executions == [1, 2] and port.signatures == 1
    assert (
        reopened.db.execute("SELECT phase FROM workflow_queue").fetchone()[0]
        == "settled"
    )
    assert (
        dict(reopened.db.execute("SELECT * FROM workflow_queue_history").fetchone())
        == history
    )
    assert (
        reopened.db.execute("SELECT generation FROM workflow_queue").fetchone()[0] == 4
    )
    reopened.close()


def test_pending_rights_prevent_queue_replacement_and_old_fixed_output_is_never_cleared(
    plane,
):
    from dataclasses import replace
    from flchain_fl.compute import Conflict

    db, now, auth, path = plane
    db.submit_job(spec(), "request")
    port = Port(db)
    loop = WorkerLoop(db, port, owner="worker")
    loop.run_once()
    before = dict(db.db.execute("SELECT * FROM workflow_queue").fetchone())
    assert before["receipt"] and db._unit("job", "unit")["output"] == O
    epoch = db.acquire_coordinator("worker", 60)
    auth[0] = replace(
        auth[0],
        accepts_receipts=False,
        terminal=True,
        pending_payment=True,
        payment_rights_extinguished=False,
    )
    with pytest.raises(Conflict, match="payment rights"):
        db.drain_unit("worker", epoch, "job", "unit")
    assert dict(db.db.execute("SELECT * FROM workflow_queue").fetchone()) == before
    auth[0] = replace(auth[0], pending_payment=False, payment_rights_extinguished=True)
    db.drain_unit("worker", epoch, "job", "unit")
    auth[0] = replace(
        auth[0],
        reservation_id="r-next",
        generation=4,
        accepts_receipts=True,
        terminal=False,
        payment_rights_extinguished=False,
    )
    with pytest.raises(Conflict, match="fixed-price output"):
        db.authorize_unit("worker", epoch, "job", "unit", "r-next")
    assert db._unit("job", "unit")["output"] == O
    assert (
        db.db.execute("SELECT COUNT(*) FROM workflow_queue_history").fetchone()[0] == 0
    )
    assert (
        db.db.execute("SELECT receipt FROM workflow_queue").fetchone()[0]
        == before["receipt"]
    )


def _legacy_queue(db, receipt):
    db.db.execute(
        "CREATE TABLE IF NOT EXISTS workflow_queue(job_id TEXT NOT NULL,unit_id TEXT NOT NULL,phase TEXT NOT NULL DEFAULT 'queued',receipt TEXT,receipt_id TEXT,owner_epoch BIGINT NOT NULL DEFAULT 0,claim_until BIGINT NOT NULL DEFAULT 0,errors BIGINT NOT NULL DEFAULT 0,last_error TEXT,PRIMARY KEY(job_id,unit_id))"
    )
    db.db.execute(
        "INSERT INTO workflow_queue(job_id,unit_id,phase,receipt) VALUES('job','unit','receipt_pending',?)",
        (json.dumps(receipt, sort_keys=True, separators=(",", ":")),),
    )


def test_legacy_unique_scope_preserves_and_retries_exact_receipt(plane):
    db, now, auth, path = plane
    db.submit_job(spec(), "request")
    epoch = db.acquire_coordinator("worker", 60)
    db.authorize_unit("worker", epoch, "job", "unit", "r")
    attempt = db.start_attempt("worker", epoch, "job", "unit", 10)
    db.publish_output("worker", epoch, "job", "unit", attempt, 3, O)
    db.verify_output(
        "worker",
        epoch,
        "job",
        "unit",
        observation=VerificationObservation(
            "job", "unit", O, "verify-v1", H, "accepted"
        ),
    )
    receipt = {
        "receipt_id": "stable-receipt",
        "signature": "same-signed-bytes",
        "output": O,
    }
    _legacy_queue(db, receipt)
    port = Port(db)
    port.remote_receipt = receipt
    loop = WorkerLoop(db, port, owner="worker")
    loop.run_once()
    loop.run_once()
    row = db.db.execute("SELECT * FROM workflow_queue").fetchone()
    assert (
        row["reservation_id"],
        row["generation"],
        row["scope_status"],
        row["phase"],
    ) == ("r", 3, "bound", "settled")
    assert json.loads(row["receipt"]) == receipt
    assert (
        port.signatures == 0
        and port.executions == []
        and port.deliveries == [receipt, receipt]
    )


def test_legacy_multiple_reservations_quarantine_old_receipt(plane):
    from dataclasses import replace

    db, now, auth, path = plane
    db.submit_job(spec(), "request")
    epoch = db.acquire_coordinator("worker", 60)
    db.authorize_unit("worker", epoch, "job", "unit", "r")
    auth[0] = replace(
        auth[0], accepts_receipts=False, terminal=True, payment_rights_extinguished=True
    )
    db.drain_unit("worker", epoch, "job", "unit")
    auth[0] = replace(
        auth[0],
        reservation_id="r-next",
        generation=4,
        accepts_receipts=True,
        terminal=False,
        payment_rights_extinguished=False,
    )
    db.authorize_unit("worker", epoch, "job", "unit", "r-next")
    receipt = {"receipt_id": "unknown-old-scope", "signature": "must-not-relay"}
    _legacy_queue(db, receipt)
    port = Port(db)
    loop = WorkerLoop(db, port, owner="worker")
    assert loop.run_once().waiting == 1
    row = db.db.execute("SELECT * FROM workflow_queue").fetchone()
    assert row["scope_status"] == "legacy" and row["reservation_id"] is None
    assert json.loads(row["receipt"]) == receipt
    assert not port.executions and not port.deliveries and port.signatures == 0
    assert (
        db.db.execute("SELECT COUNT(*) FROM workflow_queue_history").fetchone()[0] == 0
    )


def test_same_epoch_old_phase_cannot_write_new_generation_or_pollute_error_state(plane):
    from dataclasses import replace

    db, now, auth, path = plane
    db.submit_job(spec(), "request")
    port = Port(db)
    port.crash_execution = True
    loop = WorkerLoop(db, port, owner="worker")
    with pytest.raises(SystemExit):
        loop.run_once()
    epoch = db.acquire_coordinator("worker", 60)
    auth[0] = replace(
        auth[0], accepts_receipts=False, terminal=True, payment_rights_extinguished=True
    )
    db.drain_unit("worker", epoch, "job", "unit")
    auth[0] = replace(
        auth[0],
        reservation_id="r-next",
        generation=4,
        accepts_receipts=True,
        terminal=False,
        payment_rights_extinguished=False,
    )
    db.authorize_unit("worker", epoch, "job", "unit", "r-next")
    # Before queue rebinding, even an otherwise valid old coordinator epoch
    # cannot persist a receipt against the now-different authoritative auth.
    with pytest.raises(PermissionError):
        loop._phase(
            epoch,
            "job",
            "unit",
            "receipt_pending",
            expected_scope=("r", 3),
            receipt='{"old":"receipt"}',
        )
    loop._consume(epoch)
    before = dict(db.db.execute("SELECT * FROM workflow_queue").fetchone())
    with pytest.raises(PermissionError):
        loop._phase(
            epoch,
            "job",
            "unit",
            "receipt_pending",
            expected_scope=("r", 3),
            receipt='{"old":"receipt"}',
        )
    with pytest.raises(PermissionError):
        loop._phase(
            epoch,
            "job",
            "unit",
            "executing",
            expected_scope=("r", 3),
            errors=99,
            last_error="OldGenerationFailure",
        )
    assert dict(db.db.execute("SELECT * FROM workflow_queue").fetchone()) == before


def test_old_execution_finishing_after_same_epoch_reauthorization_cannot_publish(plane):
    from dataclasses import replace

    db, now, auth, path = plane
    db.submit_job(spec(), "request")

    class RacingPort(Port):
        def set_context(self, owner, epoch):
            self.owner, self.epoch = owner, epoch

        def prepare(self, owner, epoch, job, unit):
            db.authorize_unit(owner, epoch, job, unit, auth[0].reservation_id)

        def execute(self, job, unit, attempt, until):
            self.executions.append(attempt)
            if len(self.executions) == 1:
                auth[0] = replace(
                    auth[0],
                    accepts_receipts=False,
                    terminal=True,
                    payment_rights_extinguished=True,
                )
                db.drain_unit(self.owner, self.epoch, job, unit)
                auth[0] = replace(
                    auth[0],
                    reservation_id="r-next",
                    generation=4,
                    accepts_receipts=True,
                    terminal=False,
                    payment_rights_extinguished=False,
                )
                db.authorize_unit(self.owner, self.epoch, job, unit, "r-next")
            return O

    port = RacingPort(db)
    loop = WorkerLoop(db, port, owner="worker")
    assert loop.run_once().waiting == 1
    assert db._unit("job", "unit")["output"] is None and port.signatures == 0
    old = db.db.execute("SELECT * FROM workflow_queue").fetchone()
    assert (old["reservation_id"], old["generation"], old["phase"], old["errors"]) == (
        "r",
        3,
        "executing",
        0,
    )
    loop.run_once()
    loop.run_once()
    row = db.db.execute("SELECT * FROM workflow_queue").fetchone()
    assert (row["reservation_id"], row["generation"], row["phase"]) == (
        "r-next",
        4,
        "settled",
    )
    assert port.executions == [1, 2] and port.signatures == 1
    archived = json.loads(
        db.db.execute("SELECT snapshot FROM workflow_queue_history").fetchone()[0]
    )
    assert archived["generation"] == 3 and archived["receipt"] is None


def test_empty_legacy_queue_can_bind_after_prepare_but_conflicting_receipt_scope_cannot(
    plane,
):
    db, now, auth, path = plane
    db.submit_job(spec(), "request")
    _legacy_queue(db, {"unused": True})
    db.db.execute("UPDATE workflow_queue SET phase='queued',receipt=NULL")
    port = Port(db)
    loop = WorkerLoop(db, port, owner="worker")
    loop.run_once()
    row = db.db.execute("SELECT * FROM workflow_queue").fetchone()
    assert (row["reservation_id"], row["generation"], row["scope_status"]) == (
        "r",
        3,
        "bound",
    )
    epoch = db.acquire_coordinator("worker", 60)
    with pytest.raises(PermissionError, match="receipt differs"):
        loop._phase(
            epoch,
            "job",
            "unit",
            "receipt_pending",
            expected_scope=("r", 3),
            receipt=json.dumps(
                {"receipt": {"reservation_id": "r-other", "generation": 3}}
            ),
        )


@pytest.fixture
def postgres_service():
    from test_compute_control_postgres import postgres

    yield from postgres.__wrapped__()


def test_postgresql_legacy_migration_and_generation_history_persist_across_connections(
    postgres_service,
):
    from dataclasses import replace
    from flchain_fl.compute import PostgreSQLControlPlane

    now = [100]
    auth = [
        fixtures.FinalizedAuthorization(
            "r",
            3,
            "provider",
            "island",
            H,
            10,
            200,
            H,
            100,
            True,
            "job",
            "unit",
            spec().spec_hash,
            1000,
            900,
        )
    ]

    def connect():
        return PostgreSQLControlPlane(
            postgres_service,
            clock=lambda: now[0],
            authorization_reader=lambda _: auth[0],
            require_inventory=False,
        )

    db = connect()
    try:
        db.submit_job(spec(), "request")
        _legacy_queue(db, {"placeholder": True})
        db.db.execute("UPDATE workflow_queue SET phase='queued',receipt=NULL")
        port = Port(db)
        port.crash_execution = True
        loop = WorkerLoop(db, port, owner="worker", coordinator_ttl=10, attempt_ttl=3)
        definition = db.db.execute(
            "SELECT indexdef FROM pg_indexes WHERE schemaname=current_schema() AND indexname='workflow_unit_drained_payload'"
        ).fetchone()[0]
        assert "USING hash" in definition
        with db._tx():
            db._event(
                "unit_drained",
                job_id="long-" + "x" * 4096,
                unit_id="unit",
                reservation_id="r",
                generation=3,
            )
        assert loop._drained("long-" + "x" * 4096, "unit", ("r", 3))
        with pytest.raises(SystemExit):
            loop.run_once()
        assert (
            db.db.execute("SELECT scope_status FROM workflow_queue").fetchone()[0]
            == "bound"
        )
        now[0] = 111
        epoch = db.acquire_coordinator("worker", 10)
        auth[0] = replace(
            auth[0],
            accepts_receipts=False,
            terminal=True,
            payment_rights_extinguished=True,
        )
        db.drain_unit("worker", epoch, "job", "unit")
        loop._phase(epoch, "job", "unit", "settled", expected_scope=("r", 3))
        auth[0] = replace(
            auth[0],
            reservation_id="r-next",
            generation=4,
            accepts_receipts=True,
            terminal=False,
            payment_rights_extinguished=False,
            observed_at=111,
            finalized_head=901,
            finalized_block_hash="sha256:" + "c" * 64,
        )
        db.authorize_unit("worker", epoch, "job", "unit", "r-next")
        loop._consume(epoch)
    finally:
        db.close()
    reopened = connect()
    try:
        loop = WorkerLoop(reopened, Port(reopened), owner="worker")
        row = reopened.db.execute("SELECT * FROM workflow_queue").fetchone()
        assert (
            row["reservation_id"],
            row["generation"],
            row["phase"],
            row["receipt"],
        ) == ("r-next", 4, "queued", None)
        history = reopened.db.execute("SELECT * FROM workflow_queue_history").fetchone()
        assert (
            history["reservation_id"],
            history["generation"],
            json.loads(history["snapshot"])["phase"],
        ) == ("r", 3, "settled")
        with pytest.raises(PermissionError):
            loop._phase(
                epoch,
                "job",
                "unit",
                "receipt_pending",
                expected_scope=("r", 3),
                receipt='{"old":true}',
            )
    finally:
        reopened.close()


def test_first_authorization_reopens_only_previously_unbound_queue(plane):
    db, now, auth, path = plane
    db.submit_job(spec(), "request")
    port = Port(db)
    loop = WorkerLoop(db, port, owner="worker")
    epoch = db.acquire_coordinator("worker", 60)
    loop._consume(epoch)
    loop._phase(epoch, "job", "unit", "settled", expected_scope=None)
    assert db._unit("job", "unit")["auth"] is None
    db.authorize_unit("worker", epoch, "job", "unit", "r")
    loop._consume(epoch)
    row = db.db.execute("SELECT * FROM workflow_queue").fetchone()
    assert (row["reservation_id"], row["generation"], row["phase"]) == (
        "r",
        3,
        "queued",
    )
    loop.run_once()
    loop.run_once()
    assert port.executions == [1] and port.signatures == 1


def test_drain_scope_lookup_uses_exact_indexed_payload_not_global_history_scan(plane):
    db, now, auth, path = plane
    db.submit_job(spec(), "request")
    loop = WorkerLoop(db, Port(db), owner="worker")
    with db._tx():
        for i in range(200):
            db._event(
                "unit_drained",
                job_id="other",
                unit_id=str(i),
                reservation_id="other",
                generation=3,
            )
        db._event(
            "unit_drained",
            job_id="job",
            unit_id="unit",
            reservation_id="r",
            generation=3,
        )
    assert loop._drained("job", "unit", ("r", 3))
    assert not loop._drained("job", "unit", ("r", 4))
    assert not loop._drained("job", "unit", ("other", 3))
    payload = json.dumps(
        {"job_id": "job", "unit_id": "unit", "reservation_id": "r", "generation": 3},
        sort_keys=True,
    )
    plan = list(
        db.db.execute(
            "EXPLAIN QUERY PLAN SELECT 1 FROM outbox WHERE event='unit_drained' AND payload=? LIMIT 1",
            (payload,),
        )
    )
    assert any("workflow_unit_drained_payload" in row[3] for row in plan)
    # Extra fields cannot accidentally authorize an old scope: equality is of
    # the entire authoritative event encoding, not selected attacker fields.
    with db._tx():
        db._event(
            "unit_drained",
            job_id="job",
            unit_id="unit",
            reservation_id="forged",
            generation=3,
            untrusted=True,
        )
    assert not loop._drained("job", "unit", ("forged", 3))


def _new_queue_after_empty_legacy_schema(db, auth):
    from dataclasses import replace

    # PostgreSQL creates this legacy schema natively; SQLite fixture creates the
    # same empty old table. The migration default must keep truly old rows legacy,
    # but must never classify subsequently inserted rows as imported history.
    db.submit_job(spec(), "request")
    port = Port(db)
    port.prepare = lambda owner, epoch, job, unit: db.authorize_unit(
        owner, epoch, job, unit, "r-next"
    )
    loop = WorkerLoop(db, port, owner="worker")
    epoch = db.acquire_coordinator("worker", 60)
    db.authorize_unit("worker", epoch, "job", "unit", "r")
    auth[0] = replace(
        auth[0],
        accepts_receipts=False,
        terminal=True,
        payment_rights_extinguished=True,
        finalized_head=901,
        finalized_block_hash="sha256:" + "c" * 64,
    )
    db.drain_unit("worker", epoch, "job", "unit")
    auth[0] = replace(
        auth[0],
        reservation_id="r-next",
        generation=4,
        accepts_receipts=True,
        terminal=False,
        payment_rights_extinguished=False,
        finalized_head=902,
        finalized_block_hash="sha256:" + "d" * 64,
    )
    db.authorize_unit("worker", epoch, "job", "unit", "r-next")
    assert db.db.execute("SELECT COUNT(*) FROM workflow_queue").fetchone()[0] == 0
    assert db.db.execute("SELECT COUNT(*) FROM reservations").fetchone()[0] == 2
    result = loop.run_once()
    assert (
        result.progressed == 0 and result.waiting == 1
    )  # Exact receipt is waiting for its first acknowledgement.
    row = db.db.execute("SELECT * FROM workflow_queue").fetchone()
    assert (
        row["scope_status"],
        row["reservation_id"],
        row["generation"],
        row["errors"],
    ) == ("bound", "r-next", 4, 0)
    assert port.executions == [1] and port.signatures == 1
    assert loop.run_once().progressed == 1
    assert db.db.execute("SELECT phase FROM workflow_queue").fetchone()[0] == "settled"
    assert (
        db.db.execute("SELECT COUNT(*) FROM workflow_queue_history").fetchone()[0] == 0
    )


def test_sqlite_postmigration_new_row_is_unbound_despite_multiple_reservations(plane):
    db, now, auth, path = plane
    _legacy_queue(db, {"placeholder": True})
    db.db.execute("DELETE FROM workflow_queue")
    _new_queue_after_empty_legacy_schema(db, auth)


def test_postgresql_postmigration_new_row_is_unbound_despite_multiple_reservations(
    postgres_service,
):
    from flchain_fl.compute import PostgreSQLControlPlane

    auth = [
        fixtures.FinalizedAuthorization(
            "r",
            3,
            "provider",
            "island",
            H,
            10,
            200,
            H,
            100,
            True,
            "job",
            "unit",
            spec().spec_hash,
            1000,
            900,
        )
    ]
    db = PostgreSQLControlPlane(
        postgres_service,
        clock=lambda: 100,
        authorization_reader=lambda _: auth[0],
        require_inventory=False,
    )
    try:
        _new_queue_after_empty_legacy_schema(db, auth)
    finally:
        db.close()


def test_service_stores_canonical_receipt_id_enforces_scope_and_dead_letters_bad_outbox(
    plane,
):
    db, now, auth, path = plane
    db.submit_job(spec(), "request")
    # Inject a corrupt JSON outbox event BEFORE normal processing.
    with db._tx():
        db.db.execute(
            "INSERT INTO outbox(event,payload) VALUES('corrupt','{not-json')"
        )
    port = Port(db)
    loop = WorkerLoop(db, port, owner="worker", coordinator_ttl=10, attempt_ttl=3)
    loop.run_once()
    dead = db.db.execute("SELECT event,payload,error FROM outbox_dead_letters").fetchall()
    assert len(dead) == 1 and dead[0]["event"] == "corrupt"
    # Valid job progressed despite bad outbox event, and stored canonical receipt_id.
    row = db.db.execute("SELECT receipt_id FROM workflow_queue").fetchone()
    assert row["receipt_id"] == "stable-receipt"
    # Missing required scope keys in receipt intent must be rejected.
    with pytest.raises(PermissionError, match="receipt differs"):
        loop._check_intent_scope(
            json.dumps({"receipt_id": "only-id"}), "job", ("r", 3), "unit"
        )
    with pytest.raises(PermissionError, match="receipt differs"):
        loop._check_intent_scope(
            json.dumps({"reservation_id": "r", "generation": 3, "job_id": "job"}),
            "job",
            ("r", 3),
            "unit",
        )


def test_service_renews_coordinator_lease_between_stages_and_run_forever_recovers(
    plane,
):
    import threading

    db, now, auth, path = plane
    db.submit_job(spec(), "request")

    class SlowStagePort(Port):
        def execute(self, job, unit, attempt, lease_until):
            # Advance clock inside execute; without renewal, coordinator lease
            # would expire before later stages complete.
            now[0] += 4
            auth[0] = fixtures.replace(auth[0], observed_at=now[0])
            return super().execute(job, unit, attempt, lease_until)

    port = SlowStagePort(db)
    loop = WorkerLoop(db, port, owner="worker", coordinator_ttl=6, attempt_ttl=6)
    loop.run_once()
    expires = db.db.execute("SELECT expires FROM coordinator WHERE id=1").fetchone()[0]
    assert expires >= now[0] + 6

    # run_forever catches transient exceptions, backs off, and exits cleanly on stop_event.
    stop = threading.Event()
    calls = []

    def flaky_run_once():
        calls.append(1)
        if len(calls) == 1:
            raise RuntimeError("transient db blip")
        stop.set()

    loop.run_once = flaky_run_once
    loop.run_forever(poll_seconds=0.01, max_backoff=0.05, stop_event=stop)
    assert len(calls) == 2
    assert loop.last_loop_error == "RuntimeError"
