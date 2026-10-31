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
        return {
            "receipt_id": "stable-receipt",
            "signature": "same-signed-bytes",
            "output": output,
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
