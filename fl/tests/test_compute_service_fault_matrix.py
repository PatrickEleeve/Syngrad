"""Recovery boundaries with explicit fake execution/chain ports, not live acceptance."""

import pytest
import test_compute_control as fixtures
from flchain_fl.compute import SQLiteControlPlane, VerificationObservation
from flchain_fl.compute.service import WorkerLoop
from test_compute_control import H, O, spec
from test_compute_control_service import Port


@pytest.fixture
def plane(tmp_path):
    yield from fixtures.plane.__wrapped__(tmp_path)


def test_death_after_execution_before_cas_waits_for_lease_then_retries(plane):
    db, now, auth, path = plane
    db.submit_job(spec(), "request")
    port = Port(db)
    execute = port.execute

    def crash(*args):
        execute(*args)
        raise SystemExit("execution returned but output CAS has not committed")

    port.execute = crash
    with pytest.raises(SystemExit):
        WorkerLoop(
            db, port, owner="first", coordinator_ttl=10, attempt_ttl=3
        ).run_once()
    assert db.get_job("job")["units"][0]["output"] is None
    port.execute = execute
    reopened = SQLiteControlPlane(
        path, clock=lambda: now[0], authorization_reader=lambda _: auth[0]
    )
    try:
        port.control = reopened
        takeover = WorkerLoop(
            reopened, port, owner="second", coordinator_ttl=10, attempt_ttl=3
        )
        now[0] = 105
        takeover.run_once()
        assert port.executions == [1]
        now[0] = 111
        for _ in range(3):
            takeover.run_once()
        assert port.executions == [1, 2]
        assert port.signatures == 1
        assert (
            reopened.db.execute("SELECT phase FROM workflow_queue").fetchone()[0]
            == "settled"
        )
    finally:
        reopened.close()


@pytest.mark.parametrize(
    "boundary",
    ["output", "receipt_pending", "receipt_finalized", "settled"],
)
def test_restart_after_external_effect_before_phase_commit(
    plane, boundary, monkeypatch
):
    db, now, auth, path = plane
    db.submit_job(spec(), "request")
    port = Port(db)
    loop = WorkerLoop(db, port, owner="first", coordinator_ttl=10, attempt_ttl=3)
    original = loop._phase
    interrupted = []

    def crash(epoch, job, unit, phase, **fields):
        if phase == boundary and not interrupted:
            interrupted.append(phase)
            raise SystemExit("crash before workflow cursor commit")
        return original(epoch, job, unit, phase, **fields)

    monkeypatch.setattr(loop, "_phase", crash)
    with pytest.raises(SystemExit):
        for _ in range(3):
            loop.run_once()
    assert interrupted == [boundary]
    # Output CAS is durable even if the following queue update never committed.
    assert db.get_job("job")["units"][0]["output"] == O
    now[0] += 11
    reopened = SQLiteControlPlane(
        path, clock=lambda: now[0], authorization_reader=lambda _: auth[0]
    )
    try:
        port.control = reopened
        restart = WorkerLoop(
            reopened, port, owner="second", coordinator_ttl=10, attempt_ttl=3
        )
        for _ in range(3):
            restart.run_once()
        assert (
            reopened.db.execute("SELECT phase FROM workflow_queue").fetchone()[0]
            == "settled"
        )
        assert port.executions == [1]
        assert all(intent == port.remote_receipt for intent in port.deliveries)
        # A journal-backed signer must handle this one repeat request; the port
        # fixture models identical bytes, not independent real signing evidence.
        assert port.signatures == (2 if boundary == "receipt_pending" else 1)
    finally:
        reopened.close()


@pytest.mark.parametrize("outcome", ["rejected", "inconclusive"])
def test_nonpass_output_survives_restart_without_signing_or_reexecution(plane, outcome):
    db, now, auth, path = plane
    db.submit_job(spec(), "request")
    port = Port(db)
    port.verify = lambda job, unit, output: VerificationObservation(
        job, unit, output, "verify-v1", H, outcome
    )
    WorkerLoop(db, port, owner="first", coordinator_ttl=10, attempt_ttl=3).run_once()
    now[0] += 11
    reopened = SQLiteControlPlane(
        path, clock=lambda: now[0], authorization_reader=lambda _: auth[0]
    )
    try:
        port.control = reopened
        restart = WorkerLoop(
            reopened, port, owner="second", coordinator_ttl=10, attempt_ttl=3
        )
        for _ in range(3):
            restart.run_once()
        assert port.executions == [1]
        assert port.signatures == 0
        assert port.deliveries == []
        row = reopened.db.execute("SELECT phase,receipt FROM workflow_queue").fetchone()
        assert row["phase"] == (
            "verification_failed" if outcome == "rejected" else "inconclusive"
        )
        assert row["receipt"] is None
    finally:
        reopened.close()


@pytest.mark.parametrize("legacy_cancelled", [False, True])
@pytest.mark.parametrize("initially_unavailable", [False, True])
def test_cancel_before_local_authorization_retains_financial_reconciliation(
    plane, initially_unavailable, legacy_cancelled
):
    db, now, auth, path = plane
    db.submit_job(spec(), "request")
    db.cancel_job("job")
    port = Port(db)
    finalized = [False]
    reconciliations = []

    def reconcile(job, unit):
        reconciliations.append((job, unit))
        if initially_unavailable and not finalized[0]:
            raise ConnectionError("finalized chain temporarily unavailable")
        return finalized[0]

    if legacy_cancelled:
        # Reproduce the old terminal cursor through the existing local-only path.
        port.reconcile_settlement = None
        WorkerLoop(
            db, port, owner="first", coordinator_ttl=10, attempt_ttl=3
        ).run_once()
        assert (
            db.db.execute("SELECT phase FROM workflow_queue").fetchone()[0]
            == "cancelled"
        )
    port.reconcile_settlement = reconcile
    loop = WorkerLoop(db, port, owner="first", coordinator_ttl=10, attempt_ttl=3)
    loop.run_once()
    assert db.db.execute("SELECT phase FROM workflow_queue").fetchone()[0] not in (
        "settled",
        "cancelled",
    )
    assert port.executions == [] and port.prepare_calls == 0
    now[0] += 11
    reopened = SQLiteControlPlane(
        path, clock=lambda: now[0], authorization_reader=lambda _: auth[0]
    )
    try:
        port.control = reopened
        finalized[0] = (
            True  # Explicit fake chain timeout/finalization, not a live proof.
        )
        WorkerLoop(reopened, port, owner="takeover").run_once()
        assert len(reconciliations) == 2
        assert (
            reopened.db.execute("SELECT phase FROM workflow_queue").fetchone()[0]
            == "settled"
        )
        assert port.executions == [] and port.signatures == 0
    finally:
        reopened.close()
