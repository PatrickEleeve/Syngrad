from dataclasses import replace
import pytest
from flchain_fl.compute import (
    JobSpec,
    LogicalTask,
    ResourceProfile,
    FinalizedAuthorization,
    SQLiteControlPlane,
    Conflict,
)

H = "sha256:" + "a" * 64
O = "sha256:" + "b" * 64


def spec(**changes):
    base = JobSpec(
        "job",
        "tenant",
        (LogicalTask("unit"),),
        "verify-v1",
        H,
        (H,),
        "schema-v1",
        ResourceProfile(1, 128),
        ("island",),
        "identified",
        10,
        "drain",
        "bounded",
    )
    return replace(base, **changes)


@pytest.fixture
def plane(tmp_path):
    now = [100]
    auth = [
        FinalizedAuthorization(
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
    db = SQLiteControlPlane(
        tmp_path / "state.db",
        clock=lambda: now[0],
        authorization_reader=lambda _: auth[0],
    )
    yield db, now, auth, tmp_path / "state.db"
    db.close()


def ready(plane):
    db, now, auth, path = plane
    db.submit_job(spec(), "request")
    epoch = db.acquire_coordinator("a", 10)
    db.authorize_unit("a", epoch, "job", "unit", "r")
    return db, epoch


def test_dag_and_contract_validation():
    with pytest.raises(ValueError):
        spec(tasks=(LogicalTask("unit", ("unit",)),))
    with pytest.raises(ValueError):
        spec(tasks=(LogicalTask("unit", ("missing",)),))
    with pytest.raises(ValueError):
        spec(budget_raw=True)
    with pytest.raises(ValueError):
        spec(version=2)
    with pytest.raises(ValueError):
        spec(inputs=("mutable/path",))


def test_idempotency_survives_restart_and_events_are_atomic(plane):
    db, now, auth, path = plane
    assert db.submit_job(spec(), "request") == "job"
    assert db.submit_job(spec(), "request") == "job"
    with pytest.raises(Conflict):
        db.submit_job(spec(budget_raw=9), "request")
    other = SQLiteControlPlane(
        path, clock=lambda: now[0], authorization_reader=lambda _: auth[0]
    )
    assert other.submit_job(spec(), "request") == "job"
    assert len(other.pending_events()) == 1
    other.acknowledge_event(other.pending_events()[0]["id"])
    assert db.pending_events() == []
    other.close()


def test_fencing_retry_and_immutable_output(plane):
    db, epoch = ready(plane)
    attempt = db.start_attempt("a", epoch, "job", "unit", 5)
    plane[1][0] = 111
    newer = db.acquire_coordinator("b", 10)
    with pytest.raises(PermissionError):
        db.publish_output("a", epoch, "job", "unit", attempt, 3, O)
    attempt2 = db.start_attempt("b", newer, "job", "unit", 5)
    assert attempt2 == 2
    with pytest.raises(PermissionError):
        db.publish_output("b", newer, "job", "unit", attempt2, 2, O)
    db.publish_output("b", newer, "job", "unit", attempt2, 3, O)
    db.publish_output("b", newer, "job", "unit", attempt2, 3, O)
    with pytest.raises(Conflict):
        db.publish_output("b", newer, "job", "unit", attempt2, 3, H)
    assert (
        len([e for e in db.pending_events() if e["event"] == "output_published"]) == 1
    )
    unit = db.get_job("job")["units"][0]
    assert unit["verification"] == "pending"
    assert unit["settlement"] == "authorized"


def test_finality_fails_closed_and_budget_is_not_expanded(plane):
    db, now, auth, path = plane
    db.submit_job(spec(), "request")
    e = db.acquire_coordinator("a", 10)
    auth[0] = replace(auth[0], finalized=False)
    with pytest.raises(PermissionError):
        db.authorize_unit("a", e, "job", "unit", "r")
    auth[0] = replace(auth[0], finalized=True, maximum_raw=11)
    with pytest.raises(Conflict):
        db.authorize_unit("a", e, "job", "unit", "r")
    assert len(db.pending_events()) == 1


def test_cancel_drains_authorized_unit_but_blocks_new(plane):
    db, e = ready(plane)
    db.cancel_job("job")
    db.start_attempt("a", e, "job", "unit", 5)
    assert db.get_job("job")["state"] == "draining"
    with pytest.raises(Conflict):
        db.authorize_unit("a", e, "job", "unit", "r")


def test_expired_finality_and_lease_prevent_execution(plane):
    db, e = ready(plane)
    db.start_attempt("a", e, "job", "unit", 2)
    with pytest.raises(Conflict):
        db.start_attempt("a", e, "job", "unit", 2)
    plane[1][0] = 103
    with pytest.raises(PermissionError):
        db.publish_output("a", e, "job", "unit", 1, 3, O)
    plane[1][0] = 132
    e = db.acquire_coordinator("a", 10)
    with pytest.raises(PermissionError):
        db.start_attempt("a", e, "job", "unit", 2)


def test_wrong_job_and_expired_chain_height_rejected(plane):
    db, now, auth, path = plane
    db.submit_job(spec(), "request")
    e = db.acquire_coordinator("a", 10)
    auth[0] = replace(auth[0], job_id="other")
    with pytest.raises(PermissionError):
        db.authorize_unit("a", e, "job", "unit", "r")
    auth[0] = replace(auth[0], job_id="job", finalized_head=1001)
    with pytest.raises(PermissionError):
        db.authorize_unit("a", e, "job", "unit", "r")


def test_replacement_waits_for_all_payment_rights_and_preserves_spend(plane):
    db, e = ready(plane)
    auth = plane[2]
    auth[0] = replace(auth[0], accepts_receipts=False, pending_payment=True)
    with pytest.raises(Conflict):
        db.drain_unit("a", e, "job", "unit")
    auth[0] = replace(
        auth[0],
        pending_payment=False,
        terminal=True,
        payment_rights_extinguished=True,
        settled_charge_raw=2,
    )
    db.drain_unit("a", e, "job", "unit")
    auth[0] = replace(
        auth[0],
        reservation_id="r2",
        generation=4,
        maximum_raw=9,
        accepts_receipts=True,
        terminal=False,
        payment_rights_extinguished=False,
        settled_charge_raw=0,
    )
    with pytest.raises(Conflict):
        db.authorize_unit("a", e, "job", "unit", "r2")
    auth[0] = replace(auth[0], maximum_raw=8)
    db.authorize_unit("a", e, "job", "unit", "r2")
    assert db.get_job("job")["units"][0]["spent_raw"] == "2"


def test_finality_refresh_and_dag_dependency_acceptance(plane):
    from flchain_fl.compute import VerificationObservation

    db, now, auth, path = plane
    contract = spec(tasks=(LogicalTask("unit"), LogicalTask("next", ("unit",))))
    auth[0] = replace(auth[0], maximum_raw=5, job_spec_hash=contract.spec_hash)
    db.submit_job(contract, "request")
    e = db.acquire_coordinator("a", 100)
    db.authorize_unit("a", e, "job", "unit", "r")
    now[0] = 140
    auth[0] = replace(
        auth[0], observed_at=140, finalized_block_hash=O, finalized_head=901
    )
    attempt = db.start_attempt("a", e, "job", "unit", 5)
    db.publish_output("a", e, "job", "unit", attempt, 3, O)
    with pytest.raises(PermissionError):
        db.verify_output("a", e, "job", "unit")
    db.verification_reader = lambda j, u: VerificationObservation(
        j, u, O, "verify-v1", H, "accepted"
    )
    db.verify_output("a", e, "job", "unit")
    auth[0] = replace(auth[0], reservation_id="r2", unit_id="next")
    db.authorize_unit("a", e, "job", "next", "r2")
    assert db.start_attempt("a", e, "job", "next", 5) == 1


def test_repeated_frozen_finalized_head_does_not_renew_freshness(plane):
    db, e = ready(plane)
    plane[1][0] = 140
    e = db.acquire_coordinator("a", 10)
    plane[2][0] = replace(plane[2][0], observed_at=140)
    with pytest.raises(PermissionError, match="stopped advancing"):
        db.start_attempt("a", e, "job", "unit", 5)


def test_authorize_unit_enforces_strict_generation_monotonicity(plane):
    db, e = ready(plane)
    auth = plane[2]
    auth[0] = replace(
        auth[0],
        accepts_receipts=False,
        terminal=True,
        payment_rights_extinguished=True,
    )
    db.drain_unit("a", e, "job", "unit")
    # Same or lower generation with a new reservation_id must be rejected.
    for bad_gen in (2, 3):
        auth[0] = replace(
            auth[0],
            reservation_id=f"r-bad-{bad_gen}",
            generation=bad_gen,
            accepts_receipts=True,
            terminal=False,
            payment_rights_extinguished=False,
        )
        with pytest.raises(Conflict, match="strictly exceed"):
            db.authorize_unit("a", e, "job", "unit", f"r-bad-{bad_gen}")


def test_receive_admission_verifies_derivation_and_rejects_bogus_generation(plane):
    from flchain_fl.compute_api import Quote, admission_event, namespaced_id

    db, now, auth, path = plane
    internal_job = namespaced_id("tenant", "job", "job")
    db.submit_job(spec(job_id=internal_job), "req-adm")
    q2 = Quote(
        "tenant",
        "job",
        "unit",
        {
            "generation": 2,
            "quote_hash": "0x" + "12" * 32,
            "input_manifest_hash": "0x" + "34" * 32,
        },
    )
    ev2 = admission_event(q2)
    # Tampered reservation_id must be rejected.
    bad_rid = {**ev2, "reservation_id": "0x" + "99" * 32}
    with pytest.raises(ValueError, match="reservation_id"):
        db.receive_admission(bad_rid["event_id"], bad_rid)
    # Valid gen 2 admission accepted.
    db.receive_admission(ev2["event_id"], ev2)
    # Retrograde gen 1 admission must be rejected.
    q1 = Quote(
        "tenant",
        "job",
        "unit",
        {
            "generation": 1,
            "quote_hash": "0x" + "56" * 32,
            "input_manifest_hash": "0x" + "34" * 32,
        },
    )
    ev1 = admission_event(q1)
    with pytest.raises(Conflict, match="precedes"):
        db.receive_admission(ev1["event_id"], ev1)


def test_cancel_job_guards_active_leases_and_mutators_support_fencing(plane):
    db, now, auth, path = plane
    epoch = db.acquire_coordinator("leader", 20)
    with pytest.raises(PermissionError, match="stale"):
        db.submit_job(spec(), "req-fenced", owner="other", epoch=epoch)
    db.submit_job(spec(), "req-fenced", owner="leader", epoch=epoch)
    # Simulate an active unit execution lease without auth.
    db.db.execute(
        "UPDATE units SET lease_until=? WHERE job_id='job' AND unit_id='unit'",
        (now[0] + 50,),
    )
    with pytest.raises(PermissionError, match="stale"):
        db.cancel_job("job", owner="other", epoch=epoch)
    job = db.cancel_job("job", owner="leader", epoch=epoch)
    assert job["state"] == "draining"
