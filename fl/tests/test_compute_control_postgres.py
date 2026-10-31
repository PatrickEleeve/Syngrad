"""Run with COMPUTE_TEST_POSTGRES_DSN against an isolated test database."""

from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
import os
import uuid
import pytest
from flchain_fl.compute import PostgreSQLControlPlane, Conflict
from test_compute_control import spec, H
from flchain_fl.compute import FinalizedAuthorization, LogicalTask


@pytest.fixture
def postgres():
    dsn = os.environ.get("COMPUTE_TEST_POSTGRES_DSN")
    if not dsn:
        pytest.skip("COMPUTE_TEST_POSTGRES_DSN not configured")
    psycopg = pytest.importorskip("psycopg")
    schema = "compute_test_" + uuid.uuid4().hex
    from psycopg import sql

    with psycopg.connect(dsn, autocommit=True) as conn:
        conn.execute(sql.SQL("CREATE SCHEMA {}").format(sql.Identifier(schema)))
    from psycopg.conninfo import make_conninfo

    isolated = make_conninfo(dsn, options=f"-c search_path={schema}")
    yield isolated
    with psycopg.connect(dsn, autocommit=True) as conn:
        conn.execute(sql.SQL("DROP SCHEMA {} CASCADE").format(sql.Identifier(schema)))


def make(dsn, contract=None):
    contract = contract or spec()

    def read(r):
        return FinalizedAuthorization(
            r,
            1,
            "p",
            "island",
            H,
            6,
            200,
            H,
            100,
            True,
            "job",
            r,
            contract.spec_hash,
            1000,
            900,
        )

    return PostgreSQLControlPlane(
        dsn, clock=lambda: 100, authorization_reader=read, require_inventory=False
    )


def test_concurrent_request_id_and_outbox_are_atomic(postgres):
    db = make(postgres)
    db.close()

    def submit(_):
        plane = make(postgres)
        try:
            return plane.submit_job(spec(), "same-request")
        finally:
            plane.close()

    with ThreadPoolExecutor(max_workers=4) as pool:
        assert list(pool.map(submit, range(8))) == ["job"] * 8
    db = make(postgres)
    assert len(db.pending_events()) == 1
    assert db.get_job("job")["state"] == "active"
    db.close()


def test_concurrent_budget_and_fencing(postgres):
    contract = spec(tasks=(LogicalTask("a"), LogicalTask("b")))
    db = make(postgres, contract)
    db.submit_job(contract, "r")
    epoch = db.acquire_coordinator("leader", 10)

    def authorize(unit):
        plane = make(postgres, contract)
        try:
            plane.authorize_unit("leader", epoch, "job", unit, unit)
            return "ok"
        except Conflict:
            return "budget"
        finally:
            plane.close()

    with ThreadPoolExecutor(max_workers=2) as pool:
        assert sorted(pool.map(authorize, ("a", "b"))) == ["budget", "ok"]
    assert len([e for e in db.pending_events() if e["event"] == "unit_authorized"]) == 1
    # A different session takes over only after lease expiry; previous epoch fails.
    newer = make(postgres, contract)
    newer.clock = lambda: 111
    next_epoch = newer.acquire_coordinator("replacement", 10)
    assert next_epoch > epoch
    with pytest.raises(PermissionError):
        db.authorize_unit("leader", epoch, "job", "a", "a")
    newer.close()
    db.close()


def test_rollback_and_authoritative_output_survive_reconnect(postgres):
    contract = spec(tasks=(LogicalTask("unit"),))
    db = make(postgres, contract)
    # Inject failure after the job and unit inserts but before COMMIT.
    original = db._event
    db._event = lambda *args, **kwargs: (_ for _ in ()).throw(RuntimeError("crash"))
    with pytest.raises(RuntimeError):
        db.submit_job(contract, "request")
    with pytest.raises(KeyError):
        db.get_job("job")
    assert db.pending_events() == []
    db._event = original
    db.submit_job(contract, "request")
    e = db.acquire_coordinator("leader", 10)
    db.authorize_unit("leader", e, "job", "unit", "unit")
    a = db.start_attempt("leader", e, "job", "unit", 5)
    db.close()

    def publish(output):
        plane = make(postgres, contract)
        try:
            plane.publish_output("leader", e, "job", "unit", a, 1, output)
            return "ok"
        except Conflict:
            return "immutable"
        finally:
            plane.close()

    output = "sha256:" + "b" * 64
    with ThreadPoolExecutor(max_workers=2) as pool:
        assert sorted(pool.map(publish, (H, output))) == ["immutable", "ok"]
    db = make(postgres, contract)
    assert db.get_job("job")["units"][0]["output"] in (H, output)
    assert (
        len(
            [
                event
                for event in db.pending_events()
                if event["event"] == "output_published"
            ]
        )
        == 1
    )
    db.close()


def test_real_postgres_gang_competition_and_all_or_none(postgres):
    from flchain_fl.compute import DurableInventory, AdmissionObservation
    from flchain_fl.compute_plan import InsufficientCapacity
    from test_compute_control_inventory import request, profile

    contract = spec(tasks=(LogicalTask("a"), LogicalTask("b")), budget_raw=20)
    db = make(postgres, contract)
    db.submit_job(contract, "request")
    epoch = db.acquire_coordinator("leader", 10)

    def admission(r):
        return AdmissionObservation(
            r, "job", r, "provider", 6, H, 100, 200, True, True, True, True, True
        )

    inventory = DurableInventory(db, admission_reader=admission)
    inventory.register_node("leader", epoch, profile())
    with pytest.raises(InsufficientCapacity):
        inventory.reserve_gang(
            "leader",
            epoch,
            request(unit_id="a", reservation_id="a", maximum_raw=6, replicas=3),
            10,
        )
    assert db.db.execute("SELECT COUNT(*) FROM resource_leases").fetchone()[0] == 0

    def reserve(unit):
        plane = make(postgres, contract)
        local = DurableInventory(plane, admission_reader=admission)
        try:
            local.reserve_gang(
                "leader",
                epoch,
                request(unit_id=unit, reservation_id=unit, maximum_raw=6),
                10,
            )
            return "ok"
        except InsufficientCapacity:
            return "capacity"
        finally:
            plane.close()

    with ThreadPoolExecutor(max_workers=2) as pool:
        assert sorted(pool.map(reserve, ("a", "b"))) == ["capacity", "ok"]
    assert db.db.execute("SELECT COUNT(*) FROM resource_leases").fetchone()[0] == 1
    assert (
        len(
            [
                event
                for event in db.pending_events()
                if event["event"] == "gang_reserved"
            ]
        )
        == 1
    )
    db.close()


def test_production_postgres_requires_inventory(postgres):
    db = make(postgres)
    db.submit_job(spec(), "request")
    epoch = db.acquire_coordinator("leader", 10)
    production = PostgreSQLControlPlane(
        postgres, clock=lambda: 100, authorization_reader=db.authorization_reader
    )
    with pytest.raises(PermissionError, match="requires durable inventory"):
        production.authorize_unit("leader", epoch, "job", "unit", "unit")
    production.close()
    db.close()


def test_postgres_audited_service_slots_compete_atomically(postgres):
    from flchain_fl.compute.admission import FinalizedAdmissionCache, ServiceCapacity
    from flchain_fl.compute_chain import AuthorizationBinding
    from test_compute_control_admission import Chain, X, Y, Z, V, A

    contract = replace(
        spec(),
        job_id=X,
        tasks=(LogicalTask("unit"), LogicalTask("other")),
        budget_raw=20,
    )
    bindings = {}
    for unit, chain_id in (("unit", Y), ("other", Z)):
        binding = AuthorizationBinding(
            contract, unit, chain_id, 1, Z, Z, "island", Z, 200
        )
        bindings[binding.reservation_id] = binding
    db = make(postgres, contract)
    db.submit_job(contract, "request")
    epoch = db.acquire_coordinator("leader", 100)
    cache = FinalizedAdmissionCache(
        db, Chain(contract), binding_reader=bindings.get, clock=lambda: 100
    )
    for account, role in ((V, "verifier"), (A, "arbitrator")):
        cache.register_service(
            "leader", epoch, ServiceCapacity(account, role, 1, 1, H, 200)
        )

    def refresh(reservation_id):
        plane = make(postgres, contract)
        local = FinalizedAdmissionCache(
            plane, Chain(contract), binding_reader=bindings.get, clock=lambda: 100
        )
        try:
            local.refresh(reservation_id)
            return "ok"
        except Conflict:
            return "capacity"
        finally:
            plane.close()

    with ThreadPoolExecutor(max_workers=2) as pool:
        assert sorted(pool.map(refresh, bindings)) == ["capacity", "ok"]
    assert db.db.execute("SELECT COUNT(*) FROM service_slots").fetchone()[0] == 2
    assert db.db.execute("SELECT COUNT(*) FROM admission_cache").fetchone()[0] == 1
    db.close()
