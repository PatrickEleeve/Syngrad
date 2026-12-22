from dataclasses import replace
import pytest
from flchain_fl.compute import (
    AdmissionObservation,
    DurableInventory,
    GangRequest,
    NodeProfile,
    Conflict,
)
from flchain_fl.compute_plan import InsufficientCapacity
import test_compute_control as control_tests
from test_compute_control import spec, H


@pytest.fixture
def plane(tmp_path):
    """Reuse the control fixture without an import shadowed by test arguments."""
    yield from control_tests.plane.__wrapped__(tmp_path)


def request(**changes):
    base = GangRequest(
        "job",
        "unit",
        "r",
        "provider",
        "island",
        "amd64",
        2,
        1,
        128,
        0,
        "",
        0,
        "eu",
        1,
        "verify-v1",
        "data",
        H,
        10,
        200,
    )
    return replace(base, **changes)


def profile(**changes):
    base = NodeProfile(
        "node",
        "island",
        "provider",
        "amd64",
        2,
        256,
        0,
        "",
        0,
        "eu",
        1,
        ("verify-v1",),
        ("data",),
        (H,),
        100,
        100,
        "fabric",
        100,
        100,
    )
    return replace(base, **changes)


def setup(plane):
    db, now, auth, path = plane
    db.submit_job(spec(), "request")
    e = db.acquire_coordinator("a", 100)
    admission = [
        AdmissionObservation(
            "r",
            "job",
            "unit",
            "provider",
            10,
            H,
            100,
            200,
            True,
            True,
            True,
            True,
            True,
        )
    ]
    inventory = DurableInventory(db, admission_reader=lambda _: admission[0])
    inventory.register_node("a", e, profile())
    return db, e, inventory, admission


def test_gang_atomic_capacity_and_release(plane):
    db, e, inventory, admission = setup(plane)
    with pytest.raises(InsufficientCapacity):
        inventory.reserve_gang("a", e, request(replicas=3), 10)
    assert db.db.execute("SELECT COUNT(*) FROM resource_leases").fetchone()[0] == 0
    assert inventory.reserve_gang("a", e, request(), 10) == {"node": 2}
    assert inventory.reserve_gang("a", e, request(), 10) == {"node": 2}
    inventory.release_gang("a", e, "r")
    assert inventory.reserve_gang("a", e, request(), 10) == {"node": 2}


def test_expired_gang_after_finality_requires_same_contract_rereservation(plane):
    db, e, inventory, admission = setup(plane)
    inventory.reserve_gang("a", e, request(), 2)
    plane[1][0] = 103
    with pytest.raises(Conflict, match="expired"):
        db.authorize_unit("a", e, "job", "unit", "r")
    with pytest.raises(Conflict, match="immutable"):
        inventory.reserve_gang("a", e, request(replicas=1), 5)
    inventory.reserve_gang("a", e, request(), 5)
    db.authorize_unit("a", e, "job", "unit", "r")
    db.start_attempt("a", e, "job", "unit", 20)
    assert db.get_job("job")["units"][0]["lease_until"] == 108
    with pytest.raises(Conflict, match="running"):
        inventory.release_gang("a", e, "r")


def test_stale_measurements_and_admission_fail_closed(plane):
    db, e, inventory, admission = setup(plane)
    inventory.register_node("a", e, profile(measured_at=0, measurement_ttl=1))
    with pytest.raises(InsufficientCapacity):
        inventory.reserve_gang("a", e, request(), 5)
    inventory.register_node("a", e, profile(topology_measured_at=0, topology_ttl=1))
    inventory.register_node(
        "a", e, profile(node_id="node2", topology_measured_at=0, topology_ttl=1)
    )
    with pytest.raises(InsufficientCapacity):
        inventory.reserve_gang("a", e, request(replicas=3), 5)
    admission[0] = replace(admission[0], liability_reserved=False)
    with pytest.raises(PermissionError):
        inventory.reserve_gang("a", e, request(), 5)


def test_per_device_gpu_memory_is_not_pooled(plane):
    db, e, inventory, admission = setup(plane)
    inventory.register_node(
        "a", e, profile(gpu_count=2, gpu_model="A", gpu_memory_mib=16)
    )
    with pytest.raises(InsufficientCapacity):
        inventory.reserve_gang(
            "a", e, request(gpus_per_replica=1, gpu_model="A", gpu_memory_mib=32), 5
        )


def test_finality_rechecks_admission_and_measurements(plane):
    db, e, inventory, admission = setup(plane)
    inventory.register_node("a", e, profile(measurement_ttl=5))
    inventory.reserve_gang("a", e, request(), 30)
    admission[0] = replace(admission[0], verifier_capacity_reserved=False)
    with pytest.raises(PermissionError):
        db.authorize_unit("a", e, "job", "unit", "r")
    admission[0] = replace(admission[0], verifier_capacity_reserved=True)
    plane[1][0] = 106
    with pytest.raises(Conflict, match="measurements"):
        db.authorize_unit("a", e, "job", "unit", "r")
    assert db.get_job("job")["units"][0]["auth"] is None


def test_resource_horizon_does_not_extend_admission_freshness(plane):
    db, e, inventory, admission = setup(plane)
    admission[0] = replace(admission[0], expires_at=130, resource_until=180)
    inventory.reserve_gang("a", e, request(), 90)
    row = db.db.execute(
        "SELECT expires FROM resource_leases WHERE reservation_id='r'"
    ).fetchone()
    assert row[0] == 180  # Service cutoff, not the 30-second snapshot cache.
    plane[1][0] = 131
    with pytest.raises(PermissionError, match="admission required"):
        inventory.reserve_gang("a", e, request(), 90)
    admission[0] = replace(admission[0], observed_at=131, expires_at=161)
    assert inventory.reserve_gang("a", e, request(), 90) == {"node": 2}
    assert (
        db.db.execute(
            "SELECT expires FROM resource_leases WHERE reservation_id='r'"
        ).fetchone()[0]
        == 180
    )


def test_leased_node_allows_measured_at_refresh_but_rejects_capacity_change(plane):
    db, e, inventory, admission = setup(plane)
    inventory.register_node("a", e, profile(measurement_ttl=10))
    inventory.reserve_gang("a", e, request(), 60)
    # Capacity change under an active lease is still forbidden.
    with pytest.raises(Conflict, match="active resource leases"):
        inventory.register_node("a", e, profile(cpus=1, measurement_ttl=10))
    # Regressing measured_at is forbidden.
    with pytest.raises(Conflict, match="active resource leases"):
        inventory.register_node("a", e, profile(measured_at=99, measurement_ttl=10))
    # Monotonic measurement refresh on the leased node succeeds.
    plane[1][0] = 108
    inventory.register_node("a", e, profile(measured_at=108, measurement_ttl=30))
    admission[0] = replace(admission[0], observed_at=108, expires_at=200)
    plane[2][0] = replace(plane[2][0], observed_at=108)
    db.authorize_unit("a", e, "job", "unit", "r")
