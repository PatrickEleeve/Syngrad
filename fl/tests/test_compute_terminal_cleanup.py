"""Exact terminal recovery with real inventory, service slots and artifact ACLs.

Only chain storage and failed execution are explicit test ports; all durable
control/drain/cleanup implementations and resource classes are production code.
"""

from dataclasses import replace

import pytest

from flchain_fl.compute import SQLiteControlPlane, DurableInventory
from flchain_fl.compute.admission import FinalizedAdmissionCache, ServiceCapacity
from flchain_fl.compute_artifacts import LocalArtifactStore
from flchain_fl.compute.service import WorkerLoop
from flchain_fl.compute_service_oci import ConfiguredOCIPort
from test_compute_resident_readmission import Resident, adopt
from test_compute_resident_readmission import resident as resident
from test_compute_control_inventory import profile, request
from test_compute_control import H

V = "0x" + "44" * 32
A = "0x" + "55" * 32


class Crash(BaseException):
    pass


def resources(c):
    original = c.chain.query

    def query(module, storage, params=(), block_hash=None):
        from types import SimpleNamespace

        if storage == "AuditChildren":
            return SimpleNamespace(value=[])
        if storage == "Roles":
            return SimpleNamespace(value=2 if params[0] == V else 3)
        if storage == "Liabilities":
            return SimpleNamespace(value=10 if params[0] == "provider" else 1)
        if storage == "Bonds":
            return SimpleNamespace(value=100)
        return original(module, storage, params, block_hash)

    c.chain.query = query
    c.chain.get_constant = lambda *a, **kw: 250000
    for quote in c.quotes.values():
        quote.terms.update(
            verifier=V, arbitrator=A, liability=10, verify_by=210, arbitrate_by=220
        )
    adopt(c, 1)
    chain_key = next(iter(c.chain.units))
    c.chain.units[chain_key].update(
        state="Reserved", verifier_liability=1, arbitrator_liability=1
    )
    c.chain.ledger["locked"] = 20
    c.loop.run_once()  # Explicit infrastructure failure, no output.
    b = c.port._binding(
        c.control.db.execute("SELECT job_id FROM jobs").fetchone()[0], "unit"
    )
    epoch = c.control.acquire_coordinator("resident", 60)
    cache = FinalizedAdmissionCache(
        c.control,
        c.chain,
        binding_reader=lambda r: c.port.bindings[r],
        clock=lambda: c.now[0],
    )
    for account, role in ((V, "verifier"), (A, "arbitrator")):
        cache.register_service(
            "resident", epoch, ServiceCapacity(account, role, 2, 1, H, 1000)
        )
    cache.refresh(b.reservation_id)
    inventory = DurableInventory(c.control, admission_reader=cache)
    inventory.register_node(
        "resident",
        epoch,
        profile(data_scopes=("tenant",), measured_at=100, measurement_ttl=1000),
    )
    gang = replace(
        request(replicas=1, data_scope="tenant"),
        job_id=b.spec.job_id,
        reservation_id=b.reservation_id,
        deadline=200,
    )
    inventory.reserve_gang("resident", epoch, gang, 30)
    c.port.inventory = inventory
    c.port.admission = cache
    c.port.artifacts = LocalArtifactStore(c.tmp_path / "evidence")
    artifact = c.port.artifacts.publish(
        b"evidence",
        tenant="tenant",
        readers=("verifier",),
        obligations=c.port._obligations(b),
        retain_until=100,
        safety_period=10,
    )
    c.port._track_artifact(b, artifact.manifest_hash)
    c.port.reconcile_settlement = lambda job, unit: (
        ConfiguredOCIPort.reconcile_settlement(c.port, job, unit)
    )
    c.now[0] = 103
    c.chain.units[chain_key]["state"] = "Refunded"
    return b, artifact, epoch


def reopen(c):
    artifact_root = c.port.artifacts.root
    c.port.artifacts.db.close()
    c.port.close()
    c.control.close()
    c.control = SQLiteControlPlane(
        c.path, clock=lambda: c.now[0], authorization_reader=lambda _: None
    )
    c.api.control = c.control
    c.port = Resident(c.control, c.chain, c.journal_path, c.now)
    c.port.inventory = DurableInventory(c.control, admission_reader=lambda _: None)
    c.port.admission = FinalizedAdmissionCache(
        c.control,
        c.chain,
        binding_reader=lambda r: c.port.bindings[r],
        clock=lambda: c.now[0],
    )
    c.port.artifacts = LocalArtifactStore(artifact_root)
    c.port.reconcile_settlement = lambda job, unit: (
        ConfiguredOCIPort.reconcile_settlement(c.port, job, unit)
    )
    c.loop = WorkerLoop(c.control, c.port, owner="resident", attempt_ttl=2)


@pytest.mark.parametrize(
    "boundary", ["drain", "inventory", "admission", "artifacts", "queue"]
)
def test_terminal_cleanup_reopens_after_each_committed_release_boundary(
    resident, monkeypatch, boundary
):
    c = resident
    b, artifact, epoch = resources(c)
    if boundary == "drain":
        target, name = c.control, "drain_unit"
    elif boundary == "inventory":
        target, name = c.port.inventory, "release_gang"
    elif boundary == "admission":
        target, name = c.port.admission, "release_terminal"
    elif boundary == "artifacts":
        target, name = c.port, "_close_artifacts"
    else:
        target, name = c.port, "reconcile_settlement"
    original = getattr(target, name)

    def interrupt(*args, **kwargs):
        original(*args, **kwargs)
        raise Crash("after durable " + boundary)

    monkeypatch.setattr(target, name, interrupt)
    with pytest.raises(Crash):
        c.loop.run_once()
    assert c.control._unit(b.spec.job_id, b.unit_id)["auth"] is None
    assert (
        c.control.db.execute("SELECT phase FROM workflow_queue").fetchone()[0]
        != "settled"
    )
    # A real process loses all dictionaries and open connections. Reconstruct
    # them solely from durable intent/admission/workflow identities.
    reopen(c)
    c.loop.run_once()
    c.loop.run_once()
    assert (
        c.control.db.execute("SELECT phase FROM workflow_queue").fetchone()[0]
        == "settled"
    )
    assert (
        c.control.db.execute(
            "SELECT released FROM resource_leases WHERE reservation_id=?",
            (b.reservation_id,),
        ).fetchone()[0]
        == 1
    )
    assert c.control.db.execute("SELECT COUNT(*) FROM service_slots").fetchone()[0] == 0
    assert (
        c.control.db.execute("SELECT state FROM service_terminal_cleanups").fetchone()[
            0
        ]
        == "done"
    )
    assert not c.port.artifacts.db.execute(
        "SELECT 1 FROM obligations WHERE artifact=?", (artifact.manifest_hash,)
    ).fetchone()
    assert c.port.executions == [] and c.port.deliveries == []
    assert int(c.control._unit(b.spec.job_id, b.unit_id)["spent_raw"]) == 0
    c.port.artifacts.db.close()


def test_legacy_drain_commit_without_cleanup_intent_recovers_exact_workflow_scope(
    resident,
):
    c = resident
    b, artifact, epoch = resources(c)
    c.control.drain_unit("resident", epoch, b.spec.job_id, b.unit_id)
    assert not c.control.db.execute(
        "SELECT 1 FROM service_terminal_cleanups"
    ).fetchone()
    reopen(c)
    c.loop.run_once()
    assert (
        c.control.db.execute("SELECT phase FROM workflow_queue").fetchone()[0]
        == "settled"
    )
    assert c.control.db.execute("SELECT COUNT(*) FROM service_slots").fetchone()[0] == 0
    assert (
        c.control.db.execute("SELECT released FROM resource_leases").fetchone()[0] == 1
    )
    assert c.port.executions == [] and c.port.deliveries == []
    c.port.artifacts.db.close()


def test_related_audit_defers_only_evidence_and_pending_cleanup_is_polled_after_queue_settles(
    resident,
):
    from types import SimpleNamespace

    c = resident
    b, artifact, epoch = resources(c)
    original = c.chain.query
    child_state = ["Reserved"]

    def related(module, storage, params=(), block_hash=None):
        if storage == "AuditChildren":
            return SimpleNamespace(value=["child"])
        if storage == "Units" and params[1] == "child":
            return SimpleNamespace(value={"state": child_state[0]})
        return original(module, storage, params, block_hash)

    c.chain.query = related
    c.loop.run_once()
    assert (
        c.control.db.execute("SELECT phase FROM workflow_queue").fetchone()[0]
        == "settled"
    )
    assert (
        c.control.db.execute("SELECT state FROM service_terminal_cleanups").fetchone()[
            0
        ]
        == "pending"
    )
    assert c.control.db.execute("SELECT COUNT(*) FROM service_slots").fetchone()[0] == 0
    assert c.port.artifacts.db.execute(
        "SELECT 1 FROM obligations WHERE artifact=?", (artifact.manifest_hash,)
    ).fetchone()
    child_state[0] = "Refunded"
    c.loop.run_once()
    assert (
        c.control.db.execute("SELECT state FROM service_terminal_cleanups").fetchone()[
            0
        ]
        == "done"
    )
    assert not c.port.artifacts.db.execute(
        "SELECT 1 FROM obligations WHERE artifact=?", (artifact.manifest_hash,)
    ).fetchone()
    assert c.port.executions == [1] and c.port.deliveries == []
    c.port.artifacts.db.close()


def test_old_cleanup_cannot_drain_new_auth_settle_new_queue_or_release_new_services(
    resident, monkeypatch
):
    c = resident
    b, artifact, epoch = resources(c)
    original = c.control.drain_unit

    def interrupt(*args, **kwargs):
        original(*args, **kwargs)
        raise Crash("after old drain")

    monkeypatch.setattr(c.control, "drain_unit", interrupt)
    with pytest.raises(Crash):
        c.loop.run_once()
    monkeypatch.setattr(c.control, "drain_unit", original)
    adopt(c, 2)
    from flchain_fl.compute_api import chain_unit_id

    second_key = chain_unit_id("tenant", "job", "unit", 2)
    c.chain.units[second_key].update(
        state="Reserved", verifier_liability=1, arbitrator_liability=1
    )
    second = c.port._binding(b.spec.job_id, b.unit_id)
    c.port.admission.refresh(second.reservation_id)
    gang = replace(
        request(replicas=1, data_scope="tenant"),
        job_id=second.spec.job_id,
        reservation_id=second.reservation_id,
        deadline=200,
    )
    c.port.inventory.reserve_gang("resident", epoch, gang, 30)
    # Explicitly stage the other coordinator's legal new scope in the narrow
    # authorization-before-queue-consume window; no execution/payment occurs.
    c.port.prepare("resident", epoch, second.spec.job_id, second.unit_id)
    c.control.start_attempt("resident", epoch, second.spec.job_id, second.unit_id, 2)
    c.port._track_artifact(second, artifact.manifest_hash)
    auth = c.control._unit(second.spec.job_id, second.unit_id)["auth"]
    assert (
        c.control.db.execute("SELECT generation FROM workflow_queue").fetchone()[0] == 1
    )
    c.port.poll_terminal_cleanups("resident", epoch)
    assert c.control._unit(second.spec.job_id, second.unit_id)["auth"] == auth
    assert (
        c.control.db.execute(
            "SELECT released FROM resource_leases WHERE reservation_id=?",
            (b.reservation_id,),
        ).fetchone()[0]
        == 1
    )
    assert (
        c.control.db.execute(
            "SELECT released FROM resource_leases WHERE reservation_id=?",
            (second.reservation_id,),
        ).fetchone()[0]
        == 0
    )
    assert (
        c.control.db.execute(
            "SELECT COUNT(*) FROM service_slots WHERE reservation_id=?",
            (b.reservation_id,),
        ).fetchone()[0]
        == 0
    )
    assert (
        c.control.db.execute(
            "SELECT COUNT(*) FROM service_slots WHERE reservation_id=?",
            (second.reservation_id,),
        ).fetchone()[0]
        == 2
    )
    assert (
        c.control.db.execute("SELECT phase FROM workflow_queue").fetchone()[0]
        != "settled"
    )
    c.loop._consume(epoch)
    c.loop._phase(
        epoch,
        second.spec.job_id,
        second.unit_id,
        "executing",
        expected_scope=(second.reservation_id, second.generation),
    )
    queue = dict(c.control.db.execute("SELECT * FROM workflow_queue").fetchone())
    old = c.control.db.execute(
        "SELECT event_id FROM service_admissions WHERE generation=1"
    ).fetchone()[0]
    c.journal.db.execute("UPDATE api_admissions SET acked=0 WHERE event_id=?", (old,))
    c.port.poll_admissions("resident", epoch)
    assert c.port.reconcile_settlement(second.spec.job_id, second.unit_id) is False
    assert (
        dict(c.control.db.execute("SELECT * FROM workflow_queue").fetchone()) == queue
    )
    assert c.control._unit(second.spec.job_id, second.unit_id)["auth"] == auth
    assert c.port.executions == [1] and c.port.deliveries == []
    assert (
        c.port.artifacts.db.execute(
            "SELECT COUNT(*) FROM obligations WHERE artifact=?",
            (artifact.manifest_hash,),
        ).fetchone()[0]
        == 2
    )
    c.port.artifacts.db.close()


def test_persisted_cleanup_identity_does_not_replace_fresh_finalized_terminal_proof(
    resident,
):
    c = resident
    b, artifact, epoch = resources(c)
    c.port._record_terminal_cleanup(b)
    c.chain.finalized = False
    c.port.poll_terminal_cleanups("resident", epoch)
    assert c.control._unit(b.spec.job_id, b.unit_id)["auth"] is not None
    assert c.control.db.execute("SELECT COUNT(*) FROM service_slots").fetchone()[0] == 2
    assert (
        c.control.db.execute("SELECT released FROM resource_leases").fetchone()[0] == 0
    )
    c.chain.finalized = True
    c.chain.units[b.chain_unit_id]["state"] = "Disputed"
    c.port.poll_terminal_cleanups("resident", epoch)
    assert c.control._unit(b.spec.job_id, b.unit_id)["auth"] is not None
    assert (
        c.control.db.execute("SELECT state FROM service_terminal_cleanups").fetchone()[
            0
        ]
        == "pending"
    )
    assert c.control.db.execute("SELECT COUNT(*) FROM service_slots").fetchone()[0] == 2
    c.chain.units[b.chain_unit_id]["state"] = "Refunded"
    c.port.poll_terminal_cleanups("resident", epoch)
    assert (
        c.control.db.execute("SELECT state FROM service_terminal_cleanups").fetchone()[
            0
        ]
        == "done"
    )
    assert c.control.db.execute("SELECT COUNT(*) FROM service_slots").fetchone()[0] == 0
    c.port.artifacts.db.close()


def test_cleanup_attempt_is_durable_before_rpc_crash_and_next_scope_runs_fairly(
    resident,
):
    from flchain_fl.compute_api import chain_unit_id

    c = resident
    first, artifact, epoch = resources(c)
    c.port._record_terminal_cleanup(first)
    c.control.drain_unit("resident", epoch, first.spec.job_id, first.unit_id)
    adopt(c, 2)
    c.chain.units[chain_unit_id("tenant", "job", "unit", 2)].update(
        state="Refunded", verifier_liability=1, arbitrator_liability=1
    )
    payload = c.control.db.execute(
        "SELECT payload FROM service_admissions WHERE generation=2"
    ).fetchone()[0]
    import json

    second = c.port._remember_admission_binding(json.loads(payload))
    c.port._record_terminal_cleanup(second)
    original = c.control.authorization_reader

    def crash_in_rpc(reservation):
        raise Crash("RPC worker died")

    c.control.authorization_reader = crash_in_rpc
    with pytest.raises(Crash):
        c.port.poll_terminal_cleanups("resident", epoch, limit=1)
    attempts = list(
        c.control.db.execute(
            "SELECT reservation_id,visits FROM service_terminal_cleanups ORDER BY visits DESC"
        )
    )
    assert sorted(row[1] for row in attempts) == [0, 1]
    attempted = attempts[0][0]
    c.control.authorization_reader = original
    reopen(c)
    c.port.poll_terminal_cleanups("resident", epoch, limit=1)
    untouched = c.control.db.execute(
        "SELECT state FROM service_terminal_cleanups WHERE reservation_id<>?",
        (attempted,),
    ).fetchone()[0]
    assert untouched == "done"
    assert (
        c.control.db.execute(
            "SELECT state FROM service_terminal_cleanups WHERE reservation_id=?",
            (attempted,),
        ).fetchone()[0]
        == "pending"
    )
    c.port.poll_terminal_cleanups("resident", epoch, limit=1)
    assert all(
        row[0] == "done"
        for row in c.control.db.execute("SELECT state FROM service_terminal_cleanups")
    )
    assert c.port.executions == [] and c.port.deliveries == []
    c.port.artifacts.db.close()
