"""Resident generation lifecycle using production API/journal/control/binding code.

Chain storage, execution and verification are explicit trusted test ports. No
caller manually prepares, authorizes or inserts a new immutable binding.
"""

from dataclasses import asdict
import hashlib
import json
from types import SimpleNamespace

import pytest

from flchain_fl.compute import SQLiteControlPlane, VerificationObservation, Conflict
from flchain_fl.compute.service import WorkerLoop
from flchain_fl.compute_api import (
    ComputeAPI,
    Principal,
    Quote,
    IdempotencyJournal,
    chain_unit_id,
    namespaced_id,
)
from flchain_fl.compute_chain import FinalizedAuthorizationReader, Submission
from flchain_fl.compute_service_oci import ConfiguredOCIPort
from test_compute_control import spec, H, O


class Native:
    def __init__(self, now):
        self.now = now
        self.units = {}
        self.ledger = None
        self.finalized = True
        self.reserves = 0

    def is_customer(self, ledger):
        return True

    def create_job(self, job, spec_hash, budget):
        self.ledger = {"spec_hash": spec_hash, "available": budget, "cancelled": False}
        return Submission("0xfund")

    def reserve(self, job, unit, terms):
        self.reserves += 1
        self.units[unit] = {"terms": dict(terms), "state": "Offered"}
        return Submission("0xreserve" + str(self.reserves))

    def snapshot(self, job, units=()):
        return {
            "finalized": self.finalized,
            "block_hash": "0x" + f"{self.now[0]:064x}",
            "ledger": self.ledger,
            "units": {u: self.units.get(u) for u in units},
        }

    def get_chain_finalised_head(self):
        return "0x" + f"{self.now[0]:064x}" if self.finalized else None

    def get_block_number(self, block):
        return self.now[0]

    def query(self, module, storage, params=(), block_hash=None):
        if storage == "Now":
            value = self.now[0] * 1000
        elif storage == "Jobs":
            value = self.ledger
        elif storage == "Units":
            value = self.units.get(params[1])
        elif storage == "Providers":
            value = ["0x" + "ab" * 32, "payee", "0x" + "ef" * 32, "0x" + "cd" * 32]
        else:
            raise KeyError(storage)
        return SimpleNamespace(value=value)


class Resident(ConfiguredOCIPort):
    def __init__(self, control, chain, path, now):
        self.control = control
        self.relayer = chain
        self.substrate = chain
        self.bindings = {}
        self.units = {}
        self.clock = lambda: now[0]
        self.admission_source = IdempotencyJournal(path)
        self.prepares = []
        self.executions = []
        self.deliveries = []
        self._owner = self._epoch = None
        control.authorization_reader = FinalizedAuthorizationReader(
            chain, binding_reader=lambda r: self.bindings[r], clock=self.clock
        )

    def prepare(self, owner, epoch, job, unit):
        b = self._binding(job, unit)
        self.prepares.append(b.generation)
        self.control.authorize_unit(owner, epoch, job, unit, b.reservation_id)

    def execute(self, job, unit, attempt, until):
        generation = self._binding(job, unit).generation
        self.executions.append(generation)
        if generation == 1:
            raise ConnectionError("infrastructure stopped without output")
        return O

    def verify(self, job, unit, output):
        return VerificationObservation(job, unit, output, "verify-v1", H, "accepted")

    def receipt_intent(self, job, unit, output):
        b = self._binding(job, unit)
        return {
            "receipt": {
                "job_id": job,
                "reservation_id": b.reservation_id,
                "generation": b.generation,
            },
            "output": output,
            "signature": "explicit-test-signature",
        }

    def deliver_receipt(self, intent):
        self.deliveries.append(intent)
        b = self.bindings[intent["receipt"]["reservation_id"]]
        self.relayer.units[b.chain_unit_id]["state"] = "Paid"
        return True

    def reconcile_settlement(self, job, unit):
        b = self._binding(job, unit)
        value = self.relayer.units[b.chain_unit_id]
        if value["state"] == "Reserved" and self.clock() > value["terms"]["submit_by"]:
            value["state"] = "Refunded"
            return False
        if value["state"] in ("Paid", "Refunded"):
            self.control.drain_unit(self._owner, self._epoch, job, unit)
            return True
        return False


@pytest.fixture
def resident(tmp_path):
    now = [100]
    chain = Native(now)
    path = tmp_path / "control.sqlite"
    journal_path = tmp_path / "api.sqlite"
    control = SQLiteControlPlane(
        path, clock=lambda: now[0], authorization_reader=lambda _: None
    )
    journal = IdempotencyJournal(journal_path)
    quotes = {}
    for g in (1, 2, 3):
        terms = {
            "generation": g,
            "quote_hash": "0x" + hashlib.sha256(str(g).encode()).hexdigest(),
            "image_digest": "0x" + spec().image_digest[7:],
            "input_manifest_hash": "0x" + "34" * 32,
            "price": 10,
            "submit_by": 102 if g == 1 else 200,
            "provider": "provider",
            "signing_key": "0x" + "ab" * 32,
            "beneficiary": "payee",
            "service": "Compute",
            "parent_unit": None,
            "required_audits": 0,
        }
        quotes[str(g)] = Quote(
            "tenant",
            "job",
            "unit",
            terms,
            {
                "island_id": "island",
                "island_hash": "0x" + "cd" * 32,
                "submit_until": 102 if g == 1 else 200,
            },
        )
    api = ComputeAPI(
        control=control,
        authenticate=lambda _: Principal(
            "tenant", "customer", frozenset({"compute:write", "compute:read"})
        ),
        settlement_for=lambda _: chain,
        quote_reader=lambda tenant, key: quotes[key],
        journal=journal,
    )
    assert (
        api.handle(
            "POST",
            "/v1/jobs",
            {},
            {"spec": asdict(spec()), "client_request_id": "create"},
        )[0]
        == 202
    )
    port = Resident(control, chain, journal_path, now)
    loop = WorkerLoop(control, port, owner="resident", attempt_ttl=2)
    value = SimpleNamespace(
        control=control,
        chain=chain,
        api=api,
        journal=journal,
        port=port,
        loop=loop,
        now=now,
        path=path,
        journal_path=journal_path,
        quotes=quotes,
        tmp_path=tmp_path,
    )
    yield value
    value.port.close()
    value.control.close()
    value.journal.close()


def adopt(c, g):
    answer = c.api.handle(
        "POST",
        "/v1/quotes/accept",
        {},
        {"job_id": "job", "quote_id": str(g), "client_request_id": "adopt-" + str(g)},
    )
    assert answer[0] == 202, answer
    return answer


def end_first(c):
    adopt(c, 1)
    key = chain_unit_id("tenant", "job", "unit", 1)
    c.chain.units[key]["state"] = "Reserved"
    assert c.loop.run_once().waiting == 1
    assert (
        c.control._unit(namespaced_id("tenant", "job", "job"), "unit")["output"] is None
    )
    c.now[0] = 103
    c.loop.run_once()
    c.loop.run_once()
    assert (
        c.control.db.execute("SELECT phase FROM workflow_queue").fetchone()[0]
        == "settled"
    )
    assert (
        c.control._unit(namespaced_id("tenant", "job", "job"), "unit")["auth"] is None
    )


def test_same_resident_loop_api_only_rebook_executes_then_old_cached_event_cannot_wake(
    resident,
):
    c = resident
    end_first(c)
    adopt(c, 2)
    second = chain_unit_id("tenant", "job", "unit", 2)
    c.chain.units[second]["state"] = "Reserved"
    assert c.loop.run_once().progressed == 1
    row = c.control.db.execute("SELECT * FROM workflow_queue").fetchone()
    assert (row["generation"], row["phase"]) == (2, "settled")
    assert c.port.executions == [1, 2]
    assert all(d["receipt"]["generation"] == 2 for d in c.port.deliveries)
    snapshot = c.control.db.execute(
        "SELECT snapshot FROM workflow_queue_history"
    ).fetchone()[0]
    assert json.loads(snapshot)["generation"] == 1
    assert adopt(c, 1)[0] == 202
    # Recreate a lost source ACK for the old generation. Its stable event may
    # redeliver after gen2 is already paid, without reverting the durable target.
    old_event = c.control.db.execute(
        "SELECT event_id FROM service_admissions WHERE generation=1"
    ).fetchone()[0]
    c.journal.db.execute(
        "UPDATE api_admissions SET acked=0 WHERE event_id=?", (old_event,)
    )
    before = dict(c.control.db.execute("SELECT * FROM workflow_queue").fetchone())
    c.loop.run_once()
    assert (
        dict(c.control.db.execute("SELECT * FROM workflow_queue").fetchone()) == before
    )
    assert (
        c.control.db.execute(
            "SELECT MAX(generation) FROM service_admissions"
        ).fetchone()[0]
        == 2
    )
    assert c.port.executions == [1, 2] and c.chain.reserves == 2
    assert (
        c.control.db.execute("SELECT snapshot FROM workflow_queue_history").fetchone()[
            0
        ]
        == snapshot
    )


def test_control_commit_before_source_ack_crash_recovers_without_broadcast_or_manual_prepare(
    resident, monkeypatch
):
    c = resident
    end_first(c)
    original = c.journal.acknowledge_admission
    monkeypatch.setattr(
        c.journal,
        "acknowledge_admission",
        lambda _: (_ for _ in ()).throw(SystemExit("crash after control commit")),
    )
    with pytest.raises(SystemExit):
        adopt(c, 2)
    assert c.journal.pending_admissions()
    assert (
        c.control.db.execute("SELECT COUNT(*) FROM service_admissions").fetchone()[0]
        == 2
    )
    monkeypatch.setattr(c.journal, "acknowledge_admission", original)
    c.chain.units[chain_unit_id("tenant", "job", "unit", 2)]["state"] = "Reserved"
    # Reopen both durable stores as a new service process would; no bindingdict
    # insertion is performed by the test or by the API caller.
    c.port.close()
    c.control.close()
    c.control = SQLiteControlPlane(
        c.path, clock=lambda: c.now[0], authorization_reader=lambda _: None
    )
    c.api.control = c.control
    c.port = Resident(c.control, c.chain, c.journal_path, c.now)
    c.loop = WorkerLoop(c.control, c.port, owner="resident", attempt_ttl=2)
    assert c.loop.run_once().progressed == 1
    assert c.port.executions == [2] and not c.journal.pending_admissions()
    assert c.chain.reserves == 2
    assert adopt(c, 2)[0] == 202 and c.chain.reserves == 2


def test_source_outage_after_durable_delivery_does_not_block_pending_control_authorization(
    resident, monkeypatch
):
    c = resident
    end_first(c)
    adopt(c, 2)
    c.chain.units[chain_unit_id("tenant", "job", "unit", 2)]["state"] = "Reserved"
    monkeypatch.setattr(
        c.port.admission_source,
        "pending_admissions",
        lambda **_: (_ for _ in ()).throw(ConnectionError("source offline")),
    )
    assert c.loop.run_once().progressed == 1
    assert c.port.executions == [1, 2]
    assert c.port.last_admission_source_error == "ConnectionError"


def test_admitted_active_and_settled_bindings_lazily_restore_after_restart(resident):
    c = resident
    end_first(c)
    adopt(c, 2)
    second = chain_unit_id("tenant", "job", "unit", 2)
    c.chain.units[second]["state"] = "Reserved"
    epoch = c.control.acquire_coordinator("resident", 60)
    c.port.poll_admissions("resident", epoch)
    assert (
        c.control.db.execute(
            "SELECT state FROM service_admissions WHERE generation=2"
        ).fetchone()[0]
        == "admitted"
    )
    c.port.close()
    c.port = Resident(c.control, c.chain, c.journal_path, c.now)
    # Already acked+admitted rows must not disappear just because they are no
    # longer in the pending work query.
    assert (
        c.port._binding(namespaced_id("tenant", "job", "job"), "unit").generation == 2
    )
    c.loop = WorkerLoop(c.control, c.port, owner="resident", attempt_ttl=2)
    assert c.loop.run_once().progressed == 1
    c.port.close()
    c.port = Resident(c.control, c.chain, c.journal_path, c.now)
    c.port.poll_admissions("resident", epoch)
    assert {b.generation for b in c.port.bindings.values()} == {1, 2}


def test_unfinalized_and_multiple_live_contracts_never_authorize_from_event(resident):
    c = resident
    end_first(c)
    adopt(c, 2)
    key = chain_unit_id("tenant", "job", "unit", 2)
    c.chain.units[key]["state"] = "Reserved"
    c.chain.finalized = False
    c.loop.run_once()
    job = namespaced_id("tenant", "job", "job")
    assert c.control._unit(job, "unit")["auth"] is None and c.port.executions == [1]
    c.chain.finalized = True
    c.chain.units[chain_unit_id("tenant", "job", "unit", 1)]["state"] = "Reserved"
    c.loop.run_once()
    assert c.control._unit(job, "unit")["auth"] is None and c.port.executions == [1]
    c.chain.units[chain_unit_id("tenant", "job", "unit", 1)]["state"] = "Refunded"
    assert c.loop.run_once().progressed == 1


def test_api_response_lost_with_undelivered_control_event_is_replayed_after_restart(
    resident, monkeypatch
):
    c = resident
    end_first(c)
    receiver = c.control.receive_admission
    monkeypatch.setattr(
        c.control,
        "receive_admission",
        lambda *args: (_ for _ in ()).throw(
            ConnectionError("control connection unavailable")
        ),
    )
    response = adopt(c, 2)
    assert (
        c.journal.pending_admissions()
        and c.control.db.execute("SELECT COUNT(*) FROM service_admissions").fetchone()[
            0
        ]
        == 1
    )
    monkeypatch.setattr(c.control, "receive_admission", receiver)
    c.chain.units[chain_unit_id("tenant", "job", "unit", 2)]["state"] = "Reserved"
    c.port.close()
    c.control.close()
    c.control = SQLiteControlPlane(
        c.path, clock=lambda: c.now[0], authorization_reader=lambda _: None
    )
    c.api.control = c.control
    c.port = Resident(c.control, c.chain, c.journal_path, c.now)
    c.loop = WorkerLoop(c.control, c.port, owner="resident", attempt_ttl=2)
    assert c.loop.run_once().progressed == 1
    assert adopt(c, 2) == response and c.chain.reserves == 2
    assert c.port.executions == [2] and not c.journal.pending_admissions()


def test_old_rpc_authorization_before_event_delivery_freshly_drains_then_new_target_wins(
    resident, monkeypatch
):
    c = resident
    adopt(c, 1)
    first = chain_unit_id("tenant", "job", "unit", 1)
    c.chain.units[first]["state"] = "Reserved"
    job = namespaced_id("tenant", "job", "job")
    binding = c.port._binding(job, "unit")
    original_reader = c.control.authorization_reader
    stale = original_reader(binding.reservation_id)
    c.chain.units[first]["state"] = "Refunded"
    receiver = c.control.receive_admission
    monkeypatch.setattr(
        c.control,
        "receive_admission",
        lambda *args: (_ for _ in ()).throw(
            ConnectionError("notification not committed yet")
        ),
    )
    adopt(c, 2)
    # A pre-notification RPC observation commits after API validation. This is
    # the non-atomic cross-database window; notification is not chain authority.
    c.control.authorization_reader = lambda _: stale
    epoch = c.control.acquire_coordinator("resident", 60)
    c.control.authorize_unit("resident", epoch, job, "unit", binding.reservation_id)
    assert json.loads(c.control._unit(job, "unit")["auth"])["generation"] == 1
    c.control.authorization_reader = original_reader
    monkeypatch.setattr(c.control, "receive_admission", receiver)
    c.chain.units[chain_unit_id("tenant", "job", "unit", 2)]["state"] = "Reserved"
    assert c.loop.run_once().progressed == 1
    assert (
        c.port.executions == [2]
        and c.control.db.execute("SELECT generation FROM workflow_queue").fetchone()[0]
        == 2
    )
    assert any(
        json.loads(row[0])["generation"] == 1
        for row in c.control.db.execute(
            "SELECT payload FROM outbox WHERE event='unit_drained'"
        )
    )
    c.control.authorization_reader = lambda _: stale
    with pytest.raises(Conflict, match="supersedes"):
        c.control.authorize_unit("resident", epoch, job, "unit", binding.reservation_id)
    c.control.authorization_reader = original_reader


def test_candidate_attempt_visit_is_durable_before_process_death_and_next_candidate_is_fair(
    resident,
):
    c = resident
    end_first(c)
    adopt(c, 2)
    second = chain_unit_id("tenant", "job", "unit", 2)
    c.chain.units[second]["state"] = "Reserved"
    original_prepare = c.port.prepare

    def crash_before_rpc(*args):
        visits = c.control.db.execute(
            "SELECT visits FROM service_admissions WHERE generation=2"
        ).fetchone()[0]
        assert visits > 0
        raise SystemExit("process killed in prepare")

    c.port.prepare = crash_before_rpc
    with pytest.raises(SystemExit):
        c.loop.run_once()
    assert (
        c.control._unit(namespaced_id("tenant", "job", "job"), "unit")["auth"] is None
    )
    c.port.prepare = original_prepare
    c.chain.units[second]["state"] = "Refunded"
    adopt(c, 3)
    c.chain.units[chain_unit_id("tenant", "job", "unit", 3)]["state"] = "Reserved"
    c.port.close()
    c.control.close()
    c.control = SQLiteControlPlane(
        c.path, clock=lambda: c.now[0], authorization_reader=lambda _: None
    )
    c.api.control = c.control
    c.port = Resident(c.control, c.chain, c.journal_path, c.now)
    epoch = c.control.acquire_coordinator("resident", 60)
    c.port.poll_admissions("resident", epoch, limit=1)
    current = json.loads(
        c.control._unit(namespaced_id("tenant", "job", "job"), "unit")["auth"]
    )
    assert (
        current["generation"] == 3
    )  # New healthy candidate beats previously attempted poisoned prefix.
    assert (
        c.control.db.execute(
            "SELECT state FROM service_admissions WHERE generation=3"
        ).fetchone()[0]
        == "admitted"
    )


def test_same_generation_conflicting_scope_is_rejected_at_control_ingress(resident):
    c = resident
    end_first(c)
    adopt(c, 2)
    payload = json.loads(
        c.control.db.execute(
            "SELECT payload FROM service_admissions WHERE generation=2"
        ).fetchone()[0]
    )
    payload["event_id"] = "conflicting-event"
    payload["reservation_id"] = "conflicting-reservation"
    with pytest.raises(Conflict, match="generation already"):
        c.control.receive_admission(payload["event_id"], payload)
    assert (
        c.control.db.execute(
            "SELECT COUNT(*) FROM service_admissions WHERE generation=2"
        ).fetchone()[0]
        == 1
    )
