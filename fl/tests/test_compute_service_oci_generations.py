from dataclasses import replace
import json
from types import SimpleNamespace
import pytest
from flchain_fl.compute import SQLiteControlPlane
from flchain_fl.compute_chain import AuthorizationBinding, Submission
from flchain_fl.compute.control import Conflict
from flchain_fl.compute_service_oci import ConfiguredOCIPort
from test_compute_control import spec

H = "0x" + "ab" * 32


def fixture(tmp_path):
    control = SQLiteControlPlane(
        tmp_path / "control", clock=lambda: 100, authorization_reader=lambda _: None
    )
    job = spec(job_id=H)
    control.submit_job(job, "create")
    epoch = control.acquire_coordinator("owner", 100)
    first = AuthorizationBinding(
        job, "unit", "0x" + "01" * 32, 1, H, H, "island", H, 200
    )
    second = replace(first, chain_unit_id="0x" + "02" * 32, generation=2)
    port = object.__new__(ConfiguredOCIPort)
    port.control = control
    port.bindings = {second.reservation_id: second, first.reservation_id: first}
    port.units = {(H, "unit"): second}
    port._owner = "owner"
    port._epoch = epoch
    port.clock = lambda: 100
    return port, control, first, second


def test_current_control_reservation_wins_over_mapping_order_and_terminal_history(
    tmp_path,
):
    port, control, first, second = fixture(tmp_path)
    control.db.execute(
        "UPDATE units SET auth=?",
        (json.dumps({"reservation_id": first.reservation_id, "generation": 1}),),
    )
    assert port._binding(H, "unit") is first
    control.db.execute("UPDATE units SET auth=NULL")
    units = {
        first.chain_unit_id: {
            "state": "Refunded",
            "terms": {"generation": 1, "quote_hash": H},
        },
        second.chain_unit_id: {
            "state": "Reserved",
            "terms": {"generation": 2, "quote_hash": H},
        },
    }
    port.relayer = SimpleNamespace(
        snapshot=lambda *args: {"finalized": True, "units": units}
    )
    assert port._binding(H, "unit") is second
    units[first.chain_unit_id]["state"] = "Claimable"
    with pytest.raises(Conflict, match="one finalized live"):
        port._binding(H, "unit")
    control.close()


def test_writes_same_action_scope_by_reservation_and_survive_reopen(tmp_path):
    port, control, first, second = fixture(tmp_path)
    sends = []

    def send(name):
        sends.append(name)
        return Submission(name)

    port._write_once(
        H, "unit", "receipt", lambda: send("old"), reservation_id=first.reservation_id
    )
    port._write_once(
        H, "unit", "receipt", lambda: send("new"), reservation_id=second.reservation_id
    )
    port._write_once(
        H,
        "unit",
        "receipt",
        lambda: send("duplicate"),
        reservation_id=second.reservation_id,
    )
    assert sends == ["old", "new"]
    rows = list(
        control.db.execute(
            "SELECT reservation_id,tx_hash FROM service_writes_v2 ORDER BY tx_hash"
        )
    )
    assert {tuple(row) for row in rows} == {
        (first.reservation_id, "old"),
        (second.reservation_id, "new"),
    }
    control.close()
    port.control = SQLiteControlPlane(
        tmp_path / "control", clock=lambda: 100, authorization_reader=lambda _: None
    )
    port._write_once(
        H,
        "unit",
        "receipt",
        lambda: send("reopened-duplicate"),
        reservation_id=second.reservation_id,
    )
    assert sends == ["old", "new"]
    port.control.close()


def test_ambiguous_legacy_write_intent_is_not_assigned_to_latest_generation(tmp_path):
    port, control, first, second = fixture(tmp_path)
    control.db.execute(
        "CREATE TABLE service_writes(job_id TEXT,unit_id TEXT,action TEXT,submitted BIGINT,tx_hash TEXT,PRIMARY KEY(job_id,unit_id,action))"
    )
    control.db.execute(
        "INSERT INTO service_writes VALUES(?,?,?,?,?)",
        (H, "unit", "verify", 100, "old-unknown"),
    )
    sends = []
    with pytest.raises(Conflict, match="ambiguous legacy"):
        port._write_once(
            H,
            "unit",
            "verify",
            lambda: sends.append("bad"),
            reservation_id=second.reservation_id,
        )
    assert not sends
    assert (
        control.db.execute("SELECT tx_hash FROM service_writes").fetchone()[0]
        == "old-unknown"
    )
    control.close()
