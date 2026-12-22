import json

import pytest

from flchain_fl.compute.metrics import MetricsJournal, financial_snapshot, prometheus
from flchain_fl.compute.service import WorkerLoop
import test_compute_control as fixtures
from test_compute_control import spec
from test_compute_control_service import Port


def test_monotonic_stage_duration_and_incomplete_restart_are_not_success(tmp_path):
    ticks = iter([100, 150, 200, 280])
    path = tmp_path / "metrics.sqlite"
    journal = MetricsJournal(path, wall_ns=lambda: 10, monotonic_ns=lambda: next(ticks))
    with journal.span("execute"):
        pass
    with pytest.raises(RuntimeError):
        with journal.span("verify"):
            raise RuntimeError("infrastructure unavailable")
    journal.db.execute(
        "INSERT INTO spans VALUES(?,?,?,?,NULL,NULL)",
        ("crashed", "old-process", "upload", 1),
    )
    journal.close()
    journal = MetricsJournal(path)
    snapshot = journal.snapshot()
    assert snapshot["stages"] == [
        {"stage": "execute", "outcome": "ok", "count": 1, "duration_ns": 50},
        {"stage": "upload", "outcome": None, "count": 1, "duration_ns": 0},
        {"stage": "verify", "outcome": "infra_error", "count": 1, "duration_ns": 80},
    ]
    output = prometheus(snapshot)
    assert 'outcome="incomplete"' in output
    assert 'stage_seconds_total{stage="upload"' not in output
    journal.close()


def test_unique_output_and_retry_counts_survive_duplicate_observation(tmp_path):
    journal = MetricsJournal(tmp_path / "metrics")
    row = {
        "attempt": 3,
        "verification": "accepted",
        "output": "sha256:" + "a" * 64,
        "settlement": "closed",
    }
    for _ in range(3):
        journal.observe_unit("private-tenant-job", "private-unit", row)
    assert journal.snapshot()["units"]["unique_accepted_outputs"] == 1
    assert journal.snapshot()["units"]["retries"] == 2
    journal.observe_unit(
        "private-tenant-job", "private-unit", {**row, "output": "sha256:" + "b" * 64}
    )
    assert journal.last_error == "ValueError"
    assert journal.snapshot()["units"]["unique_accepted_outputs"] == 1
    assert "private-tenant" not in json.dumps(journal.snapshot())
    journal.close()


def test_financial_snapshot_preserves_separate_flows_and_exact_conservation():
    source = {
        "finalized": True,
        "block_hash": "0x" + "a" * 64,
        "ledger": {
            "deposited": 100,
            "available": 0,
            "locked": 0,
            "pending": 0,
            "claimable": 0,
            "withdrawn": 41,
            "refunded": 59,
        },
        "units": {
            "a": {"state": "Paid", "terms": {"service": "Compute", "price": 35}},
            "b": {"state": "Paid", "terms": {"service": "Audit", "price": 6}},
        },
    }
    result = financial_snapshot(source)
    assert result["selected_unit_income_raw"] == {"Compute": 35, "Audit": 6}
    assert result["subsidy_raw"] is None and result["compensation_raw"] is None
    assert result["usd_value"] is None
    with pytest.raises(ValueError, match="finalized"):
        financial_snapshot({**source, "finalized": False})
    with pytest.raises(ValueError, match="finalized"):
        financial_snapshot({k: v for k, v in source.items() if k != "finalized"})
    source["ledger"]["withdrawn"] = 42
    with pytest.raises(ValueError, match="conservation"):
        financial_snapshot(source)


def test_prometheus_headers_cancelled_classification_and_stale_attempt_guard(tmp_path):
    import asyncio

    ticks = iter([100, 140, 200, 250])
    journal = MetricsJournal(
        tmp_path / "metrics.sqlite", wall_ns=lambda: 10, monotonic_ns=lambda: next(ticks)
    )
    with pytest.raises(asyncio.CancelledError):
        with journal.span("execute"):
            raise asyncio.CancelledError()
    with pytest.raises(KeyboardInterrupt):
        with journal.span("verify"):
            raise KeyboardInterrupt()
    journal.observe_unit(
        "job",
        "unit",
        {
            "attempt": 3,
            "verification": "accepted",
            "output": "sha256:" + "a" * 64,
            "settlement": "closed",
        },
    )
    # Stale attempt regression must not overwrite verification/settlement.
    journal.observe_unit(
        "job",
        "unit",
        {
            "attempt": 1,
            "verification": "pending",
            "output": "sha256:" + "a" * 64,
            "settlement": "authorized",
        },
    )
    assert journal.last_error == "ValueError"
    snapshot = journal.snapshot()
    assert snapshot["units"]["unique_accepted_outputs"] == 1
    assert snapshot["units"]["financially_closed_units"] == 1
    assert snapshot["units"]["retries"] == 2
    assert {item["outcome"] for item in snapshot["stages"]} == {"cancelled"}
    prom = prometheus(snapshot)
    assert "# HELP flchain_compute_spans_total" in prom
    assert "# TYPE flchain_compute_spans_total counter" in prom
    assert "# HELP flchain_compute_stage_seconds_total" in prom
    assert "# TYPE flchain_compute_stage_seconds_total counter" in prom
    assert "# HELP flchain_compute_observed_units" in prom
    assert "# TYPE flchain_compute_observed_units gauge" in prom
    assert 'outcome="cancelled"' in prom
    journal.close()


def test_worker_telemetry_cannot_authorize_output_or_break_recovery(tmp_path):
    generator = fixtures.plane.__wrapped__(tmp_path)
    db, now, auth, path = next(generator)
    metrics = MetricsJournal(tmp_path / "metrics")
    try:
        db.submit_job(spec(), "request")
        port = Port(db)
        loop = WorkerLoop(
            db,
            port,
            owner="metrics-worker",
            coordinator_ttl=10,
            attempt_ttl=3,
            metrics=metrics,
        )
        loop.run_once()
        assert metrics.snapshot()["units"]["unique_accepted_outputs"] == 1
        assert port.executions == [1]
        metrics.close()  # Observability storage loss must not change settlement.
        loop.run_once()
        assert port.executions == [1]
        assert len(port.deliveries) == 2
        assert metrics.last_error == "ProgrammingError"
    finally:
        try:
            next(generator)
        except StopIteration:
            pass
