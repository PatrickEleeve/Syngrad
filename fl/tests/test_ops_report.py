from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
import json
import os
from pathlib import Path
import subprocess
import sys

import pytest

from flchain_fl.ops_report import OpsReportWriter


def test_disabled_writer_is_a_noop(tmp_path):
    writer = OpsReportWriter(None, "aggregator")

    writer.increment("round_timeouts")
    writer.set_gauge("chunk_throughput_bps", 128.0)

    assert writer.enabled is False
    assert list(tmp_path.iterdir()) == []


def test_writers_merge_counters_gauges_and_mappings(tmp_path):
    path = tmp_path / "ops.json"
    aggregator = OpsReportWriter(path, "aggregator")
    verifier = OpsReportWriter(path, "verifier")

    aggregator.increment("round_timeouts")
    aggregator.increment("round_timeouts", 2)
    aggregator.increment("rounds_abandoned_below_quorum")
    aggregator.set_gauge("chunk_throughput_bps", 4096.5)
    aggregator.set_mapping_value("round_phase_durations", "DataUpload", 1.25)
    verifier.increment("sketch_mismatches")
    verifier.set_mapping_value("object_store_available", "s3", 1)

    report = json.loads(path.read_text(encoding="utf-8"))
    assert report["schema_version"] == 2
    assert set(report["components"]) == {"aggregator", "verifier"}
    assert report["metric_updates"]["object_store_available"]["s3"]["component"] == "verifier"
    assert report["summary"] == {
        "chunk_throughput_bps": 4096.5,
        "object_store_available": {"s3": 1},
        "round_phase_durations": {"DataUpload": 1.25},
        "rounds_abandoned_below_quorum": 1,
        "round_timeouts": 3,
        "sketch_mismatches": 1,
    }


def test_concurrent_updates_do_not_lose_increments(tmp_path):
    path = tmp_path / "ops.json"

    def increment_many(component: str) -> None:
        writer = OpsReportWriter(path, component)
        for _ in range(20):
            writer.increment("round_retries")

    with ThreadPoolExecutor(max_workers=4) as executor:
        list(executor.map(increment_many, [f"writer-{i}" for i in range(4)]))

    report = json.loads(path.read_text(encoding="utf-8"))
    assert report["summary"]["round_retries"] == 80
    assert len(report["components"]) == 4


def test_cross_process_updates_do_not_lose_increments(tmp_path):
    path = tmp_path / "ops.json"
    package_root = Path(__file__).resolve().parents[1]
    env = dict(os.environ)
    env["PYTHONPATH"] = os.pathsep.join(
        value
        for value in (str(package_root), env.get("PYTHONPATH", ""))
        if value
    )
    script = (
        "from flchain_fl.ops_report import OpsReportWriter; import sys; "
        "writer=OpsReportWriter(sys.argv[1], sys.argv[2]); "
        "[writer.increment('round_retries') for _ in range(20)]"
    )
    processes = [
        subprocess.Popen(
            [sys.executable, "-c", script, str(path), f"process-{index}"],
            env=env,
        )
        for index in range(4)
    ]
    assert [process.wait(timeout=30) for process in processes] == [0, 0, 0, 0]

    report = json.loads(path.read_text(encoding="utf-8"))
    assert report["summary"]["round_retries"] == 80
    assert set(report["components"]) == {f"process-{index}" for index in range(4)}


def test_writer_rejects_unknown_or_invalid_values(tmp_path):
    writer = OpsReportWriter(tmp_path / "ops.json", "test")

    with pytest.raises(ValueError, match="unsupported"):
        writer.increment("made_up")
    with pytest.raises(ValueError, match="non-negative"):
        writer.set_gauge("dp_budget_consumed_milli", -1)
    with pytest.raises(ValueError, match="finite"):
        writer.set_gauge("chunk_throughput_bps", float("inf"))


def test_report_io_failure_never_breaks_the_component(tmp_path, monkeypatch, capsys):
    writer = OpsReportWriter(tmp_path / "ops.json", "aggregator")

    def fail_write(_report):
        raise OSError("disk unavailable")

    monkeypatch.setattr(writer, "_write_atomic", fail_write)
    writer.increment("round_timeouts")
    writer.increment("round_timeouts")

    output = capsys.readouterr().out
    assert output.count("ops_report_write_failed") == 1


def test_aggregator_anomaly_and_unscored_counters_are_supported(tmp_path):
    path = tmp_path / "ops.json"
    writer = OpsReportWriter(path, "aggregator")

    writer.increment("rounds_abandoned_statistical_anomaly")
    writer.increment("rounds_folded_unscored_cohort", 2)

    report = json.loads(path.read_text(encoding="utf-8"))
    assert report["summary"]["rounds_abandoned_statistical_anomaly"] == 1
    assert report["summary"]["rounds_folded_unscored_cohort"] == 2


def test_increment_enforces_strict_int_validation(tmp_path):
    writer = OpsReportWriter(tmp_path / "ops.json", "aggregator")

    with pytest.raises(TypeError, match="integers"):
        writer.increment("round_timeouts", 1.5)  # type: ignore[arg-type]
    with pytest.raises(TypeError, match="integers"):
        writer.increment("round_timeouts", True)  # type: ignore[arg-type]
    with pytest.raises(ValueError, match="non-negative"):
        writer.increment("round_timeouts", -1)


def test_corrupt_json_emits_warning_before_reset(tmp_path, capsys, caplog):
    path = tmp_path / "ops.json"
    path.write_text("{not valid json", encoding="utf-8")
    writer = OpsReportWriter(path, "aggregator")

    with caplog.at_level("WARNING", logger="flchain_fl.ops_report"):
        writer.increment("round_timeouts")

    output = capsys.readouterr().out
    assert "ops_report_corrupt_reset" in output
    assert any("Resetting corrupt ops report" in rec.message for rec in caplog.records)
    report = json.loads(path.read_text(encoding="utf-8"))
    assert report["summary"]["round_timeouts"] == 1

    # Non-object JSON also emits a warning rather than wiping silently.
    path.write_text("[1, 2, 3]", encoding="utf-8")
    writer.increment("round_retries")
    output = capsys.readouterr().out
    assert "ops_report_corrupt_reset" in output
    report = json.loads(path.read_text(encoding="utf-8"))
    assert report["summary"]["round_retries"] == 1
