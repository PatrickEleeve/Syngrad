from __future__ import annotations

import json

import pytest

from flchain_fl.ops_report import OpsReportWriter
from flchain_fl.storage_health import main, probe_configured_stores, run_health_loop


def test_probe_configured_local_stores(tmp_path):
    availability = probe_configured_stores(
        {
            "FLCHAIN_OBJECT_STORE": "local",
            "FLCHAIN_DA_DIR": str(tmp_path / "da"),
            "CHECKPOINT_BACKEND": "local",
            "CHECKPOINT_PATH": str(tmp_path / "checkpoints"),
        }
    )

    assert availability == {
        "storage-health:checkpoint:local": True,
        "storage-health:object-store:local": True,
    }


def test_probe_skips_disabled_stores():
    assert probe_configured_stores(
        {"FLCHAIN_OBJECT_STORE": "none", "CHECKPOINT_BACKEND": "none"}
    ) == {}


def test_console_cli_writes_one_snapshot(tmp_path):
    report_path = tmp_path / "ops.json"
    assert main(
        [],
        env={
            "FLCHAIN_OPS_REPORT_PATH": str(report_path),
            "FLCHAIN_OBJECT_STORE": "local",
            "FLCHAIN_DA_DIR": str(tmp_path / "da"),
            "CHECKPOINT_BACKEND": "none",
        },
    ) == 0

    report = json.loads(report_path.read_text(encoding="utf-8"))
    assert report["summary"]["object_store_available"] == {
        "storage-health:object-store:local": 1
    }
    assert "storage-health" in report["components"]


def test_watch_mode_reprobes_after_interval(tmp_path):
    report_path = tmp_path / "ops.json"
    writer = OpsReportWriter(report_path, "storage-health")
    sleeps: list[float] = []

    class StopWatching(Exception):
        pass

    def stop_after_first_snapshot(interval: float) -> None:
        sleeps.append(interval)
        raise StopWatching

    with pytest.raises(StopWatching):
        run_health_loop(
            writer,
            watch=True,
            interval=2.5,
            env={
                "FLCHAIN_OBJECT_STORE": "local",
                "FLCHAIN_DA_DIR": str(tmp_path / "da"),
                "CHECKPOINT_BACKEND": "none",
            },
            sleeper=stop_after_first_snapshot,
        )

    assert sleeps == [2.5]
    report = json.loads(report_path.read_text(encoding="utf-8"))
    assert (
        report["summary"]["object_store_available"][
            "storage-health:object-store:local"
        ]
        == 1
    )


def test_health_loop_rejects_non_positive_interval(tmp_path):
    with pytest.raises(ValueError, match="positive"):
        run_health_loop(
            OpsReportWriter(tmp_path / "ops.json", "storage-health"),
            interval=0,
        )


def test_probe_explicit_ipfs_fails_closed_when_unavailable(tmp_path):
    availability = probe_configured_stores(
        {
            "FLCHAIN_OBJECT_STORE": "none",
            "CHECKPOINT_BACKEND": "ipfs",
            "IPFS_API_URL": "/ip4/127.0.0.1/tcp/1",
            "CHECKPOINT_PATH": str(tmp_path / "checkpoints"),
        }
    )
    assert availability == {"storage-health:checkpoint:ipfs": False}
