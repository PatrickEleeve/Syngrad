from __future__ import annotations

from pathlib import Path
import sys
import json

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from scripts.monitor import format_status, query_chain_status, render_prometheus_metrics  # noqa: E402


class _FakeValue:
    def __init__(self, value):
        self.value = value


class _FakeSubstrate:
    def get_chain_head(self):
        return "0xabc"

    def get_block_header(self, _head):
        return {"header": {"number": "0x2a"}}

    def query(self, *, module, storage_function, params):
        data = {
            ("Dpos", "ActiveDelegates"): _FakeValue(["alice", "bob", "charlie"]),
            ("Dpos", "CurrentEpoch"): _FakeValue(7),
        }
        return data[(module, storage_function)]

    def query_map(self, *, module, storage_function):
        data = {
            ("TaskRegistry", "Tasks"): [
                (_FakeValue(0), _FakeValue({"status": "Assigned"})),
                (_FakeValue(1), _FakeValue({"status": "Completed"})),
            ],
            ("TaskRegistry", "WorkerCapabilities"): [
                (_FakeValue("worker-a"), _FakeValue({"active": True})),
                (_FakeValue("worker-b"), _FakeValue({"active": False})),
                (_FakeValue("worker-c"), _FakeValue({"active": True})),
            ],
            ("FlPow", "VerifiedCommitments"): [
                (_FakeValue(0), _FakeValue([{"worker": "worker-a"}, {"worker": "worker-b"}])),
                (_FakeValue(1), _FakeValue([{"worker": "worker-c"}])),
            ],
            ("Rewards", "RewardBalances"): [
                (_FakeValue("worker-a"), _FakeValue(100)),
                (_FakeValue("worker-b"), _FakeValue(250)),
            ],
        }
        return data[(module, storage_function)]


def test_query_chain_status_reads_real_storage_snapshot(monkeypatch):
    monkeypatch.setattr("scripts.monitor.probe_aggregator", lambda target, timeout=2.0: target == "127.0.0.1:8080")

    status = query_chain_status(
        "ws://127.0.0.1:9944",
        "127.0.0.1:8080",
        substrate=_FakeSubstrate(),
    )

    assert status.chain_connected is True
    assert status.block_height == 42
    assert status.active_tasks == 1
    assert status.registered_workers == 2
    assert status.verified_commitments == 3
    assert status.total_rewards_distributed == 350
    assert status.active_delegates == 3
    assert status.current_epoch == 7
    assert status.aggregator_reachable is True


def test_format_status_includes_aggregator_health():
    status = query_chain_status(None, substrate=None)
    rendered = format_status(status)
    assert "Aggregator:" in rendered
    assert "Chain Status:" in rendered


def test_render_prometheus_metrics_exports_snapshot_values(monkeypatch):
    monkeypatch.setattr("scripts.monitor.probe_aggregator", lambda target, timeout=2.0: target == "127.0.0.1:8080")

    status = query_chain_status(
        "ws://127.0.0.1:9944",
        "127.0.0.1:8080",
        substrate=_FakeSubstrate(),
    )
    rendered = render_prometheus_metrics(status, epoch_duration_blocks=200)

    assert "# TYPE substrate_block_height gauge" in rendered
    assert 'substrate_block_height{status="best"} 42' in rendered
    assert "flchain_chain_connected 1" in rendered
    assert "flchain_aggregator_reachable 1" in rendered
    assert "flchain_fl_pow_registered_workers 2" in rendered
    assert "flchain_verified_commitments_total 3" in rendered
    assert "flchain_dpos_active_validators 3" in rendered
    assert "flchain_current_epoch 7" in rendered
    assert "flchain_epoch_blocks_remaining 158" in rendered


def test_render_prometheus_metrics_exports_phase4_reports(tmp_path):
    chaos = tmp_path / "chaos.json"
    convergence = tmp_path / "convergence.json"
    chaos.write_text(
        json.dumps(
            {
                "summary": {
                    "success": True,
                    "dropout_rate": 0.25,
                    "tamper_rejected": True,
                    "duration_seconds": 1.5,
                }
            }
        ),
        encoding="utf-8",
    )
    convergence.write_text(
        json.dumps(
            {
                "summary": {
                    "success": True,
                    "final_loss": 0.75,
                    "loss_reduction": 0.94,
                    "rounds": 1000,
                }
            }
        ),
        encoding="utf-8",
    )

    rendered = render_prometheus_metrics(
        query_chain_status(None, substrate=None),
        chaos_report_path=str(chaos),
        convergence_report_path=str(convergence),
    )

    assert "flchain_phase4_chaos_success 1" in rendered
    assert "flchain_phase4_chaos_tamper_rejected 1" in rendered
    assert "flchain_phase4_chaos_dropout_rate 0.25" in rendered
    assert "flchain_phase4_convergence_final_loss 0.75" in rendered
    assert "flchain_phase4_convergence_loss_reduction 0.94" in rendered


def test_render_includes_da_probe_gauges_only_when_probed():
    from scripts.monitor import NetworkStatus

    base = dict(
        timestamp="2026-07-12T00:00:00+00:00",
        chain_connected=True,
        block_height=10,
        active_tasks=1,
        registered_workers=1,
        verified_commitments=0,
        total_rewards_distributed=0,
        active_delegates=1,
        current_epoch=1,
    )
    unprobed = NetworkStatus(**base)
    text = render_prometheus_metrics(unprobed)
    assert "flchain_da_manifest_readable" not in text

    probed = NetworkStatus(**base, da_manifest_readable=1, da_manifest_hash_match=0)
    text = render_prometheus_metrics(probed)
    assert "flchain_da_manifest_readable 1" in text
    assert "flchain_da_manifest_hash_match 0" in text
