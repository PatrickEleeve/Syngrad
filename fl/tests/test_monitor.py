from __future__ import annotations

from pathlib import Path
import sys
import json
import pytest
from types import SimpleNamespace

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from scripts.monitor import (  # noqa: E402
    REWARD_POT_ACCOUNT_ID_HEX,
    format_status,
    query_chain_status,
    render_prometheus_metrics,
)


class _FakeValue:
    def __init__(self, value):
        self.value = value


class _FakeSubstrate:
    def __init__(self):
        self.query_calls = []

    def get_chain_head(self):
        return "0xabc"

    def get_block_header(self, _head):
        return {"header": {"number": "0x2a"}}

    def query(self, *, module, storage_function, params):
        self.query_calls.append((module, storage_function, params))
        if (module, storage_function) == ("System", "Account"):
            assert params == [REWARD_POT_ACCOUNT_ID_HEX]
            return _FakeValue({"data": {"free": 1000}})
        data = {
            ("Dpos", "ActiveDelegates"): _FakeValue(["alice", "bob", "charlie"]),
            ("Dpos", "CurrentEpoch"): _FakeValue(7),
            ("Rewards", "TotalEpochPoolLiability"): _FakeValue(400),
            ("Rewards", "TotalRewardLiability"): _FakeValue(450),
            ("Rewards", "TotalRewardsClaimed"): _FakeValue(750),
            ("Rewards", "TotalRewardsBurned"): _FakeValue(25),
            # M8: on-chain DP budget cap.
            ("FlPow", "DpBudgetLimit"): _FakeValue(100000),
        }
        return data[(module, storage_function)]

    def query_map(self, *, module, storage_function, **options):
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
                (
                    _FakeValue(0),
                    _FakeValue([{"worker": "worker-a"}, {"worker": "worker-b"}]),
                ),
            ],
            ("FlPow", "ArchivedCommitmentPages"): [
                ((_FakeValue(1), _FakeValue(2)), _FakeValue([{"worker": "worker-c"}])),
            ],
            ("Rewards", "ClaimableRewards"): [
                (_FakeValue("worker-a"), _FakeValue(100)),
                (_FakeValue("worker-b"), _FakeValue(250)),
            ],
            ("Rewards", "PendingRewardBalances"): [
                (_FakeValue("worker-a"), _FakeValue(75)),
                (_FakeValue("worker-c"), _FakeValue(25)),
            ],
            # M8: two live aggregation rounds.
            ("Aggregation", "Rounds"): [
                (_FakeValue(0), _FakeValue({"phase": "Open"})),
                (_FakeValue(1), _FakeValue({"phase": "Attesting"})),
            ],
        }
        return data[(module, storage_function)]


class _AttemptSubstrate(_FakeSubstrate):
    def __init__(self, *, empty=False, interrupted=False):
        pytest.importorskip("scalecodec")
        pytest.importorskip("flchain_fl._substrate")
        super().__init__()
        self.empty = empty
        self.interrupted = interrupted
        self.snapshot_calls = []
        from scalecodec.base import RuntimeConfigurationObject
        from scalecodec.type_registry import load_type_registry_preset

        self.runtime_config = RuntimeConfigurationObject()
        self.runtime_config.update_type_registry(load_type_registry_preset("core"))
        self.runtime_config.update_type_registry({"types": {
            "MonitorPhase": {"type": "enum", "value_list": ["TimedOut", "Challenged"]},
            "MonitorRecord": {"type": "struct", "type_mapping": [
                ["attempt", "u32"], ["final_phase", "MonitorPhase"],
            ]},
            "MonitorState": {"type": "struct", "type_mapping": [
                ["round_id", "u32"], ["attempt", "u32"],
            ]},
        }})
        def storage(name):
            types = ["u64", "u16"] + ([] if name == "Rounds" else ["u32"])
            return SimpleNamespace(
                value={"name": name},
                get_params_type_string=lambda: types,
                get_param_hashers=lambda: ["Blake2_128Concat"] * len(types),
                get_value_type_string=lambda: "Vec<MonitorRecord>" if name == "AttemptHistory" else "MonitorState",
            )
        self.metadata = SimpleNamespace(get_metadata_pallet=lambda name: SimpleNamespace(
            value={"storage": {"prefix": name}}, get_storage_function=storage,
        ))

    def init_runtime(self, *, block_hash):
        assert block_hash == "0xabc"

    def decode_scale(self, *args, **kwargs):
        from flchain_fl._substrate import SubstrateInterface

        self.config = {"strict_scale_decode": True}
        return SubstrateInterface.decode_scale(self, *args, **kwargs)

    def rpc_request(self, method, params):
        from flchain_fl._substrate.storage import StorageKey

        assert params[-1] == "0xabc"
        data = {}
        for name in ("AttemptHistory", "Rounds", "RoundOutcomes"):
            prefix = StorageKey.create_from_storage_function(
                "Aggregation", name, [], self.runtime_config, self.metadata,
            ).to_hex()
            if params[0] == prefix and method == "state_getKeysPaged":
                if params[2] == prefix:
                    self.snapshot_calls.append(name)
                elif self.interrupted and name == "AttemptHistory":
                    raise OSError("next page unavailable")
            if self.empty:
                continue
            rows = {
                "AttemptHistory": [((1, 0, 7), [
                    {"attempt": 1, "final_phase": "TimedOut"},
                    {"attempt": 2, "final_phase": "Challenged"},
                ]), ((2, 0, 8), [{"attempt": 1, "final_phase": "TimedOut"}])],
                "Rounds": [((1, 0), {"round_id": 7, "attempt": 3}), ((2, 0), {"round_id": 8, "attempt": 1})],
                "RoundOutcomes": [((1, 0, 7), {"round_id": 7, "attempt": 3})],
            }[name]
            for key, value in rows:
                raw_key = StorageKey.create_from_storage_function(
                    "Aggregation", name, list(key), self.runtime_config, self.metadata,
                ).to_hex()
                value_type = self.metadata.get_metadata_pallet("Aggregation").get_storage_function(name).get_value_type_string()
                data[raw_key] = self.runtime_config.create_scale_object(value_type).encode(value).to_hex()
        if method == "state_getKeysPaged":
            prefix, size, cursor, _ = params
            assert size == 100
            return {"result": sorted(key for key in data if key.startswith(prefix) and key > cursor)[:1]}
        assert method == "state_queryStorageAt"
        return {"result": [{"changes": [(key, data[key]) for key in params[0]]}]}


def test_real_query_map_truncation_does_not_affect_snapshot():
    SubstrateInterface = pytest.importorskip("flchain_fl._substrate").SubstrateInterface
    from scripts.monitor import _snapshot_rows, _scan_attempt_history

    substrate = _AttemptSubstrate()
    for storage, truncated_length in (("AttemptHistory", 2), ("Rounds", 2), ("RoundOutcomes", 2)):
        result = SubstrateInterface.query_map(
            substrate, "Aggregation", storage, block_hash="0xabc",
            ignore_decoding_errors=False,
        )
        assert len(result.records[0][0]) == truncated_length
    history = dict(_snapshot_rows(substrate, "AttemptHistory", "0xabc"))
    assert history[(1, 0, 7)][0] == {"attempt": 1, "final_phase": "TimedOut"}
    assert _scan_attempt_history(substrate, "0xabc") == (2, 2, 1)


@pytest.mark.parametrize("fault", ["null_keys", "missing_value", "key_trailing_bytes", "value_trailing_bytes"])
def test_raw_snapshot_rejects_incomplete_or_malformed_storage(monkeypatch, fault):
    from scripts.monitor import _scan_attempt_history

    substrate = _AttemptSubstrate()
    rpc = substrate.rpc_request

    def corrupted_rpc(method, params):
        if method == "state_queryStorageAt" and fault == "key_trailing_bytes":
            response = rpc(method, [[key[:-2] for key in params[0]], params[1]])
            response["result"][0]["changes"] = [
                (key + "00", value) for key, value in response["result"][0]["changes"]
            ]
        else:
            response = rpc(method, params)
        if method == "state_getKeysPaged":
            if fault == "null_keys":
                return {"result": None}
            if fault == "key_trailing_bytes":
                response["result"] = [key + "00" for key in response["result"]]
        else:
            if fault == "missing_value":
                response["result"][0]["changes"] = []
            elif fault == "value_trailing_bytes":
                response["result"][0]["changes"] = [
                    (key, value + "00") for key, value in response["result"][0]["changes"]
                ]
        return response

    monkeypatch.setattr(substrate, "rpc_request", corrupted_rpc)
    assert _scan_attempt_history(substrate, "0xabc") == (-1, -1, -1)


@pytest.mark.parametrize("empty", [False, True])
def test_attempt_history_complete_snapshot_overrides_sidecar(tmp_path, empty):
    substrate = _AttemptSubstrate(empty=empty)
    status = query_chain_status(None, substrate=substrate)
    assert status.chain_connected
    assert substrate.snapshot_calls == ["AttemptHistory", "Rounds", "RoundOutcomes"]
    report = tmp_path / "ops.json"
    report.write_text(json.dumps({"round_timeouts": 99, "round_retries": 99}))
    rendered = render_prometheus_metrics(status, ops_report_path=str(report))
    for key, expected in zip(
        ("round_timeouts", "round_retries", "round_challenges"),
        (0, 0, 0) if empty else (2, 2, 1),
    ):
        assert f"flchain_{key}_total {expected}\n" in rendered
        assert f'flchain_round_metric_source{{metric="{key}",source="chain"}} 1' in rendered


def test_attempt_history_interrupted_scan_falls_back_without_false_zero(tmp_path):
    status = query_chain_status(None, substrate=_AttemptSubstrate(interrupted=True))
    assert status.chain_connected
    assert (status.round_timeouts, status.round_retries, status.round_challenges) == (-1, -1, -1)
    rendered = render_prometheus_metrics(status)
    assert "flchain_round_timeouts_total" not in rendered
    assert "flchain_round_retries_total" not in rendered
    report = tmp_path / "ops.json"
    report.write_text(json.dumps({"summary": {"round_timeouts": 9}}))
    rendered = render_prometheus_metrics(status, ops_report_path=str(report))
    assert "flchain_round_timeouts_total 9\n" in rendered
    assert 'flchain_round_metric_source{metric="round_timeouts",source="sidecar"} 1' in rendered
    assert "flchain_round_retries_total" not in rendered
    assert "flchain_round_challenges_total" not in rendered


def test_query_chain_status_reads_real_storage_snapshot(monkeypatch):
    monkeypatch.setattr(
        "scripts.monitor.probe_aggregator",
        lambda target, timeout=2.0: target == "127.0.0.1:8080",
    )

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
    assert status.total_rewards_claimable == 350
    assert status.total_rewards_pending == 100
    assert status.reward_epoch_pool_liability == 400
    assert status.reward_pending_claimable_liability == 450
    assert status.reward_pot_balance == 1000
    assert status.reward_solvency_margin == 150
    assert status.total_rewards_claimed == 750
    assert status.total_rewards_burned == 25
    assert status.active_delegates == 3
    assert status.current_epoch == 7
    assert status.aggregator_reachable is True
    # M8 on-chain gauges sourced from Aggregation/Rounds + FlPow/DpBudgetLimit.
    assert status.aggregation_active_rounds == 2
    assert status.dp_budget_limit_milli == 100000


def test_format_status_includes_aggregator_health_and_reward_solvency():
    status = query_chain_status("ws://127.0.0.1:9944", substrate=_FakeSubstrate())
    rendered = format_status(status)
    assert "Aggregator:" in rendered
    assert "Chain Status:" in rendered
    assert "Reward Pot:            1000 CMP" in rendered
    assert "Epoch Pool Liability:  400 CMP" in rendered
    assert "Reward Liability:      450 CMP" in rendered
    assert "Total Liability:       850 CMP" in rendered
    assert "Reward Solvency:       +150 CMP" in rendered
    assert "Rewards Claimed:       750 CMP" in rendered
    assert "Rewards Burned:        25 CMP" in rendered


def test_render_prometheus_metrics_exports_snapshot_values(monkeypatch):
    monkeypatch.setattr(
        "scripts.monitor.probe_aggregator",
        lambda target, timeout=2.0: target == "127.0.0.1:8080",
    )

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
    assert "flchain_rewards_claimable 350" in rendered
    assert "flchain_rewards_pending 100" in rendered
    assert "flchain_reward_epoch_pool_liability 400" in rendered
    assert "flchain_reward_pending_claimable_liability 450" in rendered
    assert "flchain_reward_total_liability 850" in rendered
    assert "flchain_reward_pot_balance 1000" in rendered
    assert "flchain_reward_solvency_margin 150" in rendered
    assert "flchain_rewards_claimed_total 750" in rendered
    assert "flchain_rewards_burned_total 25" in rendered
    assert "flchain_rewards_distributed_total 350" in rendered
    assert "flchain_dpos_active_validators 3" in rendered
    assert "flchain_current_epoch 7" in rendered
    assert "flchain_epoch_blocks_remaining 158" in rendered
    # M8 on-chain gauges.
    assert "flchain_aggregation_active_rounds 2" in rendered
    assert "flchain_fl_pow_dp_budget_limit_milli 100000" in rendered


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


def test_render_exports_m8_ops_report_metrics(tmp_path):
    ops = tmp_path / "ops.json"
    ops.write_text(
        json.dumps(
            {
                "summary": {
                    "round_timeouts": 4,
                    "round_retries": 2,
                    "round_challenges": 1,
                    "aggregator_failovers": 3,
                    "aggregator_slashes": 1,
                    "sketch_mismatches": 0,
                    "loss_reports_submitted": 6,
                    "leader_rounds_proposed": 9,
                    "leader_dropped_openers": 2,
                    "rounds_folded_unscored_cohort": 3,
                    "rounds_abandoned_statistical_anomaly": 4,
                    "rounds_abandoned_below_quorum": 5,
                    "reward_accounting_total": 987,
                    "slash_accounting_total": 12,
                    "attestation_participation_ratio": 0.83,
                    "chunk_throughput_bps": 1048576.0,
                    "checkpoint_recovery_success": 1,
                    "dp_budget_consumed_milli": 42000,
                    "round_phase_durations": {"Open": 3.1, "Attesting": 5.0},
                    "object_store_available": {"s3": 1, "ipfs": 0},
                }
            }
        ),
        encoding="utf-8",
    )

    rendered = render_prometheus_metrics(
        query_chain_status(None, substrate=None),
        ops_report_path=str(ops),
    )

    # Counters carry the counter TYPE and their values.
    assert "# TYPE flchain_round_timeouts_total counter" in rendered
    assert "flchain_round_timeouts_total 4" in rendered
    assert "flchain_round_retries_total 2" in rendered
    assert "flchain_round_challenges_total 1" in rendered
    assert "flchain_aggregator_failovers_total 3" in rendered
    assert "flchain_aggregator_slashes_total 1" in rendered
    assert "flchain_loss_reports_total 6" in rendered
    assert "flchain_leader_rounds_proposed_total 9" in rendered
    assert "flchain_leader_dropped_openers_total 2" in rendered
    assert "flchain_rounds_folded_unscored_cohort_total 3" in rendered
    assert "flchain_rounds_abandoned_statistical_anomaly_total 4" in rendered
    assert "flchain_rounds_abandoned_below_quorum_total 5" in rendered
    assert "flchain_reward_accounting_total 987" in rendered
    assert "flchain_slash_accounting_total 12" in rendered
    # Gauges.
    assert "flchain_attestation_participation_ratio 0.83" in rendered
    assert "flchain_chunk_throughput_bytes_per_second 1048576.0" in rendered
    assert "flchain_dp_budget_consumed_milli 42000" in rendered
    # Labeled per-phase durations + per-backend availability.
    assert 'flchain_round_phase_duration_seconds{phase="Attesting"} 5.0' in rendered
    assert 'flchain_object_store_available{backend="s3"} 1' in rendered
    assert 'flchain_object_store_available{backend="ipfs"} 0' in rendered


def test_render_omits_m8_ops_metrics_when_unconfigured():
    # No ops report path → none of the M8 ops metrics appear.
    rendered = render_prometheus_metrics(query_chain_status(None, substrate=None))
    assert "flchain_round_timeouts_total" not in rendered
    assert "flchain_object_store_available" not in rendered
    assert "flchain_dp_budget_consumed_milli" not in rendered


def test_render_omits_stale_writer_gauges_but_keeps_counters(tmp_path, monkeypatch):
    ops = tmp_path / "ops.json"
    stale = "2000-01-01T00:00:00+00:00"
    ops.write_text(
        json.dumps(
            {
                "schema_version": 2,
                "summary": {
                    "round_timeouts": 3,
                    "chunk_throughput_bps": 4096,
                    "object_store_available": {"aggregator:checkpoint:s3": 1},
                },
                "metric_updates": {
                    "round_timeouts": {"component": "aggregator", "updated_at": stale},
                    "chunk_throughput_bps": {
                        "component": "aggregator",
                        "updated_at": stale,
                    },
                    "object_store_available": {
                        "aggregator:checkpoint:s3": {
                            "component": "aggregator",
                            "updated_at": stale,
                        }
                    },
                },
            }
        ),
        encoding="utf-8",
    )
    monkeypatch.setenv("FLCHAIN_OPS_GAUGE_STALE_SECONDS", "1")

    rendered = render_prometheus_metrics(
        query_chain_status(None, substrate=None),
        ops_report_path=str(ops),
    )

    assert "flchain_round_timeouts_total 3" in rendered
    assert "flchain_chunk_throughput_bytes_per_second" not in rendered
    assert "flchain_object_store_available" not in rendered
