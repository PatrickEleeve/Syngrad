from __future__ import annotations

from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts"))

from dashboard import collect_status  # noqa: E402
from monitor import REWARD_POT_ACCOUNT_ID_HEX  # noqa: E402


class _Value:
    def __init__(self, value):
        self.value = value


class _Substrate:
    def __init__(self):
        self.query_calls = []

    def get_chain_head(self):
        return "0xhead"

    def get_block_header(self, _head):
        return {"header": {"number": 42}}

    def query(self, *, module, storage_function, params):
        self.query_calls.append((module, storage_function, params))
        if (module, storage_function) == ("System", "Account"):
            assert params == [REWARD_POT_ACCOUNT_ID_HEX]
            return _Value({"data": {"free": 750}})
        data = {
            ("Rewards", "TotalEpochPoolLiability"): _Value(400),
            ("Rewards", "TotalRewardLiability"): _Value(200),
            ("Rewards", "TotalRewardsClaimed"): _Value(1000),
            ("Rewards", "TotalRewardsBurned"): _Value(50),
        }
        return data.get((module, storage_function), _Value(None))

    def query_map(self, *, module, storage_function):
        data = {
            ("TaskRegistry", "WorkerCapabilities"): [
                (_Value("alice"), _Value({"active": True}))
            ],
            ("Rewards", "ClaimableRewards"): [(_Value("alice"), _Value(125))],
            ("Rewards", "PendingRewardBalances"): [(_Value("alice"), _Value(75))],
        }
        return data[(module, storage_function)]


def test_dashboard_splits_claimable_and_pending_reward_balances(monkeypatch):
    monkeypatch.setattr("dashboard.probe_aggregator", lambda _target: True)

    substrate = _Substrate()
    status = collect_status(substrate, "127.0.0.1:8080")

    assert status["total_rewards"] == 125
    assert status["total_claimable_rewards"] == 125
    assert status["total_pending_rewards"] == 75
    assert status["reward_epoch_pool_liability"] == 400
    assert status["reward_pending_claimable_liability"] == 200
    assert status["reward_total_liability"] == 600
    assert status["reward_pot_balance"] == 750
    assert status["reward_solvency_margin"] == 150
    assert status["total_rewards_claimed"] == 1000
    assert status["total_rewards_burned"] == 50
    assert (
        "System",
        "Account",
        [REWARD_POT_ACCOUNT_ID_HEX],
    ) in substrate.query_calls
    assert status["workers"] == [
        {
            "account": "alice",
            "active": True,
            "reliability_bps": 0,
            "submissions": 0,
            "avg_norm_quantized": 0,
            "has_vrf_key": False,
            "reward_balance": 125,
            "claimable_reward": 125,
            "pending_reward": 75,
            "reputation": 0,
            "slash_count": 0,
        }
    ]


def test_dashboard_html_renders_reward_solvency_and_accounting_totals():
    html = (ROOT / "scripts" / "dashboard.html").read_text(encoding="utf-8")

    assert "s.reward_pot_balance" in html
    assert "s.reward_total_liability" in html
    assert "s.reward_solvency_margin" in html
    assert "s.total_rewards_claimed" in html
    assert "s.total_rewards_burned" in html
