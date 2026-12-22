from __future__ import annotations

from pathlib import Path
import sys
from unittest.mock import Mock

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
    assert "function escapeHtml(" in html
    assert "tooltip.innerHTML" not in html
    assert 'title="${w.account}"' not in html
    assert 'title="${d.account}"' not in html
    assert "audits inconclusive" in html


def test_dashboard_pins_both_audit_maps_to_the_displayed_block():
    substrate = _Substrate()
    original_query_map = substrate.query_map

    def query_map(*, module, storage_function, **options):
        if storage_function == "PendingAudits":
            return [(_Value(1), _Value([{}, {}]))]
        if storage_function == "AuditResults":
            return [(_Value(1), _Value([{"passed": True}, {"passed": _Value(False)}]))]
        return original_query_map(module=module, storage_function=storage_function)

    substrate.query_map = Mock(side_effect=query_map)
    status = collect_status(substrate, None)

    assert status["audits"] == {
        "available": True,
        "pending": 2,
        "passed": 1,
        "failed": 1,
        "inconclusive": 0,
    }
    for storage in ("PendingAudits", "AuditResults"):
        substrate.query_map.assert_any_call(
            module="FlPow",
            storage_function=storage,
            block_hash="0xhead",
            ignore_decoding_errors=False,
        )


def test_dashboard_handles_inconclusive_audit_outcomes_and_chain_counter():
    substrate = _Substrate()
    original_query = substrate.query

    def query(*, module, storage_function, params=None, **_kwargs):
        if (module, storage_function) == ("FlPow", "InconclusiveAudits"):
            return _Value(3)
        return original_query(module=module, storage_function=storage_function, params=params)

    def query_map(*, module, storage_function, **options):
        if storage_function == "PendingAudits":
            return [(_Value(1), _Value([{}]))]
        if storage_function == "AuditResults":
            return [
                (
                    _Value(1),
                    _Value(
                        [
                            {"passed": True},
                            {"passed": None},
                            {"outcome": "Inconclusive"},
                            {"passed": False},
                        ]
                    ),
                )
            ]
        return []

    substrate.query = query
    substrate.query_map = Mock(side_effect=query_map)
    status = collect_status(substrate, None)

    assert status["audits"] == {
        "available": True,
        "pending": 1,
        "passed": 1,
        "failed": 1,
        "inconclusive": 3,
    }


def test_dashboard_distinguishes_empty_audits_from_partial_rpc_failure():
    substrate = _Substrate()
    substrate.query_map = Mock(return_value=[])
    assert collect_status(substrate, None)["audits"] == {
        "available": True,
        "pending": 0,
        "passed": 0,
        "failed": 0,
        "inconclusive": 0,
    }

    def query_map(*, module, storage_function, **options):
        if storage_function == "PendingAudits":
            return [(_Value(1), _Value([{}]))]
        if storage_function == "AuditResults":
            def incomplete_results():
                yield _Value(1), _Value([{"passed": True}])
                raise OSError("the next RPC page failed")

            return incomplete_results()
        return []

    substrate.query_map = Mock(side_effect=query_map)
    status = collect_status(substrate, None)

    assert status["chain_connected"] is True
    assert status["audits"] == {
        "available": False,
        "pending": None,
        "passed": None,
        "failed": None,
        "inconclusive": None,
    }


def test_dashboard_http_security_headers_and_host_dns_rebinding_guard():
    import http.client
    from http.server import ThreadingHTTPServer
    import threading

    from dashboard import Snapshot, _allowed_hosts, _make_handler

    snapshot = Snapshot()
    allowed: set[str] = set()
    handler = _make_handler(b"<html>ok</html>", snapshot, allowed)
    server = ThreadingHTTPServer(("127.0.0.1", 0), handler)
    allowed.update(_allowed_hosts("127.0.0.1", server.server_port))
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        conn = http.client.HTTPConnection("127.0.0.1", server.server_port, timeout=5)
        conn.request("GET", "/", headers={"Host": f"127.0.0.1:{server.server_port}"})
        resp = conn.getresponse()
        assert resp.status == 200
        assert "default-src 'none'" in (resp.getheader("Content-Security-Policy") or "")
        assert resp.getheader("X-Content-Type-Options") == "nosniff"
        assert resp.getheader("X-Frame-Options") == "DENY"
        conn.close()

        conn_evil = http.client.HTTPConnection("127.0.0.1", server.server_port, timeout=5)
        conn_evil.request("GET", "/api/status", headers={"Host": "rebind.attacker.example"})
        resp_evil = conn_evil.getresponse()
        assert resp_evil.status == 403
        conn_evil.close()
    finally:
        server.shutdown()
        server.server_close()
