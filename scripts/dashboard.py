"""Local FLChain dashboard: a single-page live view of the FL-PoW pipeline.

Serves a self-contained HTML page (``dashboard.html``) plus a ``/api/status``
JSON endpoint that a background thread refreshes from the chain. Read-only:
it only queries storage, never signs or submits extrinsics, and binds to
127.0.0.1 by default.

Usage (against ``scripts/local_testnet.sh up``):

    python3 scripts/dashboard.py \
        --rpc-url ws://127.0.0.1:9944 \
        --aggregator 127.0.0.1:8080 \
        --port 8090

Then open http://127.0.0.1:8090/.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import threading
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any


def _reexec_into_venv_if_needed() -> None:
    """Chain polling needs substrate-interface; hop into .venv if it has it."""
    try:
        import flchain_fl._substrate as substrateinterface  # noqa: F401

        return
    except ImportError:
        pass
    root = Path(__file__).resolve().parent.parent
    venv_python = (
        root / ".venv" / "Scripts" / "python.exe"
        if os.name == "nt"
        else root / ".venv" / "bin" / "python"
    )
    if venv_python.exists() and Path(sys.executable).resolve() != venv_python.resolve():
        if os.name == "nt":
            # execv on Windows mangles argv quoting; spawn instead.
            import subprocess

            raise SystemExit(subprocess.call([str(venv_python), *sys.argv]))
        os.execv(str(venv_python), [str(venv_python), *sys.argv])
    # No venv either: keep serving — the page will show "chain unreachable"
    # with the import error instead of dying.


_reexec_into_venv_if_needed()

from monitor import (  # noqa: E402  (sibling script)
    REWARD_POT_ACCOUNT_ID_HEX,
    probe_aggregator,
)

_HTML_PATH = Path(__file__).with_name("dashboard.html")


@dataclass
class Snapshot:
    """Latest chain state, refreshed by the poller thread."""

    payload: dict[str, Any] = field(
        default_factory=lambda: {"chain_connected": False, "error": "not polled yet"}
    )
    lock: threading.Lock = field(default_factory=threading.Lock)

    def get(self) -> dict[str, Any]:
        with self.lock:
            return self.payload

    def set(self, payload: dict[str, Any]) -> None:
        with self.lock:
            self.payload = payload


def _value_of(value: Any) -> Any:
    return value.value if hasattr(value, "value") else value


def _query_value(
    substrate: Any, module: str, storage: str, params: list[Any] | None = None
) -> Any:
    try:
        return _value_of(
            substrate.query(
                module=module, storage_function=storage, params=params or []
            )
        )
    except Exception:
        return None


def _query_map(substrate: Any, module: str, storage: str) -> list[tuple[Any, Any]]:
    try:
        result = substrate.query_map(module=module, storage_function=storage)
        return [(_value_of(key), _value_of(value)) for key, value in result]
    except Exception:
        return []


def _collect_audit_counts(substrate: Any, head: str) -> dict[str, Any]:
    counts = {"pending": 0, "passed": 0, "failed": 0}
    try:
        if not head:
            raise ValueError("Audit statistics require a chain head")
        for storage in ("PendingAudits", "AuditResults"):
            rows = substrate.query_map(
                module="FlPow",
                storage_function=storage,
                block_hash=head,
                ignore_decoding_errors=False,
            )
            for _, value in rows:
                entries = _value_of(value)
                if not isinstance(entries, list):
                    raise ValueError(f"{storage} did not decode to a list")
                if storage == "PendingAudits":
                    counts["pending"] += len(entries)
                    continue
                for result in entries:
                    passed = _value_of(_value_of(result)["passed"])
                    if not isinstance(passed, bool):
                        raise ValueError("AuditResults did not decode a boolean verdict")
                    counts["passed" if passed else "failed"] += 1
    except Exception:
        return {"available": False, "pending": None, "passed": None, "failed": None}
    return {"available": True, **counts}


def _as_int(value: Any, default: int = 0) -> int:
    try:
        return int(_value_of(value))
    except (TypeError, ValueError):
        return default


def _task_status(task: Any) -> str:
    status = (
        _value_of(task).get("status") if isinstance(_value_of(task), dict) else None
    )
    status = _value_of(status)
    if isinstance(status, dict):  # enum encoded as {"Variant": null}
        return next(iter(status.keys()), "Unknown")
    return str(status) if status is not None else "Unknown"


def collect_status(substrate: Any, aggregator_target: str | None) -> dict[str, Any]:
    """One full read of everything the page shows."""
    now = datetime.now(timezone.utc).isoformat(timespec="seconds")

    head = substrate.get_chain_head()
    header = _value_of(substrate.get_block_header(head))
    # The header may be returned as {header: {...}} or directly as {...};
    # fall back the same way monitor._extract_block_height does.
    header_value = header.get("header", header) if isinstance(header, dict) else header
    block_height = _as_int((header_value or {}).get("number", 0))

    current_epoch = _as_int(_query_value(substrate, "Dpos", "CurrentEpoch"))
    epoch_start_block = _as_int(_query_value(substrate, "Dpos", "EpochStartBlock"))
    election_round = _as_int(_query_value(substrate, "Dpos", "ElectionRound"))
    difficulty_k = _as_int(_query_value(substrate, "FlPow", "CurrentDifficultyK"))

    delegates = []
    for delegate_id in (
        _value_of(_query_value(substrate, "Dpos", "ActiveDelegates")) or []
    ):
        candidate = (
            _value_of(_query_value(substrate, "Dpos", "Candidates", [delegate_id]))
            or {}
        )
        delegates.append(
            {
                "account": str(_value_of(delegate_id)),
                "stake": _as_int(candidate.get("stake")),
                "reputation": _as_int(candidate.get("reputation")),
            }
        )

    tasks = []
    for task_id, task in _query_map(substrate, "TaskRegistry", "Tasks"):
        entry = _value_of(task) or {}
        crt_primes = _value_of(entry.get("crt_primes")) or []
        tasks.append(
            {
                "id": _as_int(task_id),
                "status": _task_status(task),
                "epoch": _as_int(entry.get("epoch")),
                "min_train_steps": _as_int(entry.get("min_train_steps")),
                # the legacy CRT-prime field holds one entry per shard
                "num_shards": len(crt_primes),
            }
        )
    tasks.sort(key=lambda item: item["id"])

    # Verified commitments, flattened across tasks. Each entry carries the
    # fields the charts need: epoch, steps, samples, worker.
    commitments: list[dict[str, Any]] = []
    # The two maps must share a head to avoid double-counting a rotation.
    for key, values in (
        row
        for storage in ("VerifiedCommitments", "ArchivedCommitmentPages")
        for row in substrate.query_map(
            module="FlPow", storage_function=storage, block_hash=head,
            ignore_decoding_errors=False,
        )
    ):
        task_id = key[0] if isinstance(key, (tuple, list)) else key
        for commitment in _value_of(values) or []:
            entry = _value_of(commitment) or {}
            commitments.append(
                {
                    "task_id": _as_int(task_id),
                    "worker": str(_value_of(entry.get("worker", ""))),
                    "epoch": _as_int(entry.get("epoch")),
                    "shard_index": _as_int(entry.get("shard_index")),
                    "num_samples": _as_int(entry.get("num_samples")),
                    "num_steps": _as_int(entry.get("num_steps")),
                    "submitted_at": _as_int(entry.get("submitted_at")),
                }
            )
    commitments.sort(key=lambda item: (item["epoch"], item["submitted_at"]))

    # Worker roster: registry capabilities joined with fl-pow statistics and
    # reward-side balances / reputation / slash counts.
    fl_records = {
        str(k): _value_of(v) or {}
        for k, v in _query_map(substrate, "FlPow", "WorkerRecords")
    }
    claimable_rewards = {
        str(k): _as_int(v)
        for k, v in _query_map(substrate, "Rewards", "ClaimableRewards")
    }
    pending_rewards = {
        str(k): _as_int(v)
        for k, v in _query_map(substrate, "Rewards", "PendingRewardBalances")
    }
    reputations = {
        str(k): _as_int(v)
        for k, v in _query_map(substrate, "Rewards", "ReputationScores")
    }
    slash_counts = {
        str(k): _as_int(v) for k, v in _query_map(substrate, "Rewards", "SlashCount")
    }

    reward_epoch_pool_liability = _as_int(
        _query_value(substrate, "Rewards", "TotalEpochPoolLiability")
    )
    reward_pending_claimable_liability = _as_int(
        _query_value(substrate, "Rewards", "TotalRewardLiability")
    )
    reward_total_liability = (
        reward_epoch_pool_liability + reward_pending_claimable_liability
    )
    reward_pot_account = (
        _value_of(
            _query_value(
                substrate,
                "System",
                "Account",
                [REWARD_POT_ACCOUNT_ID_HEX],
            )
        )
        or {}
    )
    reward_pot_data = (
        _value_of(reward_pot_account.get("data", reward_pot_account.get("Data", {})))
        if isinstance(reward_pot_account, dict)
        else {}
    ) or {}
    reward_pot_balance = (
        _as_int(reward_pot_data.get("free", reward_pot_data.get("Free", 0)))
        if isinstance(reward_pot_data, dict)
        else 0
    )
    total_rewards_claimed = _as_int(
        _query_value(substrate, "Rewards", "TotalRewardsClaimed")
    )
    total_rewards_burned = _as_int(
        _query_value(substrate, "Rewards", "TotalRewardsBurned")
    )

    submissions_by_worker: dict[str, int] = {}
    for commitment in commitments:
        submissions_by_worker[commitment["worker"]] = (
            submissions_by_worker.get(commitment["worker"], 0) + 1
        )

    workers = []
    for account, capabilities in _query_map(
        substrate, "TaskRegistry", "WorkerCapabilities"
    ):
        account = str(_value_of(account))
        caps = _value_of(capabilities) or {}
        record = fl_records.get(account, {})
        workers.append(
            {
                "account": account,
                "active": bool(_value_of(caps.get("active", True))),
                "reliability_bps": _as_int(caps.get("reliability_bps")),
                "submissions": submissions_by_worker.get(account, 0),
                "avg_norm_quantized": _as_int(record.get("avg_norm_quantized")),
                "has_vrf_key": _value_of(record.get("vrf_public_key")) is not None,
                # ``reward_balance`` remains the compatibility field consumed
                # by older dashboard clients; it now means claimable only.
                "reward_balance": claimable_rewards.get(account, 0),
                "claimable_reward": claimable_rewards.get(account, 0),
                "pending_reward": pending_rewards.get(account, 0),
                "reputation": reputations.get(account, 0),
                "slash_count": slash_counts.get(account, 0),
            }
        )
    workers.sort(key=lambda item: item["account"])

    return {
        "timestamp": now,
        "chain_connected": True,
        "block_height": block_height,
        "current_epoch": current_epoch,
        "epoch_start_block": epoch_start_block,
        "election_round": election_round,
        "difficulty_k": difficulty_k,
        "delegates": delegates,
        "tasks": tasks,
        "workers": workers,
        "commitments": commitments,
        "audits": _collect_audit_counts(substrate, head),
        # Preserve the old JSON field as a claimable-only compatibility alias.
        "total_rewards": sum(claimable_rewards.values()),
        "total_claimable_rewards": sum(claimable_rewards.values()),
        "total_pending_rewards": sum(pending_rewards.values()),
        "reward_epoch_pool_liability": reward_epoch_pool_liability,
        "reward_pending_claimable_liability": reward_pending_claimable_liability,
        "reward_total_liability": reward_total_liability,
        "reward_pot_balance": reward_pot_balance,
        "reward_solvency_margin": reward_pot_balance - reward_total_liability,
        "total_rewards_claimed": total_rewards_claimed,
        "total_rewards_burned": total_rewards_burned,
        "aggregator_reachable": probe_aggregator(aggregator_target),
        "aggregator_target": aggregator_target,
    }


def poller(
    snapshot: Snapshot, rpc_url: str, aggregator_target: str | None, interval: float
) -> None:
    substrate = None
    while True:
        try:
            if substrate is None:
                from flchain_fl._substrate import SubstrateInterface  # type: ignore[import-untyped]

                substrate = SubstrateInterface(url=rpc_url)
            snapshot.set(collect_status(substrate, aggregator_target))
        except Exception as exc:  # noqa: BLE001 — page shows the error instead of dying
            substrate = None
            snapshot.set(
                {
                    "timestamp": datetime.now(timezone.utc).isoformat(
                        timespec="seconds"
                    ),
                    "chain_connected": False,
                    "error": str(exc),
                    "aggregator_reachable": probe_aggregator(aggregator_target),
                    "aggregator_target": aggregator_target,
                }
            )
        time.sleep(interval)


def serve(host: str, port: int, snapshot: Snapshot) -> None:
    html = _HTML_PATH.read_bytes()

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self) -> None:  # noqa: N802
            if self.path in ("/", "/index.html"):
                self._send(HTTPStatus.OK, html, "text/html; charset=utf-8")
            elif self.path == "/api/status":
                body = json.dumps(snapshot.get()).encode()
                self._send(HTTPStatus.OK, body, "application/json")
            else:
                self._send(HTTPStatus.NOT_FOUND, b"not found", "text/plain")

        def log_message(self, *_: Any) -> None:  # silence per-request noise
            return

        def _send(self, status: HTTPStatus, body: bytes, content_type: str) -> None:
            self.send_response(status)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(body)

    server = ThreadingHTTPServer((host, port), Handler)
    print(f"dashboard: http://{host}:{port}/")
    server.serve_forever()


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--rpc-url", default="ws://127.0.0.1:9944")
    parser.add_argument("--aggregator", default="127.0.0.1:8080")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8090)
    parser.add_argument("--poll-interval", type=float, default=3.0)
    args = parser.parse_args()

    snapshot = Snapshot()
    thread = threading.Thread(
        target=poller,
        args=(snapshot, args.rpc_url, args.aggregator, args.poll_interval),
        daemon=True,
    )
    thread.start()
    serve(args.host, args.port, snapshot)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
