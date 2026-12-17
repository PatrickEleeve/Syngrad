#!/usr/bin/env python3
"""
Live monitoring dashboard for FLChain testnet.

Queries chain state and aggregator health, then prints a summary table.

Usage:
    python scripts/monitor.py
    python scripts/monitor.py --watch --interval 5
    python scripts/monitor.py --rpc ws://localhost:9944 --aggregator 127.0.0.1:8080
"""

from __future__ import annotations

import argparse
from dataclasses import asdict
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
import socket
import time
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from flchain_fl import FLConfig, InMemoryChainClient  # noqa: E402
from flchain_fl.chain_client import REWARD_POT_ACCOUNT_ID_HEX  # noqa: E402


@dataclass(slots=True)
class NetworkStatus:
    timestamp: str
    chain_connected: bool
    block_height: int
    active_tasks: int
    registered_workers: int
    verified_commitments: int
    total_rewards_distributed: int
    active_delegates: int
    current_epoch: int
    # ``total_rewards_distributed`` is retained as a compatibility alias for
    # claimable rewards. Pending units have not crossed the maturity boundary.
    total_rewards_claimable: int = 0
    total_rewards_pending: int = 0
    reward_epoch_pool_liability: int = 0
    reward_pending_claimable_liability: int = 0
    reward_pot_balance: int = 0
    reward_solvency_margin: int = 0
    total_rewards_claimed: int = 0
    total_rewards_burned: int = 0
    aggregator_target: str | None = None
    aggregator_reachable: bool = False
    # M6 DA probe (-1 = unconfigured/no round to probe, 0/1 = probe result):
    # can the round's DA manifest be fetched from the independent store, and
    # does its blake2b-256 match the on-chain da_manifest_hash?
    da_manifest_readable: int = -1
    da_manifest_hash_match: int = -1
    # M8 release-surface on-chain gauges (-1 = unqueried/unavailable):
    #   aggregation_active_rounds  — live entries in Aggregation/Rounds
    #   dp_budget_limit_milli      — on-chain DP budget cap (FlPow/DpBudgetLimit),
    #                                the denominator for DP-budget consumption.
    aggregation_active_rounds: int = -1
    dp_budget_limit_milli: int = -1
    # P1 audit-coverage gauges (-1 = unqueried/unavailable):
    #   verifier_pool_size        — bonded verifiers available for sampling.
    #                               Below MinAuditCommitteeSize the chain
    #                               cannot draw a committee at all.
    #   audits_without_committee  — audits that could not be assigned one.
    #   inconclusive_audits       — audits closed without a quorum.
    # The last two are COVERAGE FAILURES, not passes: a rising count means
    # the effective audit rate is falling toward zero.
    verifier_pool_size: int = -1
    audits_without_committee: int = -1
    inconclusive_audits: int = -1
    round_timeouts: int = -1
    round_retries: int = -1
    round_challenges: int = -1


DEFAULT_EPOCH_DURATION_BLOCKS = 200


def probe_aggregator(target: str | None, timeout: float = 2.0) -> bool:
    if not target:
        return False

    host, port = _split_host_port(target)
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True
    except OSError:
        return False


def query_chain_status(
    rpc_url: str | None,
    aggregator_target: str | None = None,
    *,
    substrate: Any | None = None,
) -> NetworkStatus:
    """Query chain state for the monitoring dashboard."""
    now = datetime.now(timezone.utc).isoformat(timespec="seconds")
    aggregator_reachable = probe_aggregator(aggregator_target)

    if substrate is None:
        if not rpc_url:
            return NetworkStatus(
                timestamp=now,
                chain_connected=False,
                block_height=0,
                active_tasks=0,
                registered_workers=0,
                verified_commitments=0,
                total_rewards_distributed=0,
                active_delegates=0,
                current_epoch=0,
                aggregator_target=aggregator_target,
                aggregator_reachable=aggregator_reachable,
            )

        try:
            from flchain_fl._substrate import SubstrateInterface  # type: ignore[import-untyped]
        except ImportError:
            return NetworkStatus(
                timestamp=now,
                chain_connected=False,
                block_height=0,
                active_tasks=0,
                registered_workers=0,
                verified_commitments=0,
                total_rewards_distributed=0,
                active_delegates=0,
                current_epoch=0,
                aggregator_target=aggregator_target,
                aggregator_reachable=aggregator_reachable,
            )

        try:
            substrate = SubstrateInterface(url=rpc_url)
        except Exception:
            return NetworkStatus(
                timestamp=now,
                chain_connected=False,
                block_height=0,
                active_tasks=0,
                registered_workers=0,
                verified_commitments=0,
                total_rewards_distributed=0,
                active_delegates=0,
                current_epoch=0,
                aggregator_target=aggregator_target,
                aggregator_reachable=aggregator_reachable,
            )

    try:
        head = substrate.get_chain_head()
        header = substrate.get_block_header(head)
        block_height = _extract_block_height(header)
        tasks = [value for _, value in _query_map(substrate, "TaskRegistry", "Tasks")]
        workers = [
            value
            for _, value in _query_map(substrate, "TaskRegistry", "WorkerCapabilities")
        ]
        verified_commitment_sets = [
            _value_of(value)
            for storage in ("VerifiedCommitments", "ArchivedCommitmentPages")
            for _, value in substrate.query_map(
                module="FlPow", storage_function=storage, block_hash=head,
                ignore_decoding_errors=False,
            )
        ]
        claimable_reward_balances = [
            value for _, value in _query_map(substrate, "Rewards", "ClaimableRewards")
        ]
        pending_reward_balances = [
            value
            for _, value in _query_map(substrate, "Rewards", "PendingRewardBalances")
        ]
        active_delegates = _as_list(_query_value(substrate, "Dpos", "ActiveDelegates"))
        current_epoch = _coerce_int(_query_value(substrate, "Dpos", "CurrentEpoch"))

        active_tasks = 0
        for task in tasks:
            status = _extract_task_status(task)
            if status != "Completed":
                active_tasks += 1

        registered_workers = sum(
            1
            for worker in workers
            if _coerce_bool(_value_of(_value_of(worker).get("active", True)))
        )
        verified_commitments = sum(
            len(_as_list(value)) for value in verified_commitment_sets
        )
        total_rewards_claimable = sum(
            _coerce_int(balance) for balance in claimable_reward_balances
        )
        total_rewards_pending = sum(
            _coerce_int(balance) for balance in pending_reward_balances
        )
        reward_epoch_pool_liability = _coerce_int(
            _query_value(substrate, "Rewards", "TotalEpochPoolLiability")
        )
        reward_pending_claimable_liability = _coerce_int(
            _query_value(substrate, "Rewards", "TotalRewardLiability")
        )
        total_rewards_claimed = _coerce_int(
            _query_value(substrate, "Rewards", "TotalRewardsClaimed")
        )
        total_rewards_burned = _coerce_int(
            _query_value(substrate, "Rewards", "TotalRewardsBurned")
        )
        pot_account = (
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
        pot_data = _value_of(pot_account.get("data", pot_account.get("Data", {}))) or {}
        reward_pot_balance = _coerce_int(pot_data.get("free", pot_data.get("Free", 0)))
        reward_solvency_margin = reward_pot_balance - (
            reward_epoch_pool_liability + reward_pending_claimable_liability
        )

        da_readable, da_match = _probe_da(substrate)

        # M8: defensively sourced from chain storage — each guarded so a
        # missing/renamed storage item leaves the sentinel (-1) rather than
        # sinking the whole scrape to a disconnected status.
        aggregation_active_rounds = _safe_count_map(substrate, "Aggregation", "Rounds")
        dp_budget_limit_milli = _safe_query_int(substrate, "FlPow", "DpBudgetLimit")
        # P1 (docs/FLPOW_SECURITY.md): audit COVERAGE, sourced from chain
        # storage. An audit with no committee, or one that closed without a
        # quorum, is a coverage failure — never a pass — so it has to be
        # visible rather than inferred from silence.
        verifier_pool_size = _safe_count_map(substrate, "TaskRegistry", "VerifierBonds")
        audits_without_committee = _safe_query_int(
            substrate, "FlPow", "AuditsWithoutCommittee"
        )
        inconclusive_audits = _safe_query_int(substrate, "FlPow", "InconclusiveAudits")
        round_timeouts, round_retries, round_challenges = _scan_attempt_history(
            substrate, head
        )

        return NetworkStatus(
            timestamp=now,
            chain_connected=True,
            block_height=block_height,
            active_tasks=active_tasks,
            registered_workers=registered_workers,
            verified_commitments=verified_commitments,
            total_rewards_distributed=total_rewards_claimable,
            active_delegates=len(active_delegates),
            current_epoch=current_epoch,
            total_rewards_claimable=total_rewards_claimable,
            total_rewards_pending=total_rewards_pending,
            reward_epoch_pool_liability=reward_epoch_pool_liability,
            reward_pending_claimable_liability=reward_pending_claimable_liability,
            reward_pot_balance=reward_pot_balance,
            reward_solvency_margin=reward_solvency_margin,
            total_rewards_claimed=total_rewards_claimed,
            total_rewards_burned=total_rewards_burned,
            aggregator_target=aggregator_target,
            aggregator_reachable=aggregator_reachable,
            da_manifest_readable=da_readable,
            da_manifest_hash_match=da_match,
            aggregation_active_rounds=aggregation_active_rounds,
            dp_budget_limit_milli=dp_budget_limit_milli,
            verifier_pool_size=verifier_pool_size,
            audits_without_committee=audits_without_committee,
            inconclusive_audits=inconclusive_audits,
            round_timeouts=round_timeouts,
            round_retries=round_retries,
            round_challenges=round_challenges,
        )
    except Exception:
        return NetworkStatus(
            timestamp=now,
            chain_connected=False,
            block_height=0,
            active_tasks=0,
            registered_workers=0,
            verified_commitments=0,
            total_rewards_distributed=0,
            active_delegates=0,
            current_epoch=0,
            aggregator_target=aggregator_target,
            aggregator_reachable=aggregator_reachable,
        )


def _probe_da(substrate: Any) -> tuple[int, int]:
    """M6 DA probe: fetch the current round's manifest from the independent
    DA store (VERIFIER_DA_URL / VERIFIER_DA_DIR / FLCHAIN_DA_DIR) and check
    its hash against the on-chain proposal. Returns
    (readable, hash_match) with -1 = not probeable."""
    task_id = int(os.getenv("FLCHAIN_DA_PROBE_TASK", "0"))
    try:
        from flchain_fl.da_manifest import manifest_key
        from flchain_fl.verifier import DAFetcher, _as_bytes32

        fetcher = DAFetcher.from_env()
        if fetcher is None and os.getenv("FLCHAIN_DA_DIR"):
            fetcher = DAFetcher(base_dir=os.getenv("FLCHAIN_DA_DIR"))
        if fetcher is None:
            return -1, -1
        # Spec 21: Rounds is keyed (task, shard); the DA probe watches the
        # legacy shard-0 round.
        round_state = _query_value(substrate, "Aggregation", "Rounds", [task_id, 0])
        if not isinstance(round_state, dict):
            return -1, -1
        proposal = _value_of(round_state.get("proposal"))
        declared = None
        if isinstance(proposal, dict):
            declared = _as_bytes32(proposal.get("da_manifest_hash"))
        if declared is None or declared == b"\x00" * 32:
            return -1, -1
        round_id = _coerce_int(round_state.get("round_id"))
        attempt = _coerce_int(round_state.get("attempt"))
        try:
            raw = fetcher.fetch(manifest_key(task_id, round_id, attempt))
        except Exception:
            return 0, 0
        import hashlib as _hashlib

        actual = _hashlib.blake2b(raw, digest_size=32).digest()
        return 1, int(actual == declared)
    except Exception:
        return -1, -1


def format_status(status: NetworkStatus) -> str:
    """Format network status as a readable table."""
    conn = "connected" if status.chain_connected else "disconnected"
    if status.aggregator_target:
        aggregator = "reachable" if status.aggregator_reachable else "unreachable"
        aggregator_line = (
            f"  Aggregator:            {status.aggregator_target} ({aggregator})"
        )
    else:
        aggregator_line = "  Aggregator:            not configured"

    lines = [
        "",
        "=" * 56,
        f"  FLChain Network Monitor  |  {status.timestamp}",
        "=" * 56,
        f"  Chain Status:          {conn}",
        aggregator_line,
        f"  Block Height:          {status.block_height}",
        f"  Current Epoch:         {status.current_epoch}",
        "-" * 56,
        f"  Active Tasks:          {status.active_tasks}",
        f"  Registered Workers:    {status.registered_workers}",
        f"  Active Delegates:      {status.active_delegates}",
        f"  Verified Commitments:  {status.verified_commitments}",
        f"  Rewards Claimable:     {status.total_rewards_claimable} CMP",
        f"  Rewards Pending:       {status.total_rewards_pending} CMP",
        f"  Reward Pot:            {status.reward_pot_balance} CMP",
        f"  Epoch Pool Liability:  {status.reward_epoch_pool_liability} CMP",
        f"  Reward Liability:      {status.reward_pending_claimable_liability} CMP",
        f"  Total Liability:       "
        f"{status.reward_epoch_pool_liability + status.reward_pending_claimable_liability} CMP",
        f"  Reward Solvency:       {status.reward_solvency_margin:+d} CMP",
        f"  Rewards Claimed:       {status.total_rewards_claimed} CMP",
        f"  Rewards Burned:        {status.total_rewards_burned} CMP",
        "=" * 56,
        "",
    ]
    return "\n".join(lines)


def render_prometheus_metrics(
    status: NetworkStatus,
    *,
    epoch_duration_blocks: int = DEFAULT_EPOCH_DURATION_BLOCKS,
    chaos_report_path: str | None = None,
    convergence_report_path: str | None = None,
    ops_report_path: str | None = None,
) -> str:
    """Render a Prometheus text exposition snapshot for the current status."""
    epoch_duration_blocks = max(1, epoch_duration_blocks)
    if status.block_height <= 0:
        blocks_remaining = epoch_duration_blocks
    else:
        blocks_remaining = (
            epoch_duration_blocks - (status.block_height % epoch_duration_blocks)
        ) % epoch_duration_blocks

    timestamp = datetime.fromisoformat(
        status.timestamp.replace("Z", "+00:00")
    ).timestamp()
    metrics: list[tuple[str, str, float | int, dict[str, str] | None]] = [
        ("substrate_block_height", "gauge", status.block_height, {"status": "best"}),
        ("flchain_chain_connected", "gauge", int(status.chain_connected), None),
        (
            "flchain_aggregator_reachable",
            "gauge",
            int(status.aggregator_reachable),
            None,
        ),
        ("flchain_active_tasks", "gauge", status.active_tasks, None),
        ("flchain_fl_pow_registered_workers", "gauge", status.registered_workers, None),
        (
            "flchain_verified_commitments_total",
            "gauge",
            status.verified_commitments,
            None,
        ),
        (
            "flchain_rewards_claimable",
            "gauge",
            status.total_rewards_claimable,
            None,
        ),
        ("flchain_rewards_pending", "gauge", status.total_rewards_pending, None),
        (
            "flchain_reward_epoch_pool_liability",
            "gauge",
            status.reward_epoch_pool_liability,
            None,
        ),
        (
            "flchain_reward_pending_claimable_liability",
            "gauge",
            status.reward_pending_claimable_liability,
            None,
        ),
        (
            "flchain_reward_total_liability",
            "gauge",
            status.reward_epoch_pool_liability
            + status.reward_pending_claimable_liability,
            None,
        ),
        ("flchain_reward_pot_balance", "gauge", status.reward_pot_balance, None),
        (
            "flchain_reward_solvency_margin",
            "gauge",
            status.reward_solvency_margin,
            None,
        ),
        (
            "flchain_rewards_claimed_total",
            "counter",
            status.total_rewards_claimed,
            None,
        ),
        (
            "flchain_rewards_burned_total",
            "counter",
            status.total_rewards_burned,
            None,
        ),
        # Compatibility metric: as of the backed reward-pot design this is
        # claimable, not pending+claimable and not historical lifetime payout.
        (
            "flchain_rewards_distributed_total",
            "gauge",
            status.total_rewards_distributed,
            None,
        ),
        ("flchain_dpos_active_validators", "gauge", status.active_delegates, None),
        ("flchain_current_epoch", "gauge", status.current_epoch, None),
        ("flchain_epoch_blocks_remaining", "gauge", blocks_remaining, None),
        ("flchain_monitor_last_scrape_unixtime", "gauge", timestamp, None),
    ]
    # M6 DA probe gauges — only exposed when a probe actually ran.
    if status.da_manifest_readable >= 0:
        metrics.append(
            ("flchain_da_manifest_readable", "gauge", status.da_manifest_readable, None)
        )
    if status.da_manifest_hash_match >= 0:
        metrics.append(
            (
                "flchain_da_manifest_hash_match",
                "gauge",
                status.da_manifest_hash_match,
                None,
            )
        )
    # M8 on-chain gauges — only exposed when sourced from chain storage.
    if status.aggregation_active_rounds >= 0:
        metrics.append(
            (
                "flchain_aggregation_active_rounds",
                "gauge",
                status.aggregation_active_rounds,
                None,
            )
        )
    if status.dp_budget_limit_milli >= 0:
        metrics.append(
            (
                "flchain_fl_pow_dp_budget_limit_milli",
                "gauge",
                status.dp_budget_limit_milli,
                None,
            )
        )
    # P1 audit coverage. Alert on these: a rising audits_without_committee or
    # inconclusive_audits means the effective audit rate is decaying toward
    # zero, which is a silent loss of the only check on fabricated training.
    for metric_name, field in _P1_CHAIN_GAUGES:
        value = getattr(status, field, -1)
        if value >= 0:
            metrics.append((metric_name, "gauge", value, None))

    rendered: list[str] = []
    seen: set[str] = set()
    for name, metric_type, value, labels in metrics:
        if name not in seen:
            rendered.append(f"# TYPE {name} {metric_type}")
            seen.add(name)
        rendered.append(_prometheus_line(name, value, labels))
    rendered.extend(
        _render_phase4_report_metrics(
            chaos_report_path or os.getenv("FLCHAIN_CHAOS_REPORT_PATH"),
            convergence_report_path or os.getenv("FLCHAIN_CONVERGENCE_REPORT_PATH"),
            seen,
        )
    )
    rendered.extend(
        _render_m8_ops_metrics(
            ops_report_path or os.getenv("FLCHAIN_OPS_REPORT_PATH"),
            seen,
            status,
        )
    )
    rendered.append("")
    return "\n".join(rendered)


def _render_phase4_report_metrics(
    chaos_report_path: str | None,
    convergence_report_path: str | None,
    seen: set[str],
) -> list[str]:
    rendered: list[str] = []
    chaos_report = _load_json_report(chaos_report_path)
    if chaos_report:
        summary = chaos_report.get("summary", chaos_report)
        _append_metric(
            rendered,
            seen,
            "flchain_phase4_chaos_success",
            "gauge",
            int(bool(summary.get("success", False))),
        )
        _append_metric(
            rendered,
            seen,
            "flchain_phase4_chaos_dropout_rate",
            "gauge",
            float(summary.get("dropout_rate", 0.0)),
        )
        _append_metric(
            rendered,
            seen,
            "flchain_phase4_chaos_tamper_rejected",
            "gauge",
            int(bool(summary.get("tamper_rejected", False))),
        )
        _append_metric(
            rendered,
            seen,
            "flchain_phase4_chaos_duration_seconds",
            "gauge",
            float(summary.get("duration_seconds", 0.0)),
        )

    convergence_report = _load_json_report(convergence_report_path)
    if convergence_report:
        summary = convergence_report.get("summary", convergence_report)
        _append_metric(
            rendered,
            seen,
            "flchain_phase4_convergence_success",
            "gauge",
            int(bool(summary.get("success", False))),
        )
        _append_metric(
            rendered,
            seen,
            "flchain_phase4_convergence_final_loss",
            "gauge",
            float(summary.get("final_loss", 0.0)),
        )
        _append_metric(
            rendered,
            seen,
            "flchain_phase4_convergence_loss_reduction",
            "gauge",
            float(summary.get("loss_reduction", 0.0)),
        )
        _append_metric(
            rendered,
            seen,
            "flchain_phase4_convergence_rounds",
            "gauge",
            int(summary.get("rounds", 0)),
        )
    return rendered


def _report_num(value: Any) -> float | int:
    """Coerce a JSON report value to a numeric, tolerating stringified nums."""
    if isinstance(value, bool):
        return int(value)
    if isinstance(value, (int, float)):
        return value
    try:
        return float(value)
    except (TypeError, ValueError):
        return 0


# M8 ops-report schema (written by operator sidecars — the aggregator, the
# verifier, and the object-store health checker). The exporter reads it from
# FLCHAIN_OPS_REPORT_PATH and emits the M8 release-surface metric set. Keys are
# all optional: a metric is only exposed when its key is present, so a partial
# report (e.g. an aggregator that only tracks failover/slash) still renders.
#
_M8_COUNTER_FIELDS: tuple[tuple[str, str], ...] = (
    ("flchain_round_timeouts_total", "round_timeouts"),
    ("flchain_round_retries_total", "round_retries"),
    ("flchain_round_challenges_total", "round_challenges"),
    ("flchain_aggregator_failovers_total", "aggregator_failovers"),
    ("flchain_aggregator_slashes_total", "aggregator_slashes"),
    ("flchain_sketch_mismatches_total", "sketch_mismatches"),
    ("flchain_loss_reports_total", "loss_reports_submitted"),
    ("flchain_loss_reports_deferred_total", "loss_reports_deferred"),
    ("flchain_leader_rounds_proposed_total", "leader_rounds_proposed"),
    ("flchain_leader_dropped_openers_total", "leader_dropped_openers"),
    (
        "flchain_leader_commit_window_expired_total",
        "leader_commit_window_expired",
    ),
    # S6b: how many workers the chain's robust statistic actually kept out of
    # the aggregate, and how often the round folded WITHOUT a verdict
    # (enforcement silently degraded to observe-only — worth alerting on,
    # since a persistently missing verdict means S6b is doing nothing).
    ("flchain_workers_excluded_total", "workers_excluded"),
    (
        "flchain_rounds_folded_unscored_cohort_total",
        "rounds_folded_unscored_cohort",
    ),
    (
        "flchain_rounds_abandoned_statistical_anomaly_total",
        "rounds_abandoned_statistical_anomaly",
    ),
    (
        "flchain_rounds_abandoned_below_quorum_total",
        "rounds_abandoned_below_quorum",
    ),
    (
        "flchain_exclusion_verdict_missing_total",
        "exclusion_verdict_missing",
    ),
    # Production is fail-closed: a missing verdict abandons the round instead
    # of folding it, so this is the production-mode alert for the same fault.
    (
        "flchain_rounds_abandoned_exclusion_verdict_missing_total",
        "rounds_abandoned_exclusion_verdict_missing",
    ),
    ("flchain_reward_accounting_total", "reward_accounting_total"),
    ("flchain_slash_accounting_total", "slash_accounting_total"),
)
#: P1: audit coverage, read straight from chain storage (not the sidecar
#: report) because they must stay observable even if every sidecar is down.
_P1_CHAIN_GAUGES: tuple[tuple[str, str], ...] = (
    ("flchain_verifier_pool_size", "verifier_pool_size"),
    ("flchain_audits_without_committee", "audits_without_committee"),
    ("flchain_inconclusive_audits", "inconclusive_audits"),
)
_M8_GAUGE_FIELDS: tuple[tuple[str, str], ...] = (
    ("flchain_attestation_participation_ratio", "attestation_participation_ratio"),
    ("flchain_chunk_throughput_bytes_per_second", "chunk_throughput_bps"),
    ("flchain_checkpoint_recovery_success", "checkpoint_recovery_success"),
    ("flchain_dp_budget_consumed_milli", "dp_budget_consumed_milli"),
)


def _render_m8_ops_metrics(
    ops_report_path: str | None, seen: set[str], status: NetworkStatus
) -> list[str]:
    """Render M8 metrics, preferring complete chain-derived round counts."""
    rendered: list[str] = []
    report = _load_json_report(ops_report_path) or {}
    summary = report.get("summary", report)
    if not isinstance(summary, dict):
        summary = {}

    for name, key in _M8_COUNTER_FIELDS:
        if key in {"round_timeouts", "round_retries", "round_challenges"}:
            chain_value = getattr(status, key)
            source = "chain" if chain_value >= 0 else "sidecar"
            if chain_value < 0 and key not in summary:
                continue
            value = chain_value if chain_value >= 0 else _report_num(summary[key])
            _append_metric(rendered, seen, name, "counter", value)
            _append_metric(
                rendered, seen, "flchain_round_metric_source", "gauge", 1,
                {"metric": key, "source": source},
            )
        elif key in summary:
            _append_metric(rendered, seen, name, "counter", _report_num(summary[key]))
    for name, key in _M8_GAUGE_FIELDS:
        if key in summary and _ops_metric_is_fresh(report, key):
            _append_metric(rendered, seen, name, "gauge", _report_num(summary[key]))

    # Per-phase round-phase durations: {"Open": 3.1, "Attesting": 5.0, ...}
    durations = summary.get("round_phase_durations")
    if isinstance(durations, dict):
        for phase, secs in durations.items():
            if not _ops_metric_is_fresh(report, "round_phase_durations", str(phase)):
                continue
            _append_metric(
                rendered,
                seen,
                "flchain_round_phase_duration_seconds",
                "gauge",
                _report_num(secs),
                {"phase": str(phase)},
            )

    # Object-store availability by backend: {"s3": 1, "ipfs": 0}
    availability = summary.get("object_store_available")
    if isinstance(availability, dict):
        for backend, up in availability.items():
            if not _ops_metric_is_fresh(report, "object_store_available", str(backend)):
                continue
            _append_metric(
                rendered,
                seen,
                "flchain_object_store_available",
                "gauge",
                int(bool(up)),
                {"backend": str(backend)},
            )
    return rendered


def _ops_metric_is_fresh(
    report: dict[str, Any],
    field: str,
    label: str | None = None,
) -> bool:
    """Return whether a writer-owned gauge observation is still current.

    Schema-v1/manual reports have no per-metric timestamps and remain
    backward-compatible. Once a field has schema-v2 metadata, missing,
    malformed, or expired label metadata is omitted so Prometheus can mark the
    old series stale instead of exporting a producer's last healthy value
    forever.
    """
    updates = report.get("metric_updates")
    if not isinstance(updates, dict) or field not in updates:
        return True
    observation = updates.get(field)
    if label is not None:
        if not isinstance(observation, dict):
            return False
        observation = observation.get(label)
    if not isinstance(observation, dict):
        return False
    raw_updated_at = observation.get("updated_at")
    if not isinstance(raw_updated_at, str):
        return False
    try:
        updated_at = datetime.fromisoformat(raw_updated_at.replace("Z", "+00:00"))
        if updated_at.tzinfo is None:
            updated_at = updated_at.replace(tzinfo=timezone.utc)
        ttl = max(1.0, float(os.getenv("FLCHAIN_OPS_GAUGE_STALE_SECONDS", "120")))
    except (TypeError, ValueError, OverflowError):
        return False
    age = (
        datetime.now(timezone.utc) - updated_at.astimezone(timezone.utc)
    ).total_seconds()
    return age <= ttl


def run_fl_smoke_test() -> dict[str, Any]:
    """Run a quick FL protocol smoke test and return metrics."""
    from flchain_fl import FLWorker, SecureAggregator

    client = InMemoryChainClient()
    config = FLConfig()

    workers = [FLWorker(config, client) for _ in range(3)]
    for i, worker in enumerate(workers):
        worker.process_round(
            gradient_norm=1.0 + i * 0.5,
            shard_index=0,
            num_samples=32 * (i + 1),
            epoch=1,
        )

    submissions = client.list_commitments(config.chain.task_id)
    result = SecureAggregator().aggregate(
        task_id=config.chain.task_id, submissions=submissions
    )

    return {
        "workers": len(workers),
        "submissions": len(submissions),
        "untrusted_weighted_avg_norm_telemetry": round(
            result.weighted_average_quantized_norm, 2
        ),
        "gradient_norm_security_or_reward_use": "none",
        "total_samples": result.total_samples,
        "all_have_commitment": all(
            "commitment" in submission for submission in submissions
        ),
    }


def serve_metrics_forever(
    rpc_url: str | None,
    aggregator_target: str | None,
    *,
    bind: str = "127.0.0.1",
    port: int = 9108,
    epoch_duration_blocks: int = DEFAULT_EPOCH_DURATION_BLOCKS,
) -> None:
    """Expose FLChain monitor metrics over HTTP for Prometheus."""
    if bind not in {"127.0.0.1", "::1", "localhost"}:
        public_allowed = os.getenv("FLCHAIN_MONITOR_ALLOW_PUBLIC", "0") == "1"
        in_container = os.getenv("FLCHAIN_RUNNING_IN_CONTAINER", "0") == "1"
        if not (public_allowed or in_container):
            raise SystemExit(
                "Refusing to bind metrics exporter to a non-loopback address; "
                "set FLCHAIN_MONITOR_ALLOW_PUBLIC=1 only behind a trusted local firewall."
            )

    class MetricsHandler(BaseHTTPRequestHandler):
        def do_GET(self) -> None:  # noqa: N802
            if self.path in ("/healthz", "/readyz"):
                self._send_bytes(HTTPStatus.OK, b"ok\n", "text/plain; charset=utf-8")
                return

            if self.path not in ("/", "/metrics"):
                self._send_bytes(
                    HTTPStatus.NOT_FOUND,
                    b"not found\n",
                    "text/plain; charset=utf-8",
                )
                return

            status = query_chain_status(rpc_url, aggregator_target)
            payload = render_prometheus_metrics(
                status,
                epoch_duration_blocks=epoch_duration_blocks,
            ).encode("utf-8")
            self._send_bytes(
                HTTPStatus.OK,
                payload,
                "text/plain; version=0.0.4; charset=utf-8",
            )

        def log_message(self, format: str, *args: Any) -> None:  # noqa: A003
            return

        def _send_bytes(
            self, status_code: HTTPStatus, payload: bytes, content_type: str
        ) -> None:
            self.send_response(status_code)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)

    with ThreadingHTTPServer((bind, port), MetricsHandler) as server:
        print(f"Serving FLChain metrics on http://{bind}:{port}/metrics")
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            print("\nMetrics exporter stopped.")


def _value_of(value: Any) -> Any:
    return getattr(value, "value", value)


def _query_value(
    substrate: Any, module: str, storage_function: str, params: list[Any] | None = None
) -> Any:
    result = substrate.query(
        module=module, storage_function=storage_function, params=params or []
    )
    return _value_of(result)


def _query_map(
    substrate: Any, module: str, storage_function: str
) -> list[tuple[Any, Any]]:
    rows = []
    for row in substrate.query_map(module=module, storage_function=storage_function):
        if isinstance(row, tuple) and len(row) == 2:
            key, value = row
            rows.append((_value_of(key), _value_of(value)))
    return rows


def _snapshot_rows(substrate: Any, storage_function: str, block_hash: str):
    from flchain_fl._substrate.storage import StorageKey
    from scalecodec.base import ScaleBytes

    substrate.init_runtime(block_hash=block_hash)
    pallet = substrate.metadata.get_metadata_pallet("Aggregation")
    item = pallet.get_storage_function(storage_function)
    param_types = item.get_params_type_string()
    hashers = item.get_param_hashers()
    hash_lengths = {"Blake2_128Concat": 16, "Twox64Concat": 8, "Identity": 0}
    key_types = []
    for param_type, hasher in zip(param_types, hashers, strict=True):
        key_types.extend((f"[u8; {hash_lengths[hasher]}]", param_type))
    prefix = StorageKey.create_from_storage_function(
        "Aggregation", storage_function, [], runtime_config=substrate.runtime_config,
        metadata=substrate.metadata,
    ).to_hex()
    cursor = prefix
    while True:
        response = substrate.rpc_request(
            "state_getKeysPaged", [prefix, 100, cursor, block_hash]
        )
        keys = response["result"]
        if not isinstance(keys, list):
            raise ValueError("Invalid storage key response")
        if not keys:
            return
        if keys != sorted(set(keys)) or keys[0] <= cursor:
            raise ValueError("Invalid storage pagination")
        response = substrate.rpc_request("state_queryStorageAt", [keys, block_hash])
        values = {}
        for group in response["result"]:
            for key, value in group["changes"]:
                if key in values or value is None:
                    raise ValueError("Invalid storage response")
                values[key] = value
        if set(values) != set(keys):
            raise ValueError("Incomplete storage response")
        for key in keys:
            if not key.startswith(prefix):
                raise ValueError("Invalid storage prefix")
            # 1.8.1 query_map truncates multi-key tuples; decode every pair.
            decoded = substrate.runtime_config.create_scale_object(
                f"({', '.join(key_types)})", data=ScaleBytes("0x" + key[len(prefix):]),
                metadata=substrate.metadata,
            )
            decoded.decode(check_remaining=True)
            value = substrate.runtime_config.create_scale_object(
                item.get_value_type_string(), data=ScaleBytes(values[key]),
                metadata=substrate.metadata,
            )
            value.decode(check_remaining=True)
            yield tuple(_value_of(part) for part in decoded.value_object[1::2]), _value_of(value)
        cursor = keys[-1]


def _scan_attempt_history(substrate: Any, block_hash: str) -> tuple[int, int, int]:
    """Count retained failures and actual retries, or discard the entire scan.

    A failure need not open a retry. The highest observed attempt, including
    the live/terminal state, counts retries without counting exhausted failures.
    """
    try:
        timeouts = challenges = 0
        attempts: dict[tuple[int, ...], int] = {}
        for key, history in _snapshot_rows(substrate, "AttemptHistory", block_hash):
            round_key = tuple(_coerce_int(part) for part in key)
            if len(round_key) != 3 or not isinstance(history, (list, tuple)):
                raise ValueError("Invalid attempt history")
            for raw_record in history:
                record = _value_of(raw_record)
                phase = _value_of(record["final_phase"])
                if isinstance(phase, dict):
                    phase, = phase
                if phase not in {"TimedOut", "Challenged", "Rejected", "Closed"}:
                    raise ValueError("Invalid attempt phase")
                timeouts += phase == "TimedOut"
                challenges += phase == "Challenged"
                attempts[round_key] = max(
                    attempts.get(round_key, 1), _coerce_int(record["attempt"])
                )
        for storage in ("Rounds", "RoundOutcomes"):
            for key, state in _snapshot_rows(substrate, storage, block_hash):
                if len(key) != (2 if storage == "Rounds" else 3):
                    raise ValueError("Invalid round key")
                round_key = tuple(_coerce_int(part) for part in key[:2]) + (
                    _coerce_int(state["round_id"]),
                )
                attempts[round_key] = max(
                    attempts.get(round_key, 1), _coerce_int(state["attempt"])
                )
        return timeouts, sum(attempt - 1 for attempt in attempts.values()), challenges
    except Exception:
        return -1, -1, -1


def _safe_count_map(substrate: Any, module: str, storage_function: str) -> int:
    """Count entries in a storage map, returning -1 on any error.

    Used for M8 gauges that must never destabilise the primary scrape: an
    absent/renamed storage item yields the sentinel rather than raising.
    """
    try:
        return len(_query_map(substrate, module, storage_function))
    except Exception:
        return -1


def _safe_query_int(substrate: Any, module: str, storage_function: str) -> int:
    """Read a scalar storage value as int, returning -1 on any error."""
    try:
        return _coerce_int(_query_value(substrate, module, storage_function))
    except Exception:
        return -1


def _extract_task_status(task: Any) -> str:
    task_value = _value_of(task)
    if not isinstance(task_value, dict):
        return str(task_value)

    status = _value_of(task_value.get("status"))
    if isinstance(status, dict):
        keys = list(status)
        return keys[0] if keys else ""
    return str(status)


def _extract_block_height(header: Any) -> int:
    if isinstance(header, dict):
        header_value = header.get("header", header)
        if isinstance(header_value, dict):
            return _coerce_int(header_value.get("number", 0))
    return _coerce_int(header)


def _coerce_int(value: Any) -> int:
    value = _value_of(value)
    if isinstance(value, bool):
        return int(value)
    if isinstance(value, int):
        return value
    if isinstance(value, str):
        if value.startswith("0x"):
            return int(value, 16)
        return int(value)
    if isinstance(value, bytes):
        return int.from_bytes(value, "big")
    if isinstance(value, dict):
        if "value" in value:
            return _coerce_int(value["value"])
    return int(value or 0)


def _coerce_bool(value: Any) -> bool:
    value = _value_of(value)
    if isinstance(value, bool):
        return value
    if isinstance(value, str):
        return value.lower() not in {"", "0", "false", "off"}
    return bool(value)


def _as_list(value: Any) -> list[Any]:
    value = _value_of(value)
    if value is None:
        return []
    if isinstance(value, list):
        return value
    if isinstance(value, tuple):
        return list(value)
    return list(value)


def _split_host_port(target: str) -> tuple[str, int]:
    if "://" in target:
        from urllib.parse import urlparse

        parsed = urlparse(target)
        host = parsed.hostname or "127.0.0.1"
        try:
            return host, parsed.port or 8080
        except ValueError:
            return host, 8080

    host, sep, port = target.rpartition(":")
    if not sep:
        return target, 8080
    try:
        return host or "127.0.0.1", int(port)
    except ValueError:
        # Non-numeric port (e.g. an IPv6-ish or malformed target) — fall back
        # to the default rather than crashing the monitor.
        return host or "127.0.0.1", 8080


def _prometheus_line(
    name: str,
    value: float | int,
    labels: dict[str, str] | None = None,
) -> str:
    if labels:
        rendered_labels = ",".join(
            f'{key}="{_escape_prometheus_label(label)}"'
            for key, label in sorted(labels.items())
        )
        return f"{name}{{{rendered_labels}}} {value}"
    return f"{name} {value}"


def _append_metric(
    rendered: list[str],
    seen: set[str],
    name: str,
    metric_type: str,
    value: float | int,
    labels: dict[str, str] | None = None,
) -> None:
    if name not in seen:
        rendered.append(f"# TYPE {name} {metric_type}")
        seen.add(name)
    rendered.append(_prometheus_line(name, value, labels))


def _load_json_report(path: str | None) -> dict[str, Any] | None:
    if not path:
        return None
    report_path = Path(path)
    if not report_path.exists():
        return None
    try:
        value = json.loads(report_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return None
    return value if isinstance(value, dict) else None


def _escape_prometheus_label(label: Any) -> str:
    # Escape backslash, quotes and control characters so an untrusted label
    # value cannot inject new lines (Prometheus text format) or quote-splitting.
    return (
        str(label)
        .replace("\\", "\\\\")
        .replace("\n", "\\n")
        .replace("\r", "\\r")
        .replace('"', '\\"')
    )


def main() -> int:
    parser = argparse.ArgumentParser(description="FLChain network monitor")
    parser.add_argument(
        "--rpc",
        default=os.getenv("CHAIN_RPC_URL", "ws://127.0.0.1:9944"),
        help="Substrate RPC URL",
    )
    parser.add_argument(
        "--aggregator",
        default=os.getenv("AGGREGATOR_URL", "127.0.0.1:8080"),
        help="Aggregator host:port to probe",
    )
    parser.add_argument("--watch", action="store_true", help="Continuously refresh")
    parser.add_argument(
        "--interval", type=int, default=10, help="Refresh interval (seconds)"
    )
    parser.add_argument(
        "--json", action="store_true", help="Emit JSON instead of a table"
    )
    parser.add_argument(
        "--smoke-test", action="store_true", help="Run FL protocol smoke test"
    )
    parser.add_argument(
        "--serve-metrics",
        action="store_true",
        help="Expose Prometheus metrics over HTTP instead of printing once",
    )
    parser.add_argument(
        "--bind",
        default=os.getenv("FLCHAIN_MONITOR_BIND", "127.0.0.1"),
        help="Bind address for --serve-metrics",
    )
    parser.add_argument(
        "--port",
        type=int,
        default=int(os.getenv("FLCHAIN_MONITOR_PORT", "9108")),
        help="Port for --serve-metrics",
    )
    parser.add_argument(
        "--epoch-duration-blocks",
        type=int,
        default=int(
            os.getenv(
                "FLCHAIN_EPOCH_DURATION_BLOCKS",
                str(DEFAULT_EPOCH_DURATION_BLOCKS),
            )
        ),
        help="Epoch length used for exporter-only progress metrics",
    )
    args = parser.parse_args()

    if args.smoke_test:
        print("Running FL protocol smoke test...")
        metrics = run_fl_smoke_test()
        print(json.dumps(metrics, indent=2))
        return 0

    if args.serve_metrics:
        serve_metrics_forever(
            args.rpc,
            args.aggregator,
            bind=args.bind,
            port=args.port,
            epoch_duration_blocks=args.epoch_duration_blocks,
        )
        return 0

    if args.watch:
        try:
            while True:
                # Print a separator instead of shelling out to `clear`/`cls`
                # (keeps the loop portable and avoids spawning processes).
                print("\n" + "=" * 60)
                status = query_chain_status(args.rpc, args.aggregator)
                print(
                    json.dumps(asdict(status), indent=2)
                    if args.json
                    else format_status(status)
                )
                time.sleep(args.interval)
        except KeyboardInterrupt:
            print("\nMonitor stopped.")
            return 0

    status = query_chain_status(args.rpc, args.aggregator)
    print(json.dumps(asdict(status), indent=2) if args.json else format_status(status))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
