"""72-hour soak gate for the multi-machine devnet milestone (M1).

The M1 acceptance gate is: 3+ machines, 72 hours continuous operation with
worker churn, blocks always progressing, epochs advancing, and the economics
actually running (non-zero rewards settled; slashes executed when earned).

Two halves:

- a *collector* appends one JSON sample per interval to a JSONL file
  (:func:`collect_sample` — driven by ``scripts/soak_check.py collect``);
- a pure *gate* (:func:`evaluate_soak`) replays the samples and passes or
  fails each criterion with an explicit finding, so the verdict is
  reproducible from the file alone.
"""

from __future__ import annotations

import json
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

DEFAULT_MIN_HOURS = 72.0
DEFAULT_MAX_BLOCK_STALL_SECONDS = 300.0
DEFAULT_MAX_SAMPLE_GAP_SECONDS = DEFAULT_MAX_BLOCK_STALL_SECONDS
DEFAULT_MIN_PEERS = 1
DEFAULT_MAX_PEER_OUTAGE_SECONDS = 300.0
DEFAULT_MAX_FINALITY_LAG_BLOCKS = 120  # ~6 min of 3s blocks


@dataclass(frozen=True)
class SoakSample:
    """One collector observation. ``peers`` counts *connected* peers."""

    timestamp: float
    block_number: int
    finalized_number: int
    peers: int
    task_epoch: int
    verified_commitments: int
    reward_total: int
    slash_total: int
    error: str | None = None

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> "SoakSample":
        raw_error = raw.get("error")
        return cls(
            timestamp=float(raw["timestamp"]),
            block_number=int(raw["block_number"]),
            finalized_number=int(raw.get("finalized_number", 0)),
            peers=int(raw.get("peers", 0)),
            task_epoch=int(raw.get("task_epoch", 0)),
            verified_commitments=int(raw.get("verified_commitments", 0)),
            reward_total=int(raw.get("reward_total", 0)),
            slash_total=int(raw.get("slash_total", 0)),
            error=str(raw_error) if raw_error is not None else None,
        )


def collect_sample(
    chain_client: Any,
    *,
    task_id: int,
    workers: list[str] | None = None,
    timestamp: float | None = None,
) -> dict[str, Any]:
    """Take one soak sample from a live chain (used by the collector CLI).

    Fail-closed: RPC errors on worker reward/slash queries propagate rather
    than being silently coerced to zero, so a flaky collector reconnects
    instead of writing bogus zero totals that corrupt economics evidence.
    """
    workers = workers or []
    reward_total = 0
    slash_total = 0
    for worker in workers:
        reward_total += int(chain_client.get_reward_balance(worker))
        slash_total += int(chain_client.get_slash_count(worker))
    finalized_fn = getattr(chain_client, "get_finalized_block_number", None)
    return {
        "timestamp": time.time() if timestamp is None else float(timestamp),
        "block_number": int(chain_client.get_block_number()),
        "finalized_number": int(finalized_fn()) if callable(finalized_fn) else 0,
        "peers": int(chain_client.get_peer_count()),
        "task_epoch": int(chain_client.get_task_epoch(task_id)),
        "verified_commitments": len(chain_client.list_commitments(task_id)),
        "reward_total": reward_total,
        "slash_total": slash_total,
    }


@dataclass
class SoakFinding:
    criterion: str
    passed: bool
    detail: str


@dataclass
class SoakReport:
    passed: bool
    duration_hours: float
    findings: list[SoakFinding] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "passed": self.passed,
            "duration_hours": round(self.duration_hours, 2),
            "findings": [
                {"criterion": f.criterion, "passed": f.passed, "detail": f.detail}
                for f in self.findings
            ],
        }


def load_samples(path: str | Path) -> list[SoakSample]:
    samples = []
    for line in Path(path).read_text().splitlines():
        line = line.strip()
        if line:
            samples.append(SoakSample.from_dict(json.loads(line)))
    return samples


def evaluate_soak(
    samples: list[SoakSample],
    *,
    min_hours: float = DEFAULT_MIN_HOURS,
    max_sample_gap_seconds: float = DEFAULT_MAX_SAMPLE_GAP_SECONDS,
    max_block_stall_seconds: float = DEFAULT_MAX_BLOCK_STALL_SECONDS,
    min_peers: int = DEFAULT_MIN_PEERS,
    max_peer_outage_seconds: float = DEFAULT_MAX_PEER_OUTAGE_SECONDS,
    max_finality_lag_blocks: int = DEFAULT_MAX_FINALITY_LAG_BLOCKS,
    require_epoch_advance: bool = True,
    require_rewards: bool = True,
    require_finality: bool = True,
) -> SoakReport:
    """Evaluate the M1 soak criteria over a collected sample series."""
    findings: list[SoakFinding] = []

    if len(samples) < 2:
        return SoakReport(
            passed=False,
            duration_hours=0.0,
            findings=[
                SoakFinding("samples", False, f"need at least 2 samples, got {len(samples)}")
            ],
        )
    ordered = sorted(samples, key=lambda s: s.timestamp)
    duration_seconds = ordered[-1].timestamp - ordered[0].timestamp
    duration_hours = duration_seconds / 3600.0

    error_samples = [s for s in ordered if s.error]
    if error_samples:
        findings.append(
            SoakFinding(
                "sample-integrity",
                False,
                f"{len(error_samples)} sample(s) recorded collection errors "
                f"(first: {error_samples[0].error})",
            )
        )

    findings.append(
        SoakFinding(
            "duration",
            duration_hours >= min_hours,
            f"{duration_hours:.2f}h collected, {min_hours:.0f}h required",
        )
    )

    # A sampling gap longer than max_block_stall_seconds could hide a block
    # stall exceeding the limit, so align the effective gap cap with the stall
    # threshold.
    effective_max_gap = min(
        float(max_sample_gap_seconds), float(max_block_stall_seconds)
    )
    worst_gap = max(
        later.timestamp - earlier.timestamp
        for earlier, later in zip(ordered, ordered[1:])
    )
    findings.append(
        SoakFinding(
            "sampling-continuity",
            worst_gap <= effective_max_gap,
            f"worst sampling gap {worst_gap:.0f}s (limit {effective_max_gap:.0f}s) — "
            "a longer gap means the collector itself was down and the run is not continuous",
        )
    )

    # Longest wall-clock stretch in which the best block did not advance.
    worst_stall = 0.0
    stall_started = ordered[0].timestamp
    highest_block = ordered[0].block_number
    for sample in ordered[1:]:
        if sample.block_number > highest_block:
            highest_block = sample.block_number
            stall_started = sample.timestamp
        else:
            worst_stall = max(worst_stall, sample.timestamp - stall_started)
    findings.append(
        SoakFinding(
            "block-production",
            worst_stall <= max_block_stall_seconds,
            f"worst block stall {worst_stall:.0f}s (limit {max_block_stall_seconds:.0f}s)",
        )
    )

    block_regressions = [
        (earlier.block_number, later.block_number)
        for earlier, later in zip(ordered, ordered[1:])
        if later.block_number < earlier.block_number
    ]
    if block_regressions:
        first_from, first_to = block_regressions[0]
        findings.append(
            SoakFinding(
                "block-monotonicity",
                False,
                f"best block went backwards: {first_from} -> {first_to} "
                f"({len(block_regressions)} step regression(s); chain reset mid-run?)",
            )
        )

    # Connectivity is a *window* criterion, not a whole-run minimum: the
    # criterion exists to catch sustained network partition (which drags
    # finality with it), so a single-sample reconnect blip must not void a
    # multi-day run (M1 run-3 needed a manual waiver for exactly that). An
    # outage window runs from the first below-threshold sample to the sample
    # where connectivity recovers (or the end of the run if it never does).
    min_observed_peers = min(sample.peers for sample in ordered)
    worst_outage = 0.0
    outage_started: float | None = None
    for sample in ordered:
        if sample.peers < min_peers:
            if outage_started is None:
                outage_started = sample.timestamp
            worst_outage = max(worst_outage, sample.timestamp - outage_started)
        elif outage_started is not None:
            worst_outage = max(worst_outage, sample.timestamp - outage_started)
            outage_started = None
    findings.append(
        SoakFinding(
            "connectivity",
            worst_outage <= max_peer_outage_seconds,
            f"worst peers-below-{min_peers} window {worst_outage:.0f}s "
            f"(limit {max_peer_outage_seconds:.0f}s); minimum connected peers "
            f"{min_observed_peers}",
        )
    )

    if require_finality:
        finalized_advanced = ordered[-1].finalized_number - ordered[0].finalized_number
        finalized_regressions = [
            (earlier.finalized_number, later.finalized_number)
            for earlier, later in zip(ordered, ordered[1:])
            if later.finalized_number < earlier.finalized_number
        ]
        worst_lag = max(sample.block_number - sample.finalized_number for sample in ordered)
        findings.append(
            SoakFinding(
                "finality",
                finalized_advanced > 0
                and not finalized_regressions
                and worst_lag <= max_finality_lag_blocks,
                f"finalized advanced {finalized_advanced} blocks"
                + (
                    f"; finalized regressed {finalized_regressions[0][0]} -> "
                    f"{finalized_regressions[0][1]}"
                    if finalized_regressions
                    else ""
                )
                + f"; worst best-to-finalized "
                f"lag {worst_lag} (limit {max_finality_lag_blocks}) — a stalled GRANDPA "
                "voter set shows up here even while blocks keep being authored",
            )
        )

    epochs_advanced = ordered[-1].task_epoch - ordered[0].task_epoch
    if require_epoch_advance:
        findings.append(
            SoakFinding(
                "epoch-progress",
                epochs_advanced > 0,
                f"task epoch advanced {epochs_advanced} times "
                f"({ordered[0].task_epoch} -> {ordered[-1].task_epoch})",
            )
        )

    if require_rewards:
        rewards_earned = ordered[-1].reward_total - ordered[0].reward_total
        findings.append(
            SoakFinding(
                "economics",
                rewards_earned > 0,
                f"total reward balance grew by {rewards_earned} over the run",
            )
        )

    # Informational only: slashes are legitimate during churn testing.
    slashes = ordered[-1].slash_total - ordered[0].slash_total
    findings.append(
        SoakFinding("slashes", True, f"{slashes} slashes executed during the run (informational)")
    )

    return SoakReport(
        passed=all(f.passed for f in findings),
        duration_hours=duration_hours,
        findings=findings,
    )
