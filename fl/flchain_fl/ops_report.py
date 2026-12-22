"""Atomic writers for the M8 operational metrics report.

The monitor consumes one JSON document from ``FLCHAIN_OPS_REPORT_PATH``, while
the aggregator, verifier, and storage-health process may update that document
concurrently.  This module serializes those updates with a small advisory lock
file and publishes each new snapshot with ``os.replace`` so readers never see
a partially-written report.
"""

from __future__ import annotations

from contextlib import contextmanager
from datetime import datetime, timezone
import json
import logging
import math
import os
from pathlib import Path
from threading import Lock
from typing import Any, Callable, Iterator
from uuid import uuid4

__all__ = ["OpsReportWriter"]

logger = logging.getLogger(__name__)


COUNTER_FIELDS = frozenset(
    {
        "round_timeouts",
        "round_retries",
        "round_challenges",
        "aggregator_failovers",
        "aggregator_slashes",
        "sketch_mismatches",
        "loss_reports_submitted",
        # Spec 14: the pre-vote loss evaluation outlived its time budget, so
        # the vote went first and the report raced settlement.
        "loss_reports_deferred",
        "leader_rounds_proposed",
        "leader_dropped_openers",
        # S6b: the Open-phase commit window hit its hard cap instead of going
        # quiescent — a worker committed and the set never settled.
        "leader_commit_window_expired",
        # S6b: workers removed from the aggregate on the chain's S6a verdict.
        "workers_excluded",
        # S6b: the round folded WITHOUT an exclusion verdict (bounded wait
        # expired) — enforcement silently degraded to observe-only.
        "exclusion_verdict_missing",
        # V4 dropout: the frozen same-shard cohort fell below its recovery
        # threshold and the round attempt was abandoned.
        "rounds_abandoned_below_quorum",
        # S6b production fail-closed: the round reached the hard abort cap
        # without an exclusion verdict and was abandoned rather than folded.
        "rounds_abandoned_exclusion_verdict_missing",
        # S6a/S6b statistical anomaly abort: excluded workers triggered the
        # hard abort cap rather than unauthorized individual mask recovery.
        "rounds_abandoned_statistical_anomaly",
        # S6a policy: cohort was too small or ragged to score, so the round
        # folded without an outlier check.
        "rounds_folded_unscored_cohort",
        "reward_accounting_total",
        "slash_accounting_total",
    }
)
GAUGE_FIELDS = frozenset(
    {
        "attestation_participation_ratio",
        "chunk_throughput_bps",
        "checkpoint_recovery_success",
        "dp_budget_consumed_milli",
    }
)
MAPPING_FIELDS = frozenset({"round_phase_durations", "object_store_available"})


_THREAD_LOCKS_GUARD = Lock()
_THREAD_LOCKS: dict[str, Lock] = {}


def _thread_lock(path: Path) -> Lock:
    key = os.path.normcase(str(path.resolve()))
    with _THREAD_LOCKS_GUARD:
        return _THREAD_LOCKS.setdefault(key, Lock())


@contextmanager
def _exclusive_file_lock(path: Path) -> Iterator[None]:
    path.parent.mkdir(parents=True, exist_ok=True)
    thread_lock = _thread_lock(path)
    with thread_lock, path.open("a+b") as handle:
        if os.name == "nt":  # pragma: no cover - platform-specific branch
            import msvcrt

            handle.seek(0, os.SEEK_END)
            if handle.tell() == 0:
                handle.write(b"\0")
                handle.flush()
            handle.seek(0)
            msvcrt.locking(handle.fileno(), msvcrt.LK_LOCK, 1)
            try:
                yield
            finally:
                handle.seek(0)
                msvcrt.locking(handle.fileno(), msvcrt.LK_UNLCK, 1)
        else:  # pragma: no cover - exercised on Linux CI
            import fcntl

            fcntl.flock(handle.fileno(), fcntl.LOCK_EX)
            try:
                yield
            finally:
                fcntl.flock(handle.fileno(), fcntl.LOCK_UN)


def _numeric(value: float | int, *, non_negative: bool = True) -> float | int:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise TypeError("ops-report values must be numeric")
    if not math.isfinite(float(value)):
        raise ValueError("ops-report values must be finite")
    if non_negative and value < 0:
        raise ValueError("ops-report values must be non-negative")
    return value


def _strict_int(value: int, *, non_negative: bool = True) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise TypeError("ops-report counter increments must be integers")
    if non_negative and value < 0:
        raise ValueError("ops-report values must be non-negative")
    return value


class OpsReportWriter:
    """Merge one component's observations into the shared M8 report."""

    def __init__(self, path: str | Path | None, component: str) -> None:
        raw_path = str(path or "").strip()
        self.path = Path(raw_path).expanduser().resolve() if raw_path else None
        self.component = str(component).strip()
        self._last_error: str | None = None
        if not self.component:
            raise ValueError("ops-report component must not be empty")

    @classmethod
    def from_env(
        cls,
        component: str,
        env: dict[str, str] | None = None,
    ) -> "OpsReportWriter":
        environ = env if env is not None else os.environ
        return cls(environ.get("FLCHAIN_OPS_REPORT_PATH"), component)

    @property
    def enabled(self) -> bool:
        return self.path is not None

    def increment(self, field: str, amount: int = 1) -> None:
        if field not in COUNTER_FIELDS:
            raise ValueError(f"unsupported ops-report counter: {field}")
        amount = _strict_int(amount)

        def mutate(summary: dict[str, Any]) -> None:
            raw_current = summary.get(field, 0)
            if isinstance(raw_current, bool) or not isinstance(raw_current, int):
                current = 0
            else:
                current = raw_current
            summary[field] = current + amount

        self._update(mutate, field=field)

    def set_counter(self, field: str, value: float | int) -> None:
        if field not in COUNTER_FIELDS:
            raise ValueError(f"unsupported ops-report counter: {field}")
        value = _numeric(value)
        self._update(
            lambda summary: summary.__setitem__(field, value),
            field=field,
        )

    def set_gauge(self, field: str, value: float | int) -> None:
        if field not in GAUGE_FIELDS:
            raise ValueError(f"unsupported ops-report gauge: {field}")
        value = _numeric(value)
        self._update(
            lambda summary: summary.__setitem__(field, value),
            field=field,
        )

    def set_mapping_value(
        self,
        field: str,
        label: str,
        value: float | int,
    ) -> None:
        if field not in MAPPING_FIELDS:
            raise ValueError(f"unsupported ops-report mapping: {field}")
        label = str(label).strip()
        if not label:
            raise ValueError("ops-report mapping label must not be empty")
        value = _numeric(value)

        def mutate(summary: dict[str, Any]) -> None:
            mapping = summary.get(field)
            if not isinstance(mapping, dict):
                mapping = {}
                summary[field] = mapping
            mapping[label] = value

        self._update(mutate, field=field, label=label)

    def _update(
        self,
        mutate: Callable[[dict[str, Any]], None],
        *,
        field: str,
        label: str | None = None,
    ) -> None:
        if self.path is None:
            return
        path = self.path
        lock_path = path.with_name(path.name + ".lock")
        try:
            with _exclusive_file_lock(lock_path):
                report = self._load()
                summary = report.get("summary")
                if not isinstance(summary, dict):
                    summary = {}
                    report["summary"] = summary
                mutate(summary)

                updated_at = datetime.now(timezone.utc).isoformat(timespec="seconds")
                components = report.get("components")
                if not isinstance(components, dict):
                    components = {}
                    report["components"] = components
                components[self.component] = {"updated_at": updated_at}

                metric_updates = report.get("metric_updates")
                if not isinstance(metric_updates, dict):
                    metric_updates = {}
                    report["metric_updates"] = metric_updates
                observation = {
                    "component": self.component,
                    "updated_at": updated_at,
                }
                if label is None:
                    metric_updates[field] = observation
                else:
                    label_updates = metric_updates.get(field)
                    if not isinstance(label_updates, dict) or "updated_at" in label_updates:
                        label_updates = {}
                        metric_updates[field] = label_updates
                    label_updates[label] = observation

                report["schema_version"] = 2
                report["updated_at"] = updated_at
                self._write_atomic(report)
            self._last_error = None
        except OSError as exc:
            # Observability must never take down training, voting, or storage.
            # Emit a single warning per distinct failure and retry on the next
            # observation.
            message = str(exc)
            if message != self._last_error:
                print(
                    json.dumps(
                        {
                            "event": "ops_report_write_failed",
                            "component": self.component,
                            "error": message[:200],
                        },
                        sort_keys=True,
                    ),
                    flush=True,
                )
                self._last_error = message

    def _load(self) -> dict[str, Any]:
        assert self.path is not None
        try:
            loaded = json.loads(self.path.read_text(encoding="utf-8"))
        except FileNotFoundError:
            return {}
        except (json.JSONDecodeError, UnicodeDecodeError) as exc:
            self._warn_corrupt_report(str(exc))
            return {}
        if not isinstance(loaded, dict):
            self._warn_corrupt_report(
                f"expected JSON object, got {type(loaded).__name__}"
            )
            return {}
        return loaded

    def _warn_corrupt_report(self, reason: str) -> None:
        assert self.path is not None
        summary = reason[:200]
        logger.warning(
            "Resetting corrupt ops report %s for component %s: %s",
            self.path,
            self.component,
            summary,
        )
        print(
            json.dumps(
                {
                    "event": "ops_report_corrupt_reset",
                    "component": self.component,
                    "path": str(self.path),
                    "error": summary,
                },
                sort_keys=True,
            ),
            flush=True,
        )

    def _write_atomic(self, report: dict[str, Any]) -> None:
        assert self.path is not None
        self.path.parent.mkdir(parents=True, exist_ok=True)
        temporary = self.path.with_name(f".{self.path.name}.{uuid4().hex}.tmp")
        try:
            with temporary.open("w", encoding="utf-8", newline="\n") as handle:
                json.dump(report, handle, sort_keys=True, separators=(",", ":"))
                handle.write("\n")
                handle.flush()
                os.fsync(handle.fileno())
            os.replace(temporary, self.path)
            self._fsync_dir()
        finally:
            temporary.unlink(missing_ok=True)

    def _fsync_dir(self) -> None:
        """Best-effort fsync of the parent directory so the atomic rename is
        durable (LOW-9). Some platforms refuse to open/fsync directories —
        ignore those errors rather than fail the report write."""
        try:
            dir_fd = os.open(self.path.parent, os.O_RDONLY)
        except OSError:  # pragma: no cover - platform-specific
            return
        try:
            os.fsync(dir_fd)
        except OSError:  # pragma: no cover - some filesystems reject dir fsync
            pass
        finally:
            os.close(dir_fd)
