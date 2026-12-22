"""Durable local observations, never authorization, correctness proof or billing.

Durations are measured by one process's monotonic clock. Incomplete spans after
process death stay incomplete; restart never invents elapsed work or success.
Prometheus labels have fixed vocabulary and expose no job, tenant or key values.
"""

from contextlib import contextmanager
import argparse
import asyncio
import concurrent.futures
import hashlib
import json
import os
from pathlib import Path
import sqlite3
import threading
import time
import uuid

STAGES = frozenset(
    (
        "prepare",
        "execute",
        "download",
        "run",
        "upload",
        "verify",
        "receipt",
        "settlement",
    )
)
OUTCOMES = frozenset(("ok", "infra_error", "cancelled"))


class MetricsJournal:
    def __init__(self, path, *, wall_ns=time.time_ns, monotonic_ns=time.monotonic_ns):
        path = Path(path)
        if path.is_symlink() or path.exists() and path.stat().st_nlink != 1:
            raise ValueError("metrics journal must be a private regular file")
        self.db = sqlite3.connect(
            path, isolation_level=None, check_same_thread=False, timeout=2
        )
        os.chmod(path, 0o600)
        self.db.row_factory = sqlite3.Row
        self.lock = threading.RLock()
        self.wall_ns, self.monotonic_ns = wall_ns, monotonic_ns
        self.instance = uuid.uuid4().hex
        self.last_error = None
        self.db.executescript("""
        PRAGMA journal_mode=WAL;
        CREATE TABLE IF NOT EXISTS spans(id TEXT PRIMARY KEY,instance TEXT NOT NULL,stage TEXT NOT NULL,started_ns INTEGER NOT NULL,duration_ns INTEGER,outcome TEXT);
        CREATE TABLE IF NOT EXISTS observed_units(id TEXT PRIMARY KEY,attempt INTEGER NOT NULL,verification TEXT NOT NULL,output TEXT,settlement TEXT NOT NULL);
        """)

    def close(self):
        self.db.close()

    @contextmanager
    def span(self, stage):
        if stage not in STAGES:
            raise ValueError("unsupported metric stage")
        identifier, started = uuid.uuid4().hex, self.monotonic_ns()
        recorded = False
        try:
            with self.lock:
                self.db.execute(
                    "INSERT INTO spans VALUES(?,?,?,?,NULL,NULL)",
                    (identifier, self.instance, stage, self.wall_ns()),
                )
            recorded = True
        except Exception as exc:
            self.last_error = type(exc).__name__
        outcome = "ok"
        try:
            yield
        except (
            asyncio.CancelledError,
            concurrent.futures.CancelledError,
            KeyboardInterrupt,
        ):
            outcome = "cancelled"
            raise
        except BaseException:
            outcome = "infra_error"
            raise
        finally:
            elapsed = self.monotonic_ns() - started
            if recorded:
                try:
                    if not 0 <= elapsed < 2**63:
                        raise ValueError("invalid local monotonic duration")
                    with self.lock:
                        self.db.execute(
                            "UPDATE spans SET duration_ns=?,outcome=? WHERE id=? AND instance=? AND duration_ns IS NULL",
                            (elapsed, outcome, identifier, self.instance),
                        )
                except Exception as exc:
                    self.last_error = type(exc).__name__

    def observe_unit(self, job, unit, row):
        """Called only with authoritative control storage; never a worker claim."""
        identifier = hashlib.sha256(
            json.dumps([job, unit], separators=(",", ":")).encode()
        ).hexdigest()
        try:
            attempt = row["attempt"]
            if type(attempt) is not int or not 0 <= attempt < 2**63:
                raise ValueError("invalid observed attempt")
            if row["verification"] not in (
                "pending",
                "accepted",
                "rejected",
                "inconclusive",
            ):
                raise ValueError("unknown verification state")
            with self.lock:
                self.db.execute("BEGIN IMMEDIATE")
                try:
                    old = self.db.execute(
                        "SELECT * FROM observed_units WHERE id=?", (identifier,)
                    ).fetchone()
                    if old is not None:
                        if attempt < old["attempt"]:
                            raise ValueError("stale observed attempt regression")
                        if (
                            old["output"] is not None
                            and old["output"] != row["output"]
                        ):
                            raise ValueError("authoritative output changed")
                        if (
                            old["verification"] in ("accepted", "rejected")
                            and row["verification"] != old["verification"]
                        ):
                            raise ValueError("terminal verification state regressed")
                        if (
                            old["settlement"] == "closed"
                            and row["settlement"] != "closed"
                        ):
                            raise ValueError("closed settlement state regressed")
                    self.db.execute(
                        "INSERT INTO observed_units VALUES(?,?,?,?,?) ON CONFLICT(id) DO UPDATE SET attempt=MAX(observed_units.attempt,excluded.attempt),verification=excluded.verification,output=excluded.output,settlement=excluded.settlement",
                        (
                            identifier,
                            attempt,
                            row["verification"],
                            row["output"],
                            row["settlement"],
                        ),
                    )
                    self.db.execute("COMMIT")
                except BaseException:
                    if self.db.in_transaction:
                        self.db.execute("ROLLBACK")
                    raise
        except Exception as exc:
            self.last_error = type(exc).__name__

    def snapshot(self):
        with self.lock:
            return read_snapshot(self.db)


def read_snapshot(db):
    db.row_factory = sqlite3.Row
    stages = [
        dict(row)
        for row in db.execute(
            "SELECT stage,outcome,COUNT(*) AS count,COALESCE(SUM(duration_ns),0) AS duration_ns FROM spans GROUP BY stage,outcome ORDER BY stage,outcome"
        )
    ]
    units = dict(
        db.execute(
            "SELECT COUNT(*) AS observed_units,COALESCE(SUM(MAX(attempt-1,0)),0) AS retries,COALESCE(SUM(CASE WHEN verification='accepted' AND output IS NOT NULL THEN 1 ELSE 0 END),0) AS unique_accepted_outputs,COALESCE(SUM(CASE WHEN verification='rejected' THEN 1 ELSE 0 END),0) AS rejected_outputs,COALESCE(SUM(CASE WHEN verification='inconclusive' THEN 1 ELSE 0 END),0) AS inconclusive_outputs,COALESCE(SUM(CASE WHEN settlement='closed' THEN 1 ELSE 0 END),0) AS financially_closed_units FROM observed_units"
        ).fetchone()
    )
    return {
        "version": 1,
        "source": "local-observation-not-proof",
        "stages": stages,
        "units": units,
        "unmeasured": [
            "end-to-end submission queue latency",
            "cold/warm cache baseline",
            "physical GPU work",
            "conditional attack detection",
            "operating costs",
            "independent operator concentration",
        ],
    }


def financial_snapshot(snapshot):
    """Inspect an existing finalized client snapshot without pricing CMP in USD.

    The caller obtains this at a single finalized head. Compensation, subsidies,
    bonds and operating costs are separate accounts, not inferred from escrow.
    """
    if snapshot.get("finalized") is not True:
        raise ValueError("finalized snapshot required")
    block = snapshot.get("block_hash")
    if not isinstance(block, str) or not block.startswith("0x") or len(block) != 66:
        raise ValueError("explicit finalized block reference required")
    ledger = snapshot["ledger"]
    names = (
        "deposited",
        "available",
        "locked",
        "pending",
        "claimable",
        "withdrawn",
        "refunded",
    )
    values = {key: ledger[key] for key in names}
    if any(type(v) is not int or not 0 <= v < 2**128 for v in values.values()):
        raise ValueError("native balances must be bounded exact integers")
    if values["deposited"] != sum(values[key] for key in names[1:]):
        raise ValueError("escrow conservation failed")
    selected = {}
    for unit in snapshot.get("units", {}).values():
        if unit is None or unit["state"] != "Paid":
            continue
        terms = unit["terms"]
        if terms["service"] not in (
            "Compute",
            "Audit",
            "ProtocolFee",
            "ValidatorFee",
            "Risk",
            "Storage",
        ):
            raise ValueError("unknown paid service")
        price = terms["price"]
        if type(price) is not int or not 0 <= price < 2**128:
            raise ValueError("invalid paid price")
        selected[terms["service"]] = selected.get(terms["service"], 0) + price
    return {
        "block_hash": block,
        "asset": "Native(CMP)",
        "decimals": 12,
        "ledger_raw": values,
        "selected_unit_income_raw": selected,
        "unit_scope": "only explicitly selected units",
        "compensation_raw": None,
        "subsidy_raw": None,
        "operating_cost_raw": None,
        "usd_value": None,
    }


_UNIT_METRIC_META = {
    "observed_units": ("gauge", "Total compute units observed in local metrics journal."),
    "retries": ("counter", "Cumulative observed retry attempts across compute units."),
    "unique_accepted_outputs": (
        "gauge",
        "Observed compute units with an accepted authoritative output.",
    ),
    "rejected_outputs": ("gauge", "Observed compute units with a rejected verification outcome."),
    "inconclusive_outputs": (
        "gauge",
        "Observed compute units with an inconclusive verification outcome.",
    ),
    "financially_closed_units": (
        "gauge",
        "Observed compute units whose settlement state is closed.",
    ),
}


def prometheus(snapshot):
    lines = [
        "# Observations only; incomplete spans and unavailable data are not successes."
    ]
    span_lines = []
    duration_lines = []
    for item in snapshot["stages"]:
        stage = item["stage"]
        outcome = item["outcome"] or "incomplete"
        if stage not in STAGES or outcome not in OUTCOMES | {"incomplete"}:
            raise ValueError("invalid stored metric labels")
        labels = f'stage="{stage}",outcome="{outcome}"'
        span_lines.append(f"flchain_compute_spans_total{{{labels}}} {item['count']}")
        if outcome != "incomplete":
            duration_lines.append(
                f"flchain_compute_stage_seconds_total{{{labels}}} {item['duration_ns'] / 1e9:.9f}"
            )
    lines.append(
        "# HELP flchain_compute_spans_total Total observed compute workflow stage spans by stage and outcome."
    )
    lines.append("# TYPE flchain_compute_spans_total counter")
    lines.extend(span_lines)
    lines.append(
        "# HELP flchain_compute_stage_seconds_total Cumulative local monotonic seconds for completed compute stage spans."
    )
    lines.append("# TYPE flchain_compute_stage_seconds_total counter")
    lines.extend(duration_lines)
    for name, value in snapshot["units"].items():
        if name not in _UNIT_METRIC_META or type(value) is not int:
            raise ValueError("invalid metric counter")
        metric_type, help_text = _UNIT_METRIC_META[name]
        lines.append(f"# HELP flchain_compute_{name} {help_text}")
        lines.append(f"# TYPE flchain_compute_{name} {metric_type}")
        lines.append(f"flchain_compute_{name} {value}")
    return "\n".join(lines) + "\n"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--journal", required=True, type=Path)
    parser.add_argument("--format", choices=("json", "prometheus"), default="json")
    args = parser.parse_args()
    # URI escaping avoids a configured filename becoming connection options.
    uri = args.journal.resolve(strict=True).as_uri() + "?mode=ro"
    with sqlite3.connect(uri, uri=True) as db:
        snapshot = read_snapshot(db)
    print(
        prometheus(snapshot)
        if args.format == "prometheus"
        else json.dumps(snapshot, sort_keys=True)
    )


if __name__ == "__main__":
    main()
