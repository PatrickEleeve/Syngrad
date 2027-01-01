"""Durable protocol-v6 aggregator data-plane round journal.

The threshold-unmask relay journal protects the release decision, but it is
not a suitable home for multi-megabyte masked vector chunks.  This module
keeps the already-validated scalar/vector data plane in a separate SQLite
journal.  Every accepted record is committed with ``synchronous=FULL`` before
the RPC acknowledges it.

Finalization is deliberately two phase.  ``begin_finalize`` stores the result
anchor while retaining the inputs, the caller then durably folds the global
model together with an applied-round marker, and ``complete_finalize``
retires the large inputs.  A restart can therefore distinguish "retry the
fold" from "the fold committed; only finish journal cleanup".
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import sqlite3
import stat
import threading
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Mapping


ROUND_STATE_SCHEMA_VERSION = 3
_LEGACY_ROUND_STATE_SCHEMA_VERSION = 2
MAX_DURABLE_RECORD_BYTES = 8 * 1024 * 1024
MAX_DURABLE_RECORDS = 8_000_000
MAX_DURABLE_DATABASE_BYTES = 64 * 1024 * 1024 * 1024
_RESULT_HASH_DOMAIN = b"FLCHAIN-AGGREGATOR-ROUND-RESULT-V1\x00"
_PHASE_HASH_DOMAIN = b"FLCHAIN-AGGREGATOR-ROUND-PHASE-V1\x00"
_SETTLED_HASH_DOMAIN = b"FLCHAIN-AGGREGATOR-ROUND-SETTLED-V1\x00"


class AggregatorRoundStateError(RuntimeError):
    """The durable active-round journal is unavailable or inconsistent."""


@dataclass(frozen=True, slots=True)
class DurableRound:
    task_id: int
    epoch: int
    status: str
    round_seed: bytes | None
    survivors: tuple[str, ...]
    dropped: tuple[str, ...]
    first_chunk_at: float | None
    seed_fixed_at: float | None
    reveal_phase_at: float | None
    result: dict[str, Any] | None
    submissions: tuple[bytes, ...]
    chunks: tuple[bytes, ...]
    openings: tuple[bytes, ...]
    completions: tuple[bytes, ...]
    shard_index: int = 0


def _canonical_json(value: Any) -> bytes:
    try:
        return json.dumps(
            value,
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=False,
            allow_nan=False,
        ).encode("utf-8")
    except (TypeError, ValueError, OverflowError) as exc:
        raise AggregatorRoundStateError("round state is not canonical JSON") from exc


def _task_key(task_id: int) -> bytes:
    if type(task_id) is not int or not 0 <= task_id < 2**64:
        raise AggregatorRoundStateError("round task_id does not fit u64")
    return task_id.to_bytes(8, "big")


def _task_id(value: Any) -> int:
    raw = bytes(value)
    if len(raw) != 8:
        raise AggregatorRoundStateError("round task key is malformed")
    return int.from_bytes(raw, "big")


def _epoch(value: int) -> int:
    if type(value) is not int or not 0 <= value < 2**32:
        raise AggregatorRoundStateError("round epoch does not fit u32")
    return value


def _shard_index(value: int) -> int:
    if type(value) is not int or not 0 <= value < 2**32:
        raise AggregatorRoundStateError("round shard_index does not fit u32")
    return value


def _completion_index(round_id: int, attempt: int) -> int:
    """Bijectively pack two u32 authority fields into SQLite's signed i64."""

    if type(round_id) is not int or not 0 <= round_id < 2**32:
        raise AggregatorRoundStateError("completion round_id does not fit u32")
    if type(attempt) is not int or not 0 <= attempt < 2**32:
        raise AggregatorRoundStateError("completion attempt does not fit u32")
    packed = (round_id << 32) | attempt
    return packed if packed < 2**63 else packed - 2**64


def _worker_id(value: str) -> str:
    if (
        not isinstance(value, str)
        or not value
        or value != value.strip()
        or "\x00" in value
        or len(value.encode("utf-8")) > 128
    ):
        raise AggregatorRoundStateError("round worker_id is invalid")
    return value


def _members(value: Any, field: str) -> tuple[str, ...]:
    if value is None:
        return ()
    if not isinstance(value, list):
        raise AggregatorRoundStateError(f"round {field} is malformed")
    parsed = tuple(_worker_id(item) for item in value)
    if list(parsed) != sorted(parsed) or len(parsed) != len(set(parsed)):
        raise AggregatorRoundStateError(
            f"round {field} must be sorted and duplicate-free"
        )
    return parsed


def _encode_result(result: Mapping[str, Any]) -> bytes:
    required = {
        "task_id",
        "epoch",
        "num_workers",
        "vector_length",
        "shard_ranges",
        "round_seed",
        "survivors",
        "dropped",
        "participant_set_hash",
        "transcript_hash",
        "aggregate_sketch_hash",
    }
    optional = {"shard_index"}
    if (
        not isinstance(result, Mapping)
        or not required.issubset(set(result))
        or not set(result).issubset(required | optional)
    ):
        raise AggregatorRoundStateError("finalized round result fields are malformed")
    task_id = result["task_id"]
    epoch = result["epoch"]
    num_workers = result["num_workers"]
    vector_length = result["vector_length"]
    shard_ranges = result["shard_ranges"]
    _task_key(task_id)
    _epoch(epoch)
    if (
        type(num_workers) is not int
        or num_workers < 1
        or type(vector_length) is not int
        or vector_length < 1
        or type(shard_ranges) is not bool
    ):
        raise AggregatorRoundStateError("finalized round dimensions are invalid")
    survivors = list(_members(result["survivors"], "result survivors"))
    dropped = list(_members(result["dropped"], "result dropped"))
    encoded: dict[str, Any] = {
        "task_id": task_id,
        "epoch": epoch,
        "num_workers": num_workers,
        "vector_length": vector_length,
        "shard_ranges": shard_ranges,
        "round_seed": base64.b64encode(bytes(result["round_seed"])).decode("ascii"),
        "survivors": survivors,
        "dropped": dropped,
        "participant_set_hash": base64.b64encode(
            bytes(result["participant_set_hash"])
        ).decode("ascii"),
        "transcript_hash": base64.b64encode(bytes(result["transcript_hash"])).decode(
            "ascii"
        ),
        "aggregate_sketch_hash": base64.b64encode(
            bytes(result["aggregate_sketch_hash"])
        ).decode("ascii"),
    }
    if "shard_index" in result:
        encoded["shard_index"] = _shard_index(result["shard_index"])
    for field in (
        "round_seed",
        "participant_set_hash",
        "transcript_hash",
        "aggregate_sketch_hash",
    ):
        try:
            raw = base64.b64decode(encoded[field], validate=True)
        except (TypeError, ValueError) as exc:
            raise AggregatorRoundStateError(
                f"finalized round {field} is malformed"
            ) from exc
        if len(raw) != 32:
            raise AggregatorRoundStateError(
                f"finalized round {field} must be 32 bytes"
            )
    return _canonical_json(encoded)


def _decode_result(encoded: bytes) -> dict[str, Any]:
    try:
        value = json.loads(bytes(encoded).decode("utf-8"))
    except (UnicodeError, json.JSONDecodeError) as exc:
        raise AggregatorRoundStateError("finalized round result is corrupt") from exc
    if _canonical_json(value) != bytes(encoded):
        raise AggregatorRoundStateError("finalized round result is not canonical")
    required = {
        "task_id",
        "epoch",
        "num_workers",
        "vector_length",
        "shard_ranges",
        "round_seed",
        "survivors",
        "dropped",
        "participant_set_hash",
        "transcript_hash",
        "aggregate_sketch_hash",
    }
    optional = {"shard_index"}
    if (
        not isinstance(value, dict)
        or not required.issubset(set(value))
        or not set(value).issubset(required | optional)
    ):
        raise AggregatorRoundStateError("finalized round result fields are malformed")

    def decode32(field: str) -> bytes:
        raw_value = value[field]
        if not isinstance(raw_value, str):
            raise AggregatorRoundStateError(f"finalized round {field} is malformed")
        try:
            raw = base64.b64decode(raw_value, validate=True)
        except (TypeError, ValueError) as exc:
            raise AggregatorRoundStateError(
                f"finalized round {field} is malformed"
            ) from exc
        if base64.b64encode(raw).decode("ascii") != raw_value or len(raw) != 32:
            raise AggregatorRoundStateError(f"finalized round {field} is malformed")
        return raw

    task_id = value["task_id"]
    epoch = value["epoch"]
    num_workers = value["num_workers"]
    vector_length = value["vector_length"]
    shard_ranges = value["shard_ranges"]
    _task_key(task_id)
    _epoch(epoch)
    if (
        type(num_workers) is not int
        or num_workers < 1
        or type(vector_length) is not int
        or vector_length < 1
        or type(shard_ranges) is not bool
    ):
        raise AggregatorRoundStateError("finalized round dimensions are invalid")
    result: dict[str, Any] = {
        "task_id": task_id,
        "epoch": epoch,
        "num_workers": num_workers,
        "vector_length": vector_length,
        "shard_ranges": shard_ranges,
        "round_seed": decode32("round_seed"),
        "survivors": list(_members(value["survivors"], "result survivors")),
        "dropped": list(_members(value["dropped"], "result dropped")),
        "participant_set_hash": decode32("participant_set_hash"),
        "transcript_hash": decode32("transcript_hash"),
        "aggregate_sketch_hash": decode32("aggregate_sketch_hash"),
    }
    if "shard_index" in value:
        result["shard_index"] = _shard_index(value["shard_index"])
    return result


class AggregatorRoundStateStore:
    """Single-process SQLite journal for validated aggregator round inputs."""

    def __init__(self, path: str | os.PathLike[str]) -> None:
        raw = os.fspath(path)
        if not isinstance(raw, str) or not raw.strip():
            raise ValueError("aggregator round-state path must not be empty")
        self.path = Path(raw).absolute()
        self.directory = self.path.parent
        self._lock = threading.RLock()
        self._connection: sqlite3.Connection | None = None
        self._directory_identity: tuple[int, int] | None = None
        self._database_identity: tuple[int, int] | None = None
        self._sidecar_identities: dict[str, tuple[int, int]] = {}
        self._prepare_path()
        self._open()

    def close(self) -> None:
        with self._lock:
            connection, self._connection = self._connection, None
            if connection is not None:
                connection.close()

    def put_submission(
        self,
        task_id: int,
        epoch: int,
        worker_id: str,
        payload: bytes,
        *,
        shard_index: int = 0,
    ) -> bool:
        return self._put_record(
            "submission",
            task_id,
            epoch,
            worker_id,
            -1,
            payload,
            shard_index=shard_index,
        )

    def put_chunk(
        self,
        task_id: int,
        epoch: int,
        worker_id: str,
        chunk_index: int,
        payload: bytes,
        *,
        first_chunk_at: float,
        shard_index: int = 0,
    ) -> bool:
        inserted = self._put_record(
            "chunk",
            task_id,
            epoch,
            worker_id,
            chunk_index,
            payload,
            first_chunk_at=float(first_chunk_at),
            shard_index=shard_index,
        )
        return inserted

    def put_opening(
        self,
        task_id: int,
        epoch: int,
        worker_id: str,
        payload: bytes,
        *,
        shard_index: int = 0,
    ) -> bool:
        return self._put_record(
            "opening",
            task_id,
            epoch,
            worker_id,
            -1,
            payload,
            shard_index=shard_index,
        )

    def put_opening_completion(
        self,
        task_id: int,
        epoch: int,
        worker_id: str,
        round_id: int,
        attempt: int,
        opening_payload: bytes,
        completion_payload: bytes,
        *,
        shard_index: int = 0,
    ) -> bool:
        """Atomically retain an opening and one authority-scoped receipt.

        Completion records are keyed by the full round/attempt pair. Attempt
        rollover therefore appends replay evidence; it never overwrites the
        response a worker may already have received.
        """

        task = _task_key(task_id)
        epoch = _epoch(epoch)
        shard = _shard_index(shard_index)
        worker_id = _worker_id(worker_id)
        completion_index = _completion_index(round_id, attempt)
        payloads = {
            "opening": bytes(opening_payload),
            "completion": bytes(completion_payload),
        }
        for payload in payloads.values():
            if not payload or len(payload) > MAX_DURABLE_RECORD_BYTES:
                raise AggregatorRoundStateError("round record size is invalid")
        digests = {
            kind: hashlib.sha256(payload).digest()
            for kind, payload in payloads.items()
        }
        with self._transaction() as connection:
            round_row = connection.execute(
                "SELECT status FROM rounds WHERE task_id=? AND epoch=? AND shard_index=?",
                (task, epoch, shard),
            ).fetchone()
            if round_row is None:
                self._ensure_active_round(connection, task, epoch, shard)
                status = "active"
            else:
                status = str(round_row[0])
                if status not in ("active", "finalizing", "complete"):
                    raise AggregatorRoundStateError(
                        "completion round status is invalid"
                    )
                if connection.execute(
                    "SELECT 1 FROM settled_rounds WHERE task_id=? AND epoch=?",
                    (task, epoch),
                ).fetchone() is not None:
                    raise AggregatorRoundStateError("round is durably settled")
            if status != "active" and connection.execute(
                "SELECT 1 FROM records WHERE kind='completion' AND task_id=? "
                "AND epoch=? AND shard_index=? AND worker_id=? LIMIT 1",
                (task, epoch, shard, worker_id),
            ).fetchone() is None:
                raise AggregatorRoundStateError(
                    "cannot add a post-finalize completion without an existing binding"
                )
            missing: list[str] = []
            for kind, payload in payloads.items():
                if kind == "opening" and status != "active":
                    continue
                item_index = -1 if kind == "opening" else completion_index
                existing = connection.execute(
                    "SELECT payload,payload_hash FROM records "
                    "WHERE kind=? AND task_id=? AND epoch=? AND shard_index=? "
                    "AND worker_id=? AND item_index=?",
                    (kind, task, epoch, shard, worker_id, item_index),
                ).fetchone()
                if existing is None:
                    missing.append(kind)
                elif (
                    bytes(existing[0]) != payload
                    or bytes(existing[1]) != digests[kind]
                ):
                    raise AggregatorRoundStateError(
                        "durable round record already exists with different bytes"
                    )
            record_count = int(
                connection.execute("SELECT COUNT(*) FROM records").fetchone()[0]
            )
            if record_count + len(missing) > MAX_DURABLE_RECORDS:
                raise AggregatorRoundStateError(
                    "aggregator round-state record limit exceeded"
                )
            page_count = int(connection.execute("PRAGMA page_count").fetchone()[0])
            page_size = int(connection.execute("PRAGMA page_size").fetchone()[0])
            if (
                page_count * page_size
                + sum(len(payloads[kind]) for kind in missing)
                > MAX_DURABLE_DATABASE_BYTES
            ):
                raise AggregatorRoundStateError(
                    "aggregator round-state byte limit exceeded"
                )
            for kind in missing:
                item_index = -1 if kind == "opening" else completion_index
                connection.execute(
                    "INSERT INTO records(kind,task_id,epoch,shard_index,worker_id,item_index,"
                    "payload,payload_hash) VALUES(?,?,?,?,?,?,?,?)",
                    (
                        kind,
                        task,
                        epoch,
                        shard,
                        worker_id,
                        item_index,
                        payloads[kind],
                        digests[kind],
                    ),
                )
            return bool(missing)

    def save_phase(
        self,
        task_id: int,
        epoch: int,
        *,
        round_seed: bytes | None,
        survivors: set[str] | None,
        dropped: set[str] | None,
        seed_fixed_at: float | None,
        reveal_phase_at: float | None,
        shard_index: int = 0,
    ) -> None:
        task = _task_key(task_id)
        epoch = _epoch(epoch)
        shard = _shard_index(shard_index)
        if round_seed is not None and len(bytes(round_seed)) != 32:
            raise AggregatorRoundStateError("round seed must be 32 bytes")
        survivor_json = (
            None
            if survivors is None
            else _canonical_json(sorted(_worker_id(item) for item in survivors)).decode(
                "utf-8"
            )
        )
        dropped_json = (
            None
            if dropped is None
            else _canonical_json(sorted(_worker_id(item) for item in dropped)).decode(
                "utf-8"
            )
        )
        if survivors is not None and dropped is not None and survivors & dropped:
            raise AggregatorRoundStateError("round survivor and dropped sets overlap")
        with self._transaction() as connection:
            self._ensure_active_round(connection, task, epoch, shard)
            first_chunk_at = connection.execute(
                "SELECT first_chunk_at FROM rounds WHERE task_id=? AND epoch=? AND shard_index=?",
                (task, epoch, shard),
            ).fetchone()[0]
            phase_hash = self._phase_hash(
                task,
                epoch,
                bytes(round_seed) if round_seed is not None else None,
                survivor_json,
                dropped_json,
                first_chunk_at,
                seed_fixed_at,
                reveal_phase_at,
                shard_index=shard,
            )
            connection.execute(
                """
                UPDATE rounds
                   SET round_seed = ?, survivors = ?, dropped = ?,
                       seed_fixed_at = ?, reveal_phase_at = ?, phase_hash = ?
                 WHERE task_id = ? AND epoch = ? AND shard_index = ? AND status = 'active'
                """,
                (
                    round_seed,
                    survivor_json,
                    dropped_json,
                    seed_fixed_at,
                    reveal_phase_at,
                    phase_hash,
                    task,
                    epoch,
                    shard,
                ),
            )

    def begin_finalize(
        self,
        task_id: int,
        epoch: int,
        result: Mapping[str, Any],
        *,
        shard_index: int = 0,
    ) -> None:
        task = _task_key(task_id)
        epoch = _epoch(epoch)
        shard = _shard_index(shard_index)
        encoded = _encode_result(result)
        if result["task_id"] != task_id or result["epoch"] != epoch:
            raise AggregatorRoundStateError("finalized result round key disagrees")
        if "shard_index" in result and int(result["shard_index"]) != shard:
            raise AggregatorRoundStateError("finalized result shard_index disagrees")
        digest = hashlib.sha256(_RESULT_HASH_DOMAIN + encoded).digest()
        with self._transaction() as connection:
            if connection.execute(
                "SELECT 1 FROM settled_rounds WHERE task_id=? AND epoch=?",
                (task, epoch),
            ).fetchone() is not None:
                raise AggregatorRoundStateError("cannot finalize a settled round")
            row = connection.execute(
                "SELECT status, result, result_hash FROM rounds "
                "WHERE task_id=? AND epoch=? AND shard_index=?",
                (task, epoch, shard),
            ).fetchone()
            if row is None:
                raise AggregatorRoundStateError(
                    "cannot finalize a round without durable inputs"
                )
            if row[0] in ("finalizing", "complete"):
                if bytes(row[1] or b"") != encoded or bytes(row[2] or b"") != digest:
                    raise AggregatorRoundStateError(
                        "round already finalized with a different result"
                    )
                return
            connection.execute(
                """
                UPDATE rounds SET status='finalizing', result=?, result_hash=?
                 WHERE task_id=? AND epoch=? AND shard_index=? AND status='active'
                """,
                (encoded, digest, task, epoch, shard),
            )

    def complete_finalize(
        self, task_id: int, epoch: int, *, shard_index: int = 0
    ) -> None:
        task = _task_key(task_id)
        epoch = _epoch(epoch)
        shard = _shard_index(shard_index)
        with self._transaction() as connection:
            row = connection.execute(
                "SELECT status, result FROM rounds "
                "WHERE task_id=? AND epoch=? AND shard_index=?",
                (task, epoch, shard),
            ).fetchone()
            if row is None or row[0] not in ("finalizing", "complete") or row[1] is None:
                raise AggregatorRoundStateError(
                    "cannot complete a round without a prepared final result"
                )
            # Completion bindings remain replayable until positive chain
            # settlement. Large/mutable inputs can be retired after the model
            # fold, but a lost RPC response must still be re-signable.
            connection.execute(
                "DELETE FROM records WHERE task_id=? AND epoch=? AND shard_index=? "
                "AND kind!='completion'",
                (task, epoch, shard),
            )
            connection.execute(
                "UPDATE rounds SET status='complete' "
                "WHERE task_id=? AND epoch=? AND shard_index=?",
                (task, epoch, shard),
            )

    def delete_round(
        self, task_id: int, epoch: int, *, shard_index: int | None = None
    ) -> None:
        task = _task_key(task_id)
        epoch = _epoch(epoch)
        with self._transaction() as connection:
            if shard_index is None:
                connection.execute(
                    "DELETE FROM records WHERE task_id=? AND epoch=?", (task, epoch)
                )
                connection.execute(
                    "DELETE FROM rounds WHERE task_id=? AND epoch=?", (task, epoch)
                )
            else:
                shard = _shard_index(shard_index)
                connection.execute(
                    "DELETE FROM records WHERE task_id=? AND epoch=? AND shard_index=?",
                    (task, epoch, shard),
                )
                connection.execute(
                    "DELETE FROM rounds WHERE task_id=? AND epoch=? AND shard_index=?",
                    (task, epoch, shard),
                )

    def delete_settled(
        self,
        task_epochs: set[tuple[int, int]],
        *,
        applied_rounds: set[tuple[int, int]] | None = None,
    ) -> int:
        normalized = sorted((_task_key(task), _epoch(epoch)) for task, epoch in task_epochs)
        applied = {
            (_task_key(task), _epoch(epoch))
            for task, epoch in (applied_rounds or set())
        }
        with self._transaction() as connection:
            newly_settled = 0
            for task, epoch in normalized:
                rows = connection.execute(
                    "SELECT status FROM rounds WHERE task_id=? AND epoch=?",
                    (task, epoch),
                ).fetchall()
                if any(row[0] not in ("complete", "active") for row in rows):
                    raise AggregatorRoundStateError(
                        "cannot retire a round while finalization is ambiguous"
                    )
                was_applied = (task, epoch) in applied or any(
                    row[0] == "complete" for row in rows
                )
                digest = self._settled_hash(task, epoch, was_applied)
                settled_row = connection.execute(
                    "SELECT applied,settled_hash FROM settled_rounds "
                    "WHERE task_id=? AND epoch=?",
                    (task, epoch),
                ).fetchone()
                if settled_row is None:
                    settled_count = int(
                        connection.execute(
                            "SELECT COUNT(*) FROM settled_rounds"
                        ).fetchone()[0]
                    )
                    if settled_count >= MAX_DURABLE_RECORDS:
                        raise AggregatorRoundStateError(
                            "aggregator settled-round limit exceeded"
                        )
                    connection.execute(
                        "INSERT INTO settled_rounds"
                        "(task_id,epoch,applied,settled_hash) VALUES(?,?,?,?)",
                        (task, epoch, int(was_applied), digest),
                    )
                    newly_settled += 1
                else:
                    old_applied = bool(settled_row[0])
                    old_digest = self._settled_hash(task, epoch, old_applied)
                    if not hmac.compare_digest(bytes(settled_row[1]), old_digest):
                        raise AggregatorRoundStateError(
                            "aggregator settled-round tombstone is corrupt"
                        )
                    if was_applied and not old_applied:
                        connection.execute(
                            "UPDATE settled_rounds SET applied=1,settled_hash=? "
                            "WHERE task_id=? AND epoch=?",
                            (digest, task, epoch),
                        )
                connection.execute(
                    "DELETE FROM records WHERE task_id=? AND epoch=?", (task, epoch)
                )
                connection.execute(
                    "DELETE FROM rounds WHERE task_id=? AND epoch=?", (task, epoch)
                )
            return newly_settled

    def settled_rounds(self) -> frozenset[tuple[int, int]]:
        """Return validated compact tombstones retained after settlement."""

        return frozenset(self.settled_state())

    def settled_state(self) -> dict[tuple[int, int], bool]:
        """Return tombstones and whether each key was globally folded."""

        with self._lock:
            self._revalidate_storage_paths()
            connection = self._require_connection()
            try:
                rows = connection.execute(
                    "SELECT task_id,epoch,applied,settled_hash FROM settled_rounds "
                    "ORDER BY task_id,epoch"
                ).fetchall()
            except sqlite3.Error as exc:
                raise AggregatorRoundStateError(
                    "aggregator settled-round tombstones are unavailable"
                ) from exc
            if len(rows) > MAX_DURABLE_RECORDS:
                raise AggregatorRoundStateError(
                    "aggregator settled-round limit exceeded"
                )
            restored: dict[tuple[int, int], bool] = {}
            for raw_task, raw_epoch, raw_applied, raw_hash in rows:
                task = bytes(raw_task)
                epoch = _epoch(raw_epoch)
                if raw_applied not in (0, 1):
                    raise AggregatorRoundStateError(
                        "aggregator settled-round tombstone is corrupt"
                    )
                applied = bool(raw_applied)
                expected = self._settled_hash(task, epoch, applied)
                if not isinstance(raw_hash, bytes) or not hmac.compare_digest(
                    bytes(raw_hash), expected
                ):
                    raise AggregatorRoundStateError(
                        "aggregator settled-round tombstone is corrupt"
                    )
                restored[(_task_id(task), epoch)] = applied
            return restored

    def load(self) -> tuple[DurableRound, ...]:
        with self._lock:
            self._revalidate_storage_paths()
            connection = self._require_connection()
            try:
                integrity = connection.execute("PRAGMA quick_check").fetchone()
            except sqlite3.Error as exc:
                raise AggregatorRoundStateError(
                    "aggregator round-state integrity check failed"
                ) from exc
            if integrity != ("ok",):
                raise AggregatorRoundStateError("aggregator round-state is corrupt")
            count = int(connection.execute("SELECT COUNT(*) FROM records").fetchone()[0])
            if count > MAX_DURABLE_RECORDS:
                raise AggregatorRoundStateError("aggregator round-state record limit exceeded")
            rows = connection.execute(
                """
                SELECT task_id, epoch, shard_index, status, round_seed, survivors, dropped,
                       first_chunk_at, seed_fixed_at, reveal_phase_at,
                       phase_hash, result, result_hash
                  FROM rounds ORDER BY task_id, epoch, shard_index
                """
            ).fetchall()
            restored: list[DurableRound] = []
            for row in rows:
                task = bytes(row[0])
                task_id = _task_id(task)
                epoch = _epoch(row[1])
                shard = _shard_index(row[2])
                status = row[3]
                if status not in ("active", "finalizing", "complete"):
                    raise AggregatorRoundStateError("round status is invalid")
                seed = None if row[4] is None else bytes(row[4])
                if seed is not None and len(seed) != 32:
                    raise AggregatorRoundStateError("stored round seed is malformed")
                survivors = self._decode_members(row[5], "survivors")
                dropped = self._decode_members(row[6], "dropped")
                if set(survivors) & set(dropped):
                    raise AggregatorRoundStateError("stored round sets overlap")
                expected_phase_hash = self._phase_hash(
                    task,
                    epoch,
                    seed,
                    row[5],
                    row[6],
                    row[7],
                    row[8],
                    row[9],
                    shard_index=shard,
                )
                if not isinstance(row[10], bytes) or not hmac.compare_digest(
                    expected_phase_hash, bytes(row[10])
                ):
                    raise AggregatorRoundStateError("stored round phase hash mismatch")
                result = None
                if row[11] is not None:
                    encoded_result = bytes(row[11])
                    expected_result_hash = hashlib.sha256(
                        _RESULT_HASH_DOMAIN + encoded_result
                    ).digest()
                    if bytes(row[12] or b"") != expected_result_hash:
                        raise AggregatorRoundStateError("stored round result hash mismatch")
                    result = _decode_result(encoded_result)
                    if (result["task_id"], result["epoch"]) != (task_id, epoch):
                        raise AggregatorRoundStateError(
                            "stored round result key disagrees"
                        )
                    if "shard_index" in result and int(result["shard_index"]) != shard:
                        raise AggregatorRoundStateError(
                            "stored round result shard_index disagrees"
                        )
                if status == "active" and result is not None:
                    raise AggregatorRoundStateError("active round has a final result")
                if status != "active" and result is None:
                    raise AggregatorRoundStateError("finalized round has no result")
                records = connection.execute(
                    """
                    SELECT kind, payload, payload_hash FROM records
                     WHERE task_id=? AND epoch=? AND shard_index=?
                     ORDER BY kind, worker_id, item_index
                    """,
                    (task, epoch, shard),
                ).fetchall()
                grouped: dict[str, list[bytes]] = {
                    "submission": [],
                    "chunk": [],
                    "opening": [],
                    "completion": [],
                }
                for kind, payload, payload_hash in records:
                    if kind not in grouped:
                        raise AggregatorRoundStateError("stored record kind is invalid")
                    raw_payload = bytes(payload)
                    if not raw_payload or len(raw_payload) > MAX_DURABLE_RECORD_BYTES:
                        raise AggregatorRoundStateError("stored record size is invalid")
                    if bytes(payload_hash) != hashlib.sha256(raw_payload).digest():
                        raise AggregatorRoundStateError("stored record hash mismatch")
                    grouped[kind].append(raw_payload)
                if status == "complete" and any(
                    grouped[kind] for kind in ("submission", "chunk", "opening")
                ):
                    raise AggregatorRoundStateError(
                        "completed round retained mutable input records"
                    )
                restored.append(
                    DurableRound(
                        task_id=task_id,
                        epoch=epoch,
                        status=status,
                        round_seed=seed,
                        survivors=survivors,
                        dropped=dropped,
                        first_chunk_at=self._timestamp(row[7], "first_chunk_at"),
                        seed_fixed_at=self._timestamp(row[8], "seed_fixed_at"),
                        reveal_phase_at=self._timestamp(row[9], "reveal_phase_at"),
                        result=result,
                        submissions=tuple(grouped["submission"]),
                        chunks=tuple(grouped["chunk"]),
                        openings=tuple(grouped["opening"]),
                        completions=tuple(grouped["completion"]),
                        shard_index=shard,
                    )
                )
            return tuple(restored)

    def _put_record(
        self,
        kind: str,
        task_id: int,
        epoch: int,
        worker_id: str,
        item_index: int,
        payload: bytes,
        *,
        first_chunk_at: float | None = None,
        shard_index: int = 0,
    ) -> bool:
        if kind not in ("submission", "chunk", "opening", "completion"):
            raise AggregatorRoundStateError("round record kind is invalid")
        task = _task_key(task_id)
        epoch = _epoch(epoch)
        shard = _shard_index(shard_index)
        worker_id = _worker_id(worker_id)
        if type(item_index) is not int:
            raise AggregatorRoundStateError("round record index must be an integer")
        if kind == "chunk":
            if not 0 <= item_index < 2**32:
                raise AggregatorRoundStateError("chunk index does not fit u32")
        elif kind == "completion":
            if not -(2**63) <= item_index < 2**63:
                raise AggregatorRoundStateError(
                    "completion authority index does not fit i64"
                )
        elif item_index != -1:
            raise AggregatorRoundStateError("non-chunk record index is invalid")
        payload = bytes(payload)
        if not payload or len(payload) > MAX_DURABLE_RECORD_BYTES:
            raise AggregatorRoundStateError("round record size is invalid")
        digest = hashlib.sha256(payload).digest()
        with self._transaction() as connection:
            self._ensure_active_round(connection, task, epoch, shard)
            existing = connection.execute(
                """
                SELECT payload, payload_hash FROM records
                 WHERE kind=? AND task_id=? AND epoch=? AND shard_index=?
                   AND worker_id=? AND item_index=?
                """,
                (kind, task, epoch, shard, worker_id, item_index),
            ).fetchone()
            if existing is not None:
                if bytes(existing[0]) != payload or bytes(existing[1]) != digest:
                    raise AggregatorRoundStateError(
                        "durable round record already exists with different bytes"
                    )
                return False
            record_count = int(
                connection.execute("SELECT COUNT(*) FROM records").fetchone()[0]
            )
            if record_count >= MAX_DURABLE_RECORDS:
                raise AggregatorRoundStateError(
                    "aggregator round-state record limit exceeded"
                )
            page_count = int(connection.execute("PRAGMA page_count").fetchone()[0])
            page_size = int(connection.execute("PRAGMA page_size").fetchone()[0])
            if page_count * page_size + len(payload) > MAX_DURABLE_DATABASE_BYTES:
                raise AggregatorRoundStateError(
                    "aggregator round-state byte limit exceeded"
                )
            connection.execute(
                """
                INSERT INTO records(kind, task_id, epoch, shard_index, worker_id,
                                    item_index, payload, payload_hash)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (kind, task, epoch, shard, worker_id, item_index, payload, digest),
            )
            if first_chunk_at is not None:
                connection.execute(
                    """
                    UPDATE rounds SET first_chunk_at=COALESCE(first_chunk_at, ?),
                                      phase_hash=NULL
                     WHERE task_id=? AND epoch=? AND shard_index=? AND status='active'
                    """,
                    (float(first_chunk_at), task, epoch, shard),
                )
                row = connection.execute(
                    """
                    SELECT round_seed, survivors, dropped, first_chunk_at,
                           seed_fixed_at, reveal_phase_at
                      FROM rounds WHERE task_id=? AND epoch=? AND shard_index=?
                    """,
                    (task, epoch, shard),
                ).fetchone()
                phase_hash = self._phase_hash(
                    task,
                    epoch,
                    row[0],
                    row[1],
                    row[2],
                    row[3],
                    row[4],
                    row[5],
                    shard_index=shard,
                )
                connection.execute(
                    "UPDATE rounds SET phase_hash=? "
                    "WHERE task_id=? AND epoch=? AND shard_index=?",
                    (phase_hash, task, epoch, shard),
                )
            return True

    def _ensure_active_round(
        self,
        connection: sqlite3.Connection,
        task: bytes,
        epoch: int,
        shard_index: int = 0,
    ) -> None:
        if connection.execute(
            "SELECT 1 FROM settled_rounds WHERE task_id=? AND epoch=?",
            (task, epoch),
        ).fetchone() is not None:
            raise AggregatorRoundStateError("round is durably settled")
        row = connection.execute(
            "SELECT status FROM rounds WHERE task_id=? AND epoch=? AND shard_index=?",
            (task, epoch, shard_index),
        ).fetchone()
        if row is not None:
            if row[0] != "active":
                raise AggregatorRoundStateError(
                    "cannot mutate a round after finalization started"
                )
            return
        phase_hash = self._phase_hash(
            task,
            epoch,
            None,
            None,
            None,
            None,
            None,
            None,
            shard_index=shard_index,
        )
        connection.execute(
            """
            INSERT INTO rounds(task_id, epoch, shard_index, status, phase_hash)
            VALUES (?, ?, ?, 'active', ?)
            """,
            (task, epoch, shard_index, phase_hash),
        )

    @staticmethod
    def _phase_hash(
        task: bytes,
        epoch: int,
        seed: bytes | None,
        survivors: str | None,
        dropped: str | None,
        first_chunk_at: float | None,
        seed_fixed_at: float | None,
        reveal_phase_at: float | None,
        *,
        shard_index: int = 0,
    ) -> bytes:
        document: dict[str, Any] = {
            "task_id": bytes(task).hex(),
            "epoch": int(epoch),
            "round_seed": None if seed is None else bytes(seed).hex(),
            "survivors": survivors,
            "dropped": dropped,
            "first_chunk_at": first_chunk_at,
            "seed_fixed_at": seed_fixed_at,
            "reveal_phase_at": reveal_phase_at,
        }
        # Omit shard_index when 0 so legacy schema-v2 rows migrate with
        # identical phase hashes while non-zero shards bind their shard key.
        if int(shard_index) != 0:
            document["shard_index"] = int(shard_index)
        return hashlib.sha256(_PHASE_HASH_DOMAIN + _canonical_json(document)).digest()

    @staticmethod
    def _settled_hash(task: bytes, epoch: int, applied: bool) -> bytes:
        return hashlib.sha256(
            _SETTLED_HASH_DOMAIN
            + bytes(task)
            + int(epoch).to_bytes(4, "big")
            + bytes([int(bool(applied))])
        ).digest()

    @staticmethod
    def _decode_members(value: Any, field: str) -> tuple[str, ...]:
        if value is None:
            return ()
        if not isinstance(value, str):
            raise AggregatorRoundStateError(f"stored round {field} is malformed")
        try:
            decoded = json.loads(value)
        except json.JSONDecodeError as exc:
            raise AggregatorRoundStateError(
                f"stored round {field} is malformed"
            ) from exc
        if _canonical_json(decoded).decode("utf-8") != value:
            raise AggregatorRoundStateError(
                f"stored round {field} is not canonical"
            )
        return _members(decoded, field)

    @staticmethod
    def _timestamp(value: Any, field: str) -> float | None:
        if value is None:
            return None
        try:
            parsed = float(value)
        except (TypeError, ValueError) as exc:
            raise AggregatorRoundStateError(f"stored {field} is malformed") from exc
        if not 0.0 < parsed < 10_000_000_000.0:
            raise AggregatorRoundStateError(f"stored {field} is out of range")
        return parsed

    def _prepare_path(self) -> None:
        self._reject_symlink_ancestors(self.directory)
        if os.path.lexists(self.directory):
            if self.directory.is_symlink():
                raise AggregatorRoundStateError(
                    "aggregator round-state directory must not be a symlink"
                )
        else:
            try:
                self.directory.mkdir(mode=0o700, parents=True, exist_ok=False)
            except OSError as exc:
                raise AggregatorRoundStateError(
                    "aggregator round-state directory could not be created"
                ) from exc
        self._reject_symlink_ancestors(self.directory)
        directory_info = self._validate_directory()
        self._directory_identity = self._identity(directory_info)
        if os.path.lexists(self.path):
            self._validate_file(self.path)

    @staticmethod
    def _v2_record_shard(kind, task, epoch, worker, index, payload, digest) -> int:
        """Recover the key from the same messages used for durable replay."""
        from google.protobuf.message import DecodeError

        from .proto import worker_pb2

        try:
            if not 0 < len(payload) <= MAX_DURABLE_RECORD_BYTES:
                raise ValueError("invalid record size")
            if hashlib.sha256(payload).digest() != digest:
                raise ValueError("record hash mismatch")
            expected_index = -1
            if kind == "chunk":
                request = worker_pb2.GradientChunkRequest.FromString(payload)
                shard = request.shard_index
                expected_index = request.chunk_index
            elif kind == "submission":
                request = worker_pb2.MaskedGradientRequest.FromString(payload)
                if not request.HasField("commitment"):
                    raise ValueError("missing commitment")
                shard = request.commitment.shard_index
            elif kind == "opening":
                request = worker_pb2.SketchOpeningRequest.FromString(payload)
                if not request.HasField("opening"):
                    raise ValueError("missing opening")
                shard = request.opening.shard_index
            elif kind == "completion":
                # Import lazily because the service itself imports this store.
                from .aggregator import _decode_completion_record

                request, response, _ = _decode_completion_record(payload)
                shard = response.receipt_shard_index
                expected_index = _completion_index(
                    response.receipt_round_id, response.receipt_attempt
                )
            else:
                raise ValueError("unknown record type")
            if (request.task_id, request.epoch, request.worker_id, expected_index) != (
                _task_id(task), epoch, _worker_id(worker), index
            ):
                raise ValueError("record key mismatch")
            return _shard_index(shard)
        except (DecodeError, TypeError, ValueError) as exc:
            raise AggregatorRoundStateError(
                f"cannot determine v2 {kind} shard for task {_task_id(task)}, "
                f"epoch {epoch}. Restore a valid backup or drain using v2 before upgrading"
            ) from exc

    @classmethod
    def _migrate_v2_to_v3(cls, connection: sqlite3.Connection) -> None:
        """Atomically migrate legacy schema-v2 tables to shard-keyed schema v3."""
        connection.execute("PRAGMA foreign_keys=OFF")
        try:
            connection.execute("BEGIN IMMEDIATE")
            connection.execute(
                """
                CREATE TABLE rounds_v3 (
                    task_id BLOB NOT NULL CHECK(length(task_id)=8),
                    epoch INTEGER NOT NULL CHECK(epoch>=0 AND epoch<4294967296),
                    shard_index INTEGER NOT NULL DEFAULT 0 CHECK(shard_index>=0 AND shard_index<4294967296),
                    status TEXT NOT NULL CHECK(status IN ('active','finalizing','complete')),
                    round_seed BLOB,
                    survivors TEXT,
                    dropped TEXT,
                    first_chunk_at REAL,
                    seed_fixed_at REAL,
                    reveal_phase_at REAL,
                    phase_hash BLOB,
                    result BLOB,
                    result_hash BLOB,
                    PRIMARY KEY(task_id, epoch, shard_index)
                ) WITHOUT ROWID
                """
            )
            connection.execute(
                """
                CREATE TABLE records_v3 (
                    kind TEXT NOT NULL CHECK(kind IN ('submission','chunk','opening','completion')),
                    task_id BLOB NOT NULL,
                    epoch INTEGER NOT NULL,
                    shard_index INTEGER NOT NULL DEFAULT 0 CHECK(shard_index>=0 AND shard_index<4294967296),
                    worker_id TEXT NOT NULL,
                    item_index INTEGER NOT NULL,
                    payload BLOB NOT NULL,
                    payload_hash BLOB NOT NULL CHECK(length(payload_hash)=32),
                    PRIMARY KEY(kind, task_id, epoch, shard_index, worker_id, item_index),
                    FOREIGN KEY(task_id, epoch, shard_index) REFERENCES rounds(task_id, epoch, shard_index)
                        ON DELETE CASCADE
                ) WITHOUT ROWID
                """
            )
            if connection.execute("PRAGMA foreign_key_check(records)").fetchone():
                raise AggregatorRoundStateError("orphaned v2 round records")
            # The v2 primary key starts with kind. Index the old table for a
            # bounded, one-record-at-a-time pass over each task and epoch.
            connection.execute("CREATE INDEX v2_by_round ON records(task_id, epoch)")
            for row in connection.execute(
                "SELECT task_id, epoch, status, round_seed, survivors, dropped, "
                "first_chunk_at, seed_fixed_at, reveal_phase_at, phase_hash, "
                "result, result_hash FROM rounds"
            ):
                task, epoch, status = row[:3]
                phase = row[3:9]
                if cls._phase_hash(task, epoch, *phase) != row[9]:
                    raise AggregatorRoundStateError("stored v2 round phase hash mismatch")
                shards = set()
                for record in connection.execute(
                    "SELECT kind, task_id, epoch, worker_id, item_index, payload, "
                    "payload_hash FROM records WHERE task_id=? AND epoch=?",
                    (task, epoch),
                ):
                    shard = cls._v2_record_shard(*record)
                    shards.add(shard)
                    connection.execute(
                        "INSERT INTO records_v3 VALUES (?,?,?,?,?,?,?,?)",
                        (*record[:3], shard, *record[3:]),
                    )
                if not shards:
                    raise AggregatorRoundStateError(
                        f"no shard evidence for v2 task {_task_id(task)}, epoch {epoch}. "
                        "Drain the round using v2 before upgrading"
                    )
                # The v2 phase and result cover the entire epoch. Preserve
                # their contents and bind each phase hash to its new key.
                for shard in sorted(shards):
                    phase_hash = cls._phase_hash(task, epoch, *phase, shard_index=shard)
                    connection.execute(
                        "INSERT INTO rounds_v3 VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)",
                        (task, epoch, shard, status, *phase, phase_hash, *row[10:]),
                    )
            connection.execute("DROP TABLE records")
            connection.execute("DROP TABLE rounds")
            connection.execute("ALTER TABLE rounds_v3 RENAME TO rounds")
            connection.execute("ALTER TABLE records_v3 RENAME TO records")
            connection.execute(
                "UPDATE metadata SET value=? WHERE key='schema_version'",
                (str(ROUND_STATE_SCHEMA_VERSION),),
            )
            if connection.execute("PRAGMA foreign_key_check").fetchone():
                raise AggregatorRoundStateError(
                    "aggregator round-state v2->v3 migration failed foreign-key check"
                )
            connection.execute("COMMIT")
        except Exception:
            if connection.in_transaction:
                connection.execute("ROLLBACK")
            raise
        finally:
            connection.execute("PRAGMA foreign_keys=ON")

    def _open(self) -> None:
        try:
            connection = sqlite3.connect(
                self.path,
                timeout=10.0,
                isolation_level=None,
                check_same_thread=False,
            )
            connection.execute("PRAGMA journal_mode=WAL")
            connection.execute("PRAGMA synchronous=FULL")
            connection.execute("PRAGMA foreign_keys=ON")
            connection.execute("PRAGMA trusted_schema=OFF")
            connection.execute("PRAGMA busy_timeout=10000")
            page_size = int(connection.execute("PRAGMA page_size").fetchone()[0])
            connection.execute(
                f"PRAGMA max_page_count={MAX_DURABLE_DATABASE_BYTES // page_size}"
            )
            connection.execute(
                """
                CREATE TABLE IF NOT EXISTS metadata (
                    key TEXT PRIMARY KEY,
                    value TEXT NOT NULL
                ) WITHOUT ROWID
                """
            )
            existing = connection.execute(
                "SELECT value FROM metadata WHERE key='schema_version'"
            ).fetchone()
            if existing == (str(_LEGACY_ROUND_STATE_SCHEMA_VERSION),):
                self._migrate_v2_to_v3(connection)
                existing = (str(ROUND_STATE_SCHEMA_VERSION),)
            if existing is None:
                connection.executescript(
                    """
                    CREATE TABLE IF NOT EXISTS rounds (
                        task_id BLOB NOT NULL CHECK(length(task_id)=8),
                        epoch INTEGER NOT NULL CHECK(epoch>=0 AND epoch<4294967296),
                        shard_index INTEGER NOT NULL DEFAULT 0 CHECK(shard_index>=0 AND shard_index<4294967296),
                        status TEXT NOT NULL CHECK(status IN ('active','finalizing','complete')),
                        round_seed BLOB,
                        survivors TEXT,
                        dropped TEXT,
                        first_chunk_at REAL,
                        seed_fixed_at REAL,
                        reveal_phase_at REAL,
                        phase_hash BLOB,
                        result BLOB,
                        result_hash BLOB,
                        PRIMARY KEY(task_id, epoch, shard_index)
                    ) WITHOUT ROWID;
                    CREATE TABLE IF NOT EXISTS records (
                        kind TEXT NOT NULL CHECK(kind IN ('submission','chunk','opening','completion')),
                        task_id BLOB NOT NULL,
                        epoch INTEGER NOT NULL,
                        shard_index INTEGER NOT NULL DEFAULT 0 CHECK(shard_index>=0 AND shard_index<4294967296),
                        worker_id TEXT NOT NULL,
                        item_index INTEGER NOT NULL,
                        payload BLOB NOT NULL,
                        payload_hash BLOB NOT NULL CHECK(length(payload_hash)=32),
                        PRIMARY KEY(kind, task_id, epoch, shard_index, worker_id, item_index),
                        FOREIGN KEY(task_id, epoch, shard_index) REFERENCES rounds(task_id, epoch, shard_index)
                            ON DELETE CASCADE
                    ) WITHOUT ROWID;
                    CREATE TABLE IF NOT EXISTS settled_rounds (
                        task_id BLOB NOT NULL CHECK(length(task_id)=8),
                        epoch INTEGER NOT NULL CHECK(epoch>=0 AND epoch<4294967296),
                        applied INTEGER NOT NULL CHECK(applied IN (0,1)),
                        settled_hash BLOB NOT NULL CHECK(length(settled_hash)=32),
                        PRIMARY KEY(task_id, epoch)
                    ) WITHOUT ROWID;
                    """
                )
                connection.execute(
                    "INSERT INTO metadata(key,value) VALUES('schema_version',?)",
                    (str(ROUND_STATE_SCHEMA_VERSION),),
                )
            elif existing != (str(ROUND_STATE_SCHEMA_VERSION),):
                raise AggregatorRoundStateError(
                    "aggregator round-state schema is unsupported"
                )
            self._connection = connection
            if os.name == "posix":
                os.chmod(self.path, 0o600)
            database_info = self._validate_file(self.path)
            self._database_identity = self._identity(database_info)
            self._secure_sidecars()
            self._revalidate_storage_paths()
        except AggregatorRoundStateError:
            if "connection" in locals():
                connection.close()
            self._connection = None
            raise
        except (OSError, sqlite3.Error) as exc:
            if "connection" in locals():
                connection.close()
            self._connection = None
            raise AggregatorRoundStateError(
                "aggregator round-state database is unavailable"
            ) from exc

    class _Transaction:
        def __init__(self, owner: "AggregatorRoundStateStore") -> None:
            self.owner = owner
            self.connection: sqlite3.Connection | None = None

        def __enter__(self) -> sqlite3.Connection:
            self.owner._lock.acquire()
            try:
                connection = self.owner._require_connection()
                self.owner._revalidate_storage_paths()
                connection.execute("BEGIN IMMEDIATE")
            except (AggregatorRoundStateError, sqlite3.Error) as exc:
                self.owner._lock.release()
                if isinstance(exc, AggregatorRoundStateError):
                    raise
                raise AggregatorRoundStateError(
                    "aggregator round-state transaction could not start"
                ) from exc
            self.connection = connection
            return connection

        def __exit__(self, exc_type, exc, traceback) -> bool:
            assert self.connection is not None
            try:
                if exc_type is None:
                    self.connection.execute("COMMIT")
                else:
                    self.connection.execute("ROLLBACK")
                self.owner._revalidate_storage_paths()
            except sqlite3.Error as sqlite_exc:
                action = "commit" if exc_type is None else "roll back"
                raise AggregatorRoundStateError(
                    f"aggregator round-state transaction could not {action}"
                ) from sqlite_exc
            finally:
                self.owner._lock.release()
            if isinstance(exc, sqlite3.Error):
                raise AggregatorRoundStateError(
                    "aggregator round-state transaction failed"
                ) from exc
            return False

    def _transaction(self) -> "AggregatorRoundStateStore._Transaction":
        return self._Transaction(self)

    def _require_connection(self) -> sqlite3.Connection:
        if self._connection is None:
            raise AggregatorRoundStateError("aggregator round-state store is closed")
        return self._connection

    @staticmethod
    def _identity(info: os.stat_result) -> tuple[int, int]:
        return (int(info.st_dev), int(info.st_ino))

    @staticmethod
    def _reject_symlink_ancestors(path: Path) -> None:
        """Reject any symlink component without resolving the requested path."""

        absolute = path.absolute()
        current = Path(absolute.anchor)
        for part in absolute.parts[1:]:
            current /= part
            try:
                info = os.lstat(current)
            except FileNotFoundError:
                continue
            except OSError as exc:
                raise AggregatorRoundStateError(
                    "aggregator round-state path ancestry is unavailable"
                ) from exc
            if stat.S_ISLNK(info.st_mode):
                raise AggregatorRoundStateError(
                    "aggregator round-state path must not traverse a symlink"
                )

    def _validate_directory(self) -> os.stat_result:
        try:
            info = os.lstat(self.directory)
        except OSError as exc:
            raise AggregatorRoundStateError(
                "aggregator round-state directory is unavailable"
            ) from exc
        if stat.S_ISLNK(info.st_mode):
            raise AggregatorRoundStateError(
                "aggregator round-state directory must not be a symlink"
            )
        if not stat.S_ISDIR(info.st_mode):
            raise AggregatorRoundStateError(
                "aggregator round-state parent must be a directory"
            )
        if os.name == "posix":
            if stat.S_IMODE(info.st_mode) != 0o700:
                raise AggregatorRoundStateError(
                    "aggregator round-state directory must have mode 0700"
                )
            if hasattr(os, "geteuid") and info.st_uid != os.geteuid():
                raise AggregatorRoundStateError(
                    "aggregator round-state directory must be aggregator-owned"
                )
        return info

    def _revalidate_storage_paths(self) -> None:
        self._reject_symlink_ancestors(self.directory)
        directory_info = self._validate_directory()
        if (
            self._directory_identity is None
            or self._identity(directory_info) != self._directory_identity
        ):
            raise AggregatorRoundStateError(
                "aggregator round-state directory identity changed"
            )
        database_info = self._validate_file(self.path)
        if (
            self._database_identity is None
            or self._identity(database_info) != self._database_identity
        ):
            raise AggregatorRoundStateError(
                "aggregator round-state database identity changed"
            )
        self._secure_sidecars()

    def _secure_sidecars(self) -> None:
        for suffix in ("-wal", "-shm"):
            sidecar = Path(str(self.path) + suffix)
            if not os.path.lexists(sidecar):
                if suffix in self._sidecar_identities:
                    raise AggregatorRoundStateError(
                        "aggregator round-state sidecar disappeared"
                    )
                continue
            expected = self._sidecar_identities.get(suffix)
            info = self._validate_sidecar(sidecar, require_private=expected is not None)
            identity = self._identity(info)
            if expected is not None and identity != expected:
                raise AggregatorRoundStateError(
                    "aggregator round-state sidecar identity changed"
                )
            if expected is None:
                if os.name == "posix":
                    flags = os.O_RDONLY
                    flags |= getattr(os, "O_CLOEXEC", 0)
                    flags |= getattr(os, "O_NOFOLLOW", 0)
                    try:
                        descriptor = os.open(sidecar, flags)
                        opened_info = os.fstat(descriptor)
                        if self._identity(opened_info) != identity:
                            raise AggregatorRoundStateError(
                                "aggregator round-state sidecar changed while securing"
                            )
                        os.fchmod(descriptor, 0o600)
                        opened_info = os.fstat(descriptor)
                    except OSError as exc:
                        raise AggregatorRoundStateError(
                            "aggregator round-state sidecar is unavailable"
                        ) from exc
                    finally:
                        if "descriptor" in locals():
                            os.close(descriptor)
                            del descriptor
                    if self._identity(opened_info) != identity:
                        raise AggregatorRoundStateError(
                            "aggregator round-state sidecar changed while securing"
                        )
                secured = self._validate_sidecar(sidecar, require_private=True)
                if self._identity(secured) != identity:
                    raise AggregatorRoundStateError(
                        "aggregator round-state sidecar changed while securing"
                    )
                self._sidecar_identities[suffix] = identity

    @staticmethod
    def _validate_sidecar(path: Path, *, require_private: bool) -> os.stat_result:
        try:
            info = os.lstat(path)
        except OSError as exc:
            raise AggregatorRoundStateError(
                "aggregator round-state sidecar is unavailable"
            ) from exc
        if stat.S_ISLNK(info.st_mode):
            raise AggregatorRoundStateError(
                "aggregator round-state sidecar must not be a symlink"
            )
        if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
            raise AggregatorRoundStateError(
                "aggregator round-state sidecar must be one regular file"
            )
        if os.name == "posix":
            if require_private and stat.S_IMODE(info.st_mode) != 0o600:
                raise AggregatorRoundStateError(
                    "aggregator round-state sidecar permissions are unsafe"
                )
            if hasattr(os, "geteuid") and info.st_uid != os.geteuid():
                raise AggregatorRoundStateError(
                    "aggregator round-state sidecar must be aggregator-owned"
                )
        return info

    @staticmethod
    def _validate_file(path: Path) -> os.stat_result:
        try:
            info = os.lstat(path)
        except OSError as exc:
            raise AggregatorRoundStateError(
                "aggregator round-state database is unavailable"
            ) from exc
        if stat.S_ISLNK(info.st_mode):
            raise AggregatorRoundStateError(
                "aggregator round-state database must not be a symlink"
            )
        if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
            raise AggregatorRoundStateError(
                "aggregator round-state database must be one regular file"
            )
        if os.name == "posix":
            if stat.S_IMODE(info.st_mode) != 0o600:
                raise AggregatorRoundStateError(
                    "aggregator round-state database must have mode 0600"
                )
            if hasattr(os, "geteuid") and info.st_uid != os.geteuid():
                raise AggregatorRoundStateError(
                    "aggregator round-state database must be aggregator-owned"
                )
        return info
