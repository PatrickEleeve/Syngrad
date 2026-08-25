"""Private restart state for audit material retained before selection.

This is deliberately separate from :mod:`flchain_fl.audit_transport`.  The
transport mailbox is shared with verifiers *after* selection; this file stays
on the worker's private durable volume and prevents a restart between
commitment submission and delayed audit selection from destroying the opening.
"""

from __future__ import annotations

import json
import math
import os
import stat
import tempfile
from collections.abc import Mapping
from pathlib import Path
from typing import Any

STATE_SCHEMA = "flchain-pending-audit-reveals-v1"
MAX_PENDING_AUDIT_REVEALS = 256
MAX_PENDING_AUDIT_STATE_BYTES = 2 * 1024 * 1024

SUBMISSION_STATE_FIELD = "submission_state"
SUBMISSION_PREPARED = "prepared"
SUBMISSION_SUBMITTING = "submitting"
SUBMISSION_CONFIRMED = "confirmed"
SUBMISSION_STATES = frozenset(
    {SUBMISSION_PREPARED, SUBMISSION_SUBMITTING, SUBMISSION_CONFIRMED}
)
OPENING_PUBLISHED_FIELD = "opening_published"
DISCLOSURE_RECORDS_FIELD = "audit_disclosure_records"
DISCLOSURE_BASE_RECORDS_FIELD = "audit_disclosure_base_records"
DISCLOSURE_BASE_AUDITS_FIELD = "audit_disclosure_base_audits"
DISCLOSURE_CHARGED_FIELD = "audit_disclosure_charged"
DISCLOSURE_JOURNAL_FIELDS = frozenset(
    {
        DISCLOSURE_RECORDS_FIELD,
        DISCLOSURE_BASE_RECORDS_FIELD,
        DISCLOSURE_BASE_AUDITS_FIELD,
        DISCLOSURE_CHARGED_FIELD,
    }
)

AuditRevealKey = tuple[str, int, int, int]

_BYTE_FIELD_LENGTHS = {
    "dp_noise_seed": 32,
    "local_entropy": 32,
    "chain_beacon": 32,
    "dp_vrf_pre_output": 32,
    "dp_vrf_proof": 64,
}
_FLOAT_FIELDS = {
    "dp_sigma",
    "claimed_privatized_norm",
    "reexecuted_clipped_norm",
    "max_gradient_norm",
}
_MATERIAL_FIELDS = set(_BYTE_FIELD_LENGTHS) | _FLOAT_FIELDS | {"beacon_block"}
_PRIVATE_FIELDS = {
    SUBMISSION_STATE_FIELD,
    OPENING_PUBLISHED_FIELD,
    *DISCLOSURE_JOURNAL_FIELDS,
}


class PendingAuditRevealStateError(RuntimeError):
    """The private pending-reveal state is unsafe or malformed."""


class PendingAuditRevealState:
    """Bounded, atomic ``0600`` persistence for pre-selection reveal material."""

    def __init__(self, path: str | os.PathLike[str]) -> None:
        raw_path = os.fspath(path)
        if not raw_path.strip():
            raise ValueError("pending audit reveal state path must not be empty")
        self.path = Path(raw_path).absolute()
        self.directory = self.path.parent
        if self.path.is_symlink() or self.directory.is_symlink():
            raise PendingAuditRevealStateError(
                "pending audit reveal state path must not use a symlink"
            )
        self.directory.mkdir(mode=0o700, parents=True, exist_ok=True)
        self._validate_directory()
        if self.path.exists():
            self._validate_file()

    def load(self) -> dict[AuditRevealKey, dict[str, Any]]:
        """Load and strictly validate the complete bounded state file."""
        if not self.path.exists():
            self.save({})
            return {}
        self._validate_file()
        try:
            size = self.path.stat().st_size
            if size > MAX_PENDING_AUDIT_STATE_BYTES:
                raise PendingAuditRevealStateError(
                    "pending audit reveal state exceeds the byte limit"
                )
            with self.path.open("rb") as handle:
                encoded = handle.read(MAX_PENDING_AUDIT_STATE_BYTES + 1)
            if len(encoded) > MAX_PENDING_AUDIT_STATE_BYTES:
                raise PendingAuditRevealStateError(
                    "pending audit reveal state exceeds the byte limit"
                )
            raw = json.loads(encoded.decode("utf-8"))
        except PendingAuditRevealStateError:
            raise
        except (OSError, UnicodeError, json.JSONDecodeError) as exc:
            raise PendingAuditRevealStateError(
                "pending audit reveal state could not be read"
            ) from exc

        if not isinstance(raw, dict) or raw.get("schema") != STATE_SCHEMA:
            raise PendingAuditRevealStateError(
                "pending audit reveal state has an unsupported schema"
            )
        entries = raw.get("entries")
        if not isinstance(entries, list):
            raise PendingAuditRevealStateError(
                "pending audit reveal state entries must be a list"
            )
        if len(entries) > MAX_PENDING_AUDIT_REVEALS:
            raise PendingAuditRevealStateError(
                "pending audit reveal state exceeds the entry limit"
            )

        restored: dict[AuditRevealKey, dict[str, Any]] = {}
        for entry in entries:
            key, reveal = self._decode_entry(entry)
            if key in restored:
                raise PendingAuditRevealStateError(
                    "pending audit reveal state contains a duplicate key"
                )
            restored[key] = reveal
        return restored

    def save(
        self,
        reveals: Mapping[AuditRevealKey, Mapping[str, Any]],
    ) -> None:
        """Validate and atomically replace the complete state file."""
        if len(reveals) > MAX_PENDING_AUDIT_REVEALS:
            raise PendingAuditRevealStateError(
                "pending audit reveal state exceeds the entry limit"
            )
        entries = [
            self._encode_entry(key, reveal)
            for key, reveal in sorted(reveals.items(), key=lambda item: item[0])
        ]
        try:
            encoded = json.dumps(
                {"schema": STATE_SCHEMA, "entries": entries},
                sort_keys=True,
                separators=(",", ":"),
                allow_nan=False,
            ).encode("utf-8")
        except (TypeError, ValueError, OverflowError) as exc:
            raise PendingAuditRevealStateError(
                "pending audit reveal state is not finite canonical JSON"
            ) from exc
        if len(encoded) > MAX_PENDING_AUDIT_STATE_BYTES:
            raise PendingAuditRevealStateError(
                "pending audit reveal state exceeds the byte limit"
            )

        self._validate_directory()
        if self.path.exists():
            self._validate_file()
        descriptor, temporary_name = tempfile.mkstemp(
            dir=self.directory,
            prefix=".pending-audit-reveals-",
            suffix=".tmp",
        )
        try:
            if hasattr(os, "fchmod"):
                os.fchmod(descriptor, 0o600)
            with os.fdopen(descriptor, "wb") as handle:
                descriptor = -1
                handle.write(encoded)
                handle.flush()
                os.fsync(handle.fileno())
            os.replace(temporary_name, self.path)
            if os.name == "posix":
                os.chmod(self.path, 0o600)
            self._fsync_directory()
        finally:
            if descriptor >= 0:
                os.close(descriptor)
            try:
                os.unlink(temporary_name)
            except FileNotFoundError:
                pass

    @staticmethod
    def _encode_entry(key: AuditRevealKey, reveal: Mapping[str, Any]) -> dict[str, Any]:
        normalized_key = _normalize_key(key)
        normalized = _normalize_reveal(reveal)
        encoded_reveal: dict[str, Any] = {}
        for field, value in normalized.items():
            encoded_reveal[field] = (
                value.hex() if field in _BYTE_FIELD_LENGTHS else value
            )
        return {
            "key": {
                "worker": normalized_key[0],
                "task_id": normalized_key[1],
                "epoch": normalized_key[2],
                "shard_index": normalized_key[3],
            },
            "reveal": encoded_reveal,
        }

    @staticmethod
    def _decode_entry(entry: Any) -> tuple[AuditRevealKey, dict[str, Any]]:
        if not isinstance(entry, dict) or set(entry) != {"key", "reveal"}:
            raise PendingAuditRevealStateError(
                "pending audit reveal state entry is malformed"
            )
        key_obj = entry["key"]
        if not isinstance(key_obj, dict) or set(key_obj) != {
            "worker",
            "task_id",
            "epoch",
            "shard_index",
        }:
            raise PendingAuditRevealStateError(
                "pending audit reveal state key is malformed"
            )
        key = _normalize_key(
            (
                key_obj["worker"],
                key_obj["task_id"],
                key_obj["epoch"],
                key_obj["shard_index"],
            )
        )
        reveal_obj = entry["reveal"]
        if not isinstance(reveal_obj, dict):
            raise PendingAuditRevealStateError(
                "pending audit reveal state material is malformed"
            )
        decoded: dict[str, Any] = {}
        try:
            for field, value in reveal_obj.items():
                decoded[field] = (
                    bytes.fromhex(value) if field in _BYTE_FIELD_LENGTHS else value
                )
        except (TypeError, ValueError) as exc:
            raise PendingAuditRevealStateError(
                "pending audit reveal state contains invalid bytes"
            ) from exc
        return key, _normalize_reveal(decoded)

    def _validate_directory(self) -> None:
        try:
            info = self.directory.stat()
        except OSError as exc:
            raise PendingAuditRevealStateError(
                "pending audit reveal state directory is unavailable"
            ) from exc
        if not stat.S_ISDIR(info.st_mode):
            raise PendingAuditRevealStateError(
                "pending audit reveal state parent must be a directory"
            )
        if os.name == "posix":
            if stat.S_IMODE(info.st_mode) & 0o077:
                raise PendingAuditRevealStateError(
                    "pending audit reveal state directory must be owner-only (0700)"
                )
            if hasattr(os, "geteuid") and info.st_uid != os.geteuid():
                raise PendingAuditRevealStateError(
                    "pending audit reveal state directory must be owned by the worker"
                )

    def _validate_file(self) -> None:
        if self.path.is_symlink():
            raise PendingAuditRevealStateError(
                "pending audit reveal state file must not be a symlink"
            )
        try:
            info = self.path.stat()
        except OSError as exc:
            raise PendingAuditRevealStateError(
                "pending audit reveal state file is unavailable"
            ) from exc
        if not stat.S_ISREG(info.st_mode):
            raise PendingAuditRevealStateError(
                "pending audit reveal state path must be a regular file"
            )
        if os.name == "posix":
            if stat.S_IMODE(info.st_mode) & 0o077:
                raise PendingAuditRevealStateError(
                    "pending audit reveal state file must be private (0600)"
                )
            if hasattr(os, "geteuid") and info.st_uid != os.geteuid():
                raise PendingAuditRevealStateError(
                    "pending audit reveal state file must be owned by the worker"
                )

    def _fsync_directory(self) -> None:
        if os.name != "posix":
            return
        flags = os.O_RDONLY
        if hasattr(os, "O_DIRECTORY"):
            flags |= os.O_DIRECTORY
        descriptor = os.open(self.directory, flags)
        try:
            os.fsync(descriptor)
        finally:
            os.close(descriptor)


def _normalize_key(key: Any) -> AuditRevealKey:
    if not isinstance(key, (tuple, list)) or len(key) != 4:
        raise PendingAuditRevealStateError("pending audit reveal key is malformed")
    worker = str(key[0])
    if not worker or len(worker.encode("utf-8")) > 256:
        raise PendingAuditRevealStateError("pending audit reveal worker is malformed")
    try:
        task_id = int(key[1])
        epoch = int(key[2])
        shard_index = int(key[3])
    except (TypeError, ValueError, OverflowError) as exc:
        raise PendingAuditRevealStateError(
            "pending audit reveal coordinates are malformed"
        ) from exc
    if (
        not 0 <= task_id < 2**64
        or not 0 <= epoch < 2**32
        or not 0 <= shard_index < 2**16
    ):
        raise PendingAuditRevealStateError(
            "pending audit reveal coordinates are out of range"
        )
    return worker, task_id, epoch, shard_index


def _normalize_reveal(reveal: Mapping[str, Any]) -> dict[str, Any]:
    fields = frozenset(reveal) if isinstance(reveal, Mapping) else frozenset()
    if (
        not isinstance(reveal, Mapping)
        or not _MATERIAL_FIELDS.issubset(fields)
        or fields - _MATERIAL_FIELDS - _PRIVATE_FIELDS
    ):
        raise PendingAuditRevealStateError(
            "pending audit reveal material has unexpected fields"
        )
    normalized: dict[str, Any] = {}
    for field, expected_length in _BYTE_FIELD_LENGTHS.items():
        try:
            value = bytes(reveal[field])
        except (TypeError, ValueError) as exc:
            raise PendingAuditRevealStateError(
                f"pending audit reveal {field} is malformed"
            ) from exc
        if len(value) != expected_length:
            raise PendingAuditRevealStateError(
                f"pending audit reveal {field} has the wrong length"
            )
        normalized[field] = value
    for field in _FLOAT_FIELDS:
        try:
            value = float(reveal[field])
        except (TypeError, ValueError, OverflowError) as exc:
            raise PendingAuditRevealStateError(
                f"pending audit reveal {field} is malformed"
            ) from exc
        if not math.isfinite(value):
            raise PendingAuditRevealStateError(
                f"pending audit reveal {field} must be finite"
            )
        normalized[field] = value
    try:
        beacon_block = int(reveal["beacon_block"])
    except (TypeError, ValueError, OverflowError) as exc:
        raise PendingAuditRevealStateError(
            "pending audit reveal beacon_block is malformed"
        ) from exc
    if not 0 <= beacon_block < 2**64:
        raise PendingAuditRevealStateError(
            "pending audit reveal beacon_block is out of range"
        )
    normalized["beacon_block"] = beacon_block
    # Entries written before submission-state persistence were necessarily
    # created before the old worker called the RPC, but may have survived a
    # response-loss restart after it.  Conservatively migrate them to
    # ``submitting``: only a positive exact chain lookup can then confirm them,
    # and a false/unknown lookup can never authorize destructive overwrite.
    submission_state = str(reveal.get(SUBMISSION_STATE_FIELD, SUBMISSION_SUBMITTING))
    if submission_state not in SUBMISSION_STATES:
        raise PendingAuditRevealStateError(
            "pending audit reveal submission_state is malformed"
        )
    normalized[SUBMISSION_STATE_FIELD] = submission_state
    opening_published = reveal.get(OPENING_PUBLISHED_FIELD, False)
    if not isinstance(opening_published, bool):
        raise PendingAuditRevealStateError(
            "pending audit reveal opening_published is malformed"
        )
    normalized[OPENING_PUBLISHED_FIELD] = opening_published
    disclosure_fields = fields & DISCLOSURE_JOURNAL_FIELDS
    if disclosure_fields:
        if disclosure_fields != DISCLOSURE_JOURNAL_FIELDS:
            raise PendingAuditRevealStateError(
                "pending audit reveal disclosure journal is incomplete"
            )
        for field in (
            DISCLOSURE_RECORDS_FIELD,
            DISCLOSURE_BASE_RECORDS_FIELD,
            DISCLOSURE_BASE_AUDITS_FIELD,
        ):
            value = reveal[field]
            if isinstance(value, bool) or not isinstance(value, int):
                raise PendingAuditRevealStateError(
                    "pending audit reveal disclosure journal is malformed"
                )
            if not 0 <= value < 2**64:
                raise PendingAuditRevealStateError(
                    "pending audit reveal disclosure journal is out of range"
                )
            normalized[field] = value
        disclosure_charged = reveal[DISCLOSURE_CHARGED_FIELD]
        if not isinstance(disclosure_charged, bool):
            raise PendingAuditRevealStateError(
                "pending audit reveal disclosure journal is malformed"
            )
        normalized[DISCLOSURE_CHARGED_FIELD] = disclosure_charged
    return normalized
