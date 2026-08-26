"""Private restart state for audit material retained before selection.

This is deliberately separate from :mod:`flchain_fl.audit_transport`.  The
transport mailbox is shared with verifiers *after* selection; this file stays
on the worker's private durable volume and prevents a restart between
commitment submission and delayed audit selection from destroying the opening.
"""

from __future__ import annotations

import hashlib
import json
import math
import os
import stat
import tempfile
from collections.abc import Mapping
from pathlib import Path
from typing import Any

STATE_SCHEMA = "flchain-pending-audit-reveals-v2"
LEGACY_STATE_SCHEMAS = frozenset({"flchain-pending-audit-reveals-v1"})
MAX_PENDING_AUDIT_REVEALS = 256
MAX_PENDING_AUDIT_STATE_BYTES = 2 * 1024 * 1024
DEFAULT_PREPARED_AUDIT_REVEAL_MAX_BYTES = 64 * 1024 * 1024

SUBMISSION_STATE_FIELD = "submission_state"
SUBMISSION_PREPARED = "prepared"
SUBMISSION_SUBMITTING = "submitting"
SUBMISSION_CONFIRMED = "confirmed"
SUBMISSION_STATES = frozenset(
    {SUBMISSION_PREPARED, SUBMISSION_SUBMITTING, SUBMISSION_CONFIRMED}
)
OPENING_PUBLISHED_FIELD = "opening_published"
PREPARED_ENVELOPE_DIGEST_FIELD = "prepared_reveal_digest"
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
    PREPARED_ENVELOPE_DIGEST_FIELD,
    *DISCLOSURE_JOURNAL_FIELDS,
}

__all__ = [
    "DEFAULT_PREPARED_AUDIT_REVEAL_MAX_BYTES",
    "DISCLOSURE_BASE_AUDITS_FIELD",
    "DISCLOSURE_BASE_RECORDS_FIELD",
    "DISCLOSURE_CHARGED_FIELD",
    "DISCLOSURE_JOURNAL_FIELDS",
    "DISCLOSURE_RECORDS_FIELD",
    "LEGACY_STATE_SCHEMAS",
    "MAX_PENDING_AUDIT_REVEALS",
    "MAX_PENDING_AUDIT_STATE_BYTES",
    "OPENING_PUBLISHED_FIELD",
    "PREPARED_ENVELOPE_DIGEST_FIELD",
    "STATE_SCHEMA",
    "SUBMISSION_CONFIRMED",
    "SUBMISSION_PREPARED",
    "SUBMISSION_STATES",
    "SUBMISSION_STATE_FIELD",
    "SUBMISSION_SUBMITTING",
    "AuditRevealKey",
    "PendingAuditRevealState",
    "PendingAuditRevealStateError",
    "PreparedAuditRevealEnvelopeStore",
]


class PendingAuditRevealStateError(RuntimeError):
    """The private pending-reveal state is unsafe or malformed."""


class PreparedAuditRevealEnvelopeStore:
    """Private write-once spool for exact signed reveal-envelope bytes.

    The envelope is deliberately opaque here.  Its SHA-256 digest is the
    durable link from :class:`PendingAuditRevealState`, so retries load the
    already-signed bytes instead of serializing or signing the reveal again.
    """

    def __init__(self, directory: str | os.PathLike[str]) -> None:
        raw_directory = os.fspath(directory)
        if not isinstance(raw_directory, str) or not raw_directory.strip():
            raise ValueError("prepared audit reveal directory must not be empty")
        self.max_bytes = _configured_prepared_envelope_max_bytes()
        self.directory = Path(raw_directory).absolute()
        try:
            if os.path.lexists(self.directory) and self.directory.is_symlink():
                raise PendingAuditRevealStateError(
                    "prepared audit reveal directory must not be a symlink"
                )
            self.directory.mkdir(mode=0o700, parents=True, exist_ok=True)
        except PendingAuditRevealStateError:
            raise
        except OSError as exc:
            raise PendingAuditRevealStateError(
                "prepared audit reveal directory is unavailable"
            ) from exc
        self._validate_directory()

    def save(self, key: AuditRevealKey, encoded: bytes) -> bytes:
        """Durably save exact envelope bytes and return their SHA-256 digest.

        An existing address is never overwritten.  Exact bytes make a retry
        idempotent; any other pre-existing content is corruption rather than
        repairable state.
        """
        normalized_key = _normalize_key(key)
        exact = _normalize_encoded_envelope(encoded, max_bytes=self.max_bytes)
        digest = hashlib.sha256(exact).digest()
        destination = self._entry_path(normalized_key, digest)
        self._validate_directory()
        if os.path.lexists(destination):
            existing = self._load_path(destination, digest)
            if existing != exact:
                raise PendingAuditRevealStateError(
                    "prepared audit reveal envelope conflicts with existing state"
                )
            self._fsync_directory()
            return digest

        descriptor = -1
        temporary_name: str | None = None
        try:
            descriptor, temporary_name = tempfile.mkstemp(
                dir=self.directory,
                prefix=".prepared-audit-reveal-",
                suffix=".tmp",
            )
            if hasattr(os, "fchmod"):
                os.fchmod(descriptor, 0o600)
            with os.fdopen(descriptor, "wb") as handle:
                descriptor = -1
                written = handle.write(exact)
                if written != len(exact):
                    raise OSError("short prepared audit reveal envelope write")
                handle.flush()
                os.fsync(handle.fileno())

            # Re-check immediately before the atomic replacement.  A racing
            # exact writer is harmless; any other existing state is unsafe.
            self._validate_directory()
            if os.path.lexists(destination):
                existing = self._load_path(destination, digest)
                if existing != exact:
                    raise PendingAuditRevealStateError(
                        "prepared audit reveal envelope conflicts with existing state"
                    )
                self._fsync_directory()
                return digest
            os.replace(temporary_name, destination)
            temporary_name = None
            self._validate_file(destination)
            self._fsync_directory()
        except PendingAuditRevealStateError:
            raise
        except OSError as exc:
            raise PendingAuditRevealStateError(
                "prepared audit reveal envelope could not be saved"
            ) from exc
        finally:
            if descriptor >= 0:
                try:
                    os.close(descriptor)
                except OSError as exc:
                    raise PendingAuditRevealStateError(
                        "prepared audit reveal temporary file could not be closed"
                    ) from exc
            if temporary_name is not None:
                try:
                    os.unlink(temporary_name)
                except FileNotFoundError:
                    pass
                except OSError as exc:
                    raise PendingAuditRevealStateError(
                        "prepared audit reveal temporary file could not be removed"
                    ) from exc
        return digest

    def load(self, key: AuditRevealKey, digest: bytes) -> bytes:
        """Load one exact bounded envelope and verify its content address."""
        normalized_key = _normalize_key(key)
        normalized_digest = _normalize_prepared_envelope_digest(digest)
        self._validate_directory()
        return self._load_path(
            self._entry_path(normalized_key, normalized_digest),
            normalized_digest,
        )

    def delete(self, key: AuditRevealKey, digest: bytes) -> bool:
        """Delete only the exact verified content address; absent is success."""
        normalized_key = _normalize_key(key)
        normalized_digest = _normalize_prepared_envelope_digest(digest)
        self._validate_directory()
        path = self._entry_path(normalized_key, normalized_digest)
        try:
            initial = path.lstat()
        except FileNotFoundError:
            self._fsync_directory()
            return False
        except OSError as exc:
            raise PendingAuditRevealStateError(
                "prepared audit reveal envelope is unavailable"
            ) from exc
        self._validate_file_info(initial)
        self._load_path(path, normalized_digest)
        try:
            current = path.lstat()
            self._validate_file_info(current)
            if (current.st_dev, current.st_ino) != (initial.st_dev, initial.st_ino):
                raise PendingAuditRevealStateError(
                    "prepared audit reveal envelope changed during deletion"
                )
            path.unlink()
            self._fsync_directory()
        except FileNotFoundError:
            self._fsync_directory()
            return False
        except PendingAuditRevealStateError:
            raise
        except OSError as exc:
            raise PendingAuditRevealStateError(
                "prepared audit reveal envelope could not be deleted"
            ) from exc
        return True

    def _entry_path(self, key: AuditRevealKey, digest: bytes) -> Path:
        normalized_key = _normalize_key(key)
        normalized_digest = _normalize_prepared_envelope_digest(digest)
        worker = normalized_key[0].encode("utf-8")
        key_digest = hashlib.sha256(
            b"FLCHAIN-PREPARED-AUDIT-REVEAL-PATH-V1\x00"
            + len(worker).to_bytes(2, "big")
            + worker
            + normalized_key[1].to_bytes(8, "big")
            + normalized_key[2].to_bytes(4, "big")
            + normalized_key[3].to_bytes(2, "big")
        ).hexdigest()
        # Both components are fixed-width lowercase hex.  No worker-controlled
        # string is ever interpolated into a filesystem path.
        name = f"prepared-reveal-{key_digest}-{normalized_digest.hex()}.bin"
        return self.directory / name

    def _load_path(self, path: Path, digest: bytes) -> bytes:
        expected_digest = _normalize_prepared_envelope_digest(digest)
        before = self._validate_file(path)
        flags = os.O_RDONLY
        if hasattr(os, "O_CLOEXEC"):
            flags |= os.O_CLOEXEC
        if hasattr(os, "O_NOFOLLOW"):
            flags |= os.O_NOFOLLOW
        try:
            descriptor = os.open(path, flags)
        except OSError as exc:
            raise PendingAuditRevealStateError(
                "prepared audit reveal envelope could not be opened"
            ) from exc
        try:
            with os.fdopen(descriptor, "rb") as handle:
                descriptor = -1
                opened = os.fstat(handle.fileno())
                self._validate_file_info(opened)
                if (opened.st_dev, opened.st_ino) != (before.st_dev, before.st_ino):
                    raise PendingAuditRevealStateError(
                        "prepared audit reveal envelope changed while opening"
                    )
                if opened.st_size > self.max_bytes:
                    raise PendingAuditRevealStateError(
                        "prepared audit reveal envelope exceeds the byte limit"
                    )
                encoded = handle.read(self.max_bytes + 1)
        except PendingAuditRevealStateError:
            raise
        except OSError as exc:
            raise PendingAuditRevealStateError(
                "prepared audit reveal envelope could not be read"
            ) from exc
        finally:
            if descriptor >= 0:
                os.close(descriptor)
        if len(encoded) > self.max_bytes:
            raise PendingAuditRevealStateError(
                "prepared audit reveal envelope exceeds the byte limit"
            )
        if hashlib.sha256(encoded).digest() != expected_digest:
            raise PendingAuditRevealStateError(
                "prepared audit reveal envelope failed SHA-256 verification"
            )
        return encoded

    def _validate_directory(self) -> None:
        try:
            info = self.directory.lstat()
        except OSError as exc:
            raise PendingAuditRevealStateError(
                "prepared audit reveal directory is unavailable"
            ) from exc
        if stat.S_ISLNK(info.st_mode) or not stat.S_ISDIR(info.st_mode):
            raise PendingAuditRevealStateError(
                "prepared audit reveal path must be a real directory"
            )
        if os.name == "posix":
            if stat.S_IMODE(info.st_mode) != 0o700:
                raise PendingAuditRevealStateError(
                    "prepared audit reveal directory permissions must be 0700"
                )
            if hasattr(os, "geteuid") and info.st_uid != os.geteuid():
                raise PendingAuditRevealStateError(
                    "prepared audit reveal directory must be owned by the worker"
                )

    def _validate_file(self, path: Path) -> os.stat_result:
        try:
            info = path.lstat()
        except FileNotFoundError as exc:
            raise PendingAuditRevealStateError(
                "prepared audit reveal envelope is missing"
            ) from exc
        except OSError as exc:
            raise PendingAuditRevealStateError(
                "prepared audit reveal envelope is unavailable"
            ) from exc
        self._validate_file_info(info)
        return info

    @staticmethod
    def _validate_file_info(info: os.stat_result) -> None:
        if stat.S_ISLNK(info.st_mode):
            raise PendingAuditRevealStateError(
                "prepared audit reveal envelope must not be a symlink"
            )
        if not stat.S_ISREG(info.st_mode):
            raise PendingAuditRevealStateError(
                "prepared audit reveal envelope must be a regular file"
            )
        if os.name == "posix":
            if stat.S_IMODE(info.st_mode) != 0o600:
                raise PendingAuditRevealStateError(
                    "prepared audit reveal envelope permissions must be 0600"
                )
            if hasattr(os, "geteuid") and info.st_uid != os.geteuid():
                raise PendingAuditRevealStateError(
                    "prepared audit reveal envelope must be owned by the worker"
                )

    def _fsync_directory(self) -> None:
        if os.name != "posix":
            return
        flags = os.O_RDONLY
        if hasattr(os, "O_DIRECTORY"):
            flags |= os.O_DIRECTORY
        if hasattr(os, "O_CLOEXEC"):
            flags |= os.O_CLOEXEC
        try:
            descriptor = os.open(self.directory, flags)
        except OSError as exc:
            raise PendingAuditRevealStateError(
                "prepared audit reveal directory could not be opened"
            ) from exc
        try:
            os.fsync(descriptor)
        except OSError as exc:
            raise PendingAuditRevealStateError(
                "prepared audit reveal directory could not be synchronized"
            ) from exc
        finally:
            os.close(descriptor)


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

        if not isinstance(raw, dict) or raw.get("schema") not in {
            STATE_SCHEMA,
            *LEGACY_STATE_SCHEMAS,
        }:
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
                value.hex()
                if field in _BYTE_FIELD_LENGTHS
                or field == PREPARED_ENVELOPE_DIGEST_FIELD
                else value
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
                    bytes.fromhex(value)
                    if field in _BYTE_FIELD_LENGTHS
                    or field == PREPARED_ENVELOPE_DIGEST_FIELD
                    else value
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


def _configured_prepared_envelope_max_bytes() -> int:
    raw = os.getenv(
        "FLCHAIN_AUDIT_REVEAL_MAX_BYTES",
        str(DEFAULT_PREPARED_AUDIT_REVEAL_MAX_BYTES),
    )
    try:
        limit = int(raw)
    except (TypeError, ValueError, OverflowError) as exc:
        raise PendingAuditRevealStateError(
            "FLCHAIN_AUDIT_REVEAL_MAX_BYTES must be a positive integer"
        ) from exc
    if limit <= 0:
        raise PendingAuditRevealStateError(
            "FLCHAIN_AUDIT_REVEAL_MAX_BYTES must be a positive integer"
        )
    return limit


def _normalize_encoded_envelope(encoded: Any, *, max_bytes: int) -> bytes:
    if not isinstance(encoded, (bytes, bytearray, memoryview)):
        raise PendingAuditRevealStateError(
            "prepared audit reveal envelope must be bytes"
        )
    size = encoded.nbytes if isinstance(encoded, memoryview) else len(encoded)
    if size > max_bytes:
        raise PendingAuditRevealStateError(
            "prepared audit reveal envelope exceeds the byte limit"
        )
    try:
        return bytes(encoded)
    except (TypeError, ValueError) as exc:
        raise PendingAuditRevealStateError(
            "prepared audit reveal envelope must be bytes"
        ) from exc


def _normalize_prepared_envelope_digest(digest: Any) -> bytes:
    if not isinstance(digest, (bytes, bytearray, memoryview)):
        raise PendingAuditRevealStateError(
            "prepared audit reveal digest must be exactly 32 bytes"
        )
    try:
        normalized = bytes(digest)
    except (TypeError, ValueError) as exc:
        raise PendingAuditRevealStateError(
            "prepared audit reveal digest must be exactly 32 bytes"
        ) from exc
    if len(normalized) != 32:
        raise PendingAuditRevealStateError(
            "prepared audit reveal digest must be exactly 32 bytes"
        )
    return normalized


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
    if PREPARED_ENVELOPE_DIGEST_FIELD in fields:
        try:
            normalized[PREPARED_ENVELOPE_DIGEST_FIELD] = (
                _normalize_prepared_envelope_digest(
                    reveal[PREPARED_ENVELOPE_DIGEST_FIELD]
                )
            )
        except PendingAuditRevealStateError as exc:
            raise PendingAuditRevealStateError(
                "pending audit reveal prepared_reveal_digest is malformed"
            ) from exc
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
