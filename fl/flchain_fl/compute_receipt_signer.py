"""Durable provider receipt equivocation guard, shared by every use of a key.

The signer must be a local/HSM signing-only port: it must never broadcast or
return signatures elsewhere. All processes using a key must share this journal.
An intent is committed before signing; a crash can retry only that same payload.
No journal can enforce this rule against another copy of the private key using a
different journal, or atomically commit an external HSM side effect with SQLite.
"""

from __future__ import annotations

from dataclasses import fields
import hashlib
import math
import os
from pathlib import Path
import sqlite3
import stat
import threading
import time
from typing import Callable

from .compute_protocol import ComputeReceipt, RECEIPT_DOMAIN, fixed_bytes


class ReceiptConflictError(ValueError):
    """This reservation was already committed to another canonical receipt."""


class ReceiptAuthorizationError(PermissionError):
    """Authoritative acceptance was false, unknown, stale, or unavailable."""


def decode_signing_payload(payload: bytes) -> ComputeReceipt:
    """Parse exactly the existing v1 domain + fixed SCALE receipt, no JSON."""
    if type(payload) is not bytes or not payload.startswith(RECEIPT_DOMAIN):
        raise ValueError("canonical compute receipt signing payload required")
    offset = len(RECEIPT_DOMAIN)
    values = {}
    integers = {"generation": 4, "charge_raw": 16, "usage_counter": 8, "nonce": 8}
    for field in fields(ComputeReceipt):
        length = integers.get(field.name, 32)
        value = payload[offset : offset + length]
        if len(value) != length:
            raise ValueError("truncated receipt signing payload")
        values[field.name] = (
            int.from_bytes(value, "little") if field.name in integers else value
        )
        offset += length
    if offset != len(payload):
        raise ValueError("trailing receipt signing bytes")
    receipt = ComputeReceipt(**values)
    if receipt.signing_payload() != payload:
        raise ValueError("noncanonical receipt signing payload")
    return receipt


class ReceiptSignerJournal:
    """Sign accepted canonical payload once per reservation and replay its bytes.

    acceptance(receipt) must return literal True only after output publication,
    accepted verifier policy, and current finalized contract checks. It runs
    before a new intent and again before the final signing lock. Existing signed
    receipts replay without another signing side effect or acceptance callback.
    """

    def __init__(
        self,
        path: Path,
        signer,
        *,
        acceptance: Callable[[ComputeReceipt], bool],
        timeout: float = 30,
    ):
        if not callable(acceptance):
            raise TypeError("explicit authoritative acceptance callback required")
        if getattr(signer, "crypto_type", None) != 1:
            raise ValueError("receipt journal requires sr25519")
        self.public_key = fixed_bytes(signer.public_key, 32, "provider key")
        self.crypto_type = 1
        self._signer, self._acceptance = signer, acceptance
        if (
            isinstance(timeout, bool)
            or not isinstance(timeout, (int, float))
            or not math.isfinite(timeout)
            or not 0 <= timeout <= (2**31 - 1) / 1000
        ):
            raise ValueError("finite nonnegative SQLite timeout required")
        path = Path(path).absolute()
        if (
            path.is_symlink()
            or path.exists()
            and (not path.is_file() or path.stat().st_nlink != 1)
        ):
            raise ValueError("journal must be an ordinary persistent file")
        path.parent.mkdir(parents=True, exist_ok=True)
        # Create or verify the journal file atomically with 0o600 and O_NOFOLLOW
        # before sqlite3.connect opens it, avoiding symlink/umask race windows.
        fd = os.open(
            os.fspath(path),
            os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW,
            0o600,
        )
        try:
            info = os.fstat(fd)
            if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
                raise ValueError("journal must be an ordinary persistent file")
            os.fchmod(fd, 0o600)
        finally:
            os.close(fd)
        self.path = path.resolve()
        self._lock = threading.RLock()
        deadline = time.monotonic() + timeout
        delay = 0.005
        while True:
            connection = None
            try:
                # WAL mode initialization can return BUSY immediately even with
                # SQLite's busy handler. Bound the entire initialization, not
                # each individual statement, with one explicit retry budget.
                connection = sqlite3.connect(
                    self.path, timeout=0, isolation_level=None, check_same_thread=False
                )
                mode = connection.execute("PRAGMA journal_mode=WAL").fetchone()
                if mode is None or mode[0].lower() != "wal":
                    raise RuntimeError("receipt journal requires SQLite WAL mode")
                connection.execute("PRAGMA synchronous=FULL")
                connection.execute("BEGIN IMMEDIATE")
                connection.execute(
                    "CREATE TABLE IF NOT EXISTS identity (singleton INTEGER PRIMARY KEY CHECK(singleton=1), public_key BLOB NOT NULL, algorithm TEXT NOT NULL)"
                )
                connection.execute(
                    "CREATE TABLE IF NOT EXISTS intents (genesis BLOB NOT NULL, job BLOB NOT NULL, unit BLOB NOT NULL, reservation BLOB NOT NULL, generation INTEGER NOT NULL, payload BLOB NOT NULL, payload_sha256 TEXT NOT NULL, signature BLOB, PRIMARY KEY(genesis,job,unit,reservation,generation))"
                )
                identity = connection.execute(
                    "SELECT public_key,algorithm FROM identity WHERE singleton=1"
                ).fetchone()
                if identity is None:
                    connection.execute(
                        "INSERT INTO identity VALUES (1,?,?)",
                        (self.public_key, "sr25519"),
                    )
                elif identity != (self.public_key, "sr25519"):
                    raise ValueError("journal is locked to another provider key")
                connection.execute("COMMIT")
                # Preserve the caller's original timeout for signing transactions.
                connection.execute(f"PRAGMA busy_timeout={int(timeout * 1000)}")
                self._db = connection
                break
            except BaseException as error:
                if connection is not None:
                    try:
                        if connection.in_transaction:
                            connection.rollback()
                    finally:
                        connection.close()
                remaining = deadline - time.monotonic()
                if not self._initialization_contention(error) or remaining <= 0:
                    raise
                time.sleep(min(delay, remaining))
                delay = min(delay * 2, 0.1)

    @staticmethod
    def _initialization_contention(error):
        if not isinstance(error, sqlite3.OperationalError):
            return False
        code = getattr(error, "sqlite_errorcode", None)
        if code is not None:
            return code & 0xFF in (sqlite3.SQLITE_BUSY, sqlite3.SQLITE_LOCKED)
        # Older Python SQLite bindings do not expose SQLite result codes.
        return str(error).lower() in (
            "database is locked",
            "database table is locked",
            "database schema is locked",
        )

    @staticmethod
    def _slot(receipt):
        return (
            receipt.genesis_hash,
            receipt.job_id,
            receipt.unit_id,
            receipt.reservation_id,
            receipt.generation,
        )

    def _row(self, slot):
        return self._db.execute(
            "SELECT payload,payload_sha256,signature FROM intents WHERE genesis=? AND job=? AND unit=? AND reservation=? AND generation=?",
            slot,
        ).fetchone()

    def _authorize(self, receipt):
        try:
            accepted = self._acceptance(receipt)
        except Exception as exc:
            raise ReceiptAuthorizationError(
                "authoritative receipt acceptance unavailable"
            ) from exc
        if accepted is not True:
            raise ReceiptAuthorizationError("authoritative receipt acceptance required")

    def _validate_row(self, row, payload):
        if row[0] != payload or row[1] != hashlib.sha256(payload).hexdigest():
            raise ReceiptConflictError(
                "reservation already bound to another canonical receipt payload"
            )
        return (
            None
            if row[2] is None
            else fixed_bytes(row[2], 64, "persisted receipt signature")
        )

    def sign(self, receipt: ComputeReceipt) -> bytes:
        if not isinstance(receipt, ComputeReceipt):
            raise TypeError("unsigned canonical ComputeReceipt required")
        if receipt.usage_counter != 0:
            raise ValueError("fixed-price v1 requires usage_counter=0")
        if (
            receipt.provider_key != self.public_key
            or fixed_bytes(self._signer.public_key, 32, "signer key") != self.public_key
            or getattr(self._signer, "crypto_type", None) != 1
        ):
            raise ValueError("provider key identity changed")
        payload, slot = receipt.signing_payload(), self._slot(receipt)
        with self._lock:
            # Fast read check and initial authorization run OUTSIDE BEGIN IMMEDIATE
            # so heavy RPC/verification I/O never holds SQLite's write lock.
            existing = self._row(slot)
            if existing is not None:
                signature = self._validate_row(existing, payload)
                if signature is not None:
                    return signature
            else:
                self._authorize(receipt)
            # Phase 1 is committed and fsynced BEFORE any signer invocation.
            self._db.execute("BEGIN IMMEDIATE")
            try:
                row = self._row(slot)
                if row is None:
                    self._db.execute(
                        "INSERT INTO intents VALUES (?,?,?,?,?,?,?,NULL)",
                        (*slot, payload, hashlib.sha256(payload).hexdigest()),
                    )
                else:
                    signature = self._validate_row(row, payload)
                    if signature is not None:
                        self._db.execute("COMMIT")
                        return signature
                self._db.execute("COMMIT")
            except BaseException:
                if self._db.in_transaction:
                    self._db.execute("ROLLBACK")
                raise
            # Re-check authoritative acceptance after durable intent commit and
            # before acquiring the final signing lock (skipping if another
            # process already completed this exact intent).
            existing = self._row(slot)
            if existing is not None:
                signature = self._validate_row(existing, payload)
                if signature is not None:
                    return signature
            self._authorize(receipt)
            # Another process may have completed this exact intent between phases.
            self._db.execute("BEGIN IMMEDIATE")
            try:
                row = self._row(slot)
                if row is None:
                    raise RuntimeError("durable receipt intent disappeared")
                signature = self._validate_row(row, payload)
                if signature is None:
                    signature = receipt.sign(self._signer)
                    self._db.execute(
                        "UPDATE intents SET signature=? WHERE genesis=? AND job=? AND unit=? AND reservation=? AND generation=?",
                        (signature, *slot),
                    )
                self._db.execute("COMMIT")
                return signature
            except BaseException:
                if self._db.in_transaction:
                    self._db.execute("ROLLBACK")
                raise

    def signer_adapter(self):
        """Drop-in sr25519 signing port for existing ComputeReceipt.sign callers."""
        return _JournaledSigner(self)

    def close(self):
        with self._lock:
            self._db.close()

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.close()


class _JournaledSigner:
    def __init__(self, journal):
        self._journal = journal
        self.public_key, self.crypto_type = journal.public_key, 1

    def sign(self, payload: bytes) -> bytes:
        return self._journal.sign(decode_signing_payload(payload))
