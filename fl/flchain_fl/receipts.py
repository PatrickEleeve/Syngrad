"""Signed aggregator transport and completion receipts.

The bonded aggregator (round leader) can sign domain-separated receipts for
accepted ``SubmitGradientChunk`` / ``SubmitSketchOpening`` requests. Ordinary
protocol-5 per-chunk receipts are transport ACKs only: one chunk does not prove
that the worker delivered its complete vector and durable sketch opening, so
those receipts are not slashable selective-omission evidence. FL protocol 6
adds an explicit completion receipt after both conditions hold. It uses the V3
digest with chunk scope and a reserved ``u32::MAX`` index; only that complete
payload binding can support an omission challenge. Workers persist both forms
without reinterpreting historical receipt bytes: transport ACKs occupy a
bounded FIFO portion, while completion evidence is retained until positive
GRANDPA-finalized task/epoch settlement.

Byte-level twins of the Rust side (chain/pallets/aggregation):

* ``receipt_digest``  ↔ ``flchain_aggregation::Pallet::receipt_digest``
* ``proposal_binding_hash`` ↔
  ``flchain_aggregation::Pallet::proposal_binding_hash``

Both use blake2b-256 (Substrate ``blake2_256``). The digest is what the
leader signs (sr25519 over the 32-byte digest), and what the chain verifies.

This module deliberately depends only on the standard library so the
verifier sidecar and the receipt store can be imported (and unit tested)
without torch / grpc / substrate-interface — same policy as
``round_watchdog.py``.
"""

from __future__ import annotations

import hashlib
import json
import os
import stat
import tempfile
import threading
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from dataclasses import asdict, dataclass, field
from typing import Any

__all__ = [
    "COMPLETION_RECEIPT_INDEX",
    "COMPLETION_RECEIPT_PROTOCOL_VERSION",
    "COMPLETION_RECEIPT_PROTOCOL_VERSIONS",
    "CONFLICT_EVIDENCE_DOMAIN",
    "PROPOSAL_BINDING_DOMAIN",
    "RECEIPT_DOMAIN",
    "RECEIPT_V3_DOMAIN",
    "SCOPE_CHUNK",
    "SCOPE_OPENING",
    "Receipt",
    "ReceiptStore",
    "blake2_256",
    "completion_receipt_digest",
    "conflict_evidence_digest",
    "proposal_binding_hash",
    "receipt_digest",
    "receipt_digest_v3",
    "receipt_preimage_v3",
]

#: Domain prefix of the aggregator submission-receipt digest. Rust twin:
#: ``flchain_aggregation::RECEIPT_DOMAIN``. V2 since spec 21 (per-shard
#: rounds): the layout gained ``shard_index`` after ``task_id`` so a receipt
#: from one shard's data plane cannot back an omission challenge against
#: another shard's participant set.
RECEIPT_DOMAIN = b"FLCHAIN-AGG-RECEIPT-V2"
#: Domain prefix for payload-root-bound receipts introduced by FL protocol
#: v4. ``RECEIPT_DOMAIN`` remains the V2 value so historical receipts retain
#: byte-for-byte verification semantics.
RECEIPT_V3_DOMAIN = b"FLCHAIN-AGG-RECEIPT-V3"
#: Domain prefix of the canonical proposal binding hash. Rust twin:
#: ``flchain_aggregation::PROPOSAL_BINDING_DOMAIN``.
PROPOSAL_BINDING_DOMAIN = b"FLCHAIN-AGG-PROPOSAL-V1"
#: Domain prefix of conflicting-proposal challenge evidence (spec 45).
#: Rust twin: ``flchain_aggregation::CONFLICT_EVIDENCE_DOMAIN``. Binding
#: the verified message to the challenged attempt's RoundContext hash stops
#: everyday leader signatures — plain sr25519 over a 32-byte receipt
#: digest — from being replayed as equivocation evidence.
CONFLICT_EVIDENCE_DOMAIN = b"FLCHAIN-AGG-CONFLICT-V1"

#: Receipt scope discriminants (Rust ``RECEIPT_SCOPE_CHUNK`` / ``_OPENING``).
SCOPE_CHUNK = 0
SCOPE_OPENING = 1

#: FL protocol 6 completion receipts reuse the payload-root-bound V3 digest,
#: but reserve ``u32::MAX`` in the chunk-index position for the complete
#: masked vector. Ordinary protocol-5 per-chunk transport receipts keep their
#: real chunk indices and are not completion/slashing evidence.
COMPLETION_RECEIPT_PROTOCOL_VERSION = 14
#: Versions whose completion receipts share the protocol-6+ completion meaning.
#: New receipts are emitted at :data:`COMPLETION_RECEIPT_PROTOCOL_VERSION`,
#: while receipts journaled before an upgrade stay prunable after finalized
#: settlement (on-chain SelectiveOmissionV3 enforces exact equality with the
#: live runtime ``FL_PROTOCOL_VERSION``).
COMPLETION_RECEIPT_PROTOCOL_VERSIONS = frozenset(
    range(6, COMPLETION_RECEIPT_PROTOCOL_VERSION + 1)
)
COMPLETION_RECEIPT_INDEX = (1 << 32) - 1

_RECEIPT_THREAD_LOCKS: dict[str, threading.RLock] = {}
_RECEIPT_THREAD_LOCKS_GUARD = threading.Lock()


def _thread_lock_for(directory: str) -> threading.RLock:
    """Share one in-process lock across store instances for one directory."""
    with _RECEIPT_THREAD_LOCKS_GUARD:
        return _RECEIPT_THREAD_LOCKS.setdefault(directory, threading.RLock())


def blake2_256(data: bytes) -> bytes:
    """Substrate ``blake2_256``: blake2b with a 32-byte digest."""
    return hashlib.blake2b(data, digest_size=32).digest()


@contextmanager
def _exclusive_file_lock(path: str) -> Iterator[None]:
    """Cross-process advisory lock (mirrors ``ops_report``'s lock pattern).

    The receipts file is appended and compacted by the worker round loop AND
    read by tooling in other processes; an ``fcntl.flock``/``msvcrt`` lock
    serializes append + compact so a compact cannot interleave with another
    process's append (MED-7)."""
    flags = os.O_RDWR | os.O_CREAT | getattr(os, "O_BINARY", 0)
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    created = not os.path.lexists(path)
    descriptor = os.open(path, flags, 0o600)
    try:
        _enforce_private_file_descriptor(descriptor, label="receipt store lock")
        if created:
            os.fsync(descriptor)
            _fsync_directory(os.path.dirname(path))
        handle = os.fdopen(descriptor, "r+b", closefd=False)
        try:
            if os.name == "nt":  # pragma: no cover - platform-specific branch
                import msvcrt

                handle.seek(0, os.SEEK_END)
                if handle.tell() == 0:
                    handle.write(b"\0")
                    handle.flush()
                    os.fsync(handle.fileno())
                handle.seek(0)
                msvcrt.locking(handle.fileno(), msvcrt.LK_LOCK, 1)
                try:
                    yield
                finally:
                    handle.seek(0)
                    msvcrt.locking(handle.fileno(), msvcrt.LK_UNLCK, 1)
            else:  # pragma: no cover - exercised on POSIX CI
                import fcntl

                fcntl.flock(handle.fileno(), fcntl.LOCK_EX)
                try:
                    yield
                finally:
                    fcntl.flock(handle.fileno(), fcntl.LOCK_UN)
        finally:
            handle.close()
    finally:
        os.close(descriptor)


def _fsync_directory(path: str) -> None:
    """Persist a newly created/replaced receipt filename on POSIX."""
    if os.name == "nt":  # pragma: no cover - Windows cannot fsync dirs
        return
    directory_fd = os.open(path, os.O_RDONLY)
    try:
        os.fsync(directory_fd)
    finally:
        os.close(directory_fd)


def _enforce_private_file_descriptor(descriptor: int, *, label: str) -> None:
    """Require a worker-owned regular file and enforce mode ``0600``."""
    info = os.fstat(descriptor)
    if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
        raise RuntimeError(f"{label} must be a singly-linked regular file")
    if os.name == "posix":
        if hasattr(os, "geteuid") and info.st_uid != os.geteuid():
            raise RuntimeError(f"{label} must be worker-owned")
        os.fchmod(descriptor, 0o600)
        if stat.S_IMODE(os.fstat(descriptor).st_mode) != 0o600:
            raise RuntimeError(f"{label} must have mode 0600")


def _prepare_private_directory(path: str) -> tuple[str, tuple[int, int]]:
    """Create/validate the private receipt root and pin its identity."""
    directory = os.path.abspath(os.fspath(path))
    if os.path.realpath(directory) != directory:
        raise RuntimeError("receipt store path must not traverse a symlink")
    created = False
    if not os.path.lexists(directory):
        try:
            os.makedirs(directory, mode=0o700, exist_ok=False)
            created = True
        except FileExistsError:
            # A racing creator is acceptable only if the resulting directory
            # passes every private-root check below.
            pass
    info = os.lstat(directory)
    if stat.S_ISLNK(info.st_mode) or not stat.S_ISDIR(info.st_mode):
        raise RuntimeError("receipt store path must be a regular directory")
    if os.name == "posix":
        if hasattr(os, "geteuid") and info.st_uid != os.geteuid():
            raise RuntimeError("receipt store directory must be worker-owned")
        os.chmod(directory, 0o700)
        info = os.lstat(directory)
        if stat.S_IMODE(info.st_mode) != 0o700:
            raise RuntimeError("receipt store directory must have mode 0700")
    if created:
        _fsync_directory(os.path.dirname(directory))
    return directory, (int(info.st_dev), int(info.st_ino))


def _canonical_hex(value: object, size: int) -> bool:
    if not isinstance(value, str) or len(value) != size * 2:
        return False
    if value != value.lower():
        return False
    try:
        decoded = bytes.fromhex(value)
    except ValueError:
        return False
    return len(decoded) == size and decoded.hex() == value


def _reject_duplicate_json_fields(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    decoded: dict[str, Any] = {}
    for key, value in pairs:
        if key in decoded:
            raise ValueError(f"duplicate receipt JSON field {key!r}")
        decoded[key] = value
    return decoded


def receipt_digest(
    worker_pubkey: bytes,
    task_id: int,
    round_id: int,
    attempt: int,
    scope: int,
    index: int,
    payload_hash: bytes,
    *,
    shard_index: int = 0,
) -> bytes:
    """The 32-byte message the leader signs for one accepted submission.

    Layout (byte-for-byte the Rust ``Pallet::receipt_digest``, V2 since
    spec 21): domain bytes raw, then the SCALE encodings of worker (raw
    32-byte ``AccountId32`` public key), ``task_id: u64`` /
    ``shard_index: u16`` / ``round_id: u32`` / ``attempt: u32`` /
    ``index: u32`` (fixed-width little-endian), one ``scope`` byte between
    attempt and index, and the raw 32-byte payload hash. ``shard_index`` is
    the model shard whose round the receipt binds (0 for legacy
    single-shard rounds).
    """
    if len(worker_pubkey) != 32:
        raise ValueError("worker_pubkey must be the 32-byte sr25519 public key")
    if len(payload_hash) != 32:
        raise ValueError("payload_hash must be 32 bytes")
    if scope not in (SCOPE_CHUNK, SCOPE_OPENING):
        raise ValueError(f"unknown receipt scope {scope}")
    preimage = (
        RECEIPT_DOMAIN
        + bytes(worker_pubkey)
        + int(task_id).to_bytes(8, "little")
        + int(shard_index).to_bytes(2, "little")
        + int(round_id).to_bytes(4, "little")
        + int(attempt).to_bytes(4, "little")
        + bytes([scope])
        + int(index).to_bytes(4, "little")
        + bytes(payload_hash)
    )
    return blake2_256(preimage)


def _uint_le(value: int, bits: int, name: str) -> bytes:
    """Encode one canonical unsigned integer without implicit coercion."""
    if type(value) is not int:  # bool and int-coercible strings are not canonical.
        raise TypeError(f"{name} must be an integer")
    maximum = (1 << bits) - 1
    if value < 0 or value > maximum:
        raise ValueError(f"{name} must be in range 0..{maximum}")
    return value.to_bytes(bits // 8, "little")


def _bytes32(value: bytes, name: str) -> bytes:
    """Require an exact immutable 32-byte protocol field."""
    if type(value) is not bytes:
        raise TypeError(f"{name} must be bytes")
    if len(value) != 32:
        raise ValueError(f"{name} must be 32 bytes")
    return value


def receipt_preimage_v3(
    protocol_version: int,
    worker_pubkey: bytes,
    task_id: int,
    shard_index: int,
    round_id: int,
    attempt: int,
    scope: int,
    payload_root: bytes,
    chunk_index: int,
    chunk_hash: bytes,
) -> bytes:
    """Canonical bytes signed by a payload-root-bound V3 receipt.

    Layout::

        FLCHAIN-AGG-RECEIPT-V3
        || protocol_version:u32 LE
        || worker_pubkey:[u8; 32]
        || task_id:u64 LE
        || shard_index:u16 LE
        || round_id:u32 LE
        || attempt:u32 LE
        || scope:u8
        || payload_root:[u8; 32]
        || chunk_index:u32 LE
        || chunk_hash:[u8; 32]

    The domain and explicit protocol version prevent V2 receipts from being
    upgraded by reinterpretation. Protocols v4/v5 use real chunk indices;
    protocol 6 additionally reserves the completion sentinel through
    :func:`completion_receipt_digest`. Every integer is type/range checked
    before encoding, and all cryptographic byte fields have exact lengths.
    """
    if type(scope) is not int:
        raise TypeError("scope must be an integer")
    if scope not in (SCOPE_CHUNK, SCOPE_OPENING):
        raise ValueError(f"unknown receipt scope {scope}")
    return (
        RECEIPT_V3_DOMAIN
        + _uint_le(protocol_version, 32, "protocol_version")
        + _bytes32(worker_pubkey, "worker_pubkey")
        + _uint_le(task_id, 64, "task_id")
        + _uint_le(shard_index, 16, "shard_index")
        + _uint_le(round_id, 32, "round_id")
        + _uint_le(attempt, 32, "attempt")
        + bytes([scope])
        + _bytes32(payload_root, "payload_root")
        + _uint_le(chunk_index, 32, "chunk_index")
        + _bytes32(chunk_hash, "chunk_hash")
    )


def receipt_digest_v3(
    protocol_version: int,
    worker_pubkey: bytes,
    task_id: int,
    shard_index: int,
    round_id: int,
    attempt: int,
    scope: int,
    payload_root: bytes,
    chunk_index: int,
    chunk_hash: bytes,
) -> bytes:
    """Return blake2b-256 of :func:`receipt_preimage_v3`."""
    return blake2_256(
        receipt_preimage_v3(
            protocol_version,
            worker_pubkey,
            task_id,
            shard_index,
            round_id,
            attempt,
            scope,
            payload_root,
            chunk_index,
            chunk_hash,
        )
    )


def completion_receipt_digest(
    worker_pubkey: bytes,
    task_id: int,
    shard_index: int,
    round_id: int,
    attempt: int,
    payload_root: bytes,
    masked_payload_hash: bytes,
) -> bytes:
    """Return the protocol-6 receipt for one completed masked payload.

    Completion is a reserved V3 chunk-scope receipt whose index is
    :data:`COMPLETION_RECEIPT_INDEX` and whose ``chunk_hash`` field binds the
    hash of the complete masked vector. It cannot be confused with ordinary
    protocol-5 transport ACKs for real chunk indices.
    """
    return receipt_digest_v3(
        COMPLETION_RECEIPT_PROTOCOL_VERSION,
        worker_pubkey,
        task_id,
        shard_index,
        round_id,
        attempt,
        SCOPE_CHUNK,
        payload_root,
        COMPLETION_RECEIPT_INDEX,
        masked_payload_hash,
    )


def proposal_binding_hash(
    round_ctx_hash: bytes,
    participant_root: bytes,
    transcript_root: bytes,
    aggregate_sketch_hash: bytes,
    checkpoint_cid: bytes,
    da_manifest_hash: bytes,
) -> bytes:
    """Canonical binding hash of one round attempt's aggregate proposal.

    ``blake2_256(PROPOSAL_BINDING_DOMAIN ‖ round_ctx_hash(32) ‖
    participant_root(32) ‖ transcript_root(32) ‖ aggregate_sketch_hash(32) ‖
    blake2_256(checkpoint_cid) ‖ da_manifest_hash(32))`` where
    ``round_ctx_hash = RoundContext.hash()`` with ``shard_id`` = the shard
    the round aggregates (0 for legacy single-shard rounds) for the
    proposal's round attempt. Attestation votes (``attest_round``) bind to
    this hash; a leader signature over a DIFFERENT hash for the same round
    attempt is conflicting-proposal evidence.
    """
    for name, value in (
        ("round_ctx_hash", round_ctx_hash),
        ("participant_root", participant_root),
        ("transcript_root", transcript_root),
        ("aggregate_sketch_hash", aggregate_sketch_hash),
        ("da_manifest_hash", da_manifest_hash),
    ):
        if len(value) != 32:
            raise ValueError(f"{name} must be 32 bytes")
    preimage = (
        PROPOSAL_BINDING_DOMAIN
        + bytes(round_ctx_hash)
        + bytes(participant_root)
        + bytes(transcript_root)
        + bytes(aggregate_sketch_hash)
        + blake2_256(bytes(checkpoint_cid))
        + bytes(da_manifest_hash)
    )
    return blake2_256(preimage)


def conflict_evidence_digest(
    round_ctx_hash: bytes,
    alternative_proposal_hash: bytes,
) -> bytes:
    """The 32-byte message a leader signature over ``alternative_proposal_hash``
    must carry to be valid conflicting-proposal evidence (spec 45).

    ``blake2_256(CONFLICT_EVIDENCE_DOMAIN ‖ round_ctx_hash(32) ‖
    alternative_proposal_hash(32))`` where ``round_ctx_hash`` is the
    challenged attempt's ``RoundContext.hash()`` — the same context hash
    that feeds :func:`proposal_binding_hash`. Byte-for-byte the Rust
    ``flchain_aggregation::Pallet::conflict_evidence_digest``.
    """
    _bytes32(round_ctx_hash, "round_ctx_hash")
    _bytes32(alternative_proposal_hash, "alternative_proposal_hash")
    return blake2_256(
        CONFLICT_EVIDENCE_DOMAIN
        + bytes(round_ctx_hash)
        + bytes(alternative_proposal_hash)
    )


@dataclass(slots=True)
class Receipt:
    """One persisted aggregator receipt (all byte fields hex-encoded when
    serialized to the JSON-lines store)."""

    worker_id: str
    task_id: int
    epoch: int
    round_id: int
    attempt: int
    shard_index: int = 0
    scope: int = 0
    index: int = 0
    payload_hash: str = ""
    signature: str = ""
    signer: str = ""
    protocol_version: int = 0
    payload_root: str = ""
    extra: dict[str, Any] = field(default_factory=dict)

    def to_json(self) -> str:
        return json.dumps(
            asdict(self), sort_keys=True, separators=(",", ":"), allow_nan=False
        )

    @classmethod
    def from_json(cls, line: str) -> Receipt:
        record = json.loads(line, object_pairs_hook=_reject_duplicate_json_fields)
        if not isinstance(record, dict):
            raise TypeError("receipt JSON must be an object")
        extra = record.pop("extra", {})
        if extra is None:
            extra = {}
        return cls(**{**record, "extra": extra})


class ReceiptStore:
    """Private durable JSON-lines receipt store.

    Receipts append to ``<directory>/receipts.jsonl``; when the file exceeds
    ``max_records`` ordinary transport entries it is compacted in place,
    keeping the newest transport records. Protocol-6 completion receipts are
    settlement-gated evidence and are never counted against or evicted by that
    bound. Thread-safe within one process AND cross-process safe (an
    ``fcntl``/``msvcrt`` lock serializes append, compact, and settled pruning
    against tooling reading the store from another process).

    The root is worker-owned mode ``0700`` and every receipt/lock/temporary
    file is a singly-linked regular file mode ``0600``. The root device/inode
    is pinned at construction and revalidated before each operation so a
    renamed/replaced store cannot redirect evidence writes.
    """

    FILENAME = "receipts.jsonl"

    def __init__(self, directory: str, *, max_records: int = 10_000) -> None:
        if type(max_records) is not int or max_records < 1:
            raise ValueError("max_records must be >= 1")
        self._directory, self._root_identity = _prepare_private_directory(directory)
        self._max_records = max_records
        self._lock = _thread_lock_for(self._directory)

    def _validate_store_root(self) -> None:
        if os.path.realpath(self._directory) != self._directory:
            raise RuntimeError("receipt store path now traverses a symlink")
        info = os.lstat(self._directory)
        if stat.S_ISLNK(info.st_mode) or not stat.S_ISDIR(info.st_mode):
            raise RuntimeError("receipt store root is no longer a directory")
        if (int(info.st_dev), int(info.st_ino)) != self._root_identity:
            raise RuntimeError("receipt store directory identity changed")
        if os.name == "posix":
            if hasattr(os, "geteuid") and info.st_uid != os.geteuid():
                raise RuntimeError("receipt store directory must be worker-owned")
            if stat.S_IMODE(info.st_mode) != 0o700:
                raise RuntimeError("receipt store directory must have mode 0700")

    @contextmanager
    def _exclusive(self) -> Iterator[None]:
        with self._lock:
            self._validate_store_root()
            with _exclusive_file_lock(self.path + ".lock"):
                # Recheck after taking the process lock. A root replacement
                # racing the first lstat must fail before any receipt access.
                self._validate_store_root()
                yield

    @property
    def path(self) -> str:
        return os.path.join(self._directory, self.FILENAME)

    def append(self, receipt: Receipt) -> None:
        if not isinstance(receipt, Receipt):
            raise TypeError("receipt must be a Receipt")
        line = receipt.to_json() + "\n"
        with self._exclusive():
            if self._settlement_key(receipt) is not None:
                existing, invalid = self._load_with_status_locked()
                if not invalid and any(
                    candidate.to_json() == line.rstrip("\n") for candidate in existing
                ):
                    # Exact completion RPC retries are idempotent. Distinct
                    # attempts, roots, signatures, or any other field remain
                    # separate settlement-gated evidence records.
                    return
            created = not os.path.lexists(self.path)
            flags = os.O_WRONLY | os.O_APPEND | os.O_CREAT | getattr(os, "O_BINARY", 0)
            if hasattr(os, "O_NOFOLLOW"):
                flags |= os.O_NOFOLLOW
            descriptor = os.open(self.path, flags, 0o600)
            try:
                _enforce_private_file_descriptor(descriptor, label="receipt journal")
                with os.fdopen(
                    descriptor, "a", encoding="utf-8", closefd=False
                ) as handle:
                    handle.write(line)
                    handle.flush()
                    os.fsync(handle.fileno())
            finally:
                os.close(descriptor)
            if created:
                _fsync_directory(self._directory)
            self._compact_locked()

    def load(self) -> list[Receipt]:
        with self._exclusive():
            return self._load_locked()

    def __len__(self) -> int:
        return len(self.load())

    def _load_locked(self) -> list[Receipt]:
        receipts, _invalid = self._load_with_status_locked()
        return receipts

    def _load_with_status_locked(self) -> tuple[list[Receipt], bool]:
        """Load valid records and report any malformed/torn journal line.

        Public reads retain the historical behavior of returning intact
        records around a torn write. Mutating compaction/pruning refuses to
        rewrite a journal containing an unparseable line, so corruption can
        never silently erase possible completion evidence.
        """
        if not os.path.lexists(self.path):
            return [], False
        flags = os.O_RDONLY | getattr(os, "O_BINARY", 0)
        if hasattr(os, "O_NOFOLLOW"):
            flags |= os.O_NOFOLLOW
        descriptor = os.open(self.path, flags)
        try:
            _enforce_private_file_descriptor(descriptor, label="receipt journal")
            handle = os.fdopen(descriptor, encoding="utf-8", closefd=False)
            try:
                lines = list(handle)
            finally:
                handle.close()
        finally:
            os.close(descriptor)
        receipts: list[Receipt] = []
        invalid = False
        for line in lines:
            line = line.strip()
            if not line:
                continue
            try:
                receipts.append(Receipt.from_json(line))
            except (AttributeError, json.JSONDecodeError, TypeError, ValueError):
                # A torn write must not poison reads, but it blocks all
                # destructive rewrites until an operator repairs the journal.
                invalid = True
        return receipts, invalid

    @staticmethod
    def _is_protected_completion_candidate(receipt: Receipt) -> bool:
        """Fail closed for v6/future or malformed completion discriminants."""
        protocol_version = receipt.protocol_version
        index = receipt.index
        if type(protocol_version) is not int:
            return True
        if protocol_version >= COMPLETION_RECEIPT_PROTOCOL_VERSION:
            return True
        if type(index) is not int:
            return True
        return index == COMPLETION_RECEIPT_INDEX

    @staticmethod
    def _settlement_key(receipt: Receipt) -> tuple[int, int] | None:
        """Return a deletion key only for one canonical v6/v7 completion record."""
        if (
            type(receipt.protocol_version) is not int
            or receipt.protocol_version not in COMPLETION_RECEIPT_PROTOCOL_VERSIONS
            or type(receipt.scope) is not int
            or receipt.scope != SCOPE_CHUNK
            or type(receipt.index) is not int
            or receipt.index != COMPLETION_RECEIPT_INDEX
            or not isinstance(receipt.worker_id, str)
            or not receipt.worker_id
            or not isinstance(receipt.extra, dict)
        ):
            return None
        integer_fields = (
            (receipt.task_id, (1 << 64) - 1),
            (receipt.epoch, (1 << 32) - 1),
            (receipt.round_id, (1 << 32) - 1),
            (receipt.attempt, (1 << 32) - 1),
            (receipt.shard_index, (1 << 16) - 1),
        )
        if any(
            type(value) is not int or not 0 <= value <= maximum
            for value, maximum in integer_fields
        ):
            return None
        if not (
            _canonical_hex(receipt.payload_root, 32)
            and _canonical_hex(receipt.payload_hash, 32)
            and _canonical_hex(receipt.signature, 64)
            and _canonical_hex(receipt.signer, 32)
        ):
            return None
        return int(receipt.task_id), int(receipt.epoch)

    def prune_settled_completion_receipts(
        self, resolver: Callable[[int, int], object]
    ) -> int:
        """Delete v6 completion evidence only after finalized settlement.

        ``resolver`` must return the singleton ``True`` for the exact
        ``(task_id, epoch)``. ``False``, ``None``, malformed values, reader
        errors, malformed records, and corrupt journals all retain evidence.
        """
        if not callable(resolver):
            raise TypeError("resolver must be callable")
        with self._exclusive():
            receipts, invalid = self._load_with_status_locked()
            if invalid:
                return 0
            outcomes: dict[tuple[int, int], bool] = {}
            keep: list[Receipt] = []
            removed = 0
            for receipt in receipts:
                key = self._settlement_key(receipt)
                if key is None:
                    keep.append(receipt)
                    continue
                if key not in outcomes:
                    try:
                        outcomes[key] = resolver(*key) is True
                    except Exception:  # noqa: BLE001 - unknown retains evidence
                        outcomes[key] = False
                if outcomes[key]:
                    removed += 1
                else:
                    keep.append(receipt)
            if removed:
                self._replace_locked(keep)
            return removed

    def _compact_locked(self) -> None:
        receipts, invalid = self._load_with_status_locked()
        if invalid:
            return
        ordinary_positions = [
            index
            for index, receipt in enumerate(receipts)
            if not self._is_protected_completion_candidate(receipt)
        ]
        if len(ordinary_positions) <= self._max_records:
            return
        keep_ordinary = set(ordinary_positions[-self._max_records :])
        keep = [
            receipt
            for index, receipt in enumerate(receipts)
            if self._is_protected_completion_candidate(receipt)
            or index in keep_ordinary
        ]
        self._replace_locked(keep)

    def _replace_locked(self, receipts: list[Receipt]) -> None:
        descriptor, tmp_path = tempfile.mkstemp(
            prefix=".receipts-", suffix=".tmp", dir=self._directory
        )
        try:
            _enforce_private_file_descriptor(
                descriptor, label="receipt journal temporary file"
            )
            with os.fdopen(descriptor, "w", encoding="utf-8", closefd=False) as handle:
                handle.writelines(receipt.to_json() + "\n" for receipt in receipts)
                handle.flush()
                os.fsync(handle.fileno())
            self._validate_store_root()
            os.replace(tmp_path, self.path)
            tmp_path = ""
            # Make the compacting/pruning rename durable before completion
            # evidence can be treated as safely persisted or retired.
            _fsync_directory(self._directory)
        finally:
            os.close(descriptor)
            if tmp_path:
                try:
                    os.unlink(tmp_path)
                except FileNotFoundError:
                    pass
