"""Signed aggregator submission receipts (M4).

The bonded aggregator (round leader) signs a domain-separated digest of every
accepted ``SubmitGradientChunk`` / ``SubmitSketchOpening`` request and returns
the signature in the gRPC response. Workers persist these receipts in a
bounded local store: a receipt for a worker that is later absent from the
frozen on-chain participant set (``Aggregation.RoundParticipants``) is
objective selective-omission evidence for the on-chain
``submit_round_challenge`` extrinsic (20% bond slash).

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

from contextlib import contextmanager
import hashlib
import json
import os
import threading
from dataclasses import asdict, dataclass, field
from typing import Any, Iterator

__all__ = [
    "RECEIPT_DOMAIN",
    "RECEIPT_V3_DOMAIN",
    "PROPOSAL_BINDING_DOMAIN",
    "SCOPE_CHUNK",
    "SCOPE_OPENING",
    "blake2_256",
    "receipt_digest",
    "receipt_preimage_v3",
    "receipt_digest_v3",
    "proposal_binding_hash",
    "Receipt",
    "ReceiptStore",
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

#: Receipt scope discriminants (Rust ``RECEIPT_SCOPE_CHUNK`` / ``_OPENING``).
SCOPE_CHUNK = 0
SCOPE_OPENING = 1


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
    with open(path, "a+b") as handle:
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
    """Canonical bytes signed by an FL protocol v4 chunk receipt.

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
    upgraded by reinterpretation. Every integer is type/range checked before
    encoding, and all cryptographic byte fields have exact lengths.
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
        return json.dumps(asdict(self), sort_keys=True)

    @classmethod
    def from_json(cls, line: str) -> "Receipt":
        record = json.loads(line)
        extra = record.pop("extra", {}) or {}
        return cls(**{**record, "extra": extra})


class ReceiptStore:
    """Bounded local JSON-lines receipt store.

    Receipts append to ``<directory>/receipts.jsonl``; when the file exceeds
    ``max_records`` entries it is compacted in place, keeping the newest
    records. Thread-safe within one process AND cross-process safe (an
    ``fcntl``/``msvcrt`` lock serializes append + compact against tooling
    reading the store from another process).
    """

    FILENAME = "receipts.jsonl"

    def __init__(self, directory: str, *, max_records: int = 10_000) -> None:
        if max_records < 1:
            raise ValueError("max_records must be >= 1")
        self._directory = directory
        self._max_records = max_records
        self._lock = threading.Lock()
        os.makedirs(directory, exist_ok=True)

    @property
    def path(self) -> str:
        return os.path.join(self._directory, self.FILENAME)

    def append(self, receipt: Receipt) -> None:
        with self._lock, _exclusive_file_lock(self.path + ".lock"):
            with open(self.path, "a", encoding="utf-8") as handle:
                handle.write(receipt.to_json() + "\n")
            self._compact_locked()

    def load(self) -> list[Receipt]:
        with self._lock, _exclusive_file_lock(self.path + ".lock"):
            return self._load_locked()

    def __len__(self) -> int:
        return len(self.load())

    def _load_locked(self) -> list[Receipt]:
        if not os.path.exists(self.path):
            return []
        receipts: list[Receipt] = []
        with open(self.path, encoding="utf-8") as handle:
            for line in handle:
                line = line.strip()
                if not line:
                    continue
                try:
                    receipts.append(Receipt.from_json(line))
                except (json.JSONDecodeError, TypeError):
                    # A torn write must not poison the whole store.
                    continue
        return receipts

    def _compact_locked(self) -> None:
        receipts = self._load_locked()
        if len(receipts) <= self._max_records:
            return
        keep = receipts[-self._max_records :]
        tmp_path = self.path + ".tmp"
        with open(tmp_path, "w", encoding="utf-8") as handle:
            for receipt in keep:
                handle.write(receipt.to_json() + "\n")
        os.replace(tmp_path, self.path)
