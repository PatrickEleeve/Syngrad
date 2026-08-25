"""Canonical Merkle commitment for V4 masked-gradient payload chunks.

The payload root commits to the *actual bytes sent to the aggregator*, not to
the worker's unmasked update.  Every leaf binds both the chunk digest and the
complete upload context so a chunk or proof cannot be replayed across tasks,
epochs, shards, vectors, protocol versions, or chunk positions.

Byte-exact format::

    chunk_hash = SHA256(chunk_bytes)
    leaf_payload =
        b"FLCHAIN-PAYLOAD-CHUNK-V1"
        || protocol_version:u32 BE
        || task_id:u64 BE
        || epoch:u32 BE
        || shard_index:u16 BE
        || vector_len:u32 BE
        || total_chunks:u32 BE
        || chunk_index:u32 BE
        || chunk_hash:[u8; 32]
    leaf = SHA256(0x00 || len(leaf_payload):u64 BE || leaf_payload)
    node = SHA256(0x01 || left:[u8; 32] || right:[u8; 32])

At every level an unpaired final node is paired with itself.  Verification
checks that rule explicitly; merely reaching a supplied root with an arbitrary
odd-node sibling is not accepted.

This module is intentionally stdlib-only so workers, aggregators, and audit
sidecars can all use the same implementation without importing torch or gRPC.
"""

from __future__ import annotations

import hashlib
import hmac
from collections.abc import Sequence
from dataclasses import dataclass, field

PAYLOAD_CHUNK_DOMAIN = b"FLCHAIN-PAYLOAD-CHUNK-V1"
PAYLOAD_PROTOCOL_VERSION = 4

_HASH_SIZE = hashlib.sha256().digest_size
_U16_MAX = (1 << 16) - 1
_U32_MAX = (1 << 32) - 1
_U64_MAX = (1 << 64) - 1

__all__ = [
    "PAYLOAD_CHUNK_DOMAIN",
    "PAYLOAD_PROTOCOL_VERSION",
    "PayloadManifest",
    "build_payload_manifest",
    "payload_chunk_hash",
    "payload_leaf_hash",
    "payload_leaf_payload",
    "payload_merkle_proof",
    "payload_merkle_root",
    "payload_proof_depth",
    "verify_payload_chunk",
]


def _require_uint(name: str, value: object, maximum: int) -> int:
    # ``bool`` is an ``int`` subclass in Python.  Accepting it would make an
    # accidentally supplied flag a valid protocol identifier, so require the
    # exact built-in integer type at this public wire boundary.
    if type(value) is not int:
        raise TypeError(f"{name} must be an integer")
    if value < 0 or value > maximum:
        raise ValueError(f"{name} must be in the range 0..{maximum}")
    return value


def _require_total_chunks(total_chunks: object) -> int:
    value = _require_uint("total_chunks", total_chunks, _U32_MAX)
    if value == 0:
        raise ValueError("total_chunks must be at least 1")
    return value


def _as_bytes(name: str, value: object) -> bytes:
    if not isinstance(value, (bytes, bytearray, memoryview)):
        raise TypeError(f"{name} must be bytes-like")
    return bytes(value)


def _require_hash(name: str, value: object) -> bytes:
    digest = _as_bytes(name, value)
    if len(digest) != _HASH_SIZE:
        raise ValueError(f"{name} must be {_HASH_SIZE} bytes")
    return digest


def _validate_context(
    *,
    protocol_version: object,
    task_id: object,
    epoch: object,
    shard_index: object,
    vector_len: object,
    total_chunks: object,
    chunk_index: object | None = None,
) -> tuple[int, int, int, int, int, int, int | None]:
    protocol_version_i = _require_uint("protocol_version", protocol_version, _U32_MAX)
    task_id_i = _require_uint("task_id", task_id, _U64_MAX)
    epoch_i = _require_uint("epoch", epoch, _U32_MAX)
    shard_index_i = _require_uint("shard_index", shard_index, _U16_MAX)
    vector_len_i = _require_uint("vector_len", vector_len, _U32_MAX)
    total_chunks_i = _require_total_chunks(total_chunks)
    chunk_index_i: int | None = None
    if chunk_index is not None:
        chunk_index_i = _require_uint("chunk_index", chunk_index, _U32_MAX)
        if chunk_index_i >= total_chunks_i:
            raise ValueError("chunk_index must be less than total_chunks")
    return (
        protocol_version_i,
        task_id_i,
        epoch_i,
        shard_index_i,
        vector_len_i,
        total_chunks_i,
        chunk_index_i,
    )


def payload_chunk_hash(chunk: bytes | bytearray | memoryview) -> bytes:
    """Return ``SHA256(chunk_bytes)`` after strict bytes-like validation."""

    return hashlib.sha256(_as_bytes("chunk", chunk)).digest()


def payload_leaf_payload(
    *,
    protocol_version: int,
    task_id: int,
    epoch: int,
    shard_index: int,
    vector_len: int,
    total_chunks: int,
    chunk_index: int,
    chunk_hash: bytes,
) -> bytes:
    """Encode the canonical, context-bound payload of one Merkle leaf."""

    (
        protocol_version,
        task_id,
        epoch,
        shard_index,
        vector_len,
        total_chunks,
        checked_index,
    ) = _validate_context(
        protocol_version=protocol_version,
        task_id=task_id,
        epoch=epoch,
        shard_index=shard_index,
        vector_len=vector_len,
        total_chunks=total_chunks,
        chunk_index=chunk_index,
    )
    assert checked_index is not None
    digest = _require_hash("chunk_hash", chunk_hash)
    return b"".join(
        (
            PAYLOAD_CHUNK_DOMAIN,
            protocol_version.to_bytes(4, "big"),
            task_id.to_bytes(8, "big"),
            epoch.to_bytes(4, "big"),
            shard_index.to_bytes(2, "big"),
            vector_len.to_bytes(4, "big"),
            total_chunks.to_bytes(4, "big"),
            checked_index.to_bytes(4, "big"),
            digest,
        )
    )


def payload_leaf_hash(
    *,
    protocol_version: int,
    task_id: int,
    epoch: int,
    shard_index: int,
    vector_len: int,
    total_chunks: int,
    chunk_index: int,
    chunk_hash: bytes,
) -> bytes:
    """Hash one canonical payload leaf with leaf/node domain separation."""

    payload = payload_leaf_payload(
        protocol_version=protocol_version,
        task_id=task_id,
        epoch=epoch,
        shard_index=shard_index,
        vector_len=vector_len,
        total_chunks=total_chunks,
        chunk_index=chunk_index,
        chunk_hash=chunk_hash,
    )
    return hashlib.sha256(b"\x00" + len(payload).to_bytes(8, "big") + payload).digest()


def _node_hash(left: bytes, right: bytes) -> bytes:
    return hashlib.sha256(b"\x01" + left + right).digest()


def _root_from_leaves(leaves: Sequence[bytes]) -> bytes:
    if not leaves:
        raise ValueError("payload Merkle tree must contain at least one leaf")
    level = [_require_hash("leaf", leaf) for leaf in leaves]
    while len(level) > 1:
        next_level: list[bytes] = []
        for index in range(0, len(level), 2):
            left = level[index]
            right = level[index + 1] if index + 1 < len(level) else left
            next_level.append(_node_hash(left, right))
        level = next_level
    return level[0]


def _proof_from_leaves(leaves: Sequence[bytes], chunk_index: int) -> list[bytes]:
    if not leaves:
        raise ValueError("payload Merkle tree must contain at least one leaf")
    index = _require_uint("chunk_index", chunk_index, _U32_MAX)
    if index >= len(leaves):
        raise ValueError("chunk_index must be less than total_chunks")

    level = [_require_hash("leaf", leaf) for leaf in leaves]
    proof: list[bytes] = []
    while len(level) > 1:
        sibling_index = index ^ 1
        proof.append(
            level[sibling_index] if sibling_index < len(level) else level[index]
        )
        next_level: list[bytes] = []
        for pair_index in range(0, len(level), 2):
            left = level[pair_index]
            right = level[pair_index + 1] if pair_index + 1 < len(level) else left
            next_level.append(_node_hash(left, right))
        index //= 2
        level = next_level
    return proof


def _leaf_hashes(
    chunk_hashes: Sequence[bytes],
    *,
    protocol_version: int,
    task_id: int,
    epoch: int,
    shard_index: int,
    vector_len: int,
) -> list[bytes]:
    total_chunks = len(chunk_hashes)
    _validate_context(
        protocol_version=protocol_version,
        task_id=task_id,
        epoch=epoch,
        shard_index=shard_index,
        vector_len=vector_len,
        total_chunks=total_chunks,
    )
    return [
        payload_leaf_hash(
            protocol_version=protocol_version,
            task_id=task_id,
            epoch=epoch,
            shard_index=shard_index,
            vector_len=vector_len,
            total_chunks=total_chunks,
            chunk_index=index,
            chunk_hash=_require_hash("chunk_hash", chunk_hash),
        )
        for index, chunk_hash in enumerate(chunk_hashes)
    ]


@dataclass(frozen=True, slots=True)
class PayloadManifest:
    """Immutable commitment metadata derived from a complete chunk set.

    Only chunk hashes are retained, which keeps the manifest small while
    allowing deterministic generation of every proof.  ``root`` is derived
    during construction and therefore cannot disagree with the context or
    hashes stored in the object.
    """

    protocol_version: int
    task_id: int
    epoch: int
    shard_index: int
    vector_len: int
    chunk_hashes: tuple[bytes, ...]
    root: bytes = field(init=False)

    def __post_init__(self) -> None:
        # Normalise a caller-provided list/other sequence into an immutable
        # tuple while validating every digest before deriving the root.
        try:
            chunk_hashes = tuple(
                _require_hash("chunk_hash", digest) for digest in self.chunk_hashes
            )
        except TypeError as exc:
            raise TypeError(
                "chunk_hashes must be a sequence of 32-byte hashes"
            ) from exc
        leaves = _leaf_hashes(
            chunk_hashes,
            protocol_version=self.protocol_version,
            task_id=self.task_id,
            epoch=self.epoch,
            shard_index=self.shard_index,
            vector_len=self.vector_len,
        )
        object.__setattr__(self, "chunk_hashes", chunk_hashes)
        object.__setattr__(self, "root", _root_from_leaves(leaves))

    @property
    def total_chunks(self) -> int:
        return len(self.chunk_hashes)

    @classmethod
    def from_chunks(
        cls,
        chunks: Sequence[bytes],
        *,
        protocol_version: int,
        task_id: int,
        epoch: int,
        shard_index: int,
        vector_len: int,
    ) -> PayloadManifest:
        try:
            chunk_hashes = tuple(payload_chunk_hash(chunk) for chunk in chunks)
        except TypeError as exc:
            raise TypeError("chunks must be a sequence of bytes-like values") from exc
        return cls(
            protocol_version=protocol_version,
            task_id=task_id,
            epoch=epoch,
            shard_index=shard_index,
            vector_len=vector_len,
            chunk_hashes=chunk_hashes,
        )

    def proof(self, chunk_index: int) -> list[bytes]:
        leaves = _leaf_hashes(
            self.chunk_hashes,
            protocol_version=self.protocol_version,
            task_id=self.task_id,
            epoch=self.epoch,
            shard_index=self.shard_index,
            vector_len=self.vector_len,
        )
        return _proof_from_leaves(leaves, chunk_index)

    def verify_chunk(
        self,
        chunk_index: int,
        chunk: bytes,
        proof: Sequence[bytes] | None = None,
    ) -> bool:
        return verify_payload_chunk(
            root=self.root,
            chunk=chunk,
            proof=self.proof(chunk_index) if proof is None else proof,
            protocol_version=self.protocol_version,
            task_id=self.task_id,
            epoch=self.epoch,
            shard_index=self.shard_index,
            vector_len=self.vector_len,
            total_chunks=self.total_chunks,
            chunk_index=chunk_index,
        )


def build_payload_manifest(
    chunks: Sequence[bytes],
    *,
    protocol_version: int,
    task_id: int,
    epoch: int,
    shard_index: int,
    vector_len: int,
) -> PayloadManifest:
    """Build an immutable manifest from the exact masked upload chunks."""

    return PayloadManifest.from_chunks(
        chunks,
        protocol_version=protocol_version,
        task_id=task_id,
        epoch=epoch,
        shard_index=shard_index,
        vector_len=vector_len,
    )


def payload_merkle_root(
    chunks: Sequence[bytes],
    *,
    protocol_version: int,
    task_id: int,
    epoch: int,
    shard_index: int,
    vector_len: int,
) -> bytes:
    """Return the canonical root for a complete, non-empty chunk sequence."""

    return build_payload_manifest(
        chunks,
        protocol_version=protocol_version,
        task_id=task_id,
        epoch=epoch,
        shard_index=shard_index,
        vector_len=vector_len,
    ).root


def payload_merkle_proof(
    chunks: Sequence[bytes],
    chunk_index: int,
    *,
    protocol_version: int,
    task_id: int,
    epoch: int,
    shard_index: int,
    vector_len: int,
) -> list[bytes]:
    """Return the canonical sibling path for one masked payload chunk."""

    return build_payload_manifest(
        chunks,
        protocol_version=protocol_version,
        task_id=task_id,
        epoch=epoch,
        shard_index=shard_index,
        vector_len=vector_len,
    ).proof(chunk_index)


def payload_proof_depth(total_chunks: int) -> int:
    """Return the exact path length for the canonical duplicate-last tree."""

    width = _require_total_chunks(total_chunks)
    depth = 0
    while width > 1:
        depth += 1
        width = (width + 1) // 2
    return depth


def verify_payload_chunk(
    *,
    root: bytes,
    chunk: bytes,
    proof: Sequence[bytes],
    protocol_version: int,
    task_id: int,
    epoch: int,
    shard_index: int,
    vector_len: int,
    total_chunks: int,
    chunk_index: int,
) -> bool:
    """Verify a chunk against a context-bound root, failing closed.

    All inputs here may originate on the wire, so malformed lengths, types,
    integer ranges, indices, and paths return ``False`` instead of escaping as
    exceptions.  Generation helpers remain strict and raise on programmer
    errors.
    """

    try:
        expected_root = _require_hash("root", root)
        chunk_bytes = _as_bytes("chunk", chunk)
        (
            protocol_version,
            task_id,
            epoch,
            shard_index,
            vector_len,
            total_chunks,
            checked_index,
        ) = _validate_context(
            protocol_version=protocol_version,
            task_id=task_id,
            epoch=epoch,
            shard_index=shard_index,
            vector_len=vector_len,
            total_chunks=total_chunks,
            chunk_index=chunk_index,
        )
        assert checked_index is not None
        siblings = tuple(_require_hash("proof sibling", sibling) for sibling in proof)
        if len(siblings) != payload_proof_depth(total_chunks):
            return False

        current = payload_leaf_hash(
            protocol_version=protocol_version,
            task_id=task_id,
            epoch=epoch,
            shard_index=shard_index,
            vector_len=vector_len,
            total_chunks=total_chunks,
            chunk_index=checked_index,
            chunk_hash=payload_chunk_hash(chunk_bytes),
        )
        index = checked_index
        width = total_chunks
        for sibling in siblings:
            if index % 2:
                current = _node_hash(sibling, current)
            elif index + 1 < width:
                current = _node_hash(current, sibling)
            else:
                # The canonical tree duplicates an odd final node.  Checking
                # this equality prevents an arbitrary supplied sibling from
                # defining a different tree under the same declared count.
                if not hmac.compare_digest(sibling, current):
                    return False
                current = _node_hash(current, current)
            index //= 2
            width = (width + 1) // 2
        return hmac.compare_digest(current, expected_root)
    except (AssertionError, OverflowError, TypeError, ValueError):
        return False
