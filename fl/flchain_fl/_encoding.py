"""Shared low-level encoding helpers.

These were previously copy-pasted across worker.py / aggregator.py /
chain_client.py; they are pure functions with no dependencies, kept together
so the encode/decode pairs cannot drift apart.
"""

from __future__ import annotations

import hashlib
from typing import Any


def int_to_bytes(value: int) -> bytes:
    """Minimal big-endian byte encoding of a non-negative integer."""
    width = max(1, (value.bit_length() + 7) // 8)
    return value.to_bytes(width, "big")


def bytes_to_int(value: bytes | bytearray | memoryview) -> int:
    return int.from_bytes(bytes(value), "big")


def signed_i64_to_bytes(value: int) -> bytes:
    if value < -(2**63) or value > 2**63 - 1:
        raise OverflowError("unmask contribution out of signed 64-bit range")
    return value.to_bytes(8, "big", signed=True)


def signed_i64_from_bytes(value: bytes | bytearray | memoryview) -> int:
    raw = bytes(value)
    if len(raw) != 8:
        raise ValueError("signed i64 payload must be exactly 8 bytes")
    return int.from_bytes(raw, "big", signed=True)


def mapping_get(value: Any, key: str) -> Any:
    """Field access that works for both dicts and objects (proto messages)."""
    if isinstance(value, dict):
        return value[key]
    return getattr(value, key)


def model_hash_bytes(value: str) -> bytes:
    """Coerce a model identifier to 32 bytes.

    Hex strings (with or without a ``0x``/``0X`` prefix) decode directly;
    anything else — including non-hex demo names like ``"demo-model"`` —
    hashes to 32 bytes. The ``0x`` prefix is stripped BEFORE the hex check and
    is never part of the hash fallback, so ``"0xDEMO"`` and ``"DEMO"`` hash
    identically (LOW-5).
    """
    normalized = value[2:] if value.lower().startswith("0x") else value
    try:
        raw = bytes.fromhex(normalized)
    except ValueError:
        raw = hashlib.sha256(normalized.encode()).digest()
    if len(raw) != 32:
        raw = hashlib.sha256(raw).digest()
    return raw


WORKER_REGISTRATION_DOMAIN = b"FLCHAIN-AGGREGATOR-WORKER-REGISTRATION-V1\x00"


def worker_registration_digest(request: Any) -> bytes:
    """Digest a worker signs with its chain key to register with an aggregator.

    Binds the claimed ``chain_pubkey`` to ``worker_id``, the epoch and the
    declared shard so a holder of the shared aggregator token cannot claim a
    worker_id under someone else's chain identity.
    """
    out = bytearray(WORKER_REGISTRATION_DOMAIN)
    out.extend(int(request.epoch).to_bytes(4, "big"))
    for part in (str(request.worker_id).encode("utf-8"), bytes(request.chain_pubkey)):
        out.extend(len(part).to_bytes(8, "big"))
        out.extend(part)
    if request.HasField("chain_shard_index"):
        out.append(1)
        out.extend(int(request.chain_shard_index).to_bytes(4, "big"))
    else:
        out.append(0)
    return hashlib.sha256(bytes(out)).digest()


VECTOR_PREPARE_DOMAIN = b"FLCHAIN-VECTOR-PREPARE-V1\x00"


def vector_prepare_digest(request: Any, genesis_hash: bytes) -> bytes:
    """Bind all cohort-freezing parameters to the worker and chain namespace."""
    if len(genesis_hash) != 32:
        raise ValueError("genesis_hash must be 32 bytes")
    out = bytearray(VECTOR_PREPARE_DOMAIN + genesis_hash)
    out.extend((11).to_bytes(4, "big"))
    worker_id = str(request.worker_id).encode("utf-8")
    out.extend(len(worker_id).to_bytes(8, "big"))
    out.extend(worker_id)
    for name in ("task_id", "epoch", "shard_index", "vector_length", "total_chunks", "protocol_version"):
        out.extend(int(getattr(request, name)).to_bytes(8, "big"))
    key = bytes(request.dh_public_key)
    if len(key) != 32:
        raise ValueError("dh_public_key must be 32 bytes")
    out.extend(key)
    return hashlib.sha256(out).digest()


MASKED_GRADIENT_SUBMISSION_DOMAIN = b"FLCHAIN-MASKED-GRADIENT-SUBMISSION-V1\x00"
MASKED_GRADIENT_SIGNATURE_PROTOCOL_VERSION = 14


def masked_gradient_context_bytes(
    shard_index: int, round_id: int, attempt: int
) -> bytes:
    """Encode the finalized shard/round authority used by scalar admission."""

    values = (
        ("shard_index", shard_index),
        ("round_id", round_id),
        ("attempt", attempt),
    )
    encoded = bytearray()
    for name, value in values:
        if type(value) is not int or not 0 <= value < 2**32:
            raise ValueError(f"{name} must be a canonical u32")
        encoded.extend(value.to_bytes(4, "big"))
    return bytes(encoded)


def parse_masked_gradient_context(value: bytes) -> tuple[int, int, int]:
    """Decode a canonical scalar-admission shard/round authority."""

    raw = bytes(value)
    if len(raw) != 12:
        raise ValueError("masked-gradient context must be exactly 12 bytes")
    return (
        int.from_bytes(raw[0:4], "big"),
        int.from_bytes(raw[4:8], "big"),
        int.from_bytes(raw[8:12], "big"),
    )


def masked_gradient_submission_digest(
    request: Any,
    genesis_hash: bytes,
    *,
    shard_index: int,
    round_id: int,
    attempt: int,
) -> bytes:
    """Bind a complete scalar request to one finalized chain round attempt."""

    genesis = bytes(genesis_hash)
    if len(genesis) != 32:
        raise ValueError("genesis_hash must be 32 bytes")
    try:
        request_bytes = request.SerializeToString(deterministic=True)
    except TypeError:
        request_bytes = request.SerializeToString()
    request_bytes = bytes(request_bytes)
    if not request_bytes:
        raise ValueError("masked-gradient request must not be empty")

    out = bytearray(MASKED_GRADIENT_SUBMISSION_DOMAIN)
    out.extend(MASKED_GRADIENT_SIGNATURE_PROTOCOL_VERSION.to_bytes(4, "big"))
    out.extend(genesis)
    out.extend(int(request.task_id).to_bytes(8, "big"))
    out.extend(int(request.epoch).to_bytes(4, "big"))
    out.extend(masked_gradient_context_bytes(shard_index, round_id, attempt))
    out.extend(len(request_bytes).to_bytes(8, "big"))
    out.extend(request_bytes)
    return hashlib.sha256(out).digest()
