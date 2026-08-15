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
