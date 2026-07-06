"""Streaming masked-vector aggregation (M2: unlock ~10M-parameter models).

The V2 aggregate previously summed per-coordinate Python ints — arbitrary
precision, O(n·d) interpreter work, the first practical wall on the model
axis (docs/SCALING.md). The key observation: every step of unmasking is
arithmetic **mod 2^64** followed by one center-lift, so the exact aggregate
can be computed on fixed-width uint64 *residues* with wrapping adds —
which numpy does natively.

Residue view: the transport encodes each coordinate as a fixed-width
big-endian **signed** integer (``int_bytes`` wide, 16 by default). Whether
the encoded value is a center-lifted masked coordinate (fits i64) or a
signed mask-stream contribution (±mask, up to ±(2^64−1)), its **low 8
bytes are exactly the value mod 2^64** — the only thing mod-2^64
aggregation needs.

A pure-Python fallback keeps the module dependency-optional; both paths are
exact and tested for equivalence.
"""

from __future__ import annotations

try:
    import numpy as _np
except ImportError:  # pragma: no cover - exercised where numpy is absent
    _np = None

_MODULUS = 1 << 64
_HALF = 1 << 63


def _validate(data: bytes, vector_length: int, int_bytes: int) -> None:
    if int_bytes % 8 != 0 or int_bytes < 8:
        raise ValueError("int_bytes must be a positive multiple of 8")
    if len(data) != vector_length * int_bytes:
        raise ValueError(
            f"encoded vector is {len(data)} bytes, expected {vector_length * int_bytes}"
        )


def _residues_py(data: bytes, vector_length: int, int_bytes: int) -> list[int]:
    return [
        int.from_bytes(data[start + int_bytes - 8 : start + int_bytes], "big")
        for start in range(0, vector_length * int_bytes, int_bytes)
    ]


def _aggregate_py(
    masked_vectors: list[bytes],
    reveal_streams: list[bytes],
    vector_length: int,
    int_bytes: int,
) -> list[int]:
    acc = [0] * vector_length
    for data in masked_vectors:
        for i, residue in enumerate(_residues_py(data, vector_length, int_bytes)):
            acc[i] = (acc[i] + residue) % _MODULUS
    for data in reveal_streams:
        for i, residue in enumerate(_residues_py(data, vector_length, int_bytes)):
            acc[i] = (acc[i] - residue) % _MODULUS
    return [value - _MODULUS if value >= _HALF else value for value in acc]


def _residues_np(data: bytes, vector_length: int, int_bytes: int):
    words = _np.frombuffer(data, dtype=">u8").reshape(vector_length, int_bytes // 8)
    # The low 8 bytes of the big-endian encoding are the value mod 2^64.
    return words[:, -1].astype(_np.uint64)


def aggregate_masked_vectors(
    masked_vectors: list[bytes],
    reveal_streams: list[bytes],
    *,
    vector_length: int,
    int_bytes: int = 16,
) -> list[int]:
    """Sum masked vectors, subtract revealed mask streams, center-lift.

    ``masked_vectors``: each survivor's full encoded masked vector.
    ``reveal_streams``: each survivor×dropped signed mask-stream reveal
    (subtracted — they are the pairwise masks that never cancelled).
    Returns the centered signed aggregate as plain Python ints.
    """
    for data in list(masked_vectors) + list(reveal_streams):
        _validate(data, vector_length, int_bytes)
    if _np is None:
        return _aggregate_py(masked_vectors, reveal_streams, vector_length, int_bytes)

    acc = _np.zeros(vector_length, dtype=_np.uint64)
    with _np.errstate(over="ignore"):
        for data in masked_vectors:
            acc += _residues_np(data, vector_length, int_bytes)
        for data in reveal_streams:
            acc -= _residues_np(data, vector_length, int_bytes)
    # Reinterpret the mod-2^64 accumulator as two's-complement: this IS the
    # center-lift into [-2^63, 2^63).
    return acc.view(_np.int64).tolist()
