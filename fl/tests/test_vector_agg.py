"""Streaming (uint64-residue) aggregation is exactly equivalent to the
arbitrary-precision Python reference, including reveal subtraction (M2-2)."""

from __future__ import annotations

import random

import pytest

from flchain_fl import vector_agg
from flchain_fl.secure_agg import reduce_centered
from flchain_fl.sketch import (
    _decode_int_vector_np,
    _encode_int_vector_np,
    decode_int_vector,
    encode_int_vector,
)
from flchain_fl.vector_agg import aggregate_masked_vectors


def _reference(masked: list[bytes], reveals: list[bytes], vector_length: int) -> list[int]:
    """The original semantics: exact big-int sums, then reduce_centered."""
    acc = [0] * vector_length
    for data in masked:
        for i, v in enumerate(decode_int_vector(data)):
            acc[i] += v
    for data in reveals:
        for i, v in enumerate(decode_int_vector(data)):
            acc[i] -= v
    return [reduce_centered(v) for v in acc]


def _random_masked_vector(rng: random.Random, length: int) -> bytes:
    # Centered i64 values, as produced by the Rust center-lifted masking.
    return encode_int_vector([rng.randint(-(2**63), 2**63 - 1) for _ in range(length)])


def _random_reveal_stream(rng: random.Random, length: int) -> bytes:
    # Signed mask contributions: ±mask with mask < 2^64, exceeding i64.
    return encode_int_vector(
        [rng.choice((1, -1)) * rng.randint(0, 2**64 - 1) for _ in range(length)]
    )


@pytest.mark.parametrize("seed", [0, 1, 2])
def test_aggregate_matches_bigint_reference(seed):
    rng = random.Random(seed)
    length = 64
    masked = [_random_masked_vector(rng, length) for _ in range(4)]
    reveals = [_random_reveal_stream(rng, length) for _ in range(3)]
    assert aggregate_masked_vectors(
        masked, reveals, vector_length=length
    ) == _reference(masked, reveals, length)


def test_pure_python_fallback_matches_numpy(monkeypatch):
    rng = random.Random(42)
    length = 33
    masked = [_random_masked_vector(rng, length) for _ in range(3)]
    reveals = [_random_reveal_stream(rng, length)]
    with_np = aggregate_masked_vectors(masked, reveals, vector_length=length)
    monkeypatch.setattr(vector_agg, "_np", None)
    without_np = aggregate_masked_vectors(masked, reveals, vector_length=length)
    assert with_np == without_np


def test_aggregate_validates_lengths():
    data = encode_int_vector([1, 2, 3])
    with pytest.raises(ValueError, match="expected"):
        aggregate_masked_vectors([data], [], vector_length=4)
    with pytest.raises(ValueError, match="multiple of 8"):
        aggregate_masked_vectors([data], [], vector_length=3, int_bytes=7)


def test_masks_cancel_and_dropout_reveal_corrects():
    # Two survivors mask against each other (+m / -m cancels) and against a
    # dropped peer (residuals +a and +b); reveals subtract the residuals.
    truth = [[5, -7, 9], [-2, 4, -6]]
    pair_mask = [111, -222, 333]
    vs_dropped = [[10**15, -(10**15), 42], [-9, 99, -999]]
    masked = [
        encode_int_vector(
            [t + m + d for t, m, d in zip(truth[0], pair_mask, vs_dropped[0])]
        ),
        encode_int_vector(
            [t - m + d for t, m, d in zip(truth[1], pair_mask, vs_dropped[1])]
        ),
    ]
    reveals = [encode_int_vector(vs_dropped[0]), encode_int_vector(vs_dropped[1])]
    expected = [a + b for a, b in zip(*truth)]
    assert aggregate_masked_vectors(masked, reveals, vector_length=3) == expected


# --- encode/decode fast paths -------------------------------------------------

I64_EDGES = [0, 1, -1, 2**63 - 1, -(2**63), 12345, -98765]


def test_encode_fast_path_is_byte_identical():
    if _encode_int_vector_np(I64_EDGES, 16) is None:
        pytest.skip("numpy unavailable")
    reference = b"".join(int(v).to_bytes(16, "big", signed=True) for v in I64_EDGES)
    assert encode_int_vector(I64_EDGES) == reference
    assert _encode_int_vector_np(I64_EDGES, 16) == reference


def test_encode_falls_back_for_values_beyond_i64():
    values = [2**63, -(2**63) - 1, 2**100]
    assert _encode_int_vector_np(values, 16) is None
    assert decode_int_vector(encode_int_vector(values)) == values


def test_decode_fast_path_roundtrip_and_fallback():
    data = encode_int_vector(I64_EDGES)
    assert decode_int_vector(data) == I64_EDGES
    if _decode_int_vector_np(data, 16) is not None:
        assert _decode_int_vector_np(data, 16) == I64_EDGES
        # Beyond-i64 payloads must NOT take the fast path (it would truncate).
        wide = encode_int_vector([2**64 - 1])
        assert _decode_int_vector_np(wide, 16) is None
        assert decode_int_vector(wide) == [2**64 - 1]


def test_encode_decode_fuzz_roundtrip():
    rng = random.Random(7)
    values = [rng.randint(-(2**70), 2**70) for _ in range(257)]
    assert decode_int_vector(encode_int_vector(values)) == values
    i64_values = [rng.randint(-(2**63), 2**63 - 1) for _ in range(257)]
    assert decode_int_vector(encode_int_vector(i64_values)) == i64_values
