from __future__ import annotations

from dataclasses import dataclass
import hashlib
from numbers import Integral
from typing import Iterable, Sequence

try:
    import numpy as _np
except ImportError:  # pragma: no cover - exercised where numpy is absent
    _np = None


DEFAULT_VECTOR_INT_BYTES = 16


def _require_int(value: object, name: str = "value") -> int:
    if isinstance(value, bool) or not isinstance(value, Integral):
        raise ValueError(f"{name} must be an integer (bool is not allowed)")
    return int(value)


@dataclass(frozen=True, slots=True)
class SketchConfig:
    sketch_dim: int = 128
    opened_coords_per_round: int = 2048
    chunk_size: int = 1024
    int_bytes: int = DEFAULT_VECTOR_INT_BYTES

    def __post_init__(self) -> None:
        if self.sketch_dim <= 0:
            raise ValueError("sketch_dim must be positive")
        if self.opened_coords_per_round <= 0:
            raise ValueError("opened_coords_per_round must be positive")
        if self.chunk_size <= 0:
            raise ValueError("chunk_size must be positive")
        if self.int_bytes <= 0:
            raise ValueError("int_bytes must be positive")


@dataclass(frozen=True, slots=True)
class SignedCoordinate:
    index: int
    sign: int


def derive_signed_coordinates(seed: bytes, vector_len: int, count: int) -> list[SignedCoordinate]:
    if vector_len <= 0:
        raise ValueError("vector_len must be positive")
    if count <= 0:
        raise ValueError("count must be positive")

    target = min(count, vector_len)
    # Must match `aggregation/src/binding.rs`: `64 * target + 64`.
    # `4 * vector_len + 64` (the pott.derive_batch_indices rule) stops
    # too early when vector_len ≈ sketch_dim (e.g. both 64): the worker
    # then submits fewer openings than the chain derived and the round
    # fails with OpeningCountMismatch (Codex P1).
    max_iterations = 64 * target + 64
    selected: list[SignedCoordinate] = []
    seen: set[int] = set()
    counter = 0

    while len(selected) < target and counter < max_iterations:
        digest = hashlib.sha256(
            b"flchain-v2-sketch-coordinate" + seed + counter.to_bytes(8, "big")
        ).digest()
        counter += 1
        index = int.from_bytes(digest[:8], "big") % vector_len
        if index not in seen:
            seen.add(index)
            sign = 1 if digest[8] & 1 == 0 else -1
            selected.append(SignedCoordinate(index=index, sign=sign))

    if len(selected) != target:
        raise ValueError(
            f"could not derive {target} distinct coordinates "
            f"within {max_iterations} draws"
        )
    return selected


def sketch_vector(values: Sequence[int], seed: bytes, count: int) -> list[int]:
    coords = derive_signed_coordinates(seed, len(values), count)
    return [
        wrap_i128(coord.sign * _require_int(values[coord.index], "quantized value"))
        for coord in coords
    ]


#: V2.1 fixed integer domain: sketch arithmetic is defined over Z_2^128 in
#: two's-complement (i128) representation. Sums wrap explicitly so Rust
#: (`i128::wrapping_add`) and Python produce identical bytes.
I128_MODULUS = 1 << 128
I128_MAX = (1 << 127) - 1

#: Domain prefix of the V2.1 opening-coordinate seed (see docs/V2_DESIGN.md,
#: "V2.1 on-chain vector binding"). Must match
#: `chain/pallets/aggregation/src/types.rs::OPENING_SEED_DOMAIN`.
OPENING_SEED_DOMAIN = b"flchain-v2.1-opening-seed"

#: Domain prefix of the aggregate-sketch hash (unchanged from the off-chain
#: V2 aggregator; the chain reuses it byte-for-byte).
AGGREGATE_SKETCH_DOMAIN = b"flchain-v2-aggregate-sketch-v1"


def wrap_i128(value: int) -> int:
    """Reduce an integer into the signed 128-bit (two's complement) domain."""
    value %= I128_MODULUS
    if value > I128_MAX:
        value -= I128_MODULUS
    return value


def derive_opening_seed(round_seed: bytes, round_ctx_hash: bytes) -> bytes:
    """V2.1 opening-coordinate seed: binds the on-chain round seed to the
    round-attempt domain so opened indices are unique per (task, round,
    attempt, model, params, chain).

    ``sha256(OPENING_SEED_DOMAIN ‖ round_seed(32) ‖ round_ctx_hash(32))``
    where ``round_ctx_hash`` is the aggregation pallet's `RoundContext::hash`
    for the ROUND'S OWN shard (``round_context(task_id, shard_index)``,
    spec 21) — since per-shard rounds each shard derives its own opening
    coordinates, so a hardcoded ``shard_id = 0`` would select the wrong
    coordinates for every shard-N round."""
    if len(round_seed) != 32:
        raise ValueError("round_seed must be 32 bytes")
    if len(round_ctx_hash) != 32:
        raise ValueError("round_ctx_hash must be 32 bytes")
    return hashlib.sha256(OPENING_SEED_DOMAIN + round_seed + round_ctx_hash).digest()


def aggregate_sketch_hash(values: Sequence[int]) -> bytes:
    """Canonical hash of an aggregate sketch vector (V2 domain, V2.1 wraps
    each entry into i128 first): ``sha256(domain ‖ value_i as 16B BE signed)``."""
    hasher = hashlib.sha256()
    hasher.update(AGGREGATE_SKETCH_DOMAIN)
    for value in values:
        hasher.update(
            wrap_i128(_require_int(value, "sketch value")).to_bytes(16, "big", signed=True)
        )
    return hasher.digest()


def aggregate_sketches_wrapped(sketches: Iterable[Sequence[int]]) -> list[int]:
    """Elementwise sum in the fixed i128 domain (explicit wrap-around),
    matching the on-chain `i128::wrapping_add` semantics byte-for-byte."""
    total: list[int] | None = None
    for sketch in sketches:
        if total is None:
            total = [wrap_i128(_require_int(value, "sketch value")) for value in sketch]
            continue
        if len(sketch) != len(total):
            raise ValueError("all sketches must have the same length")
        for index, value in enumerate(sketch):
            total[index] = wrap_i128(total[index] + _require_int(value, "sketch value"))
    return total or []


def aggregate_sketches(sketches: Iterable[Sequence[int]]) -> list[int]:
    total: list[int] | None = None
    for sketch in sketches:
        if total is None:
            total = [_require_int(value, "sketch value") for value in sketch]
            continue
        if len(sketch) != len(total):
            raise ValueError("all sketches must have the same length")
        for index, value in enumerate(sketch):
            total[index] += _require_int(value, "sketch value")
    return total or []


def encode_int_vector(values: Sequence[int], *, int_bytes: int = DEFAULT_VECTOR_INT_BYTES) -> bytes:
    if _np is not None and isinstance(values, _np.ndarray):
        if values.dtype == _np.bool_ or not _np.issubdtype(values.dtype, _np.integer):
            raise ValueError("quantized vector values must be integers (bool is not allowed)")
    else:
        for value in values:
            _require_int(value, "quantized vector value")
    encoded = _encode_int_vector_np(values, int_bytes)
    if encoded is not None:
        return encoded
    out = bytearray()
    for value in values:
        out.extend(_require_int(value, "quantized vector value").to_bytes(int_bytes, "big", signed=True))
    return bytes(out)


def _encode_int_vector_np(values: Sequence[int], int_bytes: int) -> bytes | None:
    """Vectorized encode for the common case (values fit i64, int_bytes=16).

    Returns None when the fast path does not apply (numpy missing, other
    widths, or any value outside i64 — the exact Python path handles those).
    Byte layout is identical: 16-byte big-endian two's complement.
    """
    if _np is None or int_bytes != 16 or len(values) == 0:
        return None
    try:
        arr = _np.asarray(values, dtype=_np.int64)
    except (OverflowError, TypeError, ValueError):
        return None
    low = arr.astype(_np.uint64)
    high = _np.where(arr < 0, _np.uint64(0xFFFFFFFFFFFFFFFF), _np.uint64(0))
    return _np.column_stack((high, low)).astype(">u8").tobytes()


def decode_int_vector(data: bytes, *, int_bytes: int = DEFAULT_VECTOR_INT_BYTES) -> list[int]:
    """Inverse of :func:`encode_int_vector` (fixed-width big-endian signed ints)."""
    if len(data) % int_bytes != 0:
        raise ValueError("encoded vector length is not a multiple of int_bytes")
    decoded = _decode_int_vector_np(data, int_bytes)
    if decoded is not None:
        return decoded
    return [
        int.from_bytes(data[start : start + int_bytes], "big", signed=True)
        for start in range(0, len(data), int_bytes)
    ]


def _decode_int_vector_np(data: bytes, int_bytes: int) -> list[int] | None:
    """Vectorized decode when every value fits i64 (the masked-chunk case).

    Values outside i64 (e.g. ±mask reveal streams) fall back to the exact
    Python path — rare and dropout-only, so the hot path stays vectorized.
    """
    if _np is None or int_bytes != 16 or not data:
        return None
    words = _np.frombuffer(data, dtype=">u8").reshape(-1, 2).astype(_np.uint64)
    high, low = words[:, 0], words[:, 1]
    negative = low >= _np.uint64(1 << 63)
    fits_i64 = _np.where(
        negative,
        high == _np.uint64(0xFFFFFFFFFFFFFFFF),
        high == _np.uint64(0),
    )
    if not bool(fits_i64.all()):
        return None
    return low.view(_np.int64).tolist()


def chunk_vector(
    values: Sequence[int],
    *,
    chunk_size: int,
    int_bytes: int = DEFAULT_VECTOR_INT_BYTES,
) -> list[bytes]:
    if chunk_size <= 0:
        raise ValueError("chunk_size must be positive")
    return [
        encode_int_vector(values[start : start + chunk_size], int_bytes=int_bytes)
        for start in range(0, len(values), chunk_size)
    ]


def merkle_root(chunks: Sequence[bytes]) -> bytes:
    if not chunks:
        return hashlib.sha256(b"flchain-v2-empty-merkle").digest()

    level = [_hash_leaf(chunk) for chunk in chunks]
    while len(level) > 1:
        next_level: list[bytes] = []
        for index in range(0, len(level), 2):
            left = level[index]
            right = level[index + 1] if index + 1 < len(level) else left
            next_level.append(_hash_node(left, right))
        level = next_level
    return level[0]


def merkle_proof(chunks: Sequence[bytes], chunk_index: int) -> list[bytes]:
    if chunk_index < 0 or chunk_index >= len(chunks):
        raise IndexError("chunk_index out of range")

    proof: list[bytes] = []
    level = [_hash_leaf(chunk) for chunk in chunks]
    index = chunk_index
    while len(level) > 1:
        sibling_index = index ^ 1
        if sibling_index >= len(level):
            sibling_index = index
        proof.append(level[sibling_index])

        next_level: list[bytes] = []
        for pair_index in range(0, len(level), 2):
            left = level[pair_index]
            right = level[pair_index + 1] if pair_index + 1 < len(level) else left
            next_level.append(_hash_node(left, right))
        index //= 2
        level = next_level
    return proof


def merkle_proof_depth(leaf_count: int) -> int:
    """Sibling count of a canonical proof: ``ceil(log2(leaf_count))``."""
    if leaf_count < 1:
        raise ValueError("leaf_count must be positive")
    return (int(leaf_count) - 1).bit_length()


def verify_merkle_proof(
    root: bytes,
    chunk: bytes,
    chunk_index: int,
    proof: Sequence[bytes],
    *,
    leaf_count: int | None = None,
) -> bool:
    """Verify a Merkle path.

    With ``leaf_count`` the proof must be canonical for the tree over exactly
    that many leaves: ``chunk_index < leaf_count``, exactly
    ``merkle_proof_depth(leaf_count)`` siblings, and a self-paired odd node's
    sibling equals itself. Without it, proofs of any depth are accepted, so a
    prover-built tree can open one index to several values.
    """
    if isinstance(chunk_index, bool) or not isinstance(chunk_index, int) or chunk_index < 0:
        return False
    if not isinstance(root, (bytes, bytearray, memoryview)) or len(root) != 32:
        return False
    root_bytes = bytes(root)
    width = None
    if leaf_count is not None:
        if (
            isinstance(leaf_count, bool)
            or not isinstance(leaf_count, int)
            or leaf_count < 1
            or chunk_index >= leaf_count
        ):
            return False
        if len(proof) != merkle_proof_depth(leaf_count):
            return False
        width = int(leaf_count)
    current = _hash_leaf(chunk)
    index = chunk_index
    for sibling in proof:
        if not isinstance(sibling, (bytes, bytearray, memoryview)) or len(sibling) != 32:
            return False
        sibling_bytes = bytes(sibling)
        if index % 2 == 0:
            if width is not None and index + 1 == width and sibling_bytes != current:
                return False
            current = _hash_node(current, sibling_bytes)
        else:
            current = _hash_node(sibling_bytes, current)
        index //= 2
        if width is not None:
            width = (width + 1) // 2
    return current == root_bytes


def vector_merkle_root(
    values: Sequence[int],
    *,
    chunk_size: int,
    int_bytes: int = DEFAULT_VECTOR_INT_BYTES,
) -> bytes:
    return merkle_root(chunk_vector(values, chunk_size=chunk_size, int_bytes=int_bytes))


def coordinate_leaf_payload(
    coordinate_index: int,
    quantized_value: int,
    salt: bytes,
    *,
    int_bytes: int = DEFAULT_VECTOR_INT_BYTES,
) -> bytes:
    coord_index = _require_int(coordinate_index, "coordinate_index")
    q_value = _require_int(quantized_value, "quantized_value")
    if coord_index < 0:
        raise ValueError("coordinate_index must be non-negative")
    if not salt:
        raise ValueError("salt is required")
    return (
        coord_index.to_bytes(8, "big")
        + q_value.to_bytes(int_bytes, "big", signed=True)
        + len(salt).to_bytes(4, "big")
        + bytes(salt)
    )


def coordinate_merkle_root(
    values: Sequence[int],
    salts: Sequence[bytes],
    *,
    int_bytes: int = DEFAULT_VECTOR_INT_BYTES,
) -> bytes:
    if len(values) != len(salts):
        raise ValueError("values and salts must have the same length")
    leaves = [
        coordinate_leaf_payload(index, value, salts[index], int_bytes=int_bytes)
        for index, value in enumerate(values)
    ]
    return merkle_root(leaves)


def coordinate_merkle_proof(
    values: Sequence[int],
    salts: Sequence[bytes],
    coordinate_index: int,
    *,
    int_bytes: int = DEFAULT_VECTOR_INT_BYTES,
) -> list[bytes]:
    if coordinate_index < 0 or coordinate_index >= len(values):
        raise IndexError("coordinate_index out of range")
    if len(values) != len(salts):
        raise ValueError("values and salts must have the same length")
    leaves = [
        coordinate_leaf_payload(index, value, salts[index], int_bytes=int_bytes)
        for index, value in enumerate(values)
    ]
    return merkle_proof(leaves, coordinate_index)


def verify_coordinate_opening(
    root: bytes,
    coordinate_index: int,
    quantized_value: int,
    salt: bytes,
    proof: Sequence[bytes],
    *,
    vector_len: int,
    int_bytes: int = DEFAULT_VECTOR_INT_BYTES,
) -> bool:
    """Verify one coordinate opening against the salted coordinate root over
    exactly ``vector_len`` leaves (twin of the pallet's
    ``binding::verify_coordinate_opening``)."""
    if isinstance(vector_len, bool) or not isinstance(vector_len, int) or vector_len < 1:
        return False
    try:
        leaf = coordinate_leaf_payload(
            coordinate_index,
            quantized_value,
            salt,
            int_bytes=int_bytes,
        )
    except (OverflowError, ValueError):
        return False
    return verify_merkle_proof(root, leaf, coordinate_index, proof, leaf_count=vector_len)


def _hash_leaf(chunk: bytes) -> bytes:
    return hashlib.sha256(b"\x00" + len(chunk).to_bytes(8, "big") + chunk).digest()


def _hash_node(left: bytes, right: bytes) -> bytes:
    return hashlib.sha256(b"\x01" + left + right).digest()
