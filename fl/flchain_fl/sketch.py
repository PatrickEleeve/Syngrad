from __future__ import annotations

from dataclasses import dataclass
import hashlib
from typing import Iterable, Sequence


DEFAULT_VECTOR_INT_BYTES = 16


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
    selected: list[SignedCoordinate] = []
    seen: set[int] = set()
    counter = 0

    while len(selected) < target:
        digest = hashlib.sha256(
            b"flchain-v2-sketch-coordinate" + seed + counter.to_bytes(8, "big")
        ).digest()
        counter += 1
        index = int.from_bytes(digest[:8], "big") % vector_len
        if index in seen:
            continue
        seen.add(index)
        sign = 1 if digest[8] & 1 == 0 else -1
        selected.append(SignedCoordinate(index=index, sign=sign))

    return selected


def sketch_vector(values: Sequence[int], seed: bytes, count: int) -> list[int]:
    coords = derive_signed_coordinates(seed, len(values), count)
    return [coord.sign * int(values[coord.index]) for coord in coords]


def aggregate_sketches(sketches: Iterable[Sequence[int]]) -> list[int]:
    total: list[int] | None = None
    for sketch in sketches:
        if total is None:
            total = [int(value) for value in sketch]
            continue
        if len(sketch) != len(total):
            raise ValueError("all sketches must have the same length")
        for index, value in enumerate(sketch):
            total[index] += int(value)
    return total or []


def encode_int_vector(values: Sequence[int], *, int_bytes: int = DEFAULT_VECTOR_INT_BYTES) -> bytes:
    encoded = bytearray()
    for value in values:
        encoded.extend(int(value).to_bytes(int_bytes, "big", signed=True))
    return bytes(encoded)


def decode_int_vector(data: bytes, *, int_bytes: int = DEFAULT_VECTOR_INT_BYTES) -> list[int]:
    """Inverse of :func:`encode_int_vector` (fixed-width big-endian signed ints)."""
    if len(data) % int_bytes != 0:
        raise ValueError("encoded vector length is not a multiple of int_bytes")
    return [
        int.from_bytes(data[start : start + int_bytes], "big", signed=True)
        for start in range(0, len(data), int_bytes)
    ]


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


def verify_merkle_proof(root: bytes, chunk: bytes, chunk_index: int, proof: Sequence[bytes]) -> bool:
    if chunk_index < 0:
        return False
    current = _hash_leaf(chunk)
    index = chunk_index
    for sibling in proof:
        if index % 2 == 0:
            current = _hash_node(current, sibling)
        else:
            current = _hash_node(sibling, current)
        index //= 2
    return current == root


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
    if coordinate_index < 0:
        raise ValueError("coordinate_index must be non-negative")
    if not salt:
        raise ValueError("salt is required")
    return (
        int(coordinate_index).to_bytes(8, "big")
        + int(quantized_value).to_bytes(int_bytes, "big", signed=True)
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
    int_bytes: int = DEFAULT_VECTOR_INT_BYTES,
) -> bool:
    try:
        leaf = coordinate_leaf_payload(
            coordinate_index,
            quantized_value,
            salt,
            int_bytes=int_bytes,
        )
    except (OverflowError, ValueError):
        return False
    return verify_merkle_proof(root, leaf, coordinate_index, proof)


def _hash_leaf(chunk: bytes) -> bytes:
    return hashlib.sha256(b"\x00" + len(chunk).to_bytes(8, "big") + chunk).digest()


def _hash_node(left: bytes, right: bytes) -> bytes:
    return hashlib.sha256(b"\x01" + left + right).digest()
