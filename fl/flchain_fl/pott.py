"""Proof of Training Transcript — canonical encodings and the recorder.

Implements S1/S2 of docs/FLPOW_SECURITY.md: the worker commits to its whole
training trajectory as a hash chain BEFORE it learns which steps will be
audited, so a later single-step re-execution (P2b) can check a random slice
at ~0.6% of the round's cost.

**This module freezes the byte-level formats.** Everything here is
consensus-relevant: a verifier, an auditor, or an independent
reimplementation must produce identical bytes, and changing any of it after
launch costs a testnet reset. Three decisions are load-bearing and were all
wrong in the first draft of the design doc:

* **The leaf carries the OPTIMIZER state.** Two of the three model families
  this repo ships use stateful optimizers (`mnist-cnn` SGD with momentum,
  `lora` AdamW), so `θ_{i-1} → θ_i` is NOT reproducible from parameters
  alone. Chaining parameters only would have made PoTT unverifiable for
  everything except the `demo` family.
* **States are hashed through the repo's fixed-point encoding**, not as raw
  floats: a float hash is neither reproducible across hardware nor
  comparable. `quantize_vector` uses `int(round(x*scale))` — IEEE-754
  round-half-to-even — so a Rust twin must NOT use `f64::round()`, which is
  half-away-from-zero. **Consequence: perturbations below `2^-scale_log2`
  are invisible to the hash, so P2b's tolerance ε can never be set below one
  quantization unit.**
* **Batch selection is PRF-driven, per round.** The stock loader shuffles
  with torch's RNG, so batch composition is unreproducible and the seed in
  `training_commitment` would commit to nothing. The seed is derived PER
  ROUND from the chain beacon — a process-lifetime seed would also train
  every epoch on an identical batch sequence, which is a training-quality
  regression, not just an audit one.

Import policy: standard library + the dependency-light `sketch` /
`gradient_quantizer` siblings. torch is optional and only touched when
canonicalising real tensors.
"""

from __future__ import annotations

import hashlib
import json
import math
import os
import struct
import sys
from dataclasses import dataclass, field
from typing import Any, Iterable, Sequence

from .gradient_quantizer import quantize_vector
from .sketch import encode_int_vector

__all__ = [
    "POTT_VERSION",
    "DEFAULT_SCALE_LOG2",
    "canonical_record_bytes",
    "dataset_leaf",
    "dataset_root",
    "derive_audit_steps",
    "derive_batch_indices",
    "derive_round_seed",
    "frozen_root_digest",
    "hyper_hash",
    "merkle_path",
    "merkle_path_from_levels",
    "merkle_tree_levels",
    "optimizer_state_hash",
    "merkle_root",
    "quantize_norm",
    "verify_merkle_path",
    "state_hash",
    "training_commitment",
    "transcript_leaf",
    "TranscriptRecorder",
    "TranscriptStateStore",
    "TrainingTranscript",
    "AUDIT_REVEAL_VERSION",
    "POTT_VERSION_CURRENT",
    "POTT_VERSIONS_SUPPORTED",
    "OPTIMIZER_TAG_BF16",
    "OPTIMIZER_TAG_F16",
    "OPTIMIZER_TAG_F32",
    "OPTIMIZER_TAG_F64",
    "OPTIMIZER_TAG_U64",
    "STATE_CHUNK",
    "UPDATE_BINDING_COORDS",
    "derive_update_coordinates",
    "state_chunk_opening",
    "trajectory_skeleton",
    "verify_state_chunk_opening",
]

POTT_VERSION = 1
#: The transcript format new workers commit to (ADR 0045). It is carried as
#: `pott_version` in the hyper preimage, so it is bound by
#: `training_commitment` and an auditor knows which state hash to recompute.
#: Version 2 makes parameter states coordinate-openable (chunked Merkle), which
#: is what lets an audit bind the final state to the submitted update.
#: Version 3 (ADR 0049) keeps the v2 leaf, state hash and root unchanged. It
#: makes two optimizer-state openings mandatory: every round starts from an
#: empty optimizer state, and each audited step's reveal carries the preimage
#: of the next leaf's `optimizer_before`, which the auditor compares with the
#: re-executed optimizer state.
#: Version 4 (ADR 0052) changes what the leaves hash. The parameter state
#: covers only trainable (`requires_grad=True`) parameters, the frozen ones
#: are bound once through `frozen_root` in the hyper preimage, and the
#: optimizer state is hashed losslessly (typed IEEE-754 bit patterns) instead
#: of on the fixed-point grid.
POTT_VERSION_CURRENT = 4
#: Every format an auditor still accepts. v1-v3 remain auditable, with
#: their own (weaker) rules, wherever no chain-bound profile pins v4.
POTT_VERSIONS_SUPPORTED = (1, 2, 3, 4)
#: Coordinates per leaf of a v2 state commitment. Opening one coordinate
#: discloses its STATE_CHUNK-coordinate chunk to the audit committee.
STATE_CHUNK = 16
#: Update coordinates an audit binds to the trajectory's end states.
UPDATE_BINDING_COORDS = 16
#: Version of the transcript-opening JSON a worker publishes under audit.
#: v2 adds the hash-only `trajectory` skeleton (every committed leaf's
#: preimage) so the auditor can check parameter continuity across ALL `k`
#: steps, not only the `m` it re-executes (ADR 0042), and the
#: `training_beacon` that lets it recompute the round seed for the audited
#: epoch (ADR 0043). The leaf format, `transcript_root` and every on-chain
#: encoding are unchanged.
AUDIT_REVEAL_VERSION = 2
#: Fixed-point exponent for state hashing. Bound into `hyper_hash`, so it is
#: part of the commitment rather than a local convention.
DEFAULT_SCALE_LOG2 = 16

_DATASET_LEAF_DOMAIN = b"flchain-pott-record-v1"
_DATASET_NODE_DOMAIN = b"flchain-pott-node-v1"
_STATE_DOMAIN = b"flchain-pott-state-v1"
_LEAF_DOMAIN = b"flchain-pott-step-v1"
_HYPER_DOMAIN = b"flchain-pott-hyper-v1"
_COMMIT_DOMAIN = b"flchain-pott-commit-v1"
_SEED_DOMAIN = b"flchain-pott-seed-v1"
_BATCH_DOMAIN = b"flchain-pott-batch-v1"
_AUDIT_STEP_DOMAIN = b"flchain-pott-audit-step-v1"
_STATE_V2_DOMAIN = b"flchain-pott-state-v2"
_STATE_CHUNK_DOMAIN = b"flchain-pott-state-chunk-v2"
_UPDATE_COORD_DOMAIN = b"flchain-pott-update-coord-v1"
_OPTIMIZER_V4_DOMAIN = b"flchain-pott-optimizer-v4"
_FROZEN_V4_DOMAIN = b"flchain-pott-frozen-v4"

#: Entry tags of the PoTT v4 optimizer layout (ADR 0052). A tensor entry
#: keeps the dtype it is stored in; nothing is up-cast before hashing.
OPTIMIZER_TAG_F32 = 1
OPTIMIZER_TAG_BF16 = 2
OPTIMIZER_TAG_F16 = 3
OPTIMIZER_TAG_F64 = 4
#: Integer counters (AdamW's `step`), hashed as an exact u64.
OPTIMIZER_TAG_U64 = 5
_OPTIMIZER_TAGS = frozenset(
    {
        OPTIMIZER_TAG_F32,
        OPTIMIZER_TAG_BF16,
        OPTIMIZER_TAG_F16,
        OPTIMIZER_TAG_F64,
        OPTIMIZER_TAG_U64,
    }
)


def _h(*parts: bytes) -> bytes:
    digest = hashlib.sha256()
    for part in parts:
        digest.update(len(part).to_bytes(4, "big"))
        digest.update(part)
    return digest.digest()


# --- record / dataset canonicalisation -----------------------------------


def canonical_record_bytes(record: Any) -> bytes:
    """Deterministic bytes for one training record.

    The repo's loaders yield `{"input": Tensor, "target": Tensor}`, which is
    NOT JSON-serialisable — the first draft's "JSON-encode the record" would
    have failed on every model in the zoo. Tensors (and numpy arrays) are
    canonicalised as `dtype-tag ‖ rank ‖ shape ‖ row-major raw bytes`;
    genuinely JSON-shaped records keep the JSON encoding.
    """
    return _canonical(record)


def _canonical(value: Any) -> bytes:
    if isinstance(value, (bytes, bytearray, memoryview)):
        return b"b" + bytes(value)
    if isinstance(value, str):
        return b"s" + value.encode("utf-8")
    if isinstance(value, bool):
        return b"o" + (b"\x01" if value else b"\x00")
    if isinstance(value, int):
        return b"i" + value.to_bytes(16, "big", signed=True)
    if isinstance(value, float):
        # Through the same fixed-point path as tensors so a float and a
        # 0-dim tensor of the same value canonicalise identically.
        return b"f" + encode_int_vector(
            quantize_vector([value], scale=1 << DEFAULT_SCALE_LOG2)
        )
    if isinstance(value, dict):
        parts = [b"d"]
        for key in sorted(value):
            parts.append(_canonical(str(key)))
            parts.append(_canonical(value[key]))
        return b"".join(parts)
    if isinstance(value, (list, tuple)):
        return b"".join([b"l"] + [_canonical(item) for item in value])
    tensor = _tensor_bytes(value)
    if tensor is not None:
        return tensor
    # Last resort: a stable JSON rendering for plain data we did not model.
    return b"j" + json.dumps(value, sort_keys=True, separators=(",", ":")).encode()


def _tensor_bytes(value: Any) -> bytes | None:
    """`dtype ‖ rank ‖ shape ‖ row-major fixed-point payload`, or None."""
    shape = getattr(value, "shape", None)
    if shape is None:
        return None
    try:
        flat = [float(x) for x in _flatten_numeric(value)]
    except (TypeError, ValueError):
        return None
    dtype = str(getattr(value, "dtype", "unknown"))
    dims = list(int(d) for d in shape)
    header = (
        b"t"
        + _canonical(dtype)
        + len(dims).to_bytes(4, "big")
        + b"".join(d.to_bytes(8, "big") for d in dims)
    )
    payload = encode_int_vector(quantize_vector(flat, scale=1 << DEFAULT_SCALE_LOG2))
    return header + payload


def _flatten_numeric(value: Any) -> Iterable[float]:
    reshape = getattr(value, "reshape", None)
    if reshape is not None:
        try:
            return list(reshape(-1).tolist())
        except Exception:  # noqa: BLE001 - fall through to iteration
            pass
    tolist = getattr(value, "tolist", None)
    if tolist is not None:
        flat: list[float] = []

        def _walk(item: Any) -> None:
            if isinstance(item, (list, tuple)):
                for sub in item:
                    _walk(sub)
            else:
                flat.append(float(item))

        _walk(tolist())
        return flat
    raise TypeError("not a tensor-like value")


def merkle_root(leaves: Sequence[bytes]) -> bytes:
    """Binary Merkle root, duplicating the last node on odd levels."""
    if not leaves:
        return b"\x00" * 32
    level = list(leaves)
    while len(level) > 1:
        nxt: list[bytes] = []
        for index in range(0, len(level), 2):
            left = level[index]
            right = level[index + 1] if index + 1 < len(level) else left
            nxt.append(_h(_DATASET_NODE_DOMAIN, left, right))
        level = nxt
    return level[0]


def merkle_tree_levels(leaves: Sequence[bytes]) -> list[list[bytes]]:
    """Build all levels of the binary Merkle tree, bottom-first."""
    if not leaves:
        return []
    levels: list[list[bytes]] = [list(leaves)]
    while len(levels[-1]) > 1:
        level = levels[-1]
        nxt: list[bytes] = []
        for start in range(0, len(level), 2):
            left = level[start]
            right = level[start + 1] if start + 1 < len(level) else left
            nxt.append(_h(_DATASET_NODE_DOMAIN, left, right))
        levels.append(nxt)
    return levels


def merkle_path_from_levels(
    levels: Sequence[Sequence[bytes]], index: int
) -> list[bytes]:
    """Sibling hashes from `levels[0][index]` up to the root, bottom-first."""
    if not levels or not 0 <= index < len(levels[0]):
        return []
    path: list[bytes] = []
    position = int(index)
    for level in levels[:-1]:
        sibling = position ^ 1
        # Odd level: the last node is paired with ITSELF (matching
        # `merkle_root`), so its sibling is the node itself.
        path.append(level[sibling] if sibling < len(level) else level[position])
        position //= 2
    return path


def merkle_path(leaves: Sequence[bytes], index: int) -> list[bytes]:
    """Sibling hashes from `leaves[index]` up to the root, bottom-first.

    Pairs with [`verify_merkle_path`]. The sibling's SIDE is not stored: it
    is recoverable from the index at each level, which is what
    `verify_merkle_path` does. Storing it would let a prover claim a
    left-sibling was a right-sibling and open a second-preimage seam.
    """
    if not leaves or not 0 <= index < len(leaves):
        return []
    return merkle_path_from_levels(merkle_tree_levels(leaves), index)


def verify_merkle_path(
    leaf: bytes,
    index: int,
    path: Sequence[bytes],
    root: bytes,
    *,
    num_leaves: int | None = None,
) -> bool:
    """Recompute the root from `leaf` and its sibling path.

    The side of each sibling comes from the index bit, never from the proof,
    so a prover cannot swap the order to forge a second opening. When
    `num_leaves` is given, enforces exact tree depth and index bounds so an
    internal node cannot be opened as a leaf.
    """
    if isinstance(index, bool) or not isinstance(index, int) or index < 0:
        return False
    node = bytes(leaf)
    expected_root = bytes(root)
    if len(node) != 32 or len(expected_root) != 32:
        return False
    if num_leaves is not None:
        if (
            isinstance(num_leaves, bool)
            or not isinstance(num_leaves, int)
            or num_leaves <= 0
            or index >= num_leaves
        ):
            return False
        expected_depth = (num_leaves - 1).bit_length()
        if len(path) != expected_depth:
            return False
    position = index
    for sibling in path:
        sib = bytes(sibling)
        if len(sib) != 32:
            return False
        if position % 2 == 0:
            node = _h(_DATASET_NODE_DOMAIN, node, sib)
        else:
            node = _h(_DATASET_NODE_DOMAIN, sib, node)
        position //= 2
    if position != 0:
        return False
    return node == expected_root


def dataset_leaf(record: Any, *, salt: bytes) -> bytes:
    """The committed leaf for one record — `H(salt ‖ canonical(record))`."""
    return _h(_DATASET_LEAF_DOMAIN, salt, canonical_record_bytes(record))


def dataset_root(records: Sequence[Any], *, salt: bytes) -> bytes:
    """Merkle root over `H(salt ‖ canonical(record))` (S2).

    `salt` is worker-chosen and revealed only under audit, so committed
    record hashes cannot be dictionary-attacked against a public dataset.
    """
    return merkle_root([dataset_leaf(record, salt=salt) for record in records])


# --- transcript ----------------------------------------------------------


def state_hash(
    values: Sequence[float],
    *,
    scale_log2: int = DEFAULT_SCALE_LOG2,
    version: int = POTT_VERSION,
) -> bytes:
    """Hash of a parameter/optimizer state through the fixed-point encoding.

    v1 hashes the whole encoded vector at once. v2 (ADR 0045) hashes it as a
    Merkle tree of `STATE_CHUNK`-coordinate chunks, bound to the vector
    length, so one coordinate can be opened against the same digest. v3
    (ADR 0049) changes only what a reveal must open, so it hashes like v2.
    v4 (ADR 0052) hashes a PARAMETER state like v2 too; what changed is
    which parameters the vector holds. Optimizer states go through
    `optimizer_state_hash` instead.
    """
    quantized = quantize_vector(list(values), scale=1 << int(scale_log2))
    if int(version) == 1:
        return _h(_STATE_DOMAIN, encode_int_vector(quantized))
    if int(version) not in (2, 3, 4):
        raise ValueError(f"unsupported PoTT version {version}")
    return _state_v2_digest(len(quantized), merkle_root(_state_chunk_leaves(quantized)))


def optimizer_state_hash(
    values: Sequence[float],
    *,
    scale_log2: int = DEFAULT_SCALE_LOG2,
    version: int = POTT_VERSION,
) -> bytes:
    """Hash of a flattened optimizer state as the leaf's `optimizer_before`.

    Up to v3 this is `state_hash`: the buffers ride the parameters' fixed-point
    grid. v4 (ADR 0052) hashes the typed layout `LocalTrainer` emits with
    `typed=True` losslessly: every value as the exact bit pattern of the dtype
    it is stored in, so no worker can pick a different state inside one grid
    cell and an auditor restores it bit for bit.
    """
    if int(version) < 4:
        return state_hash(values, scale_log2=scale_log2, version=version)
    if int(version) != 4:
        raise ValueError(f"unsupported PoTT version {version}")
    digest = hashlib.sha256()
    digest.update(len(_OPTIMIZER_V4_DOMAIN).to_bytes(4, "big"))
    digest.update(_OPTIMIZER_V4_DOMAIN)
    for chunk in _optimizer_v4_chunks(values):
        digest.update(chunk)
    return digest.digest()


def _exact_uint(value: float, *, bits: int, what: str) -> int:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ValueError(f"{what} must be a number")
    number = float(value)
    if not math.isfinite(number) or number != math.floor(number):
        raise ValueError(f"{what} must be a finite integer")
    integer = int(number)
    if not 0 <= integer < (1 << bits):
        raise ValueError(f"{what} is outside the u{bits} range")
    return integer


def _pack_exact(tag: int, values: Sequence[float]) -> bytes:
    """Little-endian bit patterns of `values` in the dtype `tag` names.

    Raises ValueError for a value that is not finite or not exactly
    representable in that dtype: the encoding must be injective on what a
    worker could have stored, never a rounding of it.
    """
    floats = []
    for value in values:
        if isinstance(value, bool) or not isinstance(value, (int, float)):
            raise ValueError("optimizer state values must be numbers")
        number = float(value)
        if not math.isfinite(number):
            raise ValueError("optimizer state is not finite")
        floats.append(number)
    count = len(floats)
    if tag == OPTIMIZER_TAG_U64:
        return b"".join(
            _exact_uint(v, bits=64, what="u64 entry").to_bytes(8, "little")
            for v in floats
        )
    if tag == OPTIMIZER_TAG_F64:
        return struct.pack(f"<{count}d", *floats)
    if tag == OPTIMIZER_TAG_F16:
        try:
            packed = struct.pack(f"<{count}e", *floats)
        except OverflowError as exc:
            raise ValueError("optimizer state is outside the float16 range") from exc
        if list(struct.unpack(f"<{count}e", packed)) != floats:
            raise ValueError("optimizer state is not exactly representable in float16")
        return packed
    try:
        packed = struct.pack(f"<{count}f", *floats)
    except OverflowError as exc:
        raise ValueError("optimizer state is outside the float32 range") from exc
    if list(struct.unpack(f"<{count}f", packed)) != floats:
        raise ValueError("optimizer state is not exactly representable in float32")
    if tag == OPTIMIZER_TAG_F32:
        return packed
    # bfloat16 is the upper half of a float32 whose lower 16 bits are zero.
    words = memoryview(packed)
    out = bytearray()
    for start in range(0, len(packed), 4):
        if words[start] or words[start + 1]:
            raise ValueError(
                "optimizer state is not exactly representable in bfloat16"
            )
        out += words[start + 2 : start + 4]
    return bytes(out)


def _optimizer_v4_chunks(values: Sequence[float]) -> Iterable[bytes]:
    """Parse the typed optimizer layout and yield its canonical bytes.

    Layout, as `LocalTrainer.flatten_optimizer_state(..., typed=True)` emits
    it: for every parameter that carries state, `position, entry_count`, then
    per entry (keys sorted) `tag, length, value_1 .. value_length`. Bytes:
    `u64 groups ‖ (u32 position ‖ u32 entry_count ‖ (u8 tag ‖ u64 length ‖
    payload)*)*`. Malformed layouts raise ValueError.
    """
    flat = list(values)
    groups: list[bytes] = []
    cursor = 0
    previous_position = 0
    while cursor < len(flat):
        if cursor + 2 > len(flat):
            raise ValueError("optimizer layout ends inside a group header")
        position = _exact_uint(flat[cursor], bits=32, what="parameter position")
        entries = _exact_uint(flat[cursor + 1], bits=32, what="entry count")
        cursor += 2
        if position <= previous_position:
            raise ValueError("optimizer layout positions must strictly increase")
        if entries == 0:
            raise ValueError("an optimizer layout group must carry an entry")
        previous_position = position
        parts = [position.to_bytes(4, "big"), entries.to_bytes(4, "big")]
        for _ in range(entries):
            if cursor + 2 > len(flat):
                raise ValueError("optimizer layout ends inside an entry header")
            tag = _exact_uint(flat[cursor], bits=8, what="entry tag")
            length = _exact_uint(flat[cursor + 1], bits=64, what="entry length")
            cursor += 2
            if tag not in _OPTIMIZER_TAGS:
                raise ValueError(f"unknown optimizer entry tag {tag}")
            if cursor + length > len(flat):
                raise ValueError("optimizer layout is shorter than an entry length")
            parts.append(tag.to_bytes(1, "big"))
            parts.append(length.to_bytes(8, "big"))
            parts.append(_pack_exact(tag, flat[cursor : cursor + length]))
            cursor += length
        groups.append(b"".join(parts))
    yield len(groups).to_bytes(8, "big")
    yield from groups


def frozen_root_digest(entries: Iterable[tuple[str, str, Sequence[int], bytes]]) -> bytes:
    """`frozen_root` over `(name, dtype, shape, raw bytes)` of frozen params.

    The caller supplies the entries sorted by name with each tensor's raw
    little-endian storage bytes (ADR 0052). Hashed once per round, so a
    1B-parameter base costs one pass, not one per step.
    """
    if sys.byteorder != "little":  # pragma: no cover - no big-endian fleet
        raise RuntimeError("frozen_root is defined over little-endian storage")
    digest = hashlib.sha256()
    digest.update(len(_FROZEN_V4_DOMAIN).to_bytes(4, "big"))
    digest.update(_FROZEN_V4_DOMAIN)
    previous: str | None = None
    rows: list[tuple[str, str, Sequence[int], bytes]] = list(entries)
    digest.update(len(rows).to_bytes(8, "big"))
    for name, dtype, shape, raw in rows:
        if previous is not None and name <= previous:
            raise ValueError("frozen parameters must be sorted by unique name")
        previous = name
        for text in (name.encode("utf-8"), str(dtype).encode("utf-8")):
            digest.update(len(text).to_bytes(4, "big"))
            digest.update(text)
        dims = [int(d) for d in shape]
        digest.update(len(dims).to_bytes(4, "big"))
        for dim in dims:
            digest.update(dim.to_bytes(8, "big"))
        digest.update(len(raw).to_bytes(8, "big"))
        digest.update(raw)
    return digest.digest()


def _state_chunk_leaf(chunk_index: int, chunk: Sequence[int]) -> bytes:
    return _h(
        _STATE_CHUNK_DOMAIN,
        int(chunk_index).to_bytes(8, "big"),
        encode_int_vector(list(chunk)),
    )


def _state_chunk_leaves(quantized: Sequence[int]) -> list[bytes]:
    return [
        _state_chunk_leaf(start // STATE_CHUNK, quantized[start : start + STATE_CHUNK])
        for start in range(0, len(quantized), STATE_CHUNK)
    ]


def _state_v2_digest(length: int, chunk_root: bytes) -> bytes:
    return _h(_STATE_V2_DOMAIN, int(length).to_bytes(8, "big"), chunk_root)


def state_chunk_opening(
    values: Sequence[float],
    coordinate: int,
    *,
    scale_log2: int = DEFAULT_SCALE_LOG2,
) -> dict[str, Any]:
    """Open the v2 chunk holding `coordinate` of a state vector."""
    quantized = quantize_vector(list(values), scale=1 << int(scale_log2))
    if not 0 <= int(coordinate) < len(quantized):
        raise IndexError("coordinate is outside the state vector")
    chunk_index = int(coordinate) // STATE_CHUNK
    start = chunk_index * STATE_CHUNK
    leaves = _state_chunk_leaves(quantized)
    return {
        "length": len(quantized),
        "chunk_index": chunk_index,
        "values": [int(v) for v in quantized[start : start + STATE_CHUNK]],
        "path": [node.hex() for node in merkle_path(leaves, chunk_index)],
    }


def verify_state_chunk_opening(
    state_digest: bytes, opening: Any, coordinate: int
) -> int | None:
    """The quantized value at `coordinate` if `opening` opens `state_digest`.

    `None` for any malformed or non-matching opening. The chunk index, the
    chunk width and the vector length are all re-derived or bound, so a
    prover cannot relocate a chunk or change the vector's length.
    """
    try:
        length = int(opening["length"])
        chunk_index = int(opening["chunk_index"])
        values = [int(v) for v in opening["values"]]
        path = [bytes.fromhex(node) for node in opening["path"]]
        coordinate = int(coordinate)
    except (KeyError, TypeError, ValueError, AttributeError):
        return None
    if not 0 <= coordinate < length or chunk_index != coordinate // STATE_CHUNK:
        return None
    expected_width = min(STATE_CHUNK, length - chunk_index * STATE_CHUNK)
    if len(values) != expected_width:
        return None
    try:
        leaf = _state_chunk_leaf(chunk_index, values)
    except (OverflowError, ValueError):
        return None
    node = leaf
    position = chunk_index
    for sibling in path:
        if len(sibling) != 32:
            return None
        if position % 2 == 0:
            node = _h(_DATASET_NODE_DOMAIN, node, sibling)
        else:
            node = _h(_DATASET_NODE_DOMAIN, sibling, node)
        position //= 2
    # The path length is implied by the chunk count; a shorter or longer path
    # would open a different tree shape.
    chunks = -(-length // STATE_CHUNK)
    if len(path) != max(0, (chunks - 1).bit_length()):
        return None
    if _state_v2_digest(length, node) != bytes(state_digest):
        return None
    return values[coordinate - chunk_index * STATE_CHUNK]


def derive_update_coordinates(beacon: bytes, vector_len: int, count: int) -> list[int]:
    """Update coordinates an audit binds, from the DELAYED audit beacon.

    Same construction as `derive_audit_steps` under its own domain, so the
    committed update cannot be shaped around the coordinates that get checked.
    """
    if vector_len <= 0 or count <= 0:
        return []
    wanted = min(int(count), int(vector_len))
    picked: list[int] = []
    seen: set[int] = set()
    counter = 0
    while len(picked) < wanted:
        digest = _h(_UPDATE_COORD_DOMAIN, bytes(beacon), counter.to_bytes(4, "big"))
        for offset in range(0, 32, 8):
            if len(picked) >= wanted:
                break
            index = int.from_bytes(digest[offset : offset + 8], "big") % int(vector_len)
            if index not in seen:
                seen.add(index)
                picked.append(index)
        counter += 1
        if counter > 4 * vector_len + 64:  # pathological guard
            break
    return sorted(picked)


def quantize_norm(norm: float, *, scale_log2: int = DEFAULT_SCALE_LOG2) -> int:
    """Fixed-point encoding of a gradient norm for a transcript leaf.

    Non-negative by construction (it is an L2 norm); a negative input is a
    caller bug and is clamped rather than silently wrapping the unsigned
    16-byte leaf field.
    """
    return max(0, int(round(float(norm) * (1 << int(scale_log2)))))


def transcript_leaf(
    index: int,
    state_before: bytes,
    optimizer_before: bytes,
    state_after: bytes,
    grad_norm_quantized: int,
) -> bytes:
    """One step of the hash chain.

    `optimizer_before` is what makes the chain replayable for stateful
    optimizers; without it a single-step re-execution of `mnist-cnn` (SGD
    momentum) or `lora` (AdamW) cannot reproduce `state_after` at all.
    """
    return _h(
        _LEAF_DOMAIN,
        int(index).to_bytes(4, "big"),
        state_before,
        optimizer_before,
        state_after,
        int(grad_norm_quantized).to_bytes(16, "big", signed=False),
    )


def hyper_hash(
    *,
    learning_rate: float,
    batch_size: int,
    num_steps: int,
    optimizer: str,
    clip_norm: float,
    dp_sigma: float,
    dtype: str,
    scale_log2: int = DEFAULT_SCALE_LOG2,
    pott_version: int = POTT_VERSION,
    frozen_root: str | None = None,
) -> bytes:
    """Binds every knob that changes the trajectory, including `scale_log2`
    (the state-hash grid) so it cannot be silently loosened, and the PoTT
    format version (absent from v1 preimages, so their bytes are unchanged).

    v4 adds `frozen_root` (hex SHA-256 of the frozen parameters, ADR 0052):
    the leaves no longer carry frozen parameters, so this is the only place
    the base model is bound. It is mandatory from v4 and absent before, so
    v1-v3 preimages keep their bytes."""
    fields: dict[str, Any] = {
        "batch_size": int(batch_size),
        "clip_norm": float(clip_norm),
        "dp_sigma": float(dp_sigma),
        "dtype": str(dtype),
        "learning_rate": float(learning_rate),
        "num_steps": int(num_steps),
        "optimizer": str(optimizer),
        "scale_log2": int(scale_log2),
        "version": int(pott_version),
    }
    if int(pott_version) >= 4:
        if (
            not isinstance(frozen_root, str)
            or len(frozen_root) != 64
            or frozen_root != frozen_root.lower()
            or len(bytes.fromhex(frozen_root)) != 32
        ):
            raise ValueError("PoTT v4 needs frozen_root as 64 lowercase hex digits")
        fields["frozen_root"] = frozen_root
    elif frozen_root is not None:
        raise ValueError("frozen_root is defined only from PoTT v4")
    return _h(_HYPER_DOMAIN, _canonical(fields))


def training_commitment(
    *, data_root: bytes, model_root: bytes, hyper: bytes, seed: bytes
) -> bytes:
    """`H(data_root ‖ model_root ‖ hyper_hash ‖ H(seed))`.

    The seed is committed by HASH; it is revealed only under audit, when it
    lets the auditor reproduce batch selection.
    """
    return _h(_COMMIT_DOMAIN, data_root, model_root, hyper, _h(_SEED_DOMAIN, seed))


def derive_round_seed(
    beacon: bytes, task_id: int, epoch: int, shard_index: int
) -> bytes:
    """PER-ROUND seed from the chain beacon.

    Deliberately not process-lifetime: besides committing to nothing across
    rounds, a fixed seed would make every epoch train on the identical batch
    sequence.
    """
    return _h(
        _SEED_DOMAIN,
        bytes(beacon),
        int(task_id).to_bytes(8, "big"),
        int(epoch).to_bytes(4, "big"),
        int(shard_index).to_bytes(2, "big"),
    )


def derive_batch_indices(
    seed: bytes, step: int, batch_size: int, dataset_size: int
) -> list[int]:
    """Reproducible batch for a round-local, 0-based `step`.

    Distinct indices, in draw order. The auditor recomputes exactly this from
    the revealed seed, so the worker cannot claim a cheaper batch than the
    committed `batch_size`.
    """
    if dataset_size <= 0 or batch_size <= 0:
        return []
    wanted = min(int(batch_size), int(dataset_size))
    picked: list[int] = []
    seen: set[int] = set()
    counter = 0
    while len(picked) < wanted:
        digest = _h(
            _BATCH_DOMAIN,
            bytes(seed),
            int(step).to_bytes(4, "big"),
            counter.to_bytes(4, "big"),
        )
        for offset in range(0, 32, 8):
            if len(picked) >= wanted:
                break
            index = int.from_bytes(digest[offset : offset + 8], "big") % int(
                dataset_size
            )
            if index not in seen:
                seen.add(index)
                picked.append(index)
        counter += 1
        if counter > 4 * dataset_size + 64:  # pathological guard
            break
    return picked


def derive_audit_steps(beacon: bytes, num_leaves: int, count: int) -> list[int]:
    """The `m` step indices an audit probes, from the DELAYED beacon.

    Twin of `flchain_fl_pow::audit_step_indices` — both sides must agree
    exactly or the worker reveals steps the verifier did not ask for.

    The entropy MUST be the delayed beacon, never anything available when
    the commitment was built. If the indices were derivable at submission time,
    a worker could fabricate everything except the probed steps and defeat the
    spot check.

    Returns distinct indices in draw order, ascending-sorted for a stable
    reveal ordering.
    """
    if num_leaves <= 0 or count <= 0:
        return []
    wanted = min(int(count), int(num_leaves))
    picked: list[int] = []
    seen: set[int] = set()
    counter = 0
    while len(picked) < wanted:
        digest = _h(_AUDIT_STEP_DOMAIN, bytes(beacon), counter.to_bytes(4, "big"))
        for offset in range(0, 32, 4):
            if len(picked) >= wanted:
                break
            index = int.from_bytes(digest[offset : offset + 4], "big") % int(num_leaves)
            if index not in seen:
                seen.add(index)
                picked.append(index)
        counter += 1
        if counter > 4 * num_leaves + 64:  # pathological guard
            break
    if wanted >= 5:
        selected = picked[: wanted - 2]
        start = min(picked[0], int(num_leaves) - 3)
        for index in range(start, start + 3):
            if index not in selected:
                selected.append(index)
        for index in picked:
            if len(selected) == wanted:
                break
            if index not in selected:
                selected.append(index)
        picked = selected
    return sorted(picked)


def trajectory_skeleton(transcript: "TrainingTranscript") -> list[dict[str, Any]]:
    """The hash-only preimage of every committed leaf, in step order.

    Each entry carries exactly the four fields `transcript_leaf` hashes (the
    index is the list position). It reveals no state vector and no record;
    the extra disclosure over a v1 reveal is the per-step clipped gradient
    norm, which the committee could already bound from the audited steps.

    Raises `LookupError` when the retained per-step hashes do not rebuild the
    committed leaves: a worker must not publish a skeleton that disagrees
    with its own root, because that reads as an admission, not an answer.
    """
    steps = transcript.steps
    if len(steps) != len(transcript.leaves):
        raise LookupError(
            f"transcript retains {len(steps)} step hash records for "
            f"{len(transcript.leaves)} leaves; the trajectory cannot be opened"
        )
    skeleton: list[dict[str, Any]] = []
    for index, (step, leaf) in enumerate(zip(steps, transcript.leaves)):
        entry = {
            "state_before": str(step["state_before_hash"]),
            "optimizer_before": str(step["optimizer_before_hash"]),
            "state_after": str(step["state_after_hash"]),
            "grad_norm_quantized": int(step["grad_norm_quantized"]),
        }
        rebuilt = transcript_leaf(
            index,
            bytes.fromhex(entry["state_before"]),
            bytes.fromhex(entry["optimizer_before"]),
            bytes.fromhex(entry["state_after"]),
            entry["grad_norm_quantized"],
        )
        if int(step.get("index", index)) != index or rebuilt != leaf:
            raise LookupError(
                f"retained hashes for step {index} do not rebuild its "
                "committed leaf; the trajectory cannot be opened"
            )
        skeleton.append(entry)
    return skeleton


@dataclass(slots=True)
class TrainingTranscript:
    """The recorded trajectory for one round."""

    task_id: int
    epoch: int
    shard_index: int
    scale_log2: int
    seed: bytes
    data_root: bytes
    model_root: bytes
    hyper: bytes
    leaves: list[bytes] = field(default_factory=list)
    #: Per-step material an audit reveal needs. Kept alongside the leaves so
    #: P2b can answer a challenge without re-running training.
    steps: list[dict[str, Any]] = field(default_factory=list)
    #: The PREIMAGE of `hyper`, retained (not hashed) so an audit reveal can
    #: carry it. Without the preimage the auditor could not check that the
    #: `batch_size` it verifies check 4 against is the one the worker
    #: committed to — `hyper` is opaque, and taking `batch_size` from the
    #: reveal alone would be trusting the party under audit.
    hyper_params: dict[str, Any] = field(default_factory=dict)
    #: Chain beacon the round seed was derived from. Opened under audit so
    #: the auditor can recompute `seed` for THIS task/epoch/shard; `None` for
    #: transcripts persisted before ADR 0043 (unbindable, never PASS).
    beacon: bytes | None = None

    def root(self) -> bytes:
        return merkle_root(self.leaves)

    def commitment(self) -> bytes:
        return training_commitment(
            data_root=self.data_root,
            model_root=self.model_root,
            hyper=self.hyper,
            seed=self.seed,
        )

    def to_json(self) -> dict[str, Any]:
        return {
            "version": POTT_VERSION,
            "task_id": self.task_id,
            "epoch": self.epoch,
            "shard_index": self.shard_index,
            "scale_log2": self.scale_log2,
            "seed": self.seed.hex(),
            "data_root": self.data_root.hex(),
            "model_root": self.model_root.hex(),
            "hyper": self.hyper.hex(),
            "transcript_root": self.root().hex(),
            "training_commitment": self.commitment().hex(),
            "leaves": [leaf.hex() for leaf in self.leaves],
            "steps": self.steps,
            "hyper_params": self.hyper_params,
            "beacon": self.beacon.hex() if self.beacon is not None else None,
        }

    @classmethod
    def from_json(cls, obj: dict[str, Any]) -> "TrainingTranscript":
        transcript = cls(
            task_id=int(obj["task_id"]),
            epoch=int(obj["epoch"]),
            shard_index=int(obj.get("shard_index", 0)),
            scale_log2=int(obj.get("scale_log2", DEFAULT_SCALE_LOG2)),
            seed=bytes.fromhex(obj["seed"]),
            data_root=bytes.fromhex(obj["data_root"]),
            model_root=bytes.fromhex(obj["model_root"]),
            hyper=bytes.fromhex(obj["hyper"]),
            leaves=[bytes.fromhex(leaf) for leaf in obj.get("leaves", [])],
            steps=list(obj.get("steps", [])),
            hyper_params=dict(obj.get("hyper_params", {})),
            beacon=bytes.fromhex(obj["beacon"]) if obj.get("beacon") else None,
        )
        declared = obj.get("transcript_root")
        if declared and bytes.fromhex(declared) != transcript.root():
            raise ValueError("transcript_root does not match the recorded leaves")
        return transcript


class TranscriptRecorder:
    """Builds the hash chain as training runs.

    `record_step` must be called AFTER the optimizer step, with the state as
    it was BEFORE (`state_before`, `optimizer_before`) and after
    (`state_after`). The chain is what makes partial fabrication useless: a
    faked output becomes the next step's input, so every later step must be a
    valid transition from the fake — which still costs real work.
    """

    def __init__(
        self,
        *,
        task_id: int,
        epoch: int,
        shard_index: int,
        seed: bytes,
        data_root: bytes,
        model_root: bytes,
        hyper: bytes,
        scale_log2: int = DEFAULT_SCALE_LOG2,
        keep_step_material: bool = True,
        state_sink: Any = None,
        hyper_params: dict[str, Any] | None = None,
        beacon: bytes | None = None,
    ) -> None:
        #: State-hash scheme, taken from the committed hyper preimage so the
        #: recorder can never hash differently from what it committed to.
        self._pott_version = int((hyper_params or {}).get("pott_version", POTT_VERSION))
        self._transcript = TrainingTranscript(
            task_id=int(task_id),
            epoch=int(epoch),
            shard_index=int(shard_index),
            scale_log2=int(scale_log2),
            seed=bytes(seed),
            data_root=bytes(data_root),
            model_root=bytes(model_root),
            hyper=bytes(hyper),
            hyper_params=dict(hyper_params or {}),
            beacon=bytes(beacon) if beacon is not None else None,
        )
        self._keep = bool(keep_step_material)
        #: Optional `RoundStateStore`. Without one this round is UNAUDITABLE:
        #: the worker keeps only hashes and cannot hand back the exact vector
        #: an audit's check 1 compares against.
        self._state_sink = state_sink
        self._last_state: bytes | None = None

    @property
    def retains_states(self) -> bool:
        return self._state_sink is not None

    @property
    def pott_version(self) -> int:
        """The committed format; tells the trainer which states to flatten."""
        return self._pott_version

    @property
    def transcript(self) -> TrainingTranscript:
        return self._transcript

    def record_step(
        self,
        *,
        index: int,
        state_before: Sequence[float],
        optimizer_before: Sequence[float],
        state_after: Sequence[float],
        grad_norm_quantized: int,
        batch_indices: Sequence[int] | None = None,
    ) -> bytes:
        scale = self._transcript.scale_log2
        version = self._pott_version
        before = state_hash(state_before, scale_log2=scale, version=version)
        # LOW-13: step 0 must depart from the committed model_root. A
        # recorder that starts anywhere else produces a transcript whose first
        # leaf cannot be anchored to the model the task committed, so the
        # auditor would (correctly) reject it later — fail here instead.
        if int(index) == 0 and before != self._transcript.model_root:
            raise ValueError(
                "step 0 state_before does not match the committed model_root"
            )
        # Chain check: this step's input must be the previous step's output.
        # A recorder that silently accepted a break would produce a transcript
        # no auditor could ever validate.
        if self._last_state is not None and before != self._last_state:
            raise ValueError(
                f"transcript chain broken at step {index}: "
                "state_before does not match the previous state_after"
            )
        opt_before = optimizer_state_hash(
            optimizer_before, scale_log2=scale, version=version
        )
        after = state_hash(state_after, scale_log2=scale, version=version)
        leaf = transcript_leaf(index, before, opt_before, after, grad_norm_quantized)
        self._transcript.leaves.append(leaf)
        if self._state_sink is not None:
            # Retain the EXACT vectors that were hashed. Re-deriving them
            # later would not reproduce these bits on nondeterministic
            # hardware, and check 1 of the audit is an exact hash match.
            self._state_sink.record(
                index,
                state_before=state_before,
                optimizer_before=optimizer_before,
                state_after=state_after,
            )
        if self._keep:
            self._transcript.steps.append(
                {
                    "index": int(index),
                    "state_before_hash": before.hex(),
                    "optimizer_before_hash": opt_before.hex(),
                    "state_after_hash": after.hex(),
                    "grad_norm_quantized": int(grad_norm_quantized),
                    "batch_indices": list(batch_indices or []),
                }
            )
        self._last_state = after
        return leaf


class RoundStateStore:
    """Per-step parameter/optimizer vectors for one round, on disk.

    An audit's check 1 is an EXACT hash match against the committed
    `state_hash_{i-1}`, so the worker must be able to hand back the very
    vector it hashed — not a re-derived approximation. Since the audited step
    indices are only fixed by the DELAYED beacon (after training), the worker
    cannot know in advance which states it will need, and must retain them
    all.

    That is expensive, and this class is deliberately loud about it rather
    than quietly succeeding on toy models and exploding on real ones: see
    `would_exceed_budget`. A round whose states were not retained is
    **unauditable** — the worker cannot answer, and an unanswered audit is a
    failed one, so the caller must decline to claim a transcript rather than
    commit to one it cannot defend.

    Known limitation (P2b): for large models the retained volume is
    `k · (2|θ| + |opt|)` floats. A checkpoint-every-C-steps scheme plus
    deterministic replay would cut that to `|θ|·k/C`, at the cost of
    requiring bit-exact replay on the worker's own machine. Not implemented
    here; the budget refusal is what keeps the gap visible instead of silent.
    """

    #: Bytes per retained float in the on-disk JSON. Measured, not guessed:
    #: repr of a float64 runs ~20 chars plus a separator.
    APPROX_BYTES_PER_VALUE = 22

    def __init__(self, directory: str) -> None:
        self._dir = directory
        os.makedirs(self._dir, exist_ok=True)
        self._steps: dict[int, dict[str, list[float]]] = {}

    def clear(self) -> None:
        """Drop any retained in-memory steps from a previous round."""
        self._steps.clear()

    @staticmethod
    def would_exceed_budget(
        *, num_steps: int, state_len: int, optimizer_len: int, budget_bytes: int
    ) -> bool:
        """Whether retaining this round's states would blow `budget_bytes`."""
        values = int(num_steps) * (2 * int(state_len) + int(optimizer_len))
        return values * RoundStateStore.APPROX_BYTES_PER_VALUE > int(budget_bytes)

    def record(
        self,
        index: int,
        *,
        state_before: Sequence[float],
        optimizer_before: Sequence[float],
        state_after: Sequence[float],
    ) -> None:
        self._steps[int(index)] = {
            "state_before": [float(v) for v in state_before],
            "optimizer_before": [float(v) for v in optimizer_before],
            "state_after": [float(v) for v in state_after],
        }

    def _path(self, task_id: int, epoch: int, shard_index: int) -> str:
        return os.path.join(
            self._dir, f"states-t{int(task_id)}-e{int(epoch)}-s{int(shard_index)}.json"
        )

    def flush(self, task_id: int, epoch: int, shard_index: int) -> str:
        path = self._path(task_id, epoch, shard_index)
        tmp = f"{path}.tmp"
        with open(tmp, "wb") as handle:
            handle.write(
                json.dumps(
                    {str(k): v for k, v in self._steps.items()}, separators=(",", ":")
                ).encode()
            )
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp, path)
        return path

    def load(
        self, task_id: int, epoch: int, shard_index: int
    ) -> dict[int, dict[str, list[float]]]:
        try:
            with open(self._path(task_id, epoch, shard_index), "rb") as handle:
                raw = json.loads(handle.read().decode())
        except FileNotFoundError:
            return {}
        return {int(k): v for k, v in raw.items()}

    def prune(self, keep_epochs: Iterable[int], task_id: int, shard_index: int) -> int:
        keep = {int(e) for e in keep_epochs}
        removed = 0
        prefix = f"states-t{int(task_id)}-e"
        suffix = f"-s{int(shard_index)}.json"
        for name in os.listdir(self._dir):
            if not (name.startswith(prefix) and name.endswith(suffix)):
                continue
            try:
                epoch = int(name[len(prefix) : -len(suffix)])
            except ValueError:
                continue
            if epoch not in keep:
                os.remove(os.path.join(self._dir, name))
                removed += 1
        return removed


class TranscriptStateStore:
    """Durable per-round transcript storage.

    Deliberately NOT the audit-reveal mailbox: that channel is
    consume-on-read and drops unknown keys, so a transcript stashed there is
    silently discarded and then popped exactly when an audit needs it.
    """

    def __init__(self, directory: str) -> None:
        self._dir = directory
        os.makedirs(self._dir, exist_ok=True)

    def _path(self, task_id: int, epoch: int, shard_index: int) -> str:
        return os.path.join(
            self._dir,
            f"transcript-t{int(task_id)}-e{int(epoch)}-s{int(shard_index)}.json",
        )

    def put(self, transcript: TrainingTranscript) -> str:
        path = self._path(transcript.task_id, transcript.epoch, transcript.shard_index)
        tmp = f"{path}.tmp"
        with open(tmp, "wb") as handle:
            handle.write(
                json.dumps(
                    transcript.to_json(), sort_keys=True, separators=(",", ":")
                ).encode()
            )
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp, path)
        return path

    def get(
        self, task_id: int, epoch: int, shard_index: int
    ) -> TrainingTranscript | None:
        path = self._path(task_id, epoch, shard_index)
        try:
            with open(path, "rb") as handle:
                return TrainingTranscript.from_json(json.loads(handle.read().decode()))
        except FileNotFoundError:
            return None

    def prune(self, keep_epochs: Iterable[int], task_id: int, shard_index: int) -> int:
        keep = {int(e) for e in keep_epochs}
        removed = 0
        prefix = f"transcript-t{int(task_id)}-e"
        suffix = f"-s{int(shard_index)}.json"
        for name in os.listdir(self._dir):
            if not (name.startswith(prefix) and name.endswith(suffix)):
                continue
            try:
                epoch = int(name[len(prefix) : -len(suffix)])
            except ValueError:
                continue
            if epoch not in keep:
                os.remove(os.path.join(self._dir, name))
                removed += 1
        return removed


#: T1 (S7 SpotCheck) privacy budget: the maximum number of raw training
#: records ONE audit may reveal to the committee, across all audited steps.
#:
#: This is a REAL bound, not the documented one. `docs/FLPOW_SECURITY.md`
#: originally promised "<= 64 records" by reusing the legacy
#: `AUDIT_SAMPLE_SIZE`, but the deployed audit reveals
#: `AuditedStepsPerRound x batch_size` records — with 3 steps and a batch of
#: 64 that is 192, three times the promise. The product cannot be shrunk
#: below one full batch per step without breaking check 4: re-executing an
#: optimizer step requires the WHOLE batch that produced it, not a sample of
#: it. So the honest move is to bound the real quantity and say what it is.
#:
#: Enforced in two places, deliberately. The worker refuses to BUILD an
#: over-budget reveal (that is the only place the leak can actually be
#: prevented — once published, the records are out), and the auditor
#: REJECTS one (which makes a worker that ignores the cap fail its audit
#: instead of quietly leaking more than the tier promised).
MAX_AUDIT_RECORDS_PER_ROUND = 256
