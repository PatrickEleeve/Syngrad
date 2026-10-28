"""V2.1 cross-language golden vectors (spec 12 / M3).

Recomputes every value in `fl/tests/vectors/v21_golden.json` from the Python
primitives and asserts byte-for-byte equality. The Rust twin
(`chain/pallets/aggregation/src/tests.rs::v21_golden_vectors_match_python`)
asserts the identical constants against the on-chain verifier, locking the
leaf/tree/coordinate/sketch byte-level spec across languages.

Torch-free: runs on the host interpreter.
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

from flchain_fl.round_context import RoundContext
from flchain_fl.sketch import (
    I128_MAX,
    aggregate_sketch_hash,
    aggregate_sketches_wrapped,
    coordinate_merkle_proof,
    coordinate_merkle_root,
    derive_opening_seed,
    derive_signed_coordinates,
    verify_coordinate_opening,
    wrap_i128,
)

GOLDEN = json.loads(
    (Path(__file__).parent / "vectors" / "v21_golden.json").read_text()
)


def _ctx() -> RoundContext:
    fields = GOLDEN["round_context"]
    return RoundContext(
        protocol_version=fields["protocol_version"],
        genesis_hash=bytes.fromhex(fields["genesis_hash"]),
        task_id=fields["task_id"],
        round_id=fields["round_id"],
        attempt=fields["attempt"],
        shard_id=fields["shard_id"],
        model_hash=bytes.fromhex(fields["model_hash"]),
        params_id=bytes.fromhex(fields["params_id"]),
        verification_profile=fields["verification_profile"],
    )


def test_round_context_scale_encoding_and_hash_match_golden():
    ctx = _ctx()
    assert ctx.encode().hex() == GOLDEN["round_ctx_scale"]
    assert ctx.hash().hex() == GOLDEN["round_ctx_hash"]


def test_opening_seed_and_coordinates_match_golden():
    seed = derive_opening_seed(
        bytes.fromhex(GOLDEN["round_seed"]), bytes.fromhex(GOLDEN["round_ctx_hash"])
    )
    assert seed.hex() == GOLDEN["opening_seed"]
    coords = derive_signed_coordinates(seed, GOLDEN["vector_len"], GOLDEN["sketch_dim"])
    assert [{"index": c.index, "sign": c.sign} for c in coords] == GOLDEN["coordinates"]


def test_update_roots_openings_and_sketches_match_golden():
    seed = bytes.fromhex(GOLDEN["opening_seed"])
    coords = derive_signed_coordinates(seed, GOLDEN["vector_len"], GOLDEN["sketch_dim"])
    sketches = []
    for worker, entry in GOLDEN["workers"].items():
        values = entry["values"]
        salts = [bytes.fromhex(salt) for salt in entry["salts"]]
        # Salt derivation is itself pinned (generator recipe).
        for index, salt in enumerate(salts):
            assert (
                salt
                == hashlib.sha256(
                    f"flchain-v21-golden:{worker}:{index}".encode()
                ).digest()[:16]
            )
        root = coordinate_merkle_root(values, salts)
        assert root.hex() == entry["update_root"]

        sketch = [c.sign * values[c.index] for c in coords]
        assert sketch == entry["sketch_values"]
        sketches.append(sketch)

        for opening, coord in zip(entry["openings"], coords):
            assert opening["index"] == coord.index
            proof = coordinate_merkle_proof(values, salts, coord.index)
            assert [node.hex() for node in proof] == opening["proof"]
            assert verify_coordinate_opening(
                root,
                coord.index,
                opening["value"],
                salts[coord.index],
                proof,
                vector_len=len(values),
            )

    aggregate = aggregate_sketches_wrapped(sketches)
    assert aggregate == GOLDEN["aggregate_sketch"]
    assert aggregate_sketch_hash(aggregate).hex() == GOLDEN["aggregate_sketch_hash"]


def test_tampered_openings_are_rejected():
    entry = GOLDEN["workers"]["worker_a"]
    values = entry["values"]
    salts = [bytes.fromhex(salt) for salt in entry["salts"]]
    root = coordinate_merkle_root(values, salts)
    opening = entry["openings"][0]
    index = opening["index"]
    value = opening["value"]
    salt = salts[index]
    proof = [bytes.fromhex(node) for node in opening["proof"]]
    n = len(values)

    assert verify_coordinate_opening(root, index, value, salt, proof, vector_len=n)
    # Wrong value / salt / path / index / root each fail.
    assert not verify_coordinate_opening(root, index, value + 1, salt, proof, vector_len=n)
    assert not verify_coordinate_opening(root, index, value, b"\x00" + salt[1:], proof, vector_len=n)
    bad_proof = [bytes([proof[0][0] ^ 1]) + proof[0][1:]] + proof[1:]
    assert not verify_coordinate_opening(root, index, value, salt, bad_proof, vector_len=n)
    assert not verify_coordinate_opening(root, index ^ 1, value, salt, proof, vector_len=n)
    bad_root = bytes([root[0] ^ 1]) + root[1:]
    assert not verify_coordinate_opening(bad_root, index, value, salt, proof, vector_len=n)


def test_i128_wrapping_matches_twos_complement():
    assert wrap_i128(I128_MAX) == I128_MAX
    assert wrap_i128(I128_MAX + 1) == -(I128_MAX + 1)  # i128::MIN
    assert wrap_i128(-(I128_MAX + 1) - 1) == I128_MAX  # wraps below MIN
    assert aggregate_sketches_wrapped([[I128_MAX], [1]]) == [-(I128_MAX + 1)]
    # The aggregate hash encodes wrapped sums as 16-byte BE two's complement.
    digest = aggregate_sketch_hash([I128_MAX + 1])
    expected = hashlib.sha256(
        b"flchain-v2-aggregate-sketch-v1"
        + (-(I128_MAX + 1)).to_bytes(16, "big", signed=True)
    ).digest()
    assert digest == expected


def test_opening_seed_input_validation():
    import pytest

    with pytest.raises(ValueError):
        derive_opening_seed(b"\x00" * 31, b"\x00" * 32)
    with pytest.raises(ValueError):
        derive_opening_seed(b"\x00" * 32, b"\x00" * 31)
