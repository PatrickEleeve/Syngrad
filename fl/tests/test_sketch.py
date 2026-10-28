import hashlib
import pytest

from flchain_fl.sketch import (
    SketchConfig,
    aggregate_sketches,
    chunk_vector,
    coordinate_merkle_proof,
    coordinate_merkle_root,
    derive_signed_coordinates,
    merkle_proof,
    merkle_root,
    sketch_vector,
    verify_coordinate_opening,
    vector_merkle_root,
    verify_merkle_proof,
    merkle_proof_depth,
    coordinate_leaf_payload,
    _hash_leaf,
    _hash_node,
)


def test_sketch_coordinates_are_deterministic_and_unique():
    seed = b"seed-1"
    coords = derive_signed_coordinates(seed, vector_len=100, count=16)

    assert coords == derive_signed_coordinates(seed, vector_len=100, count=16)
    assert len({coord.index for coord in coords}) == len(coords)
    assert all(coord.sign in {-1, 1} for coord in coords)


def test_sketches_aggregate_elementwise():
    seed = b"aggregate"
    values_a = [1, -2, 3, -4, 5, -6]
    values_b = [6, 5, 4, 3, 2, 1]

    aggregate = [a + b for a, b in zip(values_a, values_b)]
    expected = sketch_vector(aggregate, seed, 4)

    assert aggregate_sketches(
        [
            sketch_vector(values_a, seed, 4),
            sketch_vector(values_b, seed, 4),
        ]
    ) == expected


def test_merkle_proof_verifies_and_detects_tampering():
    values = [10, -20, 30, -40, 50, -60, 70]
    chunks = chunk_vector(values, chunk_size=2)
    root = merkle_root(chunks)
    proof = merkle_proof(chunks, 2)

    assert verify_merkle_proof(root, chunks[2], 2, proof)
    assert not verify_merkle_proof(root, b"tampered", 2, proof)
    assert not verify_merkle_proof(root, chunks[2], 1, proof)


def test_vector_merkle_root_matches_manual_chunks():
    values = [1, 2, 3, 4, 5]
    assert vector_merkle_root(values, chunk_size=2) == merkle_root(
        chunk_vector(values, chunk_size=2)
    )


def test_coordinate_merkle_opening_verifies_selected_value_only():
    values = [10, -20, 30, -40]
    salts = [bytes([index]) * 16 for index in range(len(values))]
    root = coordinate_merkle_root(values, salts)
    proof = coordinate_merkle_proof(values, salts, 2)

    n = len(values)
    assert verify_coordinate_opening(root, 2, 30, salts[2], proof, vector_len=n)
    assert not verify_coordinate_opening(root, 2, 31, salts[2], proof, vector_len=n)
    assert not verify_coordinate_opening(root, 1, 30, salts[2], proof, vector_len=n)


def test_merkle_proof_depth_is_ceil_log2():
    assert [merkle_proof_depth(n) for n in (1, 2, 3, 4, 5, 8, 9, 128, 129)] == [
        0, 1, 2, 2, 3, 3, 4, 7, 8,
    ]
    with pytest.raises(ValueError):
        merkle_proof_depth(0)


@pytest.mark.parametrize("vector_len", range(1, 18))
def test_canonical_openings_verify_and_off_depth_proofs_fail(vector_len):
    values = [index * 7 - 50 for index in range(vector_len)]
    salts = [bytes([index + 1]) * 16 for index in range(vector_len)]
    root = coordinate_merkle_root(values, salts)
    for index in range(vector_len):
        proof = coordinate_merkle_proof(values, salts, index)
        assert len(proof) == merkle_proof_depth(vector_len)
        assert verify_coordinate_opening(
            root, index, values[index], salts[index], proof, vector_len=vector_len
        )
        assert not verify_coordinate_opening(
            root, index, values[index], salts[index], proof + [root], vector_len=vector_len
        )
        if proof:
            assert not verify_coordinate_opening(
                root, index, values[index], salts[index], proof[:-1], vector_len=vector_len
            )
    # Out-of-range index and an invalid vector_len never verify.
    assert not verify_coordinate_opening(root, vector_len, 0, salts[0], [], vector_len=vector_len)
    assert not verify_coordinate_opening(root, 0, values[0], salts[0], [], vector_len=0)


def test_same_index_at_two_depths_cannot_open_two_values():
    # Prover-built tree: root = H(leaf(2, A), H(leaf(2, B), filler)). Under a
    # depth-agnostic verifier index 2 opens to A with one sibling and to B with
    # two (index bits 0 then 1 pick both branches).
    salt = b"\x11" * 16
    leaf_a = _hash_leaf(coordinate_leaf_payload(2, 111, salt))
    leaf_b = _hash_leaf(coordinate_leaf_payload(2, -999, salt))
    filler = hashlib.sha256(b"filler").digest()
    inner = _hash_node(leaf_b, filler)
    root = _hash_node(leaf_a, inner)
    short_proof = [inner]
    long_proof = [filler, leaf_a]

    # vector_len 4 -> depth 2: only one of the two proofs has the right length.
    assert not verify_coordinate_opening(root, 2, 111, salt, short_proof, vector_len=4)
    assert verify_coordinate_opening(root, 2, -999, salt, long_proof, vector_len=4)
    # vector_len 2 -> depth 1, but index 2 is out of range.
    assert not verify_coordinate_opening(root, 2, 111, salt, short_proof, vector_len=2)
    # vector_len 3 -> depth 2; index 2 is the self-paired odd node, so its
    # first sibling must equal itself.
    assert not verify_coordinate_opening(root, 2, -999, salt, long_proof, vector_len=3)
    # Exactly one (index, depth) opening survives for any vector_len.
    for vector_len in range(1, 9):
        opened = [
            value
            for value, proof in ((111, short_proof), (-999, long_proof))
            if verify_coordinate_opening(root, 2, value, salt, proof, vector_len=vector_len)
        ]
        assert len(opened) <= 1


def test_invalid_sketch_config_rejected():
    with pytest.raises(ValueError):
        SketchConfig(sketch_dim=0)


def test_coordinate_derivation_uses_the_chain_iteration_bound():
    # Codex P1: seed=2 / 64-of-64 used to stop at 4*vector_len+64 (321
    # draws) with only 62 indices. The chain bound is 64*target+64.
    seed = (2).to_bytes(32, "big")
    coords = derive_signed_coordinates(seed, vector_len=64, count=64)
    assert len(coords) == 64
    assert len({coord.index for coord in coords}) == 64
