"""FL-005 masked-payload Merkle commitment and proof tests."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

import pytest

from flchain_fl.payload_manifest import (
    PAYLOAD_CHUNK_DOMAIN,
    PayloadManifest,
    build_payload_manifest,
    payload_chunk_hash,
    payload_leaf_hash,
    payload_leaf_payload,
    payload_merkle_proof,
    payload_merkle_root,
    payload_proof_depth,
    verify_payload_chunk,
)

CONTEXT = {
    "protocol_version": 4,
    "task_id": 0x0102030405060708,
    "epoch": 0x0A0B0C0D,
    "shard_index": 0x1234,
    "vector_len": 0x01020304,
}
CHUNKS = [
    b"\x00",
    b"\x01\x02\x03",
    b"\xff\x00\xaa\x55",
    b"FLChain masked chunk",
    bytes(range(16)),
]
GOLDEN = json.loads(
    (Path(__file__).parent / "vectors" / "payload_chunks_v4.json").read_text()
)


def _verify(
    manifest: PayloadManifest,
    chunks: list[bytes],
    index: int,
    **changes: object,
) -> bool:
    fields: dict[str, object] = {
        "root": manifest.root,
        "chunk": chunks[index],
        "proof": manifest.proof(index),
        **CONTEXT,
        "total_chunks": len(chunks),
        "chunk_index": index,
    }
    fields.update(changes)
    return verify_payload_chunk(**fields)  # type: ignore[arg-type]


@pytest.mark.parametrize("chunk_count", [1, 2, 3, 5])
def test_roots_and_every_proof_verify_for_supported_tree_shapes(chunk_count: int):
    chunks = CHUNKS[:chunk_count]
    manifest = build_payload_manifest(chunks, **CONTEXT)

    assert manifest.total_chunks == chunk_count
    assert manifest.root == payload_merkle_root(chunks, **CONTEXT)
    assert len(manifest.root) == 32
    for index, chunk in enumerate(chunks):
        proof = payload_merkle_proof(chunks, index, **CONTEXT)
        assert proof == manifest.proof(index)
        assert len(proof) == payload_proof_depth(chunk_count)
        assert manifest.verify_chunk(index, chunk, proof)
        assert _verify(manifest, chunks, index)


def test_leaf_encoding_is_fixed_width_big_endian_and_domain_separated():
    chunk_hash = payload_chunk_hash(CHUNKS[0])
    payload = payload_leaf_payload(
        **CONTEXT,
        total_chunks=len(CHUNKS),
        chunk_index=3,
        chunk_hash=chunk_hash,
    )
    expected = b"".join(
        (
            PAYLOAD_CHUNK_DOMAIN,
            CONTEXT["protocol_version"].to_bytes(4, "big"),
            CONTEXT["task_id"].to_bytes(8, "big"),
            CONTEXT["epoch"].to_bytes(4, "big"),
            CONTEXT["shard_index"].to_bytes(2, "big"),
            CONTEXT["vector_len"].to_bytes(4, "big"),
            len(CHUNKS).to_bytes(4, "big"),
            (3).to_bytes(4, "big"),
            chunk_hash,
        )
    )
    assert payload == expected
    assert (
        payload_leaf_hash(
            **CONTEXT,
            total_chunks=len(CHUNKS),
            chunk_index=3,
            chunk_hash=chunk_hash,
        )
        == hashlib.sha256(b"\x00" + len(payload).to_bytes(8, "big") + payload).digest()
    )


def test_reordering_or_substituting_chunks_changes_root_and_breaks_proofs():
    manifest = build_payload_manifest(CHUNKS, **CONTEXT)
    reordered = [CHUNKS[1], CHUNKS[0], *CHUNKS[2:]]
    substituted = [*CHUNKS]
    substituted[2] = b"tampered masked chunk"

    assert payload_merkle_root(reordered, **CONTEXT) != manifest.root
    assert payload_merkle_root(substituted, **CONTEXT) != manifest.root
    assert not _verify(manifest, substituted, 2)
    # A proof is position-bound: moving a real chunk and its path does not
    # make it valid at a different index.
    assert not _verify(
        manifest,
        CHUNKS,
        0,
        chunk=CHUNKS[1],
        proof=manifest.proof(1),
    )


@pytest.mark.parametrize(
    ("field", "wrong"),
    [
        ("protocol_version", CONTEXT["protocol_version"] + 1),
        ("task_id", CONTEXT["task_id"] + 1),
        ("epoch", CONTEXT["epoch"] + 1),
        ("shard_index", CONTEXT["shard_index"] + 1),
        ("vector_len", CONTEXT["vector_len"] + 1),
        ("total_chunks", len(CHUNKS) + 1),
        ("chunk_index", 1),
    ],
)
def test_proof_rejects_context_count_and_index_changes(field: str, wrong: int):
    manifest = build_payload_manifest(CHUNKS, **CONTEXT)
    assert not _verify(manifest, CHUNKS, 0, **{field: wrong})


def test_malformed_or_modified_proofs_fail_closed():
    manifest = build_payload_manifest(CHUNKS, **CONTEXT)
    proof = manifest.proof(4)
    modified = [*proof]
    modified[0] = bytes([modified[0][0] ^ 1]) + modified[0][1:]

    assert not _verify(manifest, CHUNKS, 4, proof=modified)
    assert not _verify(manifest, CHUNKS, 4, proof=proof[:-1])
    assert not _verify(manifest, CHUNKS, 4, proof=[*proof, b"\x00" * 32])
    assert not _verify(manifest, CHUNKS, 4, proof=[b"short", *proof[1:]])
    assert not _verify(manifest, CHUNKS, 4, proof=None)
    assert not _verify(manifest, CHUNKS, 4, root=b"short")

    # In a five-leaf tree, index 4 is unpaired at the leaf level and again at
    # the next level.  Both proof siblings must be the current node itself.
    assert proof[0] == payload_leaf_hash(
        **CONTEXT,
        total_chunks=5,
        chunk_index=4,
        chunk_hash=payload_chunk_hash(CHUNKS[4]),
    )
    assert proof[1] == hashlib.sha256(b"\x01" + proof[0] + proof[0]).digest()


def test_verifier_enforces_duplicate_last_rule_even_for_self_consistent_fake_root():
    manifest = build_payload_manifest(CHUNKS, **CONTEXT)
    proof = manifest.proof(4)
    leaf = proof[0]
    arbitrary_sibling = b"\xa5" * 32

    # Construct the root a generic direction-only Merkle verifier would reach
    # from a non-canonical first sibling.  The declared five-leaf tree requires
    # leaf 4 to be paired with itself, so our count-aware verifier rejects this
    # path even though ``fake_root`` is internally consistent with it.
    noncanonical_parent = hashlib.sha256(b"\x01" + leaf + arbitrary_sibling).digest()
    duplicated_parent = hashlib.sha256(
        b"\x01" + noncanonical_parent + noncanonical_parent
    ).digest()
    fake_root = hashlib.sha256(b"\x01" + proof[2] + duplicated_parent).digest()
    assert not _verify(
        manifest,
        CHUNKS,
        4,
        root=fake_root,
        proof=[arbitrary_sibling, noncanonical_parent, proof[2]],
    )


def test_empty_manifest_and_invalid_generation_inputs_are_rejected():
    with pytest.raises(ValueError, match="at least 1"):
        build_payload_manifest([], **CONTEXT)
    with pytest.raises(TypeError, match="chunks"):
        build_payload_manifest(["not bytes"], **CONTEXT)  # type: ignore[list-item]
    with pytest.raises(ValueError, match="32 bytes"):
        PayloadManifest(**CONTEXT, chunk_hashes=(b"short",))
    with pytest.raises(ValueError, match="less than"):
        payload_leaf_payload(
            **CONTEXT,
            total_chunks=1,
            chunk_index=1,
            chunk_hash=b"\x00" * 32,
        )


@pytest.mark.parametrize(
    ("field", "wrong"),
    [
        ("protocol_version", -1),
        ("protocol_version", 1 << 32),
        ("task_id", 1 << 64),
        ("epoch", 1 << 32),
        ("shard_index", 1 << 16),
        ("vector_len", 1 << 32),
        ("protocol_version", True),
        ("task_id", 1.0),
    ],
)
def test_all_context_integers_are_strictly_range_checked(field: str, wrong: object):
    context: dict[str, object] = {**CONTEXT, field: wrong}
    expected = TypeError if isinstance(wrong, (bool, float)) else ValueError
    with pytest.raises(expected):
        build_payload_manifest(CHUNKS, **context)  # type: ignore[arg-type]


def test_verifier_returns_false_for_untrusted_range_type_and_index_errors():
    manifest = build_payload_manifest(CHUNKS, **CONTEXT)
    assert not _verify(manifest, CHUNKS, 0, total_chunks=0)
    assert not _verify(manifest, CHUNKS, 0, total_chunks=1 << 32)
    assert not _verify(manifest, CHUNKS, 0, chunk_index=-1)
    assert not _verify(manifest, CHUNKS, 0, chunk_index=len(CHUNKS))
    assert not _verify(manifest, CHUNKS, 0, epoch=True)


def test_v4_golden_vector_is_byte_exact_and_self_verifying():
    assert GOLDEN["domain"] == PAYLOAD_CHUNK_DOMAIN.decode("ascii")
    context = {
        name: GOLDEN[name]
        for name in (
            "protocol_version",
            "task_id",
            "epoch",
            "shard_index",
            "vector_len",
        )
    }
    chunks = [bytes.fromhex(entry["chunk_hex"]) for entry in GOLDEN["chunks"]]
    manifest = build_payload_manifest(chunks, **context)
    assert GOLDEN["total_chunks"] == len(chunks)
    assert manifest.root.hex() == GOLDEN["root"]

    for index, entry in enumerate(GOLDEN["chunks"]):
        digest = payload_chunk_hash(chunks[index])
        payload = payload_leaf_payload(
            **context,
            total_chunks=len(chunks),
            chunk_index=index,
            chunk_hash=digest,
        )
        leaf = payload_leaf_hash(
            **context,
            total_chunks=len(chunks),
            chunk_index=index,
            chunk_hash=digest,
        )
        assert entry["index"] == index
        assert digest.hex() == entry["chunk_hash"]
        assert payload.hex() == entry["leaf_payload"]
        assert leaf.hex() == entry["leaf_hash"]
        assert [node.hex() for node in manifest.proof(index)] == entry["proof"]
        assert manifest.verify_chunk(
            index,
            chunks[index],
            [bytes.fromhex(node) for node in entry["proof"]],
        )
