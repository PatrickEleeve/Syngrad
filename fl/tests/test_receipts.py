"""M4 receipt digests + bounded local receipt store (import-light)."""

import pytest

from flchain_fl.receipts import (
    PROPOSAL_BINDING_DOMAIN,
    RECEIPT_DOMAIN,
    SCOPE_CHUNK,
    SCOPE_OPENING,
    Receipt,
    ReceiptStore,
    blake2_256,
    proposal_binding_hash,
    receipt_digest,
)


def test_receipt_digest_matches_rust_golden_vector():
    # Locked against chain/pallets/aggregation tests
    # (m4_digest_layouts_match_python_golden_vectors). V2 layout since
    # spec 21: shard_index (u16 LE) sits between task_id and round_id.
    digest = receipt_digest(
        bytes(range(32)), 7, 3, 2, SCOPE_CHUNK, 5, bytes([0xAA]) * 32, shard_index=1
    )
    assert digest.hex() == "bcc14ff18214924ec497fe7a22726e3020adfe353e6ed25d2560aaec91427bd6"
    # The shard defaults to 0 (legacy single-shard rounds) and separates
    # digests across concurrent shard rounds.
    assert digest != receipt_digest(bytes(range(32)), 7, 3, 2, SCOPE_CHUNK, 5, bytes([0xAA]) * 32)


def test_proposal_binding_hash_matches_rust_golden_vector():
    digest = proposal_binding_hash(
        bytes([1]) * 32,
        bytes([2]) * 32,
        bytes([3]) * 32,
        bytes([4]) * 32,
        b"bafy-checkpoint",
        bytes([5]) * 32,
    )
    assert digest.hex() == "8d6bf5a10fa7e2ef16ad80060e90f53a11e3c43c1b7bdfdd88b3c86f8f21a92f"


def test_receipt_digest_is_domain_separated_and_field_sensitive():
    base = receipt_digest(b"\x01" * 32, 1, 2, 3, SCOPE_CHUNK, 4, b"\x05" * 32)
    assert base != receipt_digest(b"\x02" * 32, 1, 2, 3, SCOPE_CHUNK, 4, b"\x05" * 32)
    assert base != receipt_digest(b"\x01" * 32, 9, 2, 3, SCOPE_CHUNK, 4, b"\x05" * 32)
    assert base != receipt_digest(b"\x01" * 32, 1, 9, 3, SCOPE_CHUNK, 4, b"\x05" * 32)
    assert base != receipt_digest(b"\x01" * 32, 1, 2, 9, SCOPE_CHUNK, 4, b"\x05" * 32)
    assert base != receipt_digest(b"\x01" * 32, 1, 2, 3, SCOPE_OPENING, 4, b"\x05" * 32)
    assert base != receipt_digest(b"\x01" * 32, 1, 2, 3, SCOPE_CHUNK, 9, b"\x05" * 32)
    assert base != receipt_digest(b"\x01" * 32, 1, 2, 3, SCOPE_CHUNK, 4, b"\x06" * 32)
    assert base != receipt_digest(b"\x01" * 32, 1, 2, 3, SCOPE_CHUNK, 4, b"\x05" * 32, shard_index=1)
    # Distinct domains never collide by construction.
    assert RECEIPT_DOMAIN != PROPOSAL_BINDING_DOMAIN
    # Deterministic.
    assert base == receipt_digest(b"\x01" * 32, 1, 2, 3, SCOPE_CHUNK, 4, b"\x05" * 32)


def test_receipt_digest_validates_inputs():
    with pytest.raises(ValueError):
        receipt_digest(b"\x01" * 31, 1, 2, 3, SCOPE_CHUNK, 4, b"\x05" * 32)
    with pytest.raises(ValueError):
        receipt_digest(b"\x01" * 32, 1, 2, 3, SCOPE_CHUNK, 4, b"\x05" * 31)
    with pytest.raises(ValueError):
        receipt_digest(b"\x01" * 32, 1, 2, 3, 7, 4, b"\x05" * 32)
    with pytest.raises(ValueError):
        proposal_binding_hash(b"\x01" * 31, b"\x02" * 32, b"\x03" * 32, b"\x04" * 32, b"", b"\x05" * 32)


def test_blake2_256_is_substrate_flavored():
    # 32-byte blake2b, not sha256.
    assert len(blake2_256(b"x")) == 32
    import hashlib

    assert blake2_256(b"x") == hashlib.blake2b(b"x", digest_size=32).digest()


def _receipt(index: int) -> Receipt:
    return Receipt(
        worker_id="worker-0",
        task_id=0,
        epoch=4,
        round_id=4,
        attempt=1,
        scope=SCOPE_CHUNK,
        index=index,
        payload_hash="aa" * 32,
        signature="bb" * 64,
        signer="cc" * 32,
    )


def test_receipt_store_roundtrip_and_bound(tmp_path):
    store = ReceiptStore(str(tmp_path), max_records=5)
    for index in range(8):
        store.append(_receipt(index))
    receipts = store.load()
    # Bounded: only the newest max_records survive, order preserved.
    assert len(receipts) == 5
    assert [r.index for r in receipts] == [3, 4, 5, 6, 7]
    assert receipts[0].payload_hash == "aa" * 32
    assert receipts[0].signature == "bb" * 64
    assert len(store) == 5


def test_receipt_store_tolerates_torn_writes(tmp_path):
    store = ReceiptStore(str(tmp_path), max_records=10)
    store.append(_receipt(1))
    with open(store.path, "a", encoding="utf-8") as handle:
        handle.write('{"torn": \n')
    store.append(_receipt(2))
    assert [r.index for r in store.load()] == [1, 2]


def test_receipt_store_rejects_zero_bound(tmp_path):
    with pytest.raises(ValueError):
        ReceiptStore(str(tmp_path), max_records=0)
