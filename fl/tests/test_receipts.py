"""Submission receipt digests + bounded local receipt store (import-light)."""

import os
import stat

import pytest

from flchain_fl.receipts import (
    COMPLETION_RECEIPT_INDEX,
    COMPLETION_RECEIPT_PROTOCOL_VERSION,
    PROPOSAL_BINDING_DOMAIN,
    RECEIPT_DOMAIN,
    RECEIPT_V3_DOMAIN,
    SCOPE_CHUNK,
    SCOPE_OPENING,
    Receipt,
    ReceiptStore,
    blake2_256,
    completion_receipt_digest,
    conflict_evidence_digest,
    proposal_binding_hash,
    receipt_digest,
    receipt_digest_v3,
    receipt_preimage_v3,
)


def test_receipt_digest_matches_rust_golden_vector():
    # Locked against chain/pallets/aggregation tests
    # (m4_digest_layouts_match_python_golden_vectors). V2 layout since
    # spec 21: shard_index (u16 LE) sits between task_id and round_id.
    digest = receipt_digest(
        bytes(range(32)), 7, 3, 2, SCOPE_CHUNK, 5, bytes([0xAA]) * 32, shard_index=1
    )
    assert (
        digest.hex()
        == "bcc14ff18214924ec497fe7a22726e3020adfe353e6ed25d2560aaec91427bd6"
    )
    # The shard defaults to 0 (legacy single-shard rounds) and separates
    # digests across concurrent shard rounds.
    assert digest != receipt_digest(
        bytes(range(32)), 7, 3, 2, SCOPE_CHUNK, 5, bytes([0xAA]) * 32
    )


def test_proposal_binding_hash_matches_rust_golden_vector():
    digest = proposal_binding_hash(
        bytes([1]) * 32,
        bytes([2]) * 32,
        bytes([3]) * 32,
        bytes([4]) * 32,
        b"bafy-checkpoint",
        bytes([5]) * 32,
    )
    assert (
        digest.hex()
        == "8d6bf5a10fa7e2ef16ad80060e90f53a11e3c43c1b7bdfdd88b3c86f8f21a92f"
    )


def test_conflict_evidence_digest_matches_rust_golden_vector():
    # Locked against chain/pallets/aggregation tests
    # (m4_digest_layouts_match_python_golden_vectors). spec 45: the verified
    # message is bound to the challenged attempt's RoundContext hash, so an
    # everyday receipt signature cannot be replayed as equivocation evidence.
    digest = conflict_evidence_digest(bytes(range(32)), bytes([0xAB]) * 32)
    assert (
        digest.hex()
        == "130a5ae4abc3fa70baeace53451cee0d8e4ff4e54cc381460a9023ccc6dfc6ac"
    )
    assert digest != conflict_evidence_digest(bytes(range(32)), bytes([0xAC]) * 32)
    assert digest != conflict_evidence_digest(bytes([9]) * 32, bytes([0xAB]) * 32)


def test_receipt_digest_is_domain_separated_and_field_sensitive():
    base = receipt_digest(b"\x01" * 32, 1, 2, 3, SCOPE_CHUNK, 4, b"\x05" * 32)
    assert base != receipt_digest(b"\x02" * 32, 1, 2, 3, SCOPE_CHUNK, 4, b"\x05" * 32)
    assert base != receipt_digest(b"\x01" * 32, 9, 2, 3, SCOPE_CHUNK, 4, b"\x05" * 32)
    assert base != receipt_digest(b"\x01" * 32, 1, 9, 3, SCOPE_CHUNK, 4, b"\x05" * 32)
    assert base != receipt_digest(b"\x01" * 32, 1, 2, 9, SCOPE_CHUNK, 4, b"\x05" * 32)
    assert base != receipt_digest(b"\x01" * 32, 1, 2, 3, SCOPE_OPENING, 4, b"\x05" * 32)
    assert base != receipt_digest(b"\x01" * 32, 1, 2, 3, SCOPE_CHUNK, 9, b"\x05" * 32)
    assert base != receipt_digest(b"\x01" * 32, 1, 2, 3, SCOPE_CHUNK, 4, b"\x06" * 32)
    assert base != receipt_digest(
        b"\x01" * 32, 1, 2, 3, SCOPE_CHUNK, 4, b"\x05" * 32, shard_index=1
    )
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
        proposal_binding_hash(
            b"\x01" * 31, b"\x02" * 32, b"\x03" * 32, b"\x04" * 32, b"", b"\x05" * 32
        )


def test_receipt_v3_canonical_preimage_and_golden_digest():
    worker = bytes(range(32))
    payload_root = bytes(range(32, 64))
    chunk_hash = bytes([0xA5]) * 32
    preimage = receipt_preimage_v3(
        4,
        worker,
        0x0102030405060708,
        0x090A,
        0x0B0C0D0E,
        0x0F101112,
        SCOPE_CHUNK,
        payload_root,
        0x13141516,
        chunk_hash,
    )
    assert preimage == (
        RECEIPT_V3_DOMAIN
        + bytes.fromhex("04000000")
        + worker
        + bytes.fromhex("0807060504030201")
        + bytes.fromhex("0a09")
        + bytes.fromhex("0e0d0c0b")
        + bytes.fromhex("1211100f")
        + b"\x00"
        + payload_root
        + bytes.fromhex("16151413")
        + chunk_hash
    )
    assert (
        receipt_digest_v3(
            4,
            worker,
            0x0102030405060708,
            0x090A,
            0x0B0C0D0E,
            0x0F101112,
            SCOPE_CHUNK,
            payload_root,
            0x13141516,
            chunk_hash,
        ).hex()
        == "b6bb003b0ee80ff389e1a836cc5a3e60cdd4612c4d871f86aec5590ef8addc8f"
    )


@pytest.mark.parametrize(
    ("position", "value", "error"),
    [
        (0, True, TypeError),
        (0, -1, ValueError),
        (0, 1 << 32, ValueError),
        (2, "1", TypeError),
        (2, -1, ValueError),
        (2, 1 << 64, ValueError),
        (3, 1 << 16, ValueError),
        (4, 1 << 32, ValueError),
        (5, 1 << 32, ValueError),
        (6, 7, ValueError),
        (8, 1 << 32, ValueError),
    ],
)
def test_receipt_v3_rejects_noncanonical_integers(position, value, error):
    values = [
        4,
        b"\x01" * 32,
        1,
        2,
        3,
        4,
        SCOPE_CHUNK,
        b"\x02" * 32,
        5,
        b"\x03" * 32,
    ]
    values[position] = value
    with pytest.raises(error):
        receipt_preimage_v3(*values)


@pytest.mark.parametrize("position", [1, 7, 9])
def test_receipt_v3_rejects_wrong_length_and_mutable_crypto_fields(position):
    values = [
        4,
        b"\x01" * 32,
        1,
        2,
        3,
        4,
        SCOPE_CHUNK,
        b"\x02" * 32,
        5,
        b"\x03" * 32,
    ]
    values[position] = b"\x00" * 31
    with pytest.raises(ValueError):
        receipt_preimage_v3(*values)
    values[position] = bytearray(32)
    with pytest.raises(TypeError):
        receipt_preimage_v3(*values)


def test_receipt_v3_is_field_sensitive_and_v2_stays_verifiable():
    values = [
        4,
        b"\x01" * 32,
        1,
        2,
        3,
        4,
        SCOPE_CHUNK,
        b"\x02" * 32,
        5,
        b"\x03" * 32,
    ]
    base = receipt_digest_v3(*values)
    for position in range(len(values)):
        mutated = list(values)
        if position in (1, 7, 9):
            mutated[position] = (
                bytes([mutated[position][0] ^ 1]) + mutated[position][1:]
            )
        elif position == 6:
            mutated[position] = SCOPE_OPENING
        else:
            mutated[position] += 1
        assert receipt_digest_v3(*mutated) != base
    assert RECEIPT_DOMAIN == b"FLCHAIN-AGG-RECEIPT-V2"
    assert RECEIPT_V3_DOMAIN != RECEIPT_DOMAIN
    assert (
        receipt_digest(
            bytes(range(32)), 7, 3, 2, SCOPE_CHUNK, 5, bytes([0xAA]) * 32, shard_index=1
        ).hex()
        == "bcc14ff18214924ec497fe7a22726e3020adfe353e6ed25d2560aaec91427bd6"
    )


def test_completion_receipt_v14_golden_and_reserved_layout():
    worker = bytes(range(32))
    payload_root = bytes(range(32, 64))
    masked_payload_hash = b"\xa6" * 32
    digest = completion_receipt_digest(
        worker,
        0x0102030405060708,
        0x090A,
        0x0B0C0D0E,
        0x0F101112,
        payload_root,
        masked_payload_hash,
    )
    assert (
        digest.hex()
        == "ee3ed310f95b73e42a83c0d6e40fdc38a293298b438f2bdc45303f6b8d34f05e"
    )
    assert COMPLETION_RECEIPT_PROTOCOL_VERSION == 14
    assert COMPLETION_RECEIPT_INDEX == (1 << 32) - 1
    assert digest == receipt_digest_v3(
        14,
        worker,
        0x0102030405060708,
        0x090A,
        0x0B0C0D0E,
        0x0F101112,
        SCOPE_CHUNK,
        payload_root,
        0xFFFFFFFF,
        masked_payload_hash,
    )
    # Cross-language Rust twin (chain/pallets/aggregation/src/tests.rs) at v14.
    assert (
        completion_receipt_digest(
            worker,
            0x0102030405060708,
            0x090A,
            0x0B0C0D0E,
            0x0F101112,
            payload_root,
            b"\x5a" * 32,
        ).hex()
        == "08fa05c41f1cba1c7b2f54140d38a8a5acc8aded26aefe60b4872829e28b99bf"
    )
    # Historical protocol-8 layout remains byte-for-byte unchanged.
    assert (
        receipt_digest_v3(
            8,
            worker,
            0x0102030405060708,
            0x090A,
            0x0B0C0D0E,
            0x0F101112,
            SCOPE_CHUNK,
            payload_root,
            0xFFFFFFFF,
            masked_payload_hash,
        ).hex()
        == "1bcf39662ab1ee934edb30a9e211635d501e0273b38b5be0e125ffb1fa762eac"
    )


def test_completion_receipt_is_field_sensitive_and_not_a_transport_receipt():
    values = [
        b"\x01" * 32,
        1,
        2,
        3,
        4,
        b"\x05" * 32,
        b"\x06" * 32,
    ]
    base = completion_receipt_digest(*values)
    for position in range(len(values)):
        mutated = list(values)
        if position in (0, 5, 6):
            mutated[position] = (
                bytes([mutated[position][0] ^ 1]) + mutated[position][1:]
            )
        else:
            mutated[position] += 1
        assert completion_receipt_digest(*mutated) != base

    # Current protocol-5 per-chunk receipts remain transport ACKs with their
    # real chunk index; they cannot alias the reserved v6 completion digest.
    assert base != receipt_digest_v3(
        5,
        values[0],
        values[1],
        values[2],
        values[3],
        values[4],
        SCOPE_CHUNK,
        values[5],
        0,
        values[6],
    )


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


def _completion_receipt(
    *,
    task_id: int = 7,
    epoch: int = 9,
    protocol_version: int = COMPLETION_RECEIPT_PROTOCOL_VERSION,
) -> Receipt:
    return Receipt(
        worker_id="worker-complete",
        task_id=task_id,
        epoch=epoch,
        round_id=11,
        attempt=2,
        shard_index=3,
        scope=SCOPE_CHUNK,
        index=COMPLETION_RECEIPT_INDEX,
        payload_hash="dd" * 32,
        signature="ee" * 64,
        signer="ff" * 32,
        protocol_version=protocol_version,
        payload_root="cc" * 32,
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


def test_receipt_store_fsyncs_append_before_return(tmp_path, monkeypatch):
    fsynced: list[int] = []
    monkeypatch.setattr(os, "fsync", lambda fd: fsynced.append(fd))
    ReceiptStore(str(tmp_path)).append(_receipt(1))
    assert fsynced


def test_receipt_store_preserves_v3_binding_and_loads_v2_records(tmp_path):
    store = ReceiptStore(str(tmp_path), max_records=5)
    v3 = _receipt(1)
    v3.protocol_version = 4
    v3.payload_root = "dd" * 32
    store.append(v3)
    [loaded] = store.load()
    assert loaded.protocol_version == 4
    assert loaded.payload_root == "dd" * 32

    # Historical JSON-lines do not contain the appended v3 fields. Dataclass
    # defaults preserve their V2 interpretation instead of inventing a root.
    historical = Receipt.from_json(
        '{"worker_id":"old","task_id":1,"epoch":2,"round_id":3,'
        '"attempt":4,"scope":0,"index":5,"payload_hash":"aa"}'
    )
    assert historical.protocol_version == 0
    assert historical.payload_root == ""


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


def test_completion_receipt_survives_small_bound_and_restart(tmp_path):
    store = ReceiptStore(str(tmp_path), max_records=2)
    store.append(_receipt(0))
    store.append(_completion_receipt())
    for index in range(1, 6):
        store.append(_receipt(index))

    loaded = store.load()
    assert [receipt.index for receipt in loaded] == [
        COMPLETION_RECEIPT_INDEX,
        4,
        5,
    ]

    restarted = ReceiptStore(str(tmp_path), max_records=2)
    assert [receipt.index for receipt in restarted.load()] == [
        COMPLETION_RECEIPT_INDEX,
        4,
        5,
    ]


def test_exact_completion_retries_are_idempotent_across_restart(tmp_path):
    store = ReceiptStore(str(tmp_path), max_records=1)
    completion = _completion_receipt()
    for _ in range(4):
        store.append(completion)

    restarted = ReceiptStore(str(tmp_path), max_records=1)
    restarted.append(completion)
    assert restarted.load() == [completion]


def test_completion_receipts_from_distinct_attempts_are_retained(tmp_path):
    store = ReceiptStore(str(tmp_path), max_records=1)
    first = _completion_receipt()
    second = _completion_receipt()
    second.attempt += 1
    store.append(first)
    store.append(second)

    assert [(receipt.round_id, receipt.attempt) for receipt in store.load()] == [
        (11, 2),
        (11, 3),
    ]


def test_completion_prune_is_exact_task_epoch_and_positive_settlement(tmp_path):
    store = ReceiptStore(str(tmp_path), max_records=1)
    store.append(_completion_receipt(task_id=7, epoch=9))
    store.append(_completion_receipt(task_id=8, epoch=9))
    store.append(_receipt(1))
    calls: list[tuple[int, int]] = []

    removed = store.prune_settled_completion_receipts(
        lambda task_id, epoch: (
            calls.append((task_id, epoch)) or (task_id == 7 and epoch == 9)
        )
    )

    assert removed == 1
    assert calls == [(7, 9), (8, 9)]
    assert [(receipt.task_id, receipt.epoch) for receipt in store.load()] == [
        (8, 9),
        (0, 4),
    ]


def test_completion_prune_retires_settled_protocol_6_receipts_after_upgrade(
    tmp_path,
):
    # Receipts journaled under protocol 6 stay protected from compaction, so
    # they must remain prunable once finalized or the journal grows forever.
    store = ReceiptStore(str(tmp_path), max_records=1)
    store.append(_completion_receipt(task_id=7, epoch=9, protocol_version=6))
    store.append(_completion_receipt(task_id=8, epoch=9))

    removed = store.prune_settled_completion_receipts(lambda _task, _epoch: True)

    assert removed == 2
    assert store.load() == []


def test_completion_prune_retains_future_protocol_receipts(tmp_path):
    future_version = COMPLETION_RECEIPT_PROTOCOL_VERSION + 1
    store = ReceiptStore(str(tmp_path), max_records=1)
    store.append(_completion_receipt(protocol_version=future_version))

    assert store.prune_settled_completion_receipts(lambda _task, _epoch: True) == 0
    assert [receipt.protocol_version for receipt in store.load()] == [future_version]


@pytest.mark.parametrize("result", [False, None, "yes", 1])
def test_completion_prune_retains_unknown_or_malformed_result(tmp_path, result):
    store = ReceiptStore(str(tmp_path), max_records=1)
    store.append(_completion_receipt())

    assert store.prune_settled_completion_receipts(lambda _task, _epoch: result) == 0
    assert [receipt.index for receipt in store.load()] == [COMPLETION_RECEIPT_INDEX]


def test_completion_prune_retains_reader_error_and_malformed_record(tmp_path):
    store = ReceiptStore(str(tmp_path), max_records=1)
    completion = _completion_receipt()
    completion.task_id = "7"  # type: ignore[assignment] - corrupt journal fixture
    store.append(completion)
    for index in range(3):
        store.append(_receipt(index))

    def unavailable(_task_id, _epoch):
        raise ConnectionError("finalized settlement unavailable")

    assert store.prune_settled_completion_receipts(unavailable) == 0
    loaded = store.load()
    assert any(receipt.index == COMPLETION_RECEIPT_INDEX for receipt in loaded)
    assert [
        receipt.index for receipt in loaded if receipt.index != COMPLETION_RECEIPT_INDEX
    ] == [2]


def test_corrupt_journal_blocks_destructive_completion_prune(tmp_path):
    store = ReceiptStore(str(tmp_path), max_records=1)
    store.append(_completion_receipt())
    with open(store.path, "a", encoding="utf-8") as handle:
        handle.write('{"torn":\n')
    store.append(_receipt(1))

    assert store.prune_settled_completion_receipts(lambda _task, _epoch: True) == 0
    assert [receipt.index for receipt in store.load()] == [
        COMPLETION_RECEIPT_INDEX,
        1,
    ]


@pytest.mark.skipif(os.name != "posix", reason="POSIX ownership/mode contract")
def test_receipt_store_enforces_private_permissions(tmp_path):
    directory = tmp_path / "receipts"
    directory.mkdir(mode=0o755)
    store = ReceiptStore(str(directory))
    store.append(_completion_receipt())

    assert stat.S_IMODE(os.stat(directory).st_mode) == 0o700
    assert stat.S_IMODE(os.stat(store.path).st_mode) == 0o600
    assert stat.S_IMODE(os.stat(store.path + ".lock").st_mode) == 0o600
