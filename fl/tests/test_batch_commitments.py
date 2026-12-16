"""Spec 57 FL 14 cross-language vectors and finalized worker/leader handoff."""

import copy
import hashlib
import struct
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock

import pytest
from flchain_fl.chain_client import SubstrateRPCClient
from flchain_fl.round_commitment import CommitmentBundle

sr25519 = pytest.importorskip("sr25519")
GENESIS = b"\xab" * 32
VRF = b"\x99" * 32
VECTOR = Path(__file__).resolve().parents[2] / "protocol" / "batch-leaf-v1.hex"


def h(i):
    return bytes([i]) * 32


def encode(c):
    """Independent SCALE reference for this V2 profile, all options present."""
    m = c["vector_meta"]
    d = c["dp_policy"]
    t = c["transcript_meta"]
    assert c["verification_profile"] == "V2Sketch"
    return b"".join(
        (
            bytes.fromhex(c["worker"][2:]),
            struct.pack(
                "<QHIIIQ",
                c["task_id"],
                c["shard_index"],
                c["epoch"],
                c["num_samples"],
                c["num_steps"],
                c["dp_sigma_quantized"],
            ),
            bytes(c["dp_noise_commitment"]),
            bytes(c["vrf_output"]["pre_output"]),
            bytes(c["vrf_output"]["proof"]),
            struct.pack("<Q", c["submitted_at"]),
            bytes(c["model_hash"]),
            b"\x01",
            bytes(c["update_root"]),
            bytes(c["masked_payload_hash"]),
            bytes(c["params_id"]),
            b"\x01",
            struct.pack(
                "<IIH", m["vector_len"], m["chunk_count"], m["quantization_version"]
            ),
            b"\x01",
            bytes(m["payload_root"]),
            b"\x01",
            struct.pack(
                "<IQB",
                d["sample_rate_milli"],
                d["clip_norm_quantized"],
                d["accountant_id"],
            ),
            b"\x01",
            bytes(t["training_commitment"]),
            bytes(t["transcript_root"]),
            struct.pack("<IB", t["num_leaves"], t["scale_log2"]),
        )
    )


def fake_call(*, call_module, call_function, call_params):
    assert call_module == "FlPow"
    if call_function == "submit_commitment":
        args = encode(call_params["commitment"])
    else:
        assert call_function == "submit_commitment_batch"
        leaves = call_params["leaves"]
        args = struct.pack(
            "<QIB", call_params["task_id"], call_params["epoch"], len(leaves) << 2
        )
        for leaf in leaves:
            args += (
                encode(leaf["commitment"])
                + b"\x01"
                + bytes.fromhex(leaf["signature"]["Sr25519"][2:])
            )
    return SimpleNamespace(data=SimpleNamespace(data=b"\x05\x15" + args))


@pytest.fixture
def worker():
    client = object.__new__(SubstrateRPCClient)
    pair = sr25519.pair_from_seed(bytes(range(32)))
    client._signer = SimpleNamespace(
        ss58_address="0x" + pair[0].hex(),
        public_key=pair[0],
        sign=lambda digest: sr25519.sign(pair, digest),
    )
    client._substrate = SimpleNamespace(
        compose_call=fake_call,
        get_constant=lambda *_: SimpleNamespace(value=14),
    )
    client._get_finalized_head_hash = lambda: "finalized"
    client.get_genesis_hash = lambda: GENESIS
    client._query_value = Mock(return_value={"vrf_public_key": list(VRF)})
    client._submit_call = Mock(return_value="tx")
    client.get_vector_commitment = Mock(return_value=None)
    client._wait_for_finalized_vector_commitment = Mock()
    payload = {
        "bundle": CommitmentBundle(0, h(1).hex(), 2, 1_000_000),
        "shard_index": 2,
        "epoch": 7,
        "num_samples": 32,
        "num_steps": 50,
        "dp_noise_commitment": h(1),
        "model_hash": h(2),
        "verification_profile": "V2Sketch",
        "update_root": h(3),
        "masked_payload_hash": h(4),
        "params_id": h(5),
        "submitted_at": 123,
        "vrf_output": {"pre_output": h(9).hex(), "proof": (h(10) * 2).hex()},
        "vector_meta": {
            "vector_len": 1024,
            "chunk_count": 4,
            "quantization_version": 1,
            "payload_root": h(6),
        },
        "dp_policy": {
            "sample_rate_milli": 100,
            "clip_norm_quantized": 1_000_000,
            "accountant_id": 1,
        },
        "transcript_meta": {
            "training_commitment": h(7),
            "transcript_root": h(8),
            "num_leaves": 50,
            "scale_log2": 16,
        },
        "batch_vrf_public_key": VRF,
    }
    return client, payload


def test_cross_language_vector(worker):
    client, payload = worker
    preimage, digest, signature, args = map(
        bytes.fromhex, VECTOR.read_text().splitlines()
    )
    leaf = client.sign_commitment_leaf(42, payload, vrf_public_key=VRF)
    c = leaf["commitment"]
    assert (
        preimage
        == b"\x54FLCHAIN-BATCH-LEAF-V1\x0e\x00\x00\x00\x80" + GENESIS + encode(c)
    )
    assert (
        client._batch_digest(c, (14, GENESIS))
        == hashlib.blake2b(preimage, digest_size=32).digest()
        == digest
    )
    assert signature[0] == 1 and sr25519.verify(
        signature[1:], digest, client._signer.public_key
    )
    leaf["signature"]["Sr25519"] = "0x" + signature[1:].hex()
    assert client.submit_commitment_batch([leaf]) == "tx"
    assert client._submit_call.call_args.args[0].data.data[2:] == args
    client.get_genesis_hash = lambda: h(2)
    with pytest.raises(ValueError, match="invalid batch leaf"):
        client.submit_commitment_batch([leaf])
    client._substrate.get_constant = lambda *_: SimpleNamespace(value=13)
    with pytest.raises(RuntimeError, match="protocol 14"):
        client.submit_commitment_batch([leaf])


@pytest.mark.parametrize("size", [1, 5, 20, 32])
def test_grouping_across_shards_and_rejection_before_send(worker, size):
    client, payload = worker
    leaves = []
    for index in range(size):
        pair = sr25519.pair_from_seed(h(index + 1))
        client._signer = SimpleNamespace(
            ss58_address="0x" + pair[0].hex(),
            public_key=pair[0],
            sign=lambda digest, pair=pair: sr25519.sign(pair, digest),
        )
        leaves.append(
            client.sign_commitment_leaf(
                42, dict(payload, shard_index=index // 5), vrf_public_key=VRF
            )
        )
    client.submit_commitment_batch(leaves)
    for bad in ([], leaves * 33, [leaves[0], leaves[0]]):
        with pytest.raises(ValueError):
            client.submit_commitment_batch(bad)
    for field, value in (
        ("task_id", 3),
        ("epoch", 4),
        ("submitted_at", 1),
        ("update_root", h(0)),
        ("vrf_output", {"proof": []}),
    ):
        malformed = copy.deepcopy(leaves)
        malformed[-1]["commitment"][field] = value
        with pytest.raises(ValueError):
            client.submit_commitment_batch(malformed)
    leaves[-1]["commitment"]["transcript_meta"]["num_leaves"] += 1
    with pytest.raises(ValueError):
        client.submit_commitment_batch(leaves)
    client._submit_call.assert_called_once()


@pytest.mark.parametrize(
    "mode", ["included", "omitted", "restart", "lost", "race", "timeout"]
)
def test_finality_and_single_fallback(worker, mode):
    client, payload = worker
    record = client._commitment_payload(42, payload)
    client.batch_relay = Mock(
        return_value="sent" if mode in ("included", "timeout") else None
    )
    client._wait_for_finalized_vector_commitment.return_value = record
    if mode == "restart":
        client.get_vector_commitment.return_value = record
    if mode == "lost":
        client.batch_relay.side_effect = TimeoutError()
        client.get_vector_commitment.side_effect = [None, record]
    if mode == "race":
        client.get_vector_commitment.side_effect = [None, None, record]
        client._submit_call.side_effect = ConnectionError()
    if mode == "timeout":
        client._wait_for_finalized_vector_commitment.side_effect = [
            ConnectionError(),
            record,
        ]
    assert client.submit_commitment(42, payload)
    assert client._submit_call.call_count == int(mode in ("omitted", "race", "timeout"))
    if client._submit_call.called:
        assert client._submit_call.call_args.args[0].data.data[2:] == encode(record)
    if mode == "restart":
        client.batch_relay.assert_not_called()


def test_no_fallback_key_no_relay_and_mismatch_never_authorizes_upload(worker):
    client, payload = worker
    client.batch_relay = Mock(return_value="sent")
    client._query_value.return_value = None
    with pytest.raises(ValueError, match="VRF"):
        client.submit_commitment(42, payload)
    client.batch_relay.assert_not_called()
    client.get_vector_commitment.return_value = dict(
        client._commitment_payload(42, payload), masked_payload_hash=h(13)
    )
    with pytest.raises(RuntimeError, match="differs"):
        client.submit_commitment(42, payload)
    client._submit_call.assert_not_called()
