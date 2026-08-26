"""FL protocol V5 chain-anchored audit-reveal envelope tests."""

from __future__ import annotations

import hashlib
import json
from types import SimpleNamespace

import pytest

from flchain_fl.audit_reveal_v5 import (
    AUDIT_REVEAL_V5_SCHEMA,
    AUDIT_REVEAL_V5_SIGNATURE_DOMAIN,
    audit_reveal_v5_digest,
    canonical_audit_reveal_v5_context,
    decode_audit_reveal_envelope_v5,
    encode_audit_reveal_envelope_v5,
)
from flchain_fl.audit_transport import AuditRevealStoreError, canonical_json_bytes
from flchain_fl.settlement import AuditReveal


def _context(**changes):
    values = {
        "protocol_version": 6,
        "finalized_block_hash": "0x" + "99" * 32,
        "genesis_hash": bytes.fromhex("01" * 32),
        "worker_account": bytes.fromhex("02" * 32),
        "audit_key": bytes.fromhex("03" * 32),
        "beacon": bytes.fromhex("04" * 32),
        "num_leaves": 50,
        "selected_steps": (2, 11, 47),
        "audit_policy_id": 7,
        "audit_policy": {
            "policy_id": 7,
            "epsilon": 8.0,
            "epsilon_quantized": 8_000_000,
            "epsilon_scale": 6,
            "min_reexecuted_steps": 3,
            "model_runtime_fingerprint": bytes.fromhex("05" * 32),
            "calibration_manifest_hash": bytes.fromhex("06" * 32),
        },
        "update_root": bytes.fromhex("07" * 32),
        "masked_payload_hash": bytes.fromhex("08" * 32),
        "transcript_root": bytes.fromhex("09" * 32),
        "training_commitment": bytes.fromhex("0a" * 32),
        "payload_root": bytes.fromhex("0b" * 32),
        "reveal_digest": None,
    }
    values.update(changes)
    return SimpleNamespace(**values)


def _reveal() -> AuditReveal:
    return AuditReveal(
        dp_noise_seed=b"n" * 32,
        dp_sigma=0.3,
        local_entropy=b"l" * 32,
        chain_beacon=b"b" * 32,
        beacon_block=42,
        dp_vrf_pre_output=b"p" * 32,
        dp_vrf_proof=b"v" * 64,
        transcript={"steps": [{"index": 2, "batch": [b"record"]}]},
    )


def _sign(message: bytes) -> bytes:
    return hashlib.sha512(message).digest()


def _verify(_worker: str, message: bytes, signature: bytes) -> bool:
    return signature == _sign(message)


def _encoded(context=None) -> bytes:
    return encode_audit_reveal_envelope_v5(
        "5Worker",
        7,
        3,
        2,
        _reveal(),
        context=context or _context(),
        signer=_sign,
    )


def test_v5_round_trip_binds_exact_digest_signature_and_context():
    context = _context()
    encoded = _encoded(context)
    digest = audit_reveal_v5_digest(encoded)

    payload = json.loads(encoded)
    assert payload["schema"] == AUDIT_REVEAL_V5_SCHEMA
    assert payload["protocol_version"] == 6
    assert payload["context"] == canonical_audit_reveal_v5_context(context)
    assert "finalized_block_hash" not in payload["context"]
    assert decode_audit_reveal_envelope_v5(
        encoded,
        "5Worker",
        7,
        3,
        2,
        context=context,
        expected_digest=digest,
        verifier=_verify,
    ) == _reveal()


def test_v5_digest_and_context_mismatch_fail_before_reveal_evaluation():
    encoded = _encoded()
    with pytest.raises(AuditRevealStoreError, match="on-chain digest"):
        decode_audit_reveal_envelope_v5(
            encoded,
            "5Worker",
            7,
            3,
            2,
            context=_context(),
            expected_digest=b"x" * 32,
            verifier=_verify,
        )

    changed = _context(selected_steps=(1, 11, 47))
    with pytest.raises(AuditRevealStoreError, match="finalized chain state"):
        decode_audit_reveal_envelope_v5(
            encoded,
            "5Worker",
            7,
            3,
            2,
            context=changed,
            expected_digest=audit_reveal_v5_digest(encoded),
            verifier=_verify,
        )


def test_v5_rejects_tamper_even_when_caller_supplies_tampered_digest():
    encoded = _encoded()
    payload = json.loads(encoded)
    payload["reveal"]["dp_sigma"] = 99.0
    tampered = canonical_json_bytes(payload)
    with pytest.raises(AuditRevealStoreError, match="signature is invalid"):
        decode_audit_reveal_envelope_v5(
            tampered,
            "5Worker",
            7,
            3,
            2,
            context=_context(),
            expected_digest=audit_reveal_v5_digest(tampered),
            verifier=_verify,
        )


@pytest.mark.parametrize(
    ("changes", "message"),
    [
        ({"protocol_version": 5}, "FL protocol 6"),
        ({"genesis_hash": b"x" * 31}, "genesis_hash"),
        ({"worker_account": b"\0" * 32}, "worker_account"),
        ({"num_leaves": 0}, "num_leaves"),
        ({"selected_steps": ()}, "selected_steps"),
        ({"selected_steps": (2, 2)}, "selected_steps"),
        ({"selected_steps": (50,)}, "selected_steps"),
        ({"payload_root": b"\0" * 32}, "payload_root"),
    ],
)
def test_v5_context_rejects_ambiguous_or_unbounded_values(changes, message):
    with pytest.raises(AuditRevealStoreError, match=message):
        canonical_audit_reveal_v5_context(_context(**changes))


def test_v5_signature_domain_and_canonical_bytes_are_pinned():
    encoded = _encoded()
    payload = json.loads(encoded)
    signature = bytes.fromhex(payload.pop("auth")["signature"])
    assert signature == hashlib.sha512(
        AUDIT_REVEAL_V5_SIGNATURE_DOMAIN + canonical_json_bytes(payload)
    ).digest()
    # A compact golden vector pins the exact envelope byte contract. The
    # reveal includes one tagged bytes value in its transcript, exercising
    # both the V5 wrapper and the inherited finite transport codec.
    assert audit_reveal_v5_digest(encoded).hex() == (
        "4eb4c97dfd0d6677f7cdc98ac01853b4280c4c492a59160c4848dbb76cace850"
    )
