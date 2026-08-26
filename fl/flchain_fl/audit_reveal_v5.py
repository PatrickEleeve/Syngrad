"""FL protocol V5 chain-anchored audit-reveal envelope.

The transport adapter stores opaque bytes.  This module is the protocol
boundary that signs those bytes once, binds them to one GRANDPA-finalized
audit context, and verifies their on-chain SHA-256 identity before exposing
the reveal material to a verifier.
"""

from __future__ import annotations

import hashlib
import hmac
from collections.abc import Callable, Mapping, Sequence
from typing import Any

from .audit_transport import (
    AuditRevealStoreError,
    canonical_json_bytes,
    decode_audit_reveal_envelope,
    encode_audit_reveal_envelope,
    load_bounded_audit_reveal_payload,
    normalize_audit_reveal_key,
)
from .settlement import AuditReveal

FL_PROTOCOL_VERSION = 6
AUDIT_REVEAL_V5_SCHEMA = "flchain-dp-audit-reveal-v3"
AUDIT_REVEAL_V5_SIGNATURE_DOMAIN = b"FLCHAIN-AUDIT-REVEAL-ENVELOPE-V2\x00"

AuditRevealSigner = Callable[[bytes], bytes]
AuditRevealVerifier = Callable[[str, bytes, bytes], bool]

__all__ = [
    "AUDIT_REVEAL_V5_SCHEMA",
    "AUDIT_REVEAL_V5_SIGNATURE_DOMAIN",
    "FL_PROTOCOL_VERSION",
    "audit_reveal_v5_digest",
    "canonical_audit_reveal_v5_context",
    "decode_audit_reveal_envelope_v5",
    "encode_audit_reveal_envelope_v5",
]

_HASH_BYTES = 32
_SIGNATURE_BYTES = 64
_U16_MAX = (1 << 16) - 1
_U32_MAX = (1 << 32) - 1
_U64_MAX = (1 << 64) - 1

_CONTEXT_HASH_FIELDS = (
    "genesis_hash",
    "worker_account",
    "audit_key",
    "beacon",
    "update_root",
    "masked_payload_hash",
    "transcript_root",
    "training_commitment",
)
_POLICY_HASH_FIELDS = (
    "model_runtime_fingerprint",
    "calibration_manifest_hash",
)


def _field(value: Any, name: str) -> Any:
    if isinstance(value, Mapping):
        if name not in value:
            raise AuditRevealStoreError(f"audit reveal context is missing {name}")
        return value[name]
    try:
        return getattr(value, name)
    except AttributeError as exc:
        raise AuditRevealStoreError(
            f"audit reveal context is missing {name}"
        ) from exc


def _uint(name: str, value: Any, maximum: int, *, positive: bool = False) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise AuditRevealStoreError(f"audit reveal {name} must be an integer")
    if value < (1 if positive else 0) or value > maximum:
        lower = 1 if positive else 0
        raise AuditRevealStoreError(
            f"audit reveal {name} must be in the range {lower}..{maximum}"
        )
    return value


def _hash32(name: str, value: Any, *, nonzero: bool = False) -> bytes:
    try:
        raw = bytes(value)
    except (TypeError, ValueError) as exc:
        raise AuditRevealStoreError(f"audit reveal {name} must be bytes") from exc
    if len(raw) != _HASH_BYTES or (nonzero and raw == bytes(_HASH_BYTES)):
        suffix = " and non-zero" if nonzero else ""
        raise AuditRevealStoreError(
            f"audit reveal {name} must be exactly 32 bytes{suffix}"
        )
    return raw


def _policy_context(policy: Any, policy_id: int) -> dict[str, Any]:
    encoded: dict[str, Any] = {
        "policy_id": policy_id,
        "epsilon_quantized": _uint(
            "epsilon_quantized", _field(policy, "epsilon_quantized"), _U64_MAX
        ),
        "epsilon_scale": _uint(
            "epsilon_scale", _field(policy, "epsilon_scale"), _U32_MAX
        ),
        "min_reexecuted_steps": _uint(
            "min_reexecuted_steps",
            _field(policy, "min_reexecuted_steps"),
            _U16_MAX,
            positive=True,
        ),
    }
    for name in _POLICY_HASH_FIELDS:
        encoded[name] = _hash32(name, _field(policy, name), nonzero=True).hex()
    return encoded


def canonical_audit_reveal_v5_context(context: Any) -> dict[str, Any]:
    """Return the finite canonical chain context signed by the worker.

    ``finalized_block_hash`` is intentionally not included.  It identifies
    the read snapshot, while the values below are the immutable replay
    bindings that remain equal when a later verifier reads a newer finalized
    head during the same audit lifecycle.
    """

    protocol_version = _uint(
        "protocol_version", _field(context, "protocol_version"), _U32_MAX
    )
    if protocol_version != FL_PROTOCOL_VERSION:
        raise AuditRevealStoreError(
            f"audit reveal context requires FL protocol {FL_PROTOCOL_VERSION}"
        )

    encoded: dict[str, Any] = {}
    for name in _CONTEXT_HASH_FIELDS:
        encoded[name] = _hash32(
            name,
            _field(context, name),
            nonzero=name
            in {
                "genesis_hash",
                "worker_account",
                "audit_key",
                "update_root",
                "transcript_root",
                "training_commitment",
            },
        ).hex()

    num_leaves = _uint(
        "num_leaves", _field(context, "num_leaves"), _U32_MAX, positive=True
    )
    raw_steps = _field(context, "selected_steps")
    if isinstance(raw_steps, (str, bytes, bytearray, memoryview)) or not isinstance(
        raw_steps, Sequence
    ):
        raise AuditRevealStoreError("audit reveal selected_steps must be a sequence")
    steps = [
        _uint("selected step", step, _U32_MAX)
        for step in raw_steps
    ]
    if not steps or len(steps) > num_leaves:
        raise AuditRevealStoreError(
            "audit reveal selected_steps must be non-empty and bounded by num_leaves"
        )
    if any(step >= num_leaves for step in steps) or len(set(steps)) != len(steps):
        raise AuditRevealStoreError(
            "audit reveal selected_steps must be unique transcript indices"
        )

    policy_id = _uint(
        "audit_policy_id", _field(context, "audit_policy_id"), _U32_MAX
    )
    payload_root_raw = _field(context, "payload_root")
    payload_root = (
        None
        if payload_root_raw is None
        else _hash32("payload_root", payload_root_raw, nonzero=True).hex()
    )
    encoded.update(
        {
            "num_leaves": num_leaves,
            "selected_steps": steps,
            "audit_policy": _policy_context(
                _field(context, "audit_policy"), policy_id
            ),
            "payload_root": payload_root,
        }
    )
    return encoded


def _key_object(worker: str, task_id: int, epoch: int, shard_index: int) -> dict[str, Any]:
    key = normalize_audit_reveal_key(worker, task_id, epoch, shard_index)
    return {
        "worker": key[0],
        "task_id": key[1],
        "epoch": key[2],
        "shard_index": key[3],
    }


def _signature_message(unsigned_payload: Mapping[str, Any]) -> bytes:
    return AUDIT_REVEAL_V5_SIGNATURE_DOMAIN + canonical_json_bytes(unsigned_payload)


def audit_reveal_v5_digest(encoded: bytes | bytearray | memoryview) -> bytes:
    """SHA-256 identity committed by FlPow call 19."""

    if not isinstance(encoded, (bytes, bytearray, memoryview)):
        raise AuditRevealStoreError("audit reveal envelope must be bytes")
    return hashlib.sha256(bytes(encoded)).digest()


def encode_audit_reveal_envelope_v5(
    worker: str,
    task_id: int,
    epoch: int,
    shard_index: int,
    reveal: AuditReveal | Mapping[str, Any],
    *,
    context: Any,
    signer: AuditRevealSigner,
) -> bytes:
    """Create and sign one canonical V5 envelope.

    The legacy encoder remains the single implementation of the bounded DP /
    transcript value codec.  V5 embeds its already-normalized ``reveal``
    object and replaces the legacy key-only signature with the complete chain
    context binding.
    """

    if not callable(signer):
        raise AuditRevealStoreError("authenticated V5 publication requires a signer")
    key_obj = _key_object(worker, task_id, epoch, shard_index)
    legacy = load_bounded_audit_reveal_payload(
        encode_audit_reveal_envelope(
            worker,
            task_id,
            epoch,
            shard_index,
            reveal,
            signer=None,
            require_auth=False,
        )
    )
    unsigned = {
        "schema": AUDIT_REVEAL_V5_SCHEMA,
        "protocol_version": FL_PROTOCOL_VERSION,
        "key": key_obj,
        "context": canonical_audit_reveal_v5_context(context),
        "reveal": legacy["reveal"],
    }
    try:
        signature = bytes(signer(_signature_message(unsigned)))
    except Exception as exc:  # noqa: BLE001 - signer backend is external
        raise AuditRevealStoreError("audit reveal signer failed") from exc
    if len(signature) != _SIGNATURE_BYTES:
        raise AuditRevealStoreError(
            "audit reveal signer must return a 64-byte signature"
        )
    return canonical_json_bytes(
        {
            **unsigned,
            "auth": {
                "scheme": "substrate-sr25519",
                "signature": signature.hex(),
            },
        }
    )


def decode_audit_reveal_envelope_v5(
    encoded: bytes | bytearray | memoryview,
    worker: str,
    task_id: int,
    epoch: int,
    shard_index: int,
    *,
    context: Any,
    expected_digest: bytes | bytearray | memoryview,
    verifier: AuditRevealVerifier,
) -> AuditReveal:
    """Verify digest, signature and finalized chain context, then decode.

    Callers must translate every exception from this function into an
    unavailable/inconclusive reveal.  A transport or context failure alone is
    never an attributable worker `FAIL`.
    """

    expected = _hash32("expected reveal digest", expected_digest, nonzero=True)
    raw = bytes(encoded)
    if not hmac.compare_digest(audit_reveal_v5_digest(raw), expected):
        raise AuditRevealStoreError(
            "audit reveal bytes do not match the finalized on-chain digest"
        )
    payload = load_bounded_audit_reveal_payload(raw)
    if set(payload) != {
        "schema",
        "protocol_version",
        "key",
        "context",
        "reveal",
        "auth",
    }:
        raise AuditRevealStoreError("V5 audit reveal envelope fields are malformed")
    if (
        payload.get("schema") != AUDIT_REVEAL_V5_SCHEMA
        or payload.get("protocol_version") != FL_PROTOCOL_VERSION
    ):
        raise AuditRevealStoreError("unsupported V5 audit reveal protocol")
    key_obj = _key_object(worker, task_id, epoch, shard_index)
    if payload.get("key") != key_obj:
        raise AuditRevealStoreError("audit reveal key does not match requested audit")
    if payload.get("context") != canonical_audit_reveal_v5_context(context):
        raise AuditRevealStoreError(
            "audit reveal context does not match finalized chain state"
        )

    auth = payload.get("auth")
    if (
        not isinstance(auth, Mapping)
        or set(auth) != {"scheme", "signature"}
        or auth.get("scheme") != "substrate-sr25519"
        or not isinstance(auth.get("signature"), str)
    ):
        raise AuditRevealStoreError("V5 audit reveal authentication is malformed")
    try:
        signature = bytes.fromhex(auth["signature"])
    except ValueError as exc:
        raise AuditRevealStoreError("V5 audit reveal signature is malformed") from exc
    if len(signature) != _SIGNATURE_BYTES or not callable(verifier):
        raise AuditRevealStoreError("V5 audit reveal has no usable signature verifier")
    unsigned = dict(payload)
    unsigned.pop("auth")
    try:
        authentic = bool(verifier(key_obj["worker"], _signature_message(unsigned), signature))
    except Exception as exc:  # noqa: BLE001 - verifier backend is external
        raise AuditRevealStoreError("V5 audit reveal signature verification failed") from exc
    if not authentic:
        raise AuditRevealStoreError("V5 audit reveal signature is invalid")

    # Reuse the mature bounded value decoder after the stronger outer
    # authentication/context checks have succeeded.
    legacy = canonical_json_bytes(
        {
            "schema": "flchain-dp-audit-reveal-v2",
            "key": key_obj,
            "reveal": payload["reveal"],
        }
    )
    return decode_audit_reveal_envelope(
        legacy,
        worker,
        task_id,
        epoch,
        shard_index,
        verifier=None,
        require_auth=False,
    )
