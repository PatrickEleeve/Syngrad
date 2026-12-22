"""Authenticated threshold-unmask share transport and private restart state.

This module deliberately does not know about gRPC.  It defines the security
boundary used by a worker when it distributes a signed Shamir share to another
worker and later persists/reveals that exact share.  The relay X25519 key is a
separate key from the pairwise-mask X25519 key: reconstructing a dropped
worker's mask key must never reveal a key that can decrypt shares held by the
relay.

All cryptographic transcripts are canonical and bind the chain, FL round,
retry attempt, frozen cohort, deterministic holder number, share kind, and
threshold.  The state store is an owner-only, atomic JSON journal.  Loading a
missing, malformed, or permission-unsafe state is a hard error rather than an
implicit fresh start.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import stat
import struct
import tempfile
import threading
from collections.abc import Iterable, Mapping
from contextlib import contextmanager
from dataclasses import dataclass
from enum import Enum
from pathlib import Path
from typing import Any, Iterator

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric.x25519 import (
    X25519PrivateKey,
    X25519PublicKey,
)
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.serialization import (
    Encoding,
    NoEncryption,
    PrivateFormat,
    PublicFormat,
)

try:  # pragma: no cover - Windows does not provide fcntl
    import fcntl
except ImportError:  # pragma: no cover
    fcntl = None


ENVELOPE_SCHEMA = "flchain-threshold-unmask-envelope-v1"
ENVELOPE_VERSION = 1
STATE_SCHEMA = "flchain-threshold-unmask-state-v1"
STATE_VERSION = 1

MAX_COHORT_SIZE = 255  # Shamir holder identifiers are non-zero u8 values.
MAX_SECRET_BYTES = 64 * 1024
MAX_STATE_BYTES = 16 * 1024 * 1024
MAX_STATE_ENTRIES_PER_SECTION = 4096
MAX_SELF_MASK_STREAM_BATCH = 1_000_000

_CONTEXT_DOMAIN = b"FLCHAIN-THRESHOLD-UNMASK-CONTEXT-V1\x00"
_COHORT_DOMAIN = b"FLCHAIN-THRESHOLD-UNMASK-COHORT-V1\x00"
_PLAN_DOMAIN = b"FLCHAIN-THRESHOLD-UNMASK-PLAN-V1\x00"
_AAD_DOMAIN = b"FLCHAIN-THRESHOLD-UNMASK-AAD-V1\x00"
_HKDF_SALT_DOMAIN = b"FLCHAIN-THRESHOLD-UNMASK-HKDF-SALT-V1\x00"
_HKDF_INFO_DOMAIN = b"FLCHAIN-THRESHOLD-UNMASK-HKDF-INFO-V1\x00"
_PLAINTEXT_HASH_DOMAIN = b"FLCHAIN-THRESHOLD-UNMASK-PLAINTEXT-V1\x00"
_CIPHERTEXT_HASH_DOMAIN = b"FLCHAIN-THRESHOLD-UNMASK-CIPHERTEXT-V1\x00"
_SELF_MASK_DOMAIN = b"FLCHAIN-SELF-MASK-PRG-V1\x00"
_SELF_MASK_SCALAR_DOMAIN = b"FLCHAIN-SELF-MASK-SCALAR-V1\x00"
_STATE_HASH_DOMAIN = b"FLCHAIN-THRESHOLD-UNMASK-STATE-V1\x00"
_CONTRIBUTION_BINDING_PREFIX = "contribution-binding-"

_STATE_SECTIONS = (
    "keys",
    "envelopes",
    "received_shares",
    "acknowledgements",
    "reveal_journal",
)


class ThresholdUnmaskError(RuntimeError):
    """Base error for the threshold-unmask transport."""


class EnvelopeRejected(ThresholdUnmaskError):
    """An encrypted share envelope is malformed or bound to another context."""


class ThresholdUnmaskStateError(ThresholdUnmaskError):
    """Private threshold-unmask restart state is missing or unsafe."""


class StateConflictError(ThresholdUnmaskStateError):
    """An immutable journal address already contains different bytes."""


def minimum_release_survivors(cohort_size: int, share_threshold: int) -> int:
    """Survivors required to tolerate one post-plan survivor outage.

    Secure aggregation already requires a two-thirds survivor quorum. Share
    recovery additionally needs ``share_threshold`` remaining holders after
    any one authorized survivor disappears, hence ``threshold + 1`` at plan
    admission.
    """

    size = _validate_uint(cohort_size, "cohort_size", 16)
    threshold = _validate_uint(share_threshold, "share_threshold", 8)
    if size < 3 or threshold < 2 or threshold >= size:
        raise ValueError("cohort/threshold cannot support threshold unmasking")
    return max((2 * size + 2) // 3, threshold + 1)


class SecretKind(str, Enum):
    """The secret represented by a signed Shamir share."""

    PAIRWISE_MASK_KEY = "pairwise_mask_key"
    SELF_MASK_SEED = "self_mask_seed"


def _canonical_json(value: Any) -> bytes:
    try:
        return json.dumps(
            value,
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=False,
            allow_nan=False,
        ).encode("utf-8")
    except (TypeError, ValueError, OverflowError) as exc:
        raise ValueError("value is not canonical JSON") from exc


def _hash(domain: bytes, encoded: bytes) -> bytes:
    return hashlib.sha256(domain + len(encoded).to_bytes(8, "big") + encoded).digest()


def _validate_text(value: Any, field: str) -> str:
    if not isinstance(value, str) or not value or value != value.strip():
        raise ValueError(f"{field} must be a non-empty canonical string")
    encoded = value.encode("utf-8")
    if len(encoded) > 256 or "\x00" in value:
        raise ValueError(f"{field} is too long or contains NUL")
    return value


def _validate_uint(value: Any, field: str, bits: int) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValueError(f"{field} must be an unsigned integer")
    if value < 0 or value >= 1 << bits:
        raise ValueError(f"{field} does not fit u{bits}")
    return value


def _normalize_genesis_hash(value: bytes | bytearray | memoryview | str) -> bytes:
    if isinstance(value, str):
        encoded = value[2:] if value.startswith("0x") else value
        if len(encoded) != 64 or encoded.lower() != encoded:
            raise ValueError("genesis_hash hex must be 32 canonical lowercase bytes")
        try:
            raw = bytes.fromhex(encoded)
        except ValueError as exc:
            raise ValueError("genesis_hash is not valid hex") from exc
    elif isinstance(value, (bytes, bytearray, memoryview)):
        raw = bytes(value)
    else:
        raise ValueError("genesis_hash must be bytes or canonical hex")
    if len(raw) != 32:
        raise ValueError("genesis_hash must be exactly 32 bytes")
    return raw


def canonical_cohort(worker_ids: Iterable[str]) -> tuple[str, ...]:
    """Return the one canonical cohort order used for u8 holder identifiers."""

    if isinstance(worker_ids, (str, bytes, bytearray)):
        raise ValueError("cohort must be an iterable of worker ids")
    normalized = tuple(
        _validate_text(worker_id, "worker_id") for worker_id in worker_ids
    )
    if len(normalized) < 3:
        raise ValueError("threshold unmasking requires at least three workers")
    if len(normalized) > MAX_COHORT_SIZE:
        raise ValueError("cohort exceeds the 255-holder Shamir limit")
    if len(set(normalized)) != len(normalized):
        raise ValueError("cohort worker ids must be unique")
    return tuple(sorted(normalized))


@dataclass(frozen=True, slots=True)
class UnmaskRoundContext:
    """Immutable chain/federated-round context for share distribution."""

    protocol_version: int
    genesis_hash: bytes
    task_id: int
    epoch: int
    shard_id: int
    chain_round: int
    attempt: int
    cohort: tuple[str, ...]

    def __post_init__(self) -> None:
        object.__setattr__(
            self,
            "protocol_version",
            _validate_uint(self.protocol_version, "protocol_version", 32),
        )
        if self.protocol_version == 0:
            raise ValueError("protocol_version must be positive")
        object.__setattr__(
            self, "genesis_hash", _normalize_genesis_hash(self.genesis_hash)
        )
        object.__setattr__(self, "task_id", _validate_uint(self.task_id, "task_id", 64))
        object.__setattr__(self, "epoch", _validate_uint(self.epoch, "epoch", 32))
        object.__setattr__(
            self, "shard_id", _validate_uint(self.shard_id, "shard_id", 32)
        )
        object.__setattr__(
            self,
            "chain_round",
            _validate_uint(self.chain_round, "chain_round", 64),
        )
        object.__setattr__(self, "attempt", _validate_uint(self.attempt, "attempt", 32))
        object.__setattr__(self, "cohort", canonical_cohort(self.cohort))

    def as_dict(self) -> dict[str, Any]:
        return {
            "protocol_version": self.protocol_version,
            "genesis_hash": self.genesis_hash.hex(),
            "task_id": self.task_id,
            "epoch": self.epoch,
            "shard_id": self.shard_id,
            "chain_round": self.chain_round,
            "attempt": self.attempt,
            "cohort": list(self.cohort),
        }


def canonical_context_bytes(context: UnmaskRoundContext) -> bytes:
    if not isinstance(context, UnmaskRoundContext):
        raise TypeError("context must be an UnmaskRoundContext")
    return _CONTEXT_DOMAIN + _canonical_json(context.as_dict())


def canonical_context_hash(context: UnmaskRoundContext) -> bytes:
    return hashlib.sha256(canonical_context_bytes(context)).digest()


def canonical_cohort_hash(
    context_or_cohort: UnmaskRoundContext | Iterable[str],
) -> bytes:
    cohort = (
        context_or_cohort.cohort
        if isinstance(context_or_cohort, UnmaskRoundContext)
        else canonical_cohort(context_or_cohort)
    )
    return _hash(_COHORT_DOMAIN, _canonical_json(list(cohort)))


def holder_id_for(context: UnmaskRoundContext, worker_id: str) -> int:
    worker_id = _validate_text(worker_id, "worker_id")
    try:
        return context.cohort.index(worker_id) + 1
    except ValueError as exc:
        raise ValueError("worker is not in the frozen cohort") from exc


def _normalize_public_key(value: Any, field: str) -> bytes:
    if not isinstance(value, (bytes, bytearray, memoryview)):
        raise ValueError(f"{field} must be bytes")
    raw = bytes(value)
    if len(raw) != 32:
        raise ValueError(f"{field} must be exactly 32 bytes")
    if not any(raw):
        raise ValueError(f"{field} must not be all-zero")
    return raw


def _normalize_optional_key_map(
    context: UnmaskRoundContext,
    values: Mapping[str, bytes] | None,
    field: str,
) -> dict[str, str] | None:
    if values is None:
        return None
    if not isinstance(values, Mapping) or set(values) != set(context.cohort):
        raise ValueError(f"{field} must contain exactly the frozen cohort")
    return {
        worker_id: _b64encode(_normalize_public_key(values[worker_id], field))
        for worker_id in context.cohort
    }


def canonical_plan_bytes(
    context: UnmaskRoundContext,
    *,
    threshold: int,
    relay_public_keys: Mapping[str, bytes],
    mask_public_keys: Mapping[str, bytes] | None = None,
    identity_public_keys: Mapping[str, bytes] | None = None,
    secret_kinds: Iterable[SecretKind | str] = tuple(SecretKind),
) -> bytes:
    """Encode a frozen distribution plan with deterministic holder numbers."""

    threshold = _normalize_threshold(threshold, len(context.cohort))
    relay = _normalize_optional_key_map(context, relay_public_keys, "relay_public_keys")
    assert relay is not None
    mask = _normalize_optional_key_map(context, mask_public_keys, "mask_public_keys")
    identities = _normalize_optional_key_map(
        context, identity_public_keys, "identity_public_keys"
    )
    kinds = sorted({_normalize_secret_kind(kind).value for kind in secret_kinds})
    if not kinds:
        raise ValueError("secret_kinds must not be empty")
    participants = []
    for worker_id in context.cohort:
        participant: dict[str, Any] = {
            "worker_id": worker_id,
            "holder_id": holder_id_for(context, worker_id),
            "relay_public_key": relay[worker_id],
        }
        if mask is not None:
            participant["mask_public_key"] = mask[worker_id]
        if identities is not None:
            participant["identity_public_key"] = identities[worker_id]
        participants.append(participant)
    encoded = {
        "context_hash": canonical_context_hash(context).hex(),
        "cohort_hash": canonical_cohort_hash(context).hex(),
        "threshold": threshold,
        "secret_kinds": kinds,
        "participants": participants,
    }
    return _PLAN_DOMAIN + _canonical_json(encoded)


def canonical_plan_hash(
    context: UnmaskRoundContext,
    *,
    threshold: int,
    relay_public_keys: Mapping[str, bytes],
    mask_public_keys: Mapping[str, bytes] | None = None,
    identity_public_keys: Mapping[str, bytes] | None = None,
    secret_kinds: Iterable[SecretKind | str] = tuple(SecretKind),
) -> bytes:
    return hashlib.sha256(
        canonical_plan_bytes(
            context,
            threshold=threshold,
            relay_public_keys=relay_public_keys,
            mask_public_keys=mask_public_keys,
            identity_public_keys=identity_public_keys,
            secret_kinds=secret_kinds,
        )
    ).digest()


def _normalize_secret_kind(value: SecretKind | str) -> SecretKind:
    try:
        return value if isinstance(value, SecretKind) else SecretKind(value)
    except (TypeError, ValueError) as exc:
        raise ValueError("unsupported threshold-unmask secret kind") from exc


def _normalize_threshold(value: Any, cohort_size: int) -> int:
    threshold = _validate_uint(value, "threshold", 8)
    if threshold < 2 or threshold >= cohort_size:
        raise ValueError("threshold must be in [2, cohort_size - 1]")
    return threshold


def _raw_private_key(value: Any) -> bytes:
    if isinstance(value, X25519PrivateKey):
        return value.private_bytes(Encoding.Raw, PrivateFormat.Raw, NoEncryption())
    if not isinstance(value, (bytes, bytearray, memoryview)):
        raise ValueError("X25519 private key must be raw bytes or a key object")
    raw = bytes(value)
    if len(raw) != 32:
        raise ValueError("X25519 private key must be exactly 32 bytes")
    return raw


def _private_key(value: Any) -> X25519PrivateKey:
    return X25519PrivateKey.from_private_bytes(_raw_private_key(value))


def _public_key_bytes(private_key: Any) -> bytes:
    return (
        _private_key(private_key)
        .public_key()
        .public_bytes(Encoding.Raw, PublicFormat.Raw)
    )


def assert_relay_key_separation(relay_private_key: Any, mask_private_key: Any) -> None:
    """Reject raw or clamped-key reuse between relay encryption and masking."""

    relay_raw = _raw_private_key(relay_private_key)
    mask_raw = _raw_private_key(mask_private_key)
    if hmac.compare_digest(relay_raw, mask_raw) or hmac.compare_digest(
        _public_key_bytes(relay_raw), _public_key_bytes(mask_raw)
    ):
        raise ValueError("relay X25519 key must be independent from the mask key")


@dataclass(frozen=True, slots=True)
class RelayKeyPair:
    """Raw, persistence-friendly X25519 relay encryption keypair."""

    private_key: bytes
    public_key: bytes

    def __post_init__(self) -> None:
        private = _raw_private_key(self.private_key)
        public = _normalize_public_key(self.public_key, "relay public key")
        if not hmac.compare_digest(_public_key_bytes(private), public):
            raise ValueError("relay private/public keypair does not match")
        object.__setattr__(self, "private_key", private)
        object.__setattr__(self, "public_key", public)

    @classmethod
    def generate(cls, *, mask_private_key: Any) -> "RelayKeyPair":
        mask_raw = _raw_private_key(mask_private_key)
        while True:  # Equality is cryptographically negligible; still fail-safe.
            relay = X25519PrivateKey.generate()
            private = _raw_private_key(relay)
            try:
                assert_relay_key_separation(private, mask_raw)
            except ValueError:  # pragma: no cover - probability approximately 2^-252
                continue
            return cls(private, _public_key_bytes(private))

    @classmethod
    def from_private(cls, private_key: Any, *, mask_private_key: Any) -> "RelayKeyPair":
        private = _raw_private_key(private_key)
        assert_relay_key_separation(private, mask_private_key)
        return cls(private, _public_key_bytes(private))


@dataclass(frozen=True, slots=True)
class EncryptedShareEnvelope:
    """Canonical, content-addressed ChaCha20-Poly1305 share envelope."""

    context_hash: bytes
    cohort_hash: bytes
    plan_hash: bytes
    dealer_id: str
    holder_id: str
    holder_share_id: int
    secret_kind: SecretKind
    threshold: int
    dealer_relay_public_key: bytes
    holder_relay_public_key: bytes
    nonce: bytes
    ciphertext: bytes
    ciphertext_hash: bytes
    version: int = ENVELOPE_VERSION

    def __post_init__(self) -> None:
        object.__setattr__(self, "version", _validate_uint(self.version, "version", 16))
        if self.version != ENVELOPE_VERSION:
            raise ValueError("unsupported threshold-unmask envelope version")
        for field in ("context_hash", "cohort_hash", "plan_hash", "ciphertext_hash"):
            value = getattr(self, field)
            if (
                not isinstance(value, (bytes, bytearray, memoryview))
                or len(value) != 32
            ):
                raise ValueError(f"{field} must be exactly 32 bytes")
            object.__setattr__(self, field, bytes(value))
        object.__setattr__(
            self, "dealer_id", _validate_text(self.dealer_id, "dealer_id")
        )
        object.__setattr__(
            self, "holder_id", _validate_text(self.holder_id, "holder_id")
        )
        object.__setattr__(
            self,
            "holder_share_id",
            _validate_uint(self.holder_share_id, "holder_share_id", 8),
        )
        if self.holder_share_id == 0:
            raise ValueError("holder_share_id must be non-zero")
        object.__setattr__(
            self, "secret_kind", _normalize_secret_kind(self.secret_kind)
        )
        object.__setattr__(
            self, "threshold", _validate_uint(self.threshold, "threshold", 8)
        )
        object.__setattr__(
            self,
            "dealer_relay_public_key",
            _normalize_public_key(
                self.dealer_relay_public_key, "dealer relay public key"
            ),
        )
        object.__setattr__(
            self,
            "holder_relay_public_key",
            _normalize_public_key(
                self.holder_relay_public_key, "holder relay public key"
            ),
        )
        if (
            not isinstance(self.nonce, (bytes, bytearray, memoryview))
            or len(self.nonce) != 12
        ):
            raise ValueError("ChaCha20-Poly1305 nonce must be exactly 12 bytes")
        object.__setattr__(self, "nonce", bytes(self.nonce))
        if not isinstance(self.ciphertext, (bytes, bytearray, memoryview)):
            raise ValueError("ciphertext must be bytes")
        ciphertext = bytes(self.ciphertext)
        if len(ciphertext) < 16 or len(ciphertext) > MAX_SECRET_BYTES + 53:
            raise ValueError("ciphertext length is outside the allowed range")
        object.__setattr__(self, "ciphertext", ciphertext)

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema": ENVELOPE_SCHEMA,
            "version": self.version,
            "context_hash": self.context_hash.hex(),
            "cohort_hash": self.cohort_hash.hex(),
            "plan_hash": self.plan_hash.hex(),
            "dealer_id": self.dealer_id,
            "holder_id": self.holder_id,
            "holder_share_id": self.holder_share_id,
            "secret_kind": self.secret_kind.value,
            "threshold": self.threshold,
            "dealer_relay_public_key": _b64encode(self.dealer_relay_public_key),
            "holder_relay_public_key": _b64encode(self.holder_relay_public_key),
            "nonce": _b64encode(self.nonce),
            "ciphertext": _b64encode(self.ciphertext),
            "ciphertext_hash": self.ciphertext_hash.hex(),
        }

    def to_bytes(self) -> bytes:
        return _canonical_json(self.to_dict())

    @property
    def envelope_id(self) -> str:
        return hashlib.sha256(self.to_bytes()).hexdigest()

    @classmethod
    def from_dict(cls, value: Any) -> "EncryptedShareEnvelope":
        expected = {
            "schema",
            "version",
            "context_hash",
            "cohort_hash",
            "plan_hash",
            "dealer_id",
            "holder_id",
            "holder_share_id",
            "secret_kind",
            "threshold",
            "dealer_relay_public_key",
            "holder_relay_public_key",
            "nonce",
            "ciphertext",
            "ciphertext_hash",
        }
        if not isinstance(value, dict) or set(value) != expected:
            raise ValueError("threshold-unmask envelope is malformed")
        if value["schema"] != ENVELOPE_SCHEMA:
            raise ValueError("unsupported threshold-unmask envelope schema")
        try:
            return cls(
                version=value["version"],
                context_hash=bytes.fromhex(value["context_hash"]),
                cohort_hash=bytes.fromhex(value["cohort_hash"]),
                plan_hash=bytes.fromhex(value["plan_hash"]),
                dealer_id=value["dealer_id"],
                holder_id=value["holder_id"],
                holder_share_id=value["holder_share_id"],
                secret_kind=value["secret_kind"],
                threshold=value["threshold"],
                dealer_relay_public_key=_b64decode(value["dealer_relay_public_key"]),
                holder_relay_public_key=_b64decode(value["holder_relay_public_key"]),
                nonce=_b64decode(value["nonce"]),
                ciphertext=_b64decode(value["ciphertext"]),
                ciphertext_hash=bytes.fromhex(value["ciphertext_hash"]),
            )
        except (TypeError, ValueError) as exc:
            raise ValueError("threshold-unmask envelope encoding is invalid") from exc

    @classmethod
    def from_bytes(
        cls, encoded: bytes | bytearray | memoryview
    ) -> "EncryptedShareEnvelope":
        if not isinstance(encoded, (bytes, bytearray, memoryview)):
            raise ValueError("encoded envelope must be bytes")
        try:
            value = json.loads(bytes(encoded).decode("utf-8"))
        except (UnicodeError, json.JSONDecodeError) as exc:
            raise ValueError("encoded envelope is not valid JSON") from exc
        envelope = cls.from_dict(value)
        if envelope.to_bytes() != bytes(encoded):
            raise ValueError("encoded envelope is not canonical JSON")
        return envelope


def _aad(
    *,
    context: UnmaskRoundContext,
    plan_hash: bytes,
    dealer_id: str,
    holder_id: str,
    holder_share_id: int,
    secret_kind: SecretKind | str,
    threshold: int,
    dealer_relay_public_key: bytes,
    holder_relay_public_key: bytes,
) -> bytes:
    plan_hash = _normalize_digest(plan_hash, "plan_hash")
    dealer_id = _validate_text(dealer_id, "dealer_id")
    holder_id = _validate_text(holder_id, "holder_id")
    if dealer_id == holder_id:
        raise ValueError("dealer and holder must be distinct workers")
    if dealer_id not in context.cohort or holder_id not in context.cohort:
        raise ValueError("dealer and holder must belong to the frozen cohort")
    expected_holder_share_id = holder_id_for(context, holder_id)
    holder_share_id = _validate_uint(holder_share_id, "holder_share_id", 8)
    if holder_share_id != expected_holder_share_id:
        raise ValueError("holder_share_id does not match the canonical cohort order")
    kind = _normalize_secret_kind(secret_kind)
    threshold = _normalize_threshold(threshold, len(context.cohort))
    dealer_key = _normalize_public_key(
        dealer_relay_public_key, "dealer relay public key"
    )
    holder_key = _normalize_public_key(
        holder_relay_public_key, "holder relay public key"
    )
    encoded = {
        "envelope_version": ENVELOPE_VERSION,
        "context": context.as_dict(),
        "context_hash": canonical_context_hash(context).hex(),
        "cohort_hash": canonical_cohort_hash(context).hex(),
        "plan_hash": plan_hash.hex(),
        "dealer_id": dealer_id,
        "holder_id": holder_id,
        "holder_share_id": holder_share_id,
        "secret_kind": kind.value,
        "threshold": threshold,
        "dealer_relay_public_key": _b64encode(dealer_key),
        "holder_relay_public_key": _b64encode(holder_key),
    }
    return _AAD_DOMAIN + _canonical_json(encoded)


def _derive_envelope_key(
    private_key: Any,
    peer_public_key: bytes,
    *,
    aad: bytes,
    context_hash: bytes,
    plan_hash: bytes,
) -> bytes:
    peer = X25519PublicKey.from_public_bytes(
        _normalize_public_key(peer_public_key, "peer relay public key")
    )
    try:
        shared_secret = _private_key(private_key).exchange(peer)
    except ValueError as exc:
        raise EnvelopeRejected("peer relay public key is low-order") from exc
    if not any(shared_secret):
        raise EnvelopeRejected("peer relay public key produced an all-zero secret")
    salt = hashlib.sha256(_HKDF_SALT_DOMAIN + context_hash + plan_hash).digest()
    info = _HKDF_INFO_DOMAIN + len(aad).to_bytes(8, "big") + aad
    return HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt,
        info=info,
    ).derive(shared_secret)


def encrypt_share(
    secret: bytes | bytearray | memoryview,
    *,
    context: UnmaskRoundContext,
    plan_hash: bytes,
    dealer_id: str,
    holder_id: str,
    holder_share_id: int,
    secret_kind: SecretKind | str,
    threshold: int,
    dealer_relay_private_key: Any,
    holder_relay_public_key: bytes,
) -> EncryptedShareEnvelope:
    """Encrypt one exact signed share for its intended holder."""

    if not isinstance(secret, (bytes, bytearray, memoryview)):
        raise ValueError("share secret must be bytes")
    secret = bytes(secret)
    if not secret or len(secret) > MAX_SECRET_BYTES:
        raise ValueError("share secret length is outside the allowed range")
    plan_hash = _normalize_digest(plan_hash, "plan_hash")
    dealer_public = _public_key_bytes(dealer_relay_private_key)
    holder_public = _normalize_public_key(
        holder_relay_public_key, "holder relay public key"
    )
    aad = _aad(
        context=context,
        plan_hash=plan_hash,
        dealer_id=dealer_id,
        holder_id=holder_id,
        holder_share_id=holder_share_id,
        secret_kind=secret_kind,
        threshold=threshold,
        dealer_relay_public_key=dealer_public,
        holder_relay_public_key=holder_public,
    )
    context_hash = canonical_context_hash(context)
    cohort_hash = canonical_cohort_hash(context)
    key = _derive_envelope_key(
        dealer_relay_private_key,
        holder_public,
        aad=aad,
        context_hash=context_hash,
        plan_hash=plan_hash,
    )
    plaintext_hash = hashlib.sha256(_PLAINTEXT_HASH_DOMAIN + aad + secret).digest()
    plaintext = len(secret).to_bytes(4, "big") + secret + plaintext_hash
    nonce = os.urandom(12)
    ciphertext = ChaCha20Poly1305(key).encrypt(nonce, plaintext, aad)
    ciphertext_hash = hashlib.sha256(
        _CIPHERTEXT_HASH_DOMAIN + len(aad).to_bytes(8, "big") + aad + nonce + ciphertext
    ).digest()
    return EncryptedShareEnvelope(
        context_hash=context_hash,
        cohort_hash=cohort_hash,
        plan_hash=plan_hash,
        dealer_id=dealer_id,
        holder_id=holder_id,
        holder_share_id=holder_share_id,
        secret_kind=_normalize_secret_kind(secret_kind),
        threshold=threshold,
        dealer_relay_public_key=dealer_public,
        holder_relay_public_key=holder_public,
        nonce=nonce,
        ciphertext=ciphertext,
        ciphertext_hash=ciphertext_hash,
    )


def decrypt_share(
    envelope: EncryptedShareEnvelope,
    *,
    context: UnmaskRoundContext,
    plan_hash: bytes,
    expected_dealer_id: str,
    expected_holder_id: str,
    expected_holder_share_id: int,
    expected_secret_kind: SecretKind | str,
    expected_threshold: int,
    holder_relay_private_key: Any,
    dealer_relay_public_key: bytes,
) -> bytes:
    """Authenticate and decrypt an envelope under the frozen expected plan."""

    if not isinstance(envelope, EncryptedShareEnvelope):
        raise EnvelopeRejected("envelope has the wrong type")
    try:
        plan_hash = _normalize_digest(plan_hash, "plan_hash")
        expected_kind = _normalize_secret_kind(expected_secret_kind)
        dealer_public = _normalize_public_key(
            dealer_relay_public_key, "dealer relay public key"
        )
        holder_public = _public_key_bytes(holder_relay_private_key)
        aad = _aad(
            context=context,
            plan_hash=plan_hash,
            dealer_id=expected_dealer_id,
            holder_id=expected_holder_id,
            holder_share_id=expected_holder_share_id,
            secret_kind=expected_kind,
            threshold=expected_threshold,
            dealer_relay_public_key=dealer_public,
            holder_relay_public_key=holder_public,
        )
    except (TypeError, ValueError) as exc:
        raise EnvelopeRejected("expected envelope context is invalid") from exc

    expected_header = (
        canonical_context_hash(context),
        canonical_cohort_hash(context),
        plan_hash,
        expected_dealer_id,
        expected_holder_id,
        expected_holder_share_id,
        expected_kind,
        expected_threshold,
        dealer_public,
        holder_public,
    )
    actual_header = (
        envelope.context_hash,
        envelope.cohort_hash,
        envelope.plan_hash,
        envelope.dealer_id,
        envelope.holder_id,
        envelope.holder_share_id,
        envelope.secret_kind,
        envelope.threshold,
        envelope.dealer_relay_public_key,
        envelope.holder_relay_public_key,
    )
    if actual_header != expected_header:
        raise EnvelopeRejected("envelope is bound to a different context or holder")

    expected_ciphertext_hash = hashlib.sha256(
        _CIPHERTEXT_HASH_DOMAIN
        + len(aad).to_bytes(8, "big")
        + aad
        + envelope.nonce
        + envelope.ciphertext
    ).digest()
    if not hmac.compare_digest(expected_ciphertext_hash, envelope.ciphertext_hash):
        raise EnvelopeRejected("envelope ciphertext hash mismatch")

    key = _derive_envelope_key(
        holder_relay_private_key,
        dealer_public,
        aad=aad,
        context_hash=envelope.context_hash,
        plan_hash=plan_hash,
    )
    try:
        plaintext = ChaCha20Poly1305(key).decrypt(
            envelope.nonce, envelope.ciphertext, aad
        )
    except Exception as exc:  # cryptography deliberately exposes InvalidTag only.
        raise EnvelopeRejected("envelope authentication failed") from exc
    if len(plaintext) < 4 + 32:
        raise EnvelopeRejected("decrypted envelope payload is truncated")
    length = int.from_bytes(plaintext[:4], "big")
    if length == 0 or length > MAX_SECRET_BYTES or len(plaintext) != 4 + length + 32:
        raise EnvelopeRejected("decrypted envelope payload length is invalid")
    secret = plaintext[4 : 4 + length]
    stored_hash = plaintext[4 + length :]
    expected_plaintext_hash = hashlib.sha256(
        _PLAINTEXT_HASH_DOMAIN + aad + secret
    ).digest()
    if not hmac.compare_digest(stored_hash, expected_plaintext_hash):
        raise EnvelopeRejected("decrypted share hash mismatch")
    return secret


def envelope_hash_bytes(envelope: EncryptedShareEnvelope) -> bytes:
    """Return the 32-byte content address of one canonical relay envelope."""

    if not isinstance(envelope, EncryptedShareEnvelope):
        raise TypeError("envelope must be an EncryptedShareEnvelope")
    return hashlib.sha256(envelope.to_bytes()).digest()


def envelope_from_relay_bytes(
    encoded: bytes | bytearray | memoryview,
    *,
    expected_hash: bytes | bytearray | memoryview | None = None,
    expected_nonce: bytes | bytearray | memoryview | None = None,
) -> EncryptedShareEnvelope:
    """Parse the exact bytes carried by the untrusted gRPC relay.

    The relay never decrypts a share.  This adapter only establishes that the
    protobuf content address and nonce refer to the exact canonical envelope
    bytes.  The intended holder must still call :func:`decrypt_share` with its
    frozen context and plan before accepting the plaintext.
    """

    if not isinstance(encoded, (bytes, bytearray, memoryview)):
        raise EnvelopeRejected("relay envelope must be bytes")
    exact = bytes(encoded)
    if not exact or len(exact) > MAX_SECRET_BYTES + 4096:
        raise EnvelopeRejected("relay envelope length is outside the allowed range")
    try:
        envelope = EncryptedShareEnvelope.from_bytes(exact)
    except (TypeError, ValueError) as exc:
        raise EnvelopeRejected("relay envelope is malformed or non-canonical") from exc
    digest = hashlib.sha256(exact).digest()
    if expected_hash is not None:
        try:
            normalized_hash = _normalize_digest(expected_hash, "expected_hash")
        except ValueError as exc:
            raise EnvelopeRejected("relay envelope hash is malformed") from exc
        if not hmac.compare_digest(digest, normalized_hash):
            raise EnvelopeRejected("relay envelope content hash mismatch")
    if expected_nonce is not None:
        if (
            not isinstance(expected_nonce, (bytes, bytearray, memoryview))
            or len(expected_nonce) != 12
        ):
            raise EnvelopeRejected("relay envelope nonce must be exactly 12 bytes")
        if not hmac.compare_digest(envelope.nonce, bytes(expected_nonce)):
            raise EnvelopeRejected("relay envelope nonce mismatch")
    return envelope


def derive_self_mask_stream(
    seed: bytes | bytearray | memoryview,
    *,
    context: UnmaskRoundContext,
    worker_id: str,
    start_index: int,
    count: int,
    bits: int = 64,
) -> list[int]:
    """Expand a private self-mask seed into a random-access coordinate stream."""

    if not isinstance(seed, (bytes, bytearray, memoryview)) or len(seed) != 32:
        raise ValueError("self-mask seed must be exactly 32 bytes")
    worker_id = _validate_text(worker_id, "worker_id")
    if worker_id not in context.cohort:
        raise ValueError("self-mask worker is not in the frozen cohort")
    start_index = _validate_uint(start_index, "start_index", 64)
    count = _validate_uint(count, "count", 32)
    if count > MAX_SELF_MASK_STREAM_BATCH:
        raise ValueError("self-mask stream request exceeds the coordinate limit")
    if bits < 8 or bits > 64 or bits % 8:
        raise ValueError("self-mask bits must be a byte multiple in [8, 64]")
    width = bits // 8
    context_bytes = canonical_context_bytes(context)
    worker_bytes = worker_id.encode("utf-8")
    transcript = (
        _SELF_MASK_DOMAIN
        + len(context_bytes).to_bytes(8, "big")
        + context_bytes
        + len(worker_bytes).to_bytes(2, "big")
        + worker_bytes
        + bits.to_bytes(2, "big")
    )
    material = HKDF(
        algorithm=hashes.SHA256(),
        length=40,
        salt=hashlib.sha256(
            _SELF_MASK_DOMAIN + canonical_context_hash(context)
        ).digest(),
        info=transcript,
    ).derive(bytes(seed))
    key, stream_nonce = material[:32], material[32:]
    byte_offset = start_index * width
    block_counter, intra_block = divmod(byte_offset, 64)
    if block_counter >= 1 << 64:
        raise ValueError("self-mask stream offset exceeds the ChaCha20 limit")
    nonce = struct.pack("<Q", block_counter) + stream_nonce
    requested_bytes = intra_block + count * width
    encryptor = Cipher(algorithms.ChaCha20(key, nonce), mode=None).encryptor()
    stream = encryptor.update(bytes(requested_bytes))[intra_block:]
    return [
        int.from_bytes(stream[offset : offset + width], "big")
        for offset in range(0, len(stream), width)
    ]


def iter_self_mask_stream_batches(
    seed: bytes | bytearray | memoryview,
    *,
    context: UnmaskRoundContext,
    worker_id: str,
    start_index: int,
    count: int,
    bits: int = 64,
    batch_size: int = MAX_SELF_MASK_STREAM_BATCH,
) -> Iterator[list[int]]:
    """Yield one continuous random-access stream in bounded PRG batches.

    ``derive_self_mask_stream`` intentionally caps a single allocation. Large
    model vectors use this wrapper, whose next batch starts at the exact
    coordinate offset reached by the previous one. Because the underlying
    ChaCha20 stream is random-access, concatenating these batches is byte-for-
    byte equivalent to one hypothetical unbounded derivation.
    """

    start = _validate_uint(start_index, "start_index", 64)
    total = _validate_uint(count, "count", 32)
    size = _validate_uint(batch_size, "batch_size", 32)
    if size == 0 or size > MAX_SELF_MASK_STREAM_BATCH:
        raise ValueError(
            "self-mask batch_size must be in the range 1..1,000,000"
        )
    offset = 0
    while offset < total:
        length = min(size, total - offset)
        yield derive_self_mask_stream(
            seed,
            context=context,
            worker_id=worker_id,
            start_index=start + offset,
            count=length,
            bits=bits,
        )
        offset += length


def derive_self_mask(
    seed: bytes | bytearray | memoryview,
    *,
    context: UnmaskRoundContext,
    worker_id: str,
    bits: int = 64,
) -> int:
    """Derive the scalar-norm mask in a domain disjoint from vector masks.

    Reusing vector coordinate zero here lets an observer combine a recovered
    dropped-worker pairwise key with that same dropped worker's public raw norm
    and masked scalar to learn its self-mask at index zero, then remove it from
    the dropped worker's uploaded vector coordinate. The scalar has its own
    HKDF transcript, so no scalar observation reveals any vector-stream
    coordinate.
    """

    if not isinstance(seed, (bytes, bytearray, memoryview)) or len(seed) != 32:
        raise ValueError("self-mask seed must be exactly 32 bytes")
    worker_id = _validate_text(worker_id, "worker_id")
    if worker_id not in context.cohort:
        raise ValueError("self-mask worker is not in the frozen cohort")
    if bits < 8 or bits > 64 or bits % 8:
        raise ValueError("self-mask bits must be a byte multiple in [8, 64]")
    context_bytes = canonical_context_bytes(context)
    worker_bytes = worker_id.encode("utf-8")
    transcript = (
        _SELF_MASK_SCALAR_DOMAIN
        + len(context_bytes).to_bytes(8, "big")
        + context_bytes
        + len(worker_bytes).to_bytes(2, "big")
        + worker_bytes
        + bits.to_bytes(2, "big")
    )
    material = HKDF(
        algorithm=hashes.SHA256(),
        length=bits // 8,
        salt=hashlib.sha256(
            _SELF_MASK_SCALAR_DOMAIN + canonical_context_hash(context)
        ).digest(),
        info=transcript,
    ).derive(bytes(seed))
    return int.from_bytes(material, "big")


def _reduce_centered(value: int, bits: int) -> int:
    modulus = 1 << bits
    reduced = int(value) % modulus
    return reduced - modulus if reduced >= 1 << (bits - 1) else reduced


def apply_self_mask_scalar(
    value: int,
    seed: bytes | bytearray | memoryview,
    *,
    context: UnmaskRoundContext,
    worker_id: str,
    bits: int = 64,
) -> int:
    return _reduce_centered(
        int(value)
        + derive_self_mask(seed, context=context, worker_id=worker_id, bits=bits),
        bits,
    )


def cancel_self_mask_scalar(
    masked_value: int,
    seed: bytes | bytearray | memoryview,
    *,
    context: UnmaskRoundContext,
    worker_id: str,
    bits: int = 64,
) -> int:
    return _reduce_centered(
        int(masked_value)
        - derive_self_mask(seed, context=context, worker_id=worker_id, bits=bits),
        bits,
    )


@dataclass(frozen=True, slots=True)
class ThresholdUnmaskState:
    keys: dict[str, bytes]
    envelopes: dict[str, EncryptedShareEnvelope]
    received_shares: dict[str, bytes]
    acknowledgements: dict[str, bytes]
    reveal_journal: dict[str, bytes]


class ThresholdUnmaskStateStore:
    """Private, atomic, immutable-entry state for one worker.

    ``initialize`` is the only operation allowed to create the state file.
    ``load`` and every journal mutation fail when it is missing.  Entries are
    content-address-like: retrying exact bytes is idempotent, while reusing an
    identifier for different bytes raises :class:`StateConflictError`.
    """

    def __init__(self, directory: str | os.PathLike[str]) -> None:
        raw = os.fspath(directory)
        if not isinstance(raw, str) or not raw.strip():
            raise ValueError("threshold-unmask state directory must not be empty")
        self.directory = Path(raw).absolute()
        if os.path.lexists(self.directory):
            if self.directory.is_symlink():
                raise ThresholdUnmaskStateError("state directory must not be a symlink")
        else:
            try:
                self.directory.mkdir(mode=0o700, parents=True, exist_ok=False)
            except OSError as exc:
                raise ThresholdUnmaskStateError(
                    "state directory could not be created"
                ) from exc
        self.path = self.directory / "threshold-unmask-state.json"
        self.lock_path = self.directory / ".threshold-unmask-state.lock"
        self._thread_lock = threading.RLock()
        self._validate_directory()
        if os.path.lexists(self.path):
            self._validate_file(self.path)

    def initialize(self, *, keys: Mapping[str, bytes] | None = None) -> bool:
        """Create an empty state, or verify an exact idempotent initialization."""

        normalized_keys = {
            _validate_entry_id(name): _normalize_opaque(value, "key")
            for name, value in (keys or {}).items()
        }
        with self._exclusive():
            if os.path.lexists(self.path):
                state = self._read_state()
                for name, value in normalized_keys.items():
                    existing = state["keys"].get(name)
                    if existing is None or not hmac.compare_digest(
                        _b64decode(existing), value
                    ):
                        raise StateConflictError(
                            "threshold-unmask key conflicts with initialized state"
                        )
                return False
            state = _empty_state()
            state["keys"] = {
                name: _b64encode(value)
                for name, value in sorted(normalized_keys.items())
            }
            self._write_state(state)
            return True

    def load(self) -> ThresholdUnmaskState:
        with self._exclusive():
            raw = self._read_state()
        return _decode_state(raw)

    def put_key(self, entry_id: str, value: bytes) -> bool:
        return self.put_keys({entry_id: value})

    def put_keys(self, entries: Mapping[str, bytes]) -> bool:
        """Persist an immutable key bundle in one atomic journal replacement."""

        normalized = {
            _validate_entry_id(entry_id): _b64encode(
                _normalize_opaque(value, "key")
            )
            for entry_id, value in entries.items()
        }
        if not normalized:
            return False
        with self._exclusive():
            state = self._read_state()
            changed = False
            for entry_id, encoded_value in normalized.items():
                existing = state["keys"].get(entry_id)
                if existing is not None:
                    if not hmac.compare_digest(
                        _canonical_json(existing), _canonical_json(encoded_value)
                    ):
                        raise StateConflictError(
                            "threshold-unmask keys entry conflicts with existing state"
                        )
                    continue
                changed = True
            new_entries = set(normalized) - set(state["keys"])
            if len(state["keys"]) + len(new_entries) > MAX_STATE_ENTRIES_PER_SECTION:
                raise ThresholdUnmaskStateError(
                    "threshold-unmask keys exceeds the entry limit"
                )
            if not changed:
                return False
            state["keys"].update(normalized)
            self._write_state(state)
            return True

    def bind_contribution(
        self,
        *,
        task_id: int,
        epoch: int,
        shard_id: int,
        context_id: int,
        cohort_hash: bytes,
        setup_chain_round_id: int,
        setup_attempt: int,
    ) -> bool:
        """Immutably bind one contribution to its sole unmask context.

        This is committed before any Shamir share is generated or persisted.
        An exact retry is idempotent; a second leader/context for the same
        contribution is rejected even if it proposes a valid but opposite
        survivor/dropout plan.
        """

        contribution = (
            _validate_uint(task_id, "task_id", 64),
            _validate_uint(epoch, "epoch", 32),
            _validate_uint(shard_id, "shard_id", 32),
        )
        context = _validate_uint(context_id, "context_id", 64)
        if context == 0:
            raise ValueError("context_id must be non-zero")
        cohort = _normalize_digest(cohort_hash, "cohort_hash")
        if not any(cohort):
            raise ValueError("cohort_hash must be non-zero")
        setup_round = _validate_uint(
            setup_chain_round_id, "setup_chain_round_id", 32
        )
        attempt = _validate_uint(setup_attempt, "setup_attempt", 32)
        entry_id = _contribution_binding_entry_id(*contribution)
        encoded = _encode_contribution_binding(
            context, cohort, setup_round, attempt
        )
        with self._exclusive():
            state = self._read_state()
            bindings = _decode_contribution_bindings(state)
            metadata = _decode_contribution_metadata(state)
            existing = bindings.get(contribution)
            desired = (context, cohort, setup_round, attempt)
            if existing is not None:
                if existing == desired:
                    return False
                raise StateConflictError(
                    "threshold-unmask contribution is already bound to another context"
                )
            for context_text, bound_contribution in metadata.items():
                if bound_contribution == contribution and int(context_text) != context:
                    raise StateConflictError(
                        "threshold-unmask contribution metadata names another context"
                    )
            if any(binding[0] == context for binding in bindings.values()):
                raise StateConflictError(
                    "threshold-unmask context is already bound to another contribution"
                )
            if len(state["keys"]) >= MAX_STATE_ENTRIES_PER_SECTION:
                raise ThresholdUnmaskStateError(
                    "threshold-unmask keys exceeds the entry limit"
                )
            state["keys"][entry_id] = _b64encode(encoded)
            self._write_state(state)
            return True

    def contribution_binding(
        self, task_id: int, epoch: int, shard_id: int
    ) -> tuple[int, bytes, int, int] | None:
        contribution = (
            _validate_uint(task_id, "task_id", 64),
            _validate_uint(epoch, "epoch", 32),
            _validate_uint(shard_id, "shard_id", 32),
        )
        with self._exclusive():
            return _decode_contribution_bindings(self._read_state()).get(
                contribution
            )

    def put_envelope(self, entry_id: str, envelope: EncryptedShareEnvelope) -> bool:
        return self.put_envelopes({entry_id: envelope})

    def put_envelopes(
        self, entries: Mapping[str, EncryptedShareEnvelope]
    ) -> bool:
        """Persist one immutable dealer envelope batch atomically.

        Shamir shares from different random polynomials must never be mixed.
        Callers therefore generate the complete two-secret/all-holder batch in
        memory and commit it with this single state-file replacement before
        uploading any member to the relay.
        """

        normalized: dict[str, dict[str, Any]] = {}
        for entry_id, envelope in entries.items():
            if not isinstance(envelope, EncryptedShareEnvelope):
                raise ValueError("envelope must be an EncryptedShareEnvelope")
            normalized[_validate_entry_id(entry_id)] = envelope.to_dict()
        if not normalized:
            return False
        with self._exclusive():
            state = self._read_state()
            changed = False
            for entry_id, encoded_value in normalized.items():
                existing = state["envelopes"].get(entry_id)
                if existing is not None:
                    if not hmac.compare_digest(
                        _canonical_json(existing), _canonical_json(encoded_value)
                    ):
                        raise StateConflictError(
                            "threshold-unmask envelopes entry conflicts with existing state"
                        )
                    continue
                changed = True
            new_entries = set(normalized) - set(state["envelopes"])
            if (
                len(state["envelopes"]) + len(new_entries)
                > MAX_STATE_ENTRIES_PER_SECTION
            ):
                raise ThresholdUnmaskStateError(
                    "threshold-unmask envelopes exceeds the entry limit"
                )
            if not changed:
                return False
            state["envelopes"].update(normalized)
            self._write_state(state)
            return True

    def put_received_share(self, entry_id: str, value: bytes) -> bool:
        return self._put(
            "received_shares",
            entry_id,
            _b64encode(_normalize_opaque(value, "received share")),
        )

    def record_ack(self, entry_id: str, value: bytes) -> bool:
        return self._put(
            "acknowledgements", entry_id, _b64encode(_normalize_opaque(value, "ack"))
        )

    def record_reveal(self, entry_id: str, value: bytes) -> bool:
        return self._put(
            "reveal_journal",
            entry_id,
            _b64encode(_normalize_opaque(value, "reveal journal entry")),
        )

    def contribution_contexts(self) -> set[tuple[int, int, int]]:
        """Return durable ``(task, epoch, shard)`` contexts known to the store."""

        with self._exclusive():
            state = self._read_state()
            metadata = _decode_contribution_metadata(state)
            scoped = _discover_scoped_contributions(state)
        return set(metadata.values()) | scoped

    def prune_contributions(
        self, contributions: set[tuple[int, int, int]]
    ) -> int:
        """Atomically erase only explicitly settled contribution material.

        The caller obtains settlement from a GRANDPA-finalized chain read.
        No epoch high-water mark is accepted here because training epochs are
        task-local and an unrelated task must not retire live secrets.
        """

        normalized: set[tuple[int, int, int]] = set()
        for task_id, epoch, shard_id in contributions:
            normalized.add(
                (
                    _validate_uint(task_id, "task_id", 64),
                    _validate_uint(epoch, "epoch", 32),
                    _validate_uint(shard_id, "shard_id", 32),
                )
            )
        if not normalized:
            return 0

        with self._exclusive():
            state = self._read_state()
            metadata = _decode_contribution_metadata(state)
            present_contributions = set(metadata.values()) | _discover_scoped_contributions(
                state
            )
            removed_contributions = present_contributions & normalized
            selected = {
                context_text: contribution
                for context_text, contribution in metadata.items()
                if contribution in normalized
            }
            for context_text in selected:
                for key_name in (
                    f"round-contribution-{context_text}",
                    f"round-epoch-{context_text}",
                    f"self-mask-seed-{context_text}",
                ):
                    state["keys"].pop(key_name, None)
                for section in (
                    "envelopes",
                    "received_shares",
                    "acknowledgements",
                    "reveal_journal",
                ):
                    for entry_id in list(state[section]):
                        if entry_id.startswith(
                            (f"in-{context_text}-", f"out-{context_text}-")
                        ) or entry_id == f"reveal-{context_text}":
                            state[section].pop(entry_id, None)

            for task_id, epoch, shard_id in normalized:
                suffix = f"{task_id}-{epoch}-{shard_id}"
                setup_suffix = f"{epoch}-{task_id}-{shard_id}"
                for key_name in (
                    f"{_CONTRIBUTION_BINDING_PREFIX}{suffix}",
                    f"mask-private-context-{suffix}",
                    f"mask-public-context-{suffix}",
                    f"relay-private-context-{suffix}",
                    f"relay-public-context-{suffix}",
                    f"self-mask-seed-setup-{setup_suffix}",
                ):
                    state["keys"].pop(key_name, None)

            self._write_state(state)
            return len(removed_contributions)

    def prune_rounds_through_epoch(
        self, cutoff_epoch: int, task_id: int | None = None
    ) -> int:
        """Atomically erase completed round material at or below ``cutoff``.

        Long-lived identity keys are retained. Contribution masking/relay
        keys and setup seeds encode their task, epoch and shard in canonical
        entry ids, allowing abandoned setup material to be retired even when
        no round metadata was written. Round metadata is written as
        ``round-epoch-<context_id>`` (and ``round-contribution-<context_id>``)
        by the worker, which lets a restarted process discover old contexts
        without trusting its in-memory cache. When ``task_id`` is provided,
        only round records and scoped keys belonging to that task are removed
        and unscoped epoch keys are left untouched so other tasks are never
        affected. Unscoped round material whose metadata is missing is
        deliberately not guessed or deleted.
        """

        cutoff = _validate_uint(cutoff_epoch, "cutoff_epoch", 32)
        scoped_task_id = (
            None if task_id is None else _validate_uint(task_id, "task_id", 64)
        )
        metadata_prefix = "round-epoch-"
        with self._exclusive():
            state = self._read_state()
            contribution_metadata = _decode_contribution_metadata(state)
            selected: dict[str, int] = {}
            for entry_id, encoded in state["keys"].items():
                if not entry_id.startswith(metadata_prefix):
                    continue
                context_text = entry_id[len(metadata_prefix) :]
                if not _canonical_numeric_components([context_text], 1):
                    raise ThresholdUnmaskStateError(
                        "threshold-unmask round metadata id is malformed"
                    )
                raw_epoch = _b64decode(encoded)
                if len(raw_epoch) != 4:
                    raise ThresholdUnmaskStateError(
                        "threshold-unmask round metadata epoch is malformed"
                    )
                epoch = int.from_bytes(raw_epoch, "big")
                if epoch > cutoff:
                    continue
                if scoped_task_id is not None:
                    meta = contribution_metadata.get(context_text)
                    if meta is None or meta[0] != scoped_task_id:
                        continue
                selected[context_text] = epoch

            for context_text, (meta_task_id, meta_epoch, _meta_shard) in (
                contribution_metadata.items()
            ):
                if context_text in selected:
                    continue
                if meta_epoch > cutoff:
                    continue
                if scoped_task_id is not None and meta_task_id != scoped_task_id:
                    continue
                selected[context_text] = meta_epoch

            # Validate every contribution-scoped key id before mutating the
            # decoded journal. All removals land in the one atomic state-file
            # replacement below; a malformed id therefore leaves every key
            # untouched instead of permitting a partial keypair deletion.
            contribution_prefixes = (
                _CONTRIBUTION_BINDING_PREFIX,
                "mask-private-context-",
                "mask-public-context-",
                "relay-private-context-",
                "relay-public-context-",
            )
            contribution_keys_to_remove: set[str] = set()
            setup_keys_to_remove: set[str] = set()
            setup_prefix = "self-mask-seed-setup-"
            for key_name in state["keys"]:
                contribution_prefix = next(
                    (
                        prefix
                        for prefix in contribution_prefixes
                        if key_name.startswith(prefix)
                    ),
                    None,
                )
                if contribution_prefix is not None:
                    components = key_name[len(contribution_prefix) :].split("-")
                    if not _canonical_numeric_components(components, 3):
                        raise ThresholdUnmaskStateError(
                            "threshold-unmask contribution key id is malformed"
                        )
                    entry_task_id, epoch, shard_id = map(int, components)
                    try:
                        _validate_uint(entry_task_id, "contribution key task_id", 64)
                        _validate_uint(epoch, "contribution key epoch", 32)
                        _validate_uint(shard_id, "contribution key shard_id", 32)
                    except ValueError as exc:
                        raise ThresholdUnmaskStateError(
                            "threshold-unmask contribution key id is malformed"
                        ) from exc
                    if epoch <= cutoff and (
                        scoped_task_id is None or entry_task_id == scoped_task_id
                    ):
                        contribution_keys_to_remove.add(key_name)

                if key_name.startswith(setup_prefix):
                    components = key_name[len(setup_prefix) :].split("-")
                    if not _canonical_numeric_components(components, 3):
                        raise ThresholdUnmaskStateError(
                            "threshold-unmask setup seed id is malformed"
                        )
                    epoch, entry_task_id, shard_id = map(int, components)
                    try:
                        _validate_uint(epoch, "setup seed epoch", 32)
                        _validate_uint(entry_task_id, "setup seed task_id", 64)
                        _validate_uint(shard_id, "setup seed shard_id", 32)
                    except ValueError as exc:
                        raise ThresholdUnmaskStateError(
                            "threshold-unmask setup seed id is malformed"
                        ) from exc
                    if epoch <= cutoff and (
                        scoped_task_id is None or entry_task_id == scoped_task_id
                    ):
                        setup_keys_to_remove.add(key_name)

            for context_text, epoch in selected.items():
                for key_name in (
                    f"round-contribution-{context_text}",
                    f"round-epoch-{context_text}",
                    f"self-mask-seed-{context_text}",
                ):
                    state["keys"].pop(key_name, None)
                for section in (
                    "envelopes",
                    "received_shares",
                    "acknowledgements",
                    "reveal_journal",
                ):
                    for entry_id in list(state[section]):
                        if entry_id.startswith((f"in-{context_text}-", f"out-{context_text}-")):
                            state[section].pop(entry_id, None)
                        elif entry_id == f"reveal-{context_text}":
                            state[section].pop(entry_id, None)

                # Unscoped mask and relay keys are shared across tasks by epoch.
                # Never delete them during a task-scoped prune; when pruning
                # globally, erase them only once no retained metadata refers to
                # the same epoch.
                if scoped_task_id is None:
                    epoch_still_referenced = False
                    for metadata_id, encoded in state["keys"].items():
                        if metadata_id.startswith(metadata_prefix):
                            raw_epoch = _b64decode(encoded)
                            if (
                                len(raw_epoch) == 4
                                and int.from_bytes(raw_epoch, "big") == epoch
                            ):
                                epoch_still_referenced = True
                                break
                        elif metadata_id.startswith("round-contribution-"):
                            raw_meta = _b64decode(encoded)
                            if (
                                len(raw_meta) == 16
                                and int.from_bytes(raw_meta[8:12], "big") == epoch
                            ):
                                epoch_still_referenced = True
                                break
                    if not epoch_still_referenced:
                        for key_name in (
                            f"mask-private-{epoch}",
                            f"mask-public-{epoch}",
                            f"relay-private-{epoch}",
                            f"relay-public-{epoch}",
                        ):
                            state["keys"].pop(key_name, None)

            for key_name in contribution_keys_to_remove | setup_keys_to_remove:
                state["keys"].pop(key_name, None)

            self._write_state(state)
            return len(selected)

    def _put(self, section: str, entry_id: str, encoded_value: Any) -> bool:
        if section not in _STATE_SECTIONS:
            raise ValueError("unsupported threshold-unmask state section")
        entry_id = _validate_entry_id(entry_id)
        with self._exclusive():
            state = self._read_state()
            existing = state[section].get(entry_id)
            if existing is not None:
                if hmac.compare_digest(
                    _canonical_json(existing), _canonical_json(encoded_value)
                ):
                    return False
                raise StateConflictError(
                    f"threshold-unmask {section} entry conflicts with existing state"
                )
            if len(state[section]) >= MAX_STATE_ENTRIES_PER_SECTION:
                raise ThresholdUnmaskStateError(
                    f"threshold-unmask {section} exceeds the entry limit"
                )
            state[section][entry_id] = encoded_value
            self._write_state(state)
            return True

    @contextmanager
    def _exclusive(self) -> Iterator[None]:
        with self._thread_lock:
            self._validate_directory()
            flags = os.O_RDWR | os.O_CREAT | getattr(os, "O_BINARY", 0)
            if hasattr(os, "O_NOFOLLOW"):
                flags |= os.O_NOFOLLOW
            try:
                descriptor = os.open(self.lock_path, flags, 0o600)
                if hasattr(os, "fchmod"):
                    os.fchmod(descriptor, 0o600)
                info = os.fstat(descriptor)
                if not stat.S_ISREG(info.st_mode):
                    raise ThresholdUnmaskStateError("state lock must be a regular file")
                if fcntl is not None:
                    fcntl.flock(descriptor, fcntl.LOCK_EX)
                yield
            except ThresholdUnmaskStateError:
                raise
            except OSError as exc:
                raise ThresholdUnmaskStateError("state lock is unavailable") from exc
            finally:
                if "descriptor" in locals():
                    if fcntl is not None:
                        try:
                            fcntl.flock(descriptor, fcntl.LOCK_UN)
                        except OSError:
                            pass
                    os.close(descriptor)

    def _read_state(self) -> dict[str, Any]:
        if not os.path.lexists(self.path):
            raise ThresholdUnmaskStateError(
                "threshold-unmask state is missing; explicit initialization required"
            )
        self._validate_file(self.path)
        flags = os.O_RDONLY | getattr(os, "O_BINARY", 0)
        if hasattr(os, "O_NOFOLLOW"):
            flags |= os.O_NOFOLLOW
        try:
            descriptor = os.open(self.path, flags)
            with os.fdopen(descriptor, "rb") as handle:
                encoded = handle.read(MAX_STATE_BYTES + 1)
        except OSError as exc:
            raise ThresholdUnmaskStateError(
                "threshold-unmask state could not be read"
            ) from exc
        if len(encoded) > MAX_STATE_BYTES:
            raise ThresholdUnmaskStateError(
                "threshold-unmask state exceeds the byte limit"
            )
        try:
            state = json.loads(encoded.decode("utf-8"))
        except (UnicodeError, json.JSONDecodeError) as exc:
            raise ThresholdUnmaskStateError(
                "threshold-unmask state is corrupt"
            ) from exc
        _validate_state(state)
        if _canonical_json(state) != encoded:
            raise ThresholdUnmaskStateError(
                "threshold-unmask state is not canonical JSON"
            )
        return state

    def _write_state(self, state: dict[str, Any]) -> None:
        state = _with_state_hash(state)
        _validate_state(state)
        encoded = _canonical_json(state)
        if len(encoded) > MAX_STATE_BYTES:
            raise ThresholdUnmaskStateError(
                "threshold-unmask state exceeds the byte limit"
            )
        self._validate_directory()
        if os.path.lexists(self.path):
            self._validate_file(self.path)
        descriptor = -1
        temporary_name: str | None = None
        try:
            descriptor, temporary_name = tempfile.mkstemp(
                dir=self.directory,
                prefix=".threshold-unmask-state-",
                suffix=".tmp",
            )
            if hasattr(os, "fchmod"):
                os.fchmod(descriptor, 0o600)
            with os.fdopen(descriptor, "wb") as handle:
                descriptor = -1
                written = handle.write(encoded)
                if written != len(encoded):
                    raise OSError("short threshold-unmask state write")
                handle.flush()
                os.fsync(handle.fileno())
            os.replace(temporary_name, self.path)
            temporary_name = None
            if os.name == "posix":
                os.chmod(self.path, 0o600)
            self._validate_file(self.path)
            self._fsync_directory()
        except ThresholdUnmaskStateError:
            raise
        except OSError as exc:
            raise ThresholdUnmaskStateError(
                "threshold-unmask state could not be saved"
            ) from exc
        finally:
            if descriptor >= 0:
                os.close(descriptor)
            if temporary_name is not None:
                try:
                    os.unlink(temporary_name)
                except FileNotFoundError:
                    pass

    def _validate_directory(self) -> None:
        if self.directory.is_symlink():
            raise ThresholdUnmaskStateError("state directory must not be a symlink")
        try:
            info = self.directory.stat()
        except OSError as exc:
            raise ThresholdUnmaskStateError("state directory is unavailable") from exc
        if not stat.S_ISDIR(info.st_mode):
            raise ThresholdUnmaskStateError("state path must be a directory")
        if os.name == "posix":
            if stat.S_IMODE(info.st_mode) != 0o700:
                raise ThresholdUnmaskStateError("state directory must have mode 0700")
            if hasattr(os, "geteuid") and info.st_uid != os.geteuid():
                raise ThresholdUnmaskStateError("state directory must be worker-owned")

    @staticmethod
    def _validate_file(path: Path) -> None:
        if path.is_symlink():
            raise ThresholdUnmaskStateError("state file must not be a symlink")
        try:
            info = path.stat()
        except OSError as exc:
            raise ThresholdUnmaskStateError("state file is unavailable") from exc
        if not stat.S_ISREG(info.st_mode):
            raise ThresholdUnmaskStateError("state file must be regular")
        if os.name == "posix":
            if stat.S_IMODE(info.st_mode) != 0o600:
                raise ThresholdUnmaskStateError("state file must have mode 0600")
            if hasattr(os, "geteuid") and info.st_uid != os.geteuid():
                raise ThresholdUnmaskStateError("state file must be worker-owned")

    def _fsync_directory(self) -> None:
        if os.name != "posix":
            return
        flags = os.O_RDONLY
        if hasattr(os, "O_DIRECTORY"):
            flags |= os.O_DIRECTORY
        descriptor = os.open(self.directory, flags)
        try:
            os.fsync(descriptor)
        finally:
            os.close(descriptor)


def _empty_state() -> dict[str, Any]:
    state: dict[str, Any] = {
        "schema": STATE_SCHEMA,
        "version": STATE_VERSION,
        **{section: {} for section in _STATE_SECTIONS},
    }
    return _with_state_hash(state)


def _with_state_hash(state: Mapping[str, Any]) -> dict[str, Any]:
    payload = {key: value for key, value in state.items() if key != "state_hash"}
    digest = hashlib.sha256(_STATE_HASH_DOMAIN + _canonical_json(payload)).hexdigest()
    return {**payload, "state_hash": digest}


def _validate_state(state: Any) -> None:
    expected = {"schema", "version", "state_hash", *_STATE_SECTIONS}
    if not isinstance(state, dict) or set(state) != expected:
        raise ThresholdUnmaskStateError("threshold-unmask state structure is malformed")
    if state["schema"] != STATE_SCHEMA or state["version"] != STATE_VERSION:
        raise ThresholdUnmaskStateError("threshold-unmask state schema is unsupported")
    if not isinstance(state["state_hash"], str) or len(state["state_hash"]) != 64:
        raise ThresholdUnmaskStateError("threshold-unmask state hash is malformed")
    expected_hash = _with_state_hash(state)["state_hash"]
    if not hmac.compare_digest(state["state_hash"], expected_hash):
        raise ThresholdUnmaskStateError("threshold-unmask state hash mismatch")
    for section in _STATE_SECTIONS:
        entries = state[section]
        if (
            not isinstance(entries, dict)
            or len(entries) > MAX_STATE_ENTRIES_PER_SECTION
        ):
            raise ThresholdUnmaskStateError(
                f"threshold-unmask {section} section is malformed"
            )
        for entry_id, value in entries.items():
            _validate_entry_id(entry_id)
            try:
                if section == "envelopes":
                    EncryptedShareEnvelope.from_dict(value)
                else:
                    _b64decode(value)
            except (TypeError, ValueError) as exc:
                raise ThresholdUnmaskStateError(
                    f"threshold-unmask {section} entry is malformed"
                ) from exc
    metadata = _decode_contribution_metadata(state)
    bindings = _decode_contribution_bindings(state)
    for context_text, contribution in metadata.items():
        binding = bindings.get(contribution)
        if binding is not None and int(context_text) != int(binding[0]):
            raise ThresholdUnmaskStateError(
                "threshold-unmask contribution binding contradicts round metadata"
            )


def _decode_state(state: Mapping[str, Any]) -> ThresholdUnmaskState:
    return ThresholdUnmaskState(
        keys={key: _b64decode(value) for key, value in state["keys"].items()},
        envelopes={
            key: EncryptedShareEnvelope.from_dict(value)
            for key, value in state["envelopes"].items()
        },
        received_shares={
            key: _b64decode(value) for key, value in state["received_shares"].items()
        },
        acknowledgements={
            key: _b64decode(value) for key, value in state["acknowledgements"].items()
        },
        reveal_journal={
            key: _b64decode(value) for key, value in state["reveal_journal"].items()
        },
    )


def _validate_entry_id(value: Any) -> str:
    return _validate_text(value, "state entry id")


def _canonical_numeric_components(components: list[str], count: int) -> bool:
    """Whether an entry-id suffix is exactly ``count`` canonical decimals."""

    return len(components) == count and all(
        component.isascii()
        and component.isdecimal()
        and str(int(component)) == component
        for component in components
    )


def _contribution_binding_entry_id(task_id: int, epoch: int, shard_id: int) -> str:
    return f"{_CONTRIBUTION_BINDING_PREFIX}{task_id}-{epoch}-{shard_id}"


def _encode_contribution_binding(
    context_id: int,
    cohort_hash: bytes,
    setup_chain_round_id: int,
    setup_attempt: int,
) -> bytes:
    return (
        int(context_id).to_bytes(8, "big")
        + bytes(cohort_hash)
        + int(setup_chain_round_id).to_bytes(4, "big")
        + int(setup_attempt).to_bytes(4, "big")
    )


def _decode_contribution_bindings(
    state: Mapping[str, Any],
) -> dict[tuple[int, int, int], tuple[int, bytes, int, int]]:
    decoded: dict[tuple[int, int, int], tuple[int, bytes, int, int]] = {}
    contexts: set[int] = set()
    for entry_id, encoded in state["keys"].items():
        if not entry_id.startswith(_CONTRIBUTION_BINDING_PREFIX):
            continue
        components = entry_id[len(_CONTRIBUTION_BINDING_PREFIX) :].split("-")
        if not _canonical_numeric_components(components, 3):
            raise ThresholdUnmaskStateError(
                "threshold-unmask contribution binding id is malformed"
            )
        task_id, epoch, shard_id = map(int, components)
        try:
            contribution = (
                _validate_uint(task_id, "task_id", 64),
                _validate_uint(epoch, "epoch", 32),
                _validate_uint(shard_id, "shard_id", 32),
            )
        except ValueError as exc:
            raise ThresholdUnmaskStateError(
                "threshold-unmask contribution binding id is malformed"
            ) from exc
        raw = _b64decode(encoded)
        if len(raw) != 48:
            raise ThresholdUnmaskStateError(
                "threshold-unmask contribution binding is malformed"
            )
        context_id = int.from_bytes(raw[:8], "big")
        cohort_hash = raw[8:40]
        setup_chain_round_id = int.from_bytes(raw[40:44], "big")
        setup_attempt = int.from_bytes(raw[44:48], "big")
        if context_id == 0 or not any(cohort_hash) or context_id in contexts:
            raise ThresholdUnmaskStateError(
                "threshold-unmask contribution binding is contradictory"
            )
        contexts.add(context_id)
        decoded[contribution] = (
            context_id,
            cohort_hash,
            setup_chain_round_id,
            setup_attempt,
        )
    return decoded


def _decode_contribution_metadata(
    state: Mapping[str, Any],
) -> dict[str, tuple[int, int, int]]:
    prefix = "round-contribution-"
    decoded: dict[str, tuple[int, int, int]] = {}
    contributions: dict[tuple[int, int, int], str] = {}
    for entry_id, encoded in state["keys"].items():
        if not entry_id.startswith(prefix):
            continue
        context_text = entry_id[len(prefix) :]
        if not _canonical_numeric_components([context_text], 1):
            raise ThresholdUnmaskStateError(
                "threshold-unmask contribution metadata id is malformed"
            )
        raw = _b64decode(encoded)
        if len(raw) != 16:
            raise ThresholdUnmaskStateError(
                "threshold-unmask contribution metadata is malformed"
            )
        task_id = int.from_bytes(raw[:8], "big")
        epoch = int.from_bytes(raw[8:12], "big")
        shard_id = int.from_bytes(raw[12:], "big")
        contribution = (task_id, epoch, shard_id)
        previous = contributions.get(contribution)
        if previous is not None and previous != context_text:
            raise ThresholdUnmaskStateError(
                "threshold-unmask contribution has duplicate context metadata"
            )
        contributions[contribution] = context_text
        decoded[context_text] = contribution
    return decoded


def _discover_scoped_contributions(
    state: Mapping[str, Any],
) -> set[tuple[int, int, int]]:
    contribution_prefixes = (
        "mask-private-context-",
        "mask-public-context-",
        "relay-private-context-",
        "relay-public-context-",
    )
    setup_prefix = "self-mask-seed-setup-"
    discovered: set[tuple[int, int, int]] = set()
    for entry_id in state["keys"]:
        if entry_id.startswith(_CONTRIBUTION_BINDING_PREFIX):
            components = entry_id[len(_CONTRIBUTION_BINDING_PREFIX) :].split("-")
            if not _canonical_numeric_components(components, 3):
                raise ThresholdUnmaskStateError(
                    "threshold-unmask contribution binding id is malformed"
                )
            task_id, epoch, shard_id = map(int, components)
            try:
                discovered.add(
                    (
                        _validate_uint(task_id, "task_id", 64),
                        _validate_uint(epoch, "epoch", 32),
                        _validate_uint(shard_id, "shard_id", 32),
                    )
                )
            except ValueError as exc:
                raise ThresholdUnmaskStateError(
                    "threshold-unmask contribution binding id is malformed"
                ) from exc
        prefix = next(
            (
                candidate
                for candidate in contribution_prefixes
                if entry_id.startswith(candidate)
            ),
            None,
        )
        if prefix is not None:
            components = entry_id[len(prefix) :].split("-")
            if not _canonical_numeric_components(components, 3):
                raise ThresholdUnmaskStateError(
                    "threshold-unmask contribution key id is malformed"
                )
            task_id, epoch, shard_id = map(int, components)
            try:
                discovered.add(
                    (
                        _validate_uint(task_id, "task_id", 64),
                        _validate_uint(epoch, "epoch", 32),
                        _validate_uint(shard_id, "shard_id", 32),
                    )
                )
            except ValueError as exc:
                raise ThresholdUnmaskStateError(
                    "threshold-unmask contribution key id is malformed"
                ) from exc
        if entry_id.startswith(setup_prefix):
            components = entry_id[len(setup_prefix) :].split("-")
            if not _canonical_numeric_components(components, 3):
                raise ThresholdUnmaskStateError(
                    "threshold-unmask setup seed id is malformed"
                )
            epoch, task_id, shard_id = map(int, components)
            try:
                discovered.add(
                    (
                        _validate_uint(task_id, "task_id", 64),
                        _validate_uint(epoch, "epoch", 32),
                        _validate_uint(shard_id, "shard_id", 32),
                    )
                )
            except ValueError as exc:
                raise ThresholdUnmaskStateError(
                    "threshold-unmask setup seed id is malformed"
                ) from exc
    return discovered


def _normalize_opaque(value: Any, field: str) -> bytes:
    if not isinstance(value, (bytes, bytearray, memoryview)):
        raise ValueError(f"{field} must be bytes")
    raw = bytes(value)
    if not raw or len(raw) > MAX_SECRET_BYTES:
        raise ValueError(f"{field} length is outside the allowed range")
    return raw


def _normalize_digest(value: Any, field: str) -> bytes:
    if not isinstance(value, (bytes, bytearray, memoryview)) or len(value) != 32:
        raise ValueError(f"{field} must be exactly 32 bytes")
    return bytes(value)


def _b64encode(value: bytes) -> str:
    return base64.b64encode(value).decode("ascii")


def _b64decode(value: Any) -> bytes:
    if not isinstance(value, str):
        raise ValueError("base64 value must be a string")
    try:
        decoded = base64.b64decode(value, validate=True)
    except Exception as exc:
        raise ValueError("invalid base64 value") from exc
    if _b64encode(decoded) != value:
        raise ValueError("base64 value is not canonical")
    return decoded


__all__ = [
    "ENVELOPE_SCHEMA",
    "ENVELOPE_VERSION",
    "STATE_SCHEMA",
    "STATE_VERSION",
    "EncryptedShareEnvelope",
    "EnvelopeRejected",
    "RelayKeyPair",
    "SecretKind",
    "StateConflictError",
    "ThresholdUnmaskError",
    "ThresholdUnmaskState",
    "ThresholdUnmaskStateError",
    "ThresholdUnmaskStateStore",
    "UnmaskRoundContext",
    "apply_self_mask_scalar",
    "assert_relay_key_separation",
    "cancel_self_mask_scalar",
    "canonical_cohort",
    "canonical_cohort_hash",
    "canonical_context_bytes",
    "canonical_context_hash",
    "canonical_plan_bytes",
    "canonical_plan_hash",
    "decrypt_share",
    "derive_self_mask",
    "derive_self_mask_stream",
    "envelope_from_relay_bytes",
    "envelope_hash_bytes",
    "encrypt_share",
    "holder_id_for",
    "minimum_release_survivors",
]
