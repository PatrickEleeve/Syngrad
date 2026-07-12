"""Ceremony-transcript binding for VSS public parameters (M7, spec 16).

Production chains (``AllowDemoParams = false``) only accept
``set_public_params`` payloads whose ``params_id`` is derived from a supplied
ceremony transcript hash. This module is the Python twin of the on-chain
derivation in ``chain/pallets/fl-pow/src/verification.rs``:

Canonical transcript bytes
    The transcript is a JSON object. Its canonical byte encoding is
    ``json.dumps(transcript, sort_keys=True, separators=(",", ":"))`` encoded
    as UTF-8, after removing the derived / non-binding keys
    ``transcript_hash``, ``params_id`` and ``created_at`` (timestamps are
    excluded from the hash so re-serialization at a different time cannot
    change the identity of the ceremony).

Transcript hash
    ``transcript_hash = blake2b-256(canonical transcript bytes)``.

Ceremony-bound params_id (byte-level, must match Rust exactly)
    ::

        params_id = blake2b-256(
            b"FLCHAIN-PARAMS-V1"          # 17 raw bytes, no length prefix
            + transcript_hash             # 32 bytes
            + len(N).to_bytes(4, "big") + N         # canonical big-endian
            + len(g).to_bytes(4, "big") + g
            + len(h).to_bytes(4, "big") + h
            + len(crt_primes).to_bytes(4, "big")
            + b"".join(p.to_bytes(8, "big") for p in crt_primes)
            + lift_prime.to_bytes(8, "big")          # u64 BE
            + threshold.to_bytes(2, "big")           # u16 BE
            + randomness_bound_l.to_bytes(8, "big")  # u64 BE
        )

See docs/CRYPTO_SETUP.md for the transcript schema and the operational
ceremony procedure. This module is import-light (stdlib only).
"""

from __future__ import annotations

import hashlib
import json
from typing import Any

#: Domain-separation prefix for the ceremony-bound params_id — must equal
#: ``flchain_fl_pow::PARAMS_BINDING_DOMAIN``.
PARAMS_BINDING_DOMAIN = b"FLCHAIN-PARAMS-V1"

#: Transcript schema identifier written by :func:`build_ceremony_transcript`.
TRANSCRIPT_SCHEMA = "flchain-ceremony-transcript-v1"

#: Keys excluded from the canonical transcript bytes (derived values and
#: timestamps must not influence the ceremony identity).
NON_BINDING_KEYS = ("transcript_hash", "params_id", "created_at")


def canonical_transcript_bytes(transcript: dict[str, Any]) -> bytes:
    """Canonical UTF-8 JSON encoding of ``transcript`` (see module docs)."""
    canonical = {k: v for k, v in transcript.items() if k not in NON_BINDING_KEYS}
    return json.dumps(canonical, sort_keys=True, separators=(",", ":")).encode("utf-8")


def transcript_hash(transcript: dict[str, Any]) -> bytes:
    """32-byte blake2b-256 hash of the canonical transcript bytes."""
    return hashlib.blake2b(canonical_transcript_bytes(transcript), digest_size=32).digest()


def ceremony_params_id(
    transcript_hash_bytes: bytes,
    *,
    rsa_modulus: int,
    generator_g: int,
    generator_h: int,
    crt_primes: list[int] | tuple[int, ...],
    lift_prime: int,
    threshold: int,
    randomness_bound_l: int,
) -> bytes:
    """Ceremony-bound 32-byte ``params_id`` (byte-level spec in module docs).

    Rust twin: ``flchain_fl_pow::ceremony_params_id``.
    """
    if len(transcript_hash_bytes) != 32:
        raise ValueError("transcript_hash must be exactly 32 bytes")
    def canonical_uint(value: int, field: str) -> bytes:
        value = int(value)
        if value <= 0:
            raise ValueError(f"{field} must be positive")
        return value.to_bytes((value.bit_length() + 7) // 8, "big")

    modulus = canonical_uint(rsa_modulus, "rsa_modulus")
    g = canonical_uint(generator_g, "generator_g")
    h = canonical_uint(generator_h, "generator_h")
    primes = tuple(int(prime) for prime in crt_primes)
    if not primes:
        raise ValueError("crt_primes must not be empty")
    preimage = (
        PARAMS_BINDING_DOMAIN
        + bytes(transcript_hash_bytes)
        + len(modulus).to_bytes(4, "big")
        + modulus
        + len(g).to_bytes(4, "big")
        + g
        + len(h).to_bytes(4, "big")
        + h
        + len(primes).to_bytes(4, "big")
        + b"".join(prime.to_bytes(8, "big") for prime in primes)
        + int(lift_prime).to_bytes(8, "big")
        + int(threshold).to_bytes(2, "big")
        + int(randomness_bound_l).to_bytes(8, "big")
    )
    return hashlib.blake2b(preimage, digest_size=32).digest()


def params_ceremony_id(params: Any, transcript_hash_bytes: bytes) -> bytes:
    """Ceremony-bound params_id for a ``PublicParams`` instance."""
    return ceremony_params_id(
        transcript_hash_bytes,
        rsa_modulus=int(params.rsa_modulus),
        generator_g=int(params.generator_g),
        generator_h=int(params.generator_h),
        crt_primes=tuple(int(prime) for prime in params.crt_primes),
        lift_prime=int(params.lift_prime),
        threshold=int(params.threshold),
        randomness_bound_l=int(params.randomness_bound_l),
    )


def build_ceremony_transcript(
    params: Any,
    *,
    participants: list[str],
    generation_method: str,
    attestations: list[str] | None = None,
    created_at: str | None = None,
) -> dict[str, Any]:
    """Build a ceremony transcript for ``params`` and stamp its derived ids.

    ``participants`` are opaque operator labels; ``generation_method``
    documents how the RSA modulus was produced (e.g.
    ``"single-party-rust-osrng"`` for the testnet path or
    ``"boneh-franklin-mpc"`` for a future distributed ceremony);
    ``attestations`` are optional hex commitment/attestation hashes from the
    prime-generation procedure. ``created_at`` (if given) is stored but
    excluded from the hash.

    The returned dict contains the derived ``transcript_hash`` and
    ``params_id`` (hex); both are recomputed — never trusted — by
    :func:`verify_ceremony_transcript`.
    """
    if not participants:
        raise ValueError("at least one participant label is required")
    if len(set(participants)) != len(participants):
        raise ValueError("participant labels must be unique")
    transcript: dict[str, Any] = {
        "schema": TRANSCRIPT_SCHEMA,
        "version": 1,
        "participants": list(participants),
        "generation_method": str(generation_method),
        "modulus_bits": int(params.rsa_modulus).bit_length(),
        "attestations": list(attestations or []),
        "public_params": {
            "rsa_modulus": format(int(params.rsa_modulus), "x"),
            "generator_g": format(int(params.generator_g), "x"),
            "generator_h": format(int(params.generator_h), "x"),
            "lift_prime": int(params.lift_prime),
            "crt_primes": [int(p) for p in params.crt_primes],
            "threshold": int(params.threshold),
            "randomness_bound_l": int(params.randomness_bound_l),
        },
    }
    if created_at is not None:
        transcript["created_at"] = str(created_at)
    digest = transcript_hash(transcript)
    transcript["transcript_hash"] = digest.hex()
    transcript["params_id"] = params_ceremony_id(params, digest).hex()
    return transcript


def verify_ceremony_transcript(transcript: dict[str, Any]) -> tuple[bytes, bytes]:
    """Recompute and check the transcript's derived identifiers.

    Returns ``(transcript_hash, params_id)`` as bytes; raises ``ValueError``
    on any mismatch or missing field.
    """
    if transcript.get("schema") != TRANSCRIPT_SCHEMA:
        raise ValueError(f"unsupported transcript schema: {transcript.get('schema')!r}")
    digest = transcript_hash(transcript)
    claimed_hash = str(transcript.get("transcript_hash", ""))
    if claimed_hash.lower() != digest.hex():
        raise ValueError("transcript_hash does not match the canonical transcript bytes")
    public_params = transcript.get("public_params")
    if not isinstance(public_params, dict):
        raise ValueError("transcript is missing public_params")
    modulus_bits = int(str(public_params["rsa_modulus"]), 16).bit_length()
    if int(transcript.get("modulus_bits", 0)) != modulus_bits:
        raise ValueError("modulus_bits does not match public_params.rsa_modulus")
    params_id = ceremony_params_id(
        digest,
        rsa_modulus=int(str(public_params["rsa_modulus"]), 16),
        generator_g=int(str(public_params["generator_g"]), 16),
        generator_h=int(str(public_params["generator_h"]), 16),
        crt_primes=tuple(int(prime) for prime in public_params["crt_primes"]),
        lift_prime=int(public_params["lift_prime"]),
        threshold=int(public_params["threshold"]),
        randomness_bound_l=int(public_params["randomness_bound_l"]),
    )
    claimed_id = str(transcript.get("params_id", ""))
    if claimed_id.lower() != params_id.hex():
        raise ValueError("params_id is not bound to this transcript")
    return digest, params_id


def load_ceremony_transcript(path: str) -> tuple[dict[str, Any], bytes, bytes]:
    """Load and verify a transcript file; returns
    ``(transcript, transcript_hash, params_id)``."""
    with open(path, "r", encoding="utf-8") as handle:
        transcript = json.load(handle)
    digest, params_id = verify_ceremony_transcript(transcript)
    return transcript, digest, params_id
