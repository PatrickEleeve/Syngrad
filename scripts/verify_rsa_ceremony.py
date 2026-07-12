#!/usr/bin/env python3
"""Validate an externally generated FLChain RSA setup ceremony transcript."""

from __future__ import annotations

import argparse
from dataclasses import dataclass
import json
import math
import sys
from pathlib import Path
from typing import Any

ROOT_DIR = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT_DIR / "fl"))

from flchain_fl.ceremony import (  # noqa: E402 - repo-local script import
    TRANSCRIPT_SCHEMA,
    ceremony_params_id,
    transcript_hash as _m7_transcript_hash,
)


SUPPORTED_DISTRIBUTED_METHODS = {
    "boneh-franklin-mpc",
    "distributed-rsa-external",
}
SINGLE_PARTY_METHODS = {"single-party-rust-osrng", "single-party-rsa"}
REJECTED_FUTURE_METHODS = {"class-group", "transparent-class-group"}


@dataclass(frozen=True, slots=True)
class CeremonyValidation:
    transcript_hash: str
    params_id: str
    participants: int
    ceremony_type: str


def validate_transcript(
    path: Path,
    *,
    allow_single_party: bool = False,
) -> CeremonyValidation:
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise ValueError(f"{path}: invalid JSON: {exc}") from exc

    if not isinstance(data, dict):
        raise ValueError("ceremony transcript must be a JSON object")

    if data.get("schema") != TRANSCRIPT_SCHEMA:
        raise ValueError(
            f"unsupported ceremony schema: {data.get('schema')!r}; "
            f"expected {TRANSCRIPT_SCHEMA!r}"
        )
    if int(data.get("version", 0)) != 1:
        raise ValueError(f"unsupported ceremony transcript version: {data.get('version')!r}")

    generation_method = str(data.get("generation_method", "")).strip().lower()
    if generation_method in REJECTED_FUTURE_METHODS:
        raise ValueError("class-group setup is documented future work and is not implemented")
    if generation_method in SINGLE_PARTY_METHODS and not allow_single_party:
        raise ValueError("single-party RSA setup is not accepted for production")
    if (
        generation_method not in SUPPORTED_DISTRIBUTED_METHODS
        and generation_method not in SINGLE_PARTY_METHODS
    ):
        raise ValueError(
            f"unsupported generation_method: {generation_method or '<missing>'}"
        )

    participants = data.get("participants")
    if not isinstance(participants, list):
        raise ValueError("participants must be a list")
    if generation_method in SUPPORTED_DISTRIBUTED_METHODS and len(participants) < 2:
        raise ValueError("distributed RSA generation requires at least two participants")
    if not allow_single_party and len(participants) < 2:
        raise ValueError("production ceremony requires at least two participants")
    _validate_participants(participants)

    attestations = data.get("attestations")
    if not isinstance(attestations, list):
        raise ValueError("attestations must be a list")
    for index, attestation in enumerate(attestations):
        _normalize_hex32(attestation, f"attestations[{index}]")
    if generation_method in SUPPORTED_DISTRIBUTED_METHODS and len(attestations) < 2:
        raise ValueError("distributed RSA generation requires at least two attestations")

    public_params = data.get("public_params")
    if not isinstance(public_params, dict):
        raise ValueError("public_params must be an object")
    _validate_public_params(public_params)
    actual_modulus_bits = _int_from_hex_field(public_params, "rsa_modulus").bit_length()
    if int(data.get("modulus_bits", 0)) != actual_modulus_bits:
        raise ValueError("modulus_bits does not match public_params.rsa_modulus")

    transcript_hash = _canonical_transcript_hash(data)
    claimed_transcript_hash = _normalize_hex32(data.get("transcript_hash"), "transcript_hash")
    if claimed_transcript_hash != transcript_hash:
        raise ValueError(
            "transcript_hash does not match canonical transcript content: "
            f"expected {transcript_hash}"
        )

    params_id = _params_id(transcript_hash, public_params)
    claimed_params_id = data.get("params_id")
    if claimed_params_id is None:
        raise ValueError("params_id is required")
    if _normalize_hex32(claimed_params_id, "params_id") != params_id:
        raise ValueError(f"params_id does not match transcript/public params: expected {params_id}")

    return CeremonyValidation(
        transcript_hash=transcript_hash,
        params_id=params_id,
        participants=len(participants),
        ceremony_type=generation_method,
    )


def _validate_participants(participants: list[Any]) -> None:
    seen: set[str] = set()
    for index, participant in enumerate(participants):
        participant_id = str(participant).strip() if isinstance(participant, str) else ""
        if not participant_id:
            raise ValueError(f"participants[{index}] must be a non-empty string")
        if participant_id in seen:
            raise ValueError(f"duplicate participant id: {participant_id}")
        seen.add(participant_id)


def _validate_public_params(public_params: dict[str, Any]) -> None:
    rsa_modulus = _int_from_hex_field(public_params, "rsa_modulus")
    generator_g = _int_from_hex_field(public_params, "generator_g")
    generator_h = _int_from_hex_field(public_params, "generator_h")
    if rsa_modulus.bit_length() < 2048:
        raise ValueError("rsa_modulus must be at least 2048 bits")
    if generator_g <= 1 or generator_h <= 1:
        raise ValueError("generators must be non-trivial")
    if generator_g >= rsa_modulus or generator_h >= rsa_modulus:
        raise ValueError("generators must be in [2, N)")
    if generator_g == generator_h:
        raise ValueError("generators must be distinct")
    if math.gcd(generator_g, rsa_modulus) != 1 or math.gcd(generator_h, rsa_modulus) != 1:
        raise ValueError("generators must be units modulo rsa_modulus")
    if rsa_modulus % 2 == 0:
        raise ValueError("rsa_modulus must be odd")

    crt_primes = public_params.get("crt_primes")
    if not isinstance(crt_primes, list) or not crt_primes:
        raise ValueError("crt_primes must be a non-empty list")
    parsed_primes = [int(value) for value in crt_primes]
    if len(set(parsed_primes)) != len(parsed_primes):
        raise ValueError("crt_primes must be unique")
    if any(not _is_prime_u64(value) for value in parsed_primes):
        raise ValueError("crt_primes must contain primes")
    if any(
        math.gcd(left, right) != 1
        for index, left in enumerate(parsed_primes)
        for right in parsed_primes[index + 1 :]
    ):
        raise ValueError("crt_primes must be pairwise coprime")

    lift_prime = int(public_params.get("lift_prime", 0))
    if lift_prime <= 2 or lift_prime in parsed_primes:
        raise ValueError("lift_prime must be distinct from CRT primes")
    if not _is_prime_u64(lift_prime):
        raise ValueError("lift_prime must be prime")
    threshold = int(public_params.get("threshold", 0))
    if threshold < 1 or threshold > len(parsed_primes):
        raise ValueError("threshold must be in [1, len(crt_primes)]")
    randomness_bound_l = int(public_params.get("randomness_bound_l", 0))
    if randomness_bound_l <= 1:
        raise ValueError("randomness_bound_l must be greater than 1 for production")
    p_min = math.prod(sorted(parsed_primes)[:threshold])
    if lift_prime * randomness_bound_l >= p_min:
        raise ValueError("lift_prime * randomness_bound_l must be below P_min")


def _is_prime_u64(value: int) -> bool:
    """Deterministic Miller-Rabin for unsigned 64-bit ceremony metadata."""
    value = int(value)
    if value < 2:
        return False
    small = (2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37)
    if value in small:
        return True
    if any(value % prime == 0 for prime in small):
        return False
    odd = value - 1
    shifts = 0
    while odd % 2 == 0:
        shifts += 1
        odd //= 2
    # Deterministic witness set for n < 2^64.
    for base in (2, 325, 9375, 28178, 450775, 9780504, 1795265022):
        if base % value == 0:
            continue
        candidate = pow(base, odd, value)
        if candidate in (1, value - 1):
            continue
        for _ in range(shifts - 1):
            candidate = pow(candidate, 2, value)
            if candidate == value - 1:
                break
        else:
            return False
    return True


def _canonical_transcript_hash(data: dict[str, Any]) -> str:
    return _m7_transcript_hash(data).hex()


def _params_id(transcript_hash: str, public_params: dict[str, Any]) -> str:
    return ceremony_params_id(
        bytes.fromhex(transcript_hash),
        rsa_modulus=_int_from_hex_field(public_params, "rsa_modulus"),
        generator_g=_int_from_hex_field(public_params, "generator_g"),
        generator_h=_int_from_hex_field(public_params, "generator_h"),
        crt_primes=tuple(int(value) for value in public_params["crt_primes"]),
        lift_prime=int(public_params["lift_prime"]),
        threshold=int(public_params["threshold"]),
        randomness_bound_l=int(public_params["randomness_bound_l"]),
    ).hex()


def _normalize_hex32(value: Any, field: str) -> str:
    if not isinstance(value, str):
        raise ValueError(f"{field} must be a 32-byte hex string")
    normalized = value[2:] if value.startswith("0x") else value
    if len(normalized) != 64:
        raise ValueError(f"{field} must be a 32-byte hex string")
    try:
        bytes.fromhex(normalized)
    except (OSError, ValueError) as exc:
        raise ValueError(f"{field} must be hex encoded") from exc
    return normalized.lower()


def _int_from_hex_field(data: dict[str, Any], field: str) -> int:
    value = data.get(field)
    if not isinstance(value, str):
        raise ValueError(f"{field} must be hex encoded")
    normalized = value[2:] if value.startswith("0x") else value
    if not normalized:
        raise ValueError(f"{field} must not be empty")
    try:
        return int(normalized, 16)
    except ValueError as exc:
        raise ValueError(f"{field} must be hex encoded") from exc


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("transcript", type=Path)
    parser.add_argument("--allow-single-party", action="store_true")
    parser.add_argument("--emit-env", action="store_true", help="Print shell-style hash exports")
    args = parser.parse_args()

    try:
        result = validate_transcript(
            args.transcript,
            allow_single_party=args.allow_single_party,
        )
    except ValueError as exc:
        print(f"RSA ceremony validation failed: {exc}", file=sys.stderr)
        return 1

    if args.emit_env:
        print(f"RSA_SETUP_TRANSCRIPT_HASH={result.transcript_hash}")
        print(f"RSA_PARAMS_ID={result.params_id}")
    else:
        print(
            "RSA ceremony validation passed: "
            f"type={result.ceremony_type} participants={result.participants} "
            f"transcript_hash={result.transcript_hash} params_id={result.params_id}"
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
