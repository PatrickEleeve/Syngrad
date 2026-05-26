#!/usr/bin/env python3
"""Validate an externally generated FLChain RSA setup ceremony transcript."""

from __future__ import annotations

import argparse
from dataclasses import dataclass
import hashlib
import json
import sys
from pathlib import Path
from typing import Any


SUPPORTED_CEREMONY_TYPES = {"distributed_rsa"}
REJECTED_FUTURE_TYPES = {"class_group", "transparent_class_group"}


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

    ceremony_type = str(data.get("ceremony_type", "")).strip().lower()
    if ceremony_type in REJECTED_FUTURE_TYPES:
        raise ValueError("class-group setup is documented future work and is not implemented")
    if ceremony_type == "single_party_rsa" and not allow_single_party:
        raise ValueError("single-party RSA setup is not accepted for production")
    if ceremony_type not in SUPPORTED_CEREMONY_TYPES and ceremony_type != "single_party_rsa":
        raise ValueError(f"unsupported ceremony_type: {ceremony_type or '<missing>'}")

    participants = data.get("participants")
    if not isinstance(participants, list):
        raise ValueError("participants must be a list")
    if ceremony_type == "distributed_rsa" and len(participants) < 2:
        raise ValueError("distributed_rsa requires at least two participants")
    if not allow_single_party and len(participants) < 2:
        raise ValueError("production ceremony requires at least two participants")
    _validate_participants(participants)

    public_params = data.get("public_params")
    if not isinstance(public_params, dict):
        raise ValueError("public_params must be an object")
    _validate_public_params(public_params)

    transcript_hash = _canonical_transcript_hash(data)
    claimed_transcript_hash = _normalize_hex32(data.get("transcript_hash"), "transcript_hash")
    if claimed_transcript_hash != transcript_hash:
        raise ValueError(
            "transcript_hash does not match canonical transcript content: "
            f"expected {transcript_hash}"
        )

    params_id = _params_id(transcript_hash, public_params)
    claimed_params_id = data.get("params_id")
    if claimed_params_id is not None and _normalize_hex32(claimed_params_id, "params_id") != params_id:
        raise ValueError(f"params_id does not match transcript/public params: expected {params_id}")

    return CeremonyValidation(
        transcript_hash=transcript_hash,
        params_id=params_id,
        participants=len(participants),
        ceremony_type=ceremony_type,
    )


def _validate_participants(participants: list[Any]) -> None:
    seen: set[str] = set()
    for index, participant in enumerate(participants):
        if not isinstance(participant, dict):
            raise ValueError(f"participants[{index}] must be an object")
        participant_id = str(participant.get("id", "")).strip()
        if not participant_id:
            raise ValueError(f"participants[{index}].id is required")
        if participant_id in seen:
            raise ValueError(f"duplicate participant id: {participant_id}")
        seen.add(participant_id)
        commitment = str(participant.get("commitment", "")).strip()
        if commitment:
            _normalize_hex32(commitment, f"participants[{index}].commitment")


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

    crt_primes = public_params.get("crt_primes")
    if not isinstance(crt_primes, list) or not crt_primes:
        raise ValueError("crt_primes must be a non-empty list")
    parsed_primes = [int(value) for value in crt_primes]
    if len(set(parsed_primes)) != len(parsed_primes):
        raise ValueError("crt_primes must be unique")

    lift_prime = int(public_params.get("lift_prime", 0))
    if lift_prime <= 2 or lift_prime in parsed_primes:
        raise ValueError("lift_prime must be distinct from CRT primes")
    threshold = int(public_params.get("threshold", 0))
    if threshold < 1 or threshold > len(parsed_primes):
        raise ValueError("threshold must be in [1, len(crt_primes)]")
    randomness_bound_l = int(public_params.get("randomness_bound_l", 0))
    if randomness_bound_l <= 1:
        raise ValueError("randomness_bound_l must be greater than 1 for production")


def _canonical_transcript_hash(data: dict[str, Any]) -> str:
    canonical = dict(data)
    canonical.pop("transcript_hash", None)
    canonical.pop("params_id", None)
    raw = json.dumps(canonical, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


def _params_id(transcript_hash: str, public_params: dict[str, Any]) -> str:
    canonical_params = json.dumps(
        public_params,
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")
    hasher = hashlib.sha256()
    hasher.update(b"flchain-v2-rsa-ceremony-params-id-v1")
    hasher.update(bytes.fromhex(transcript_hash))
    hasher.update(canonical_params)
    return hasher.hexdigest()


def _normalize_hex32(value: Any, field: str) -> str:
    if not isinstance(value, str):
        raise ValueError(f"{field} must be a 32-byte hex string")
    normalized = value[2:] if value.startswith("0x") else value
    if len(normalized) != 64:
        raise ValueError(f"{field} must be a 32-byte hex string")
    try:
        bytes.fromhex(normalized)
    except ValueError as exc:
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
