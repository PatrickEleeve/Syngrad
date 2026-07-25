"""Python mirror of the aggregation pallet's `RoundContext` binding hash.

Canonical layout (chain/pallets/aggregation/src/types.rs):

    blake2_256("FLCHAIN-ROUND-CTX-V1" ‖ SCALE(RoundContext))

where the 20 domain bytes are prepended raw (no length prefix) and the SCALE
encoding is the plain field-order concatenation:

    protocol_version:      u32 LE
    genesis_hash:          [u8; 32] raw
    task_id:               u64 LE
    round_id:              u32 LE
    attempt:               u32 LE
    shard_id:              u16 LE
    model_hash:            [u8; 32] raw
    params_id:             [u8; 32] raw
    verification_profile:  1-byte SCALE variant index (V1Norm=0, V2Sketch=1)

`blake2_256` is Substrate's BLAKE2b with a 32-byte digest
(`hashlib.blake2b(digest_size=32)`).

The V2.1 opening-coordinate seed uses this hash for the ROUND'S OWN shard
(spec 21: each shard round has its own seed and coordinates), NOT a
hardcoded ``shard_id = 0``; see `flchain_fl.sketch.derive_opening_seed`.
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass

ROUND_CONTEXT_DOMAIN = b"FLCHAIN-ROUND-CTX-V1"

_PROFILE_VARIANTS = {"V1Norm": 0, "V2Sketch": 1}


@dataclass(frozen=True, slots=True)
class RoundContext:
    protocol_version: int
    genesis_hash: bytes
    task_id: int
    round_id: int
    attempt: int
    shard_id: int
    model_hash: bytes
    params_id: bytes
    verification_profile: str = "V2Sketch"

    def encode(self) -> bytes:
        for name, value in (
            ("genesis_hash", self.genesis_hash),
            ("model_hash", self.model_hash),
            ("params_id", self.params_id),
        ):
            if len(value) != 32:
                raise ValueError(f"{name} must be 32 bytes")
        variant = _PROFILE_VARIANTS.get(self.verification_profile)
        if variant is None:
            raise ValueError(f"unknown verification_profile {self.verification_profile!r}")
        return (
            int(self.protocol_version).to_bytes(4, "little")
            + bytes(self.genesis_hash)
            + int(self.task_id).to_bytes(8, "little")
            + int(self.round_id).to_bytes(4, "little")
            + int(self.attempt).to_bytes(4, "little")
            + int(self.shard_id).to_bytes(2, "little")
            + bytes(self.model_hash)
            + bytes(self.params_id)
            + variant.to_bytes(1, "little")
        )

    def hash(self) -> bytes:
        return hashlib.blake2b(
            ROUND_CONTEXT_DOMAIN + self.encode(), digest_size=32
        ).digest()
