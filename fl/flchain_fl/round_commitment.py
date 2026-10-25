"""Per-round values a worker publishes alongside its gradient commitment.

Until spec 44 this was ``vss_prover.CommitmentBundle``, which also carried a
VSS integer commitment over the norm scalar and its range/mod proofs. ADR 0055
removed those: nothing on chain read them. What remains is the DP attestation
the chain bills and audits, plus the worker-selected norm scalar the V1
norm-only aggregation profile sums off chain.
"""

from __future__ import annotations

from dataclasses import dataclass

from .dp import (
    DP_SEED_BYTES,
    DpPolicy,
    _dp_noise_commitment,
    quantize_dp_sigma,
)

#: The protobuf ``gradient_norm_quantized`` field is a uint64.
MAX_QUANTIZED_NORM = (1 << 64) - 1


@dataclass(slots=True, frozen=True)
class CommitmentBundle:
    """What one round publishes besides the update and transcript roots.

    ``quantized_norm`` is worker-selected telemetry. It never reaches the
    chain and no security, reward or slashing decision reads it; only the V1
    norm-only aggregation profile sums it. ``dp_noise_commitment`` binds the
    noise seed, the declared sigma and (with an M7 policy) the full DP policy;
    ``dp_sigma_quantized`` is what the chain bills against the DP budget.
    Neither proves that private training used the declared mechanism.
    """

    quantized_norm: int
    dp_noise_commitment: str
    shard_index: int
    dp_sigma_quantized: int
    dp_policy: DpPolicy | None = None
    #: SCALE-encoded account identity the aggregator binds the commitment to.
    proof_worker: bytes = b""

    def __post_init__(self) -> None:
        for name, value, upper in (
            ("quantized_norm", self.quantized_norm, MAX_QUANTIZED_NORM),
            ("shard_index", self.shard_index, (1 << 16) - 1),
            ("dp_sigma_quantized", self.dp_sigma_quantized, (1 << 64) - 1),
        ):
            if (
                isinstance(value, bool)
                or not isinstance(value, int)
                or not 0 <= value <= upper
            ):
                raise ValueError(f"{name} is outside its unsigned protocol range")


def build_commitment_bundle(
    *,
    quantized_norm: int,
    shard_index: int,
    dp_noise_seed: bytes,
    dp_sigma: float,
    dp_policy: DpPolicy | None = None,
    proof_worker: bytes = b"",
) -> CommitmentBundle:
    """Validate the public DP declaration and build the round bundle.

    This validates only the seed width. ``FLWorker`` derives the seed from the
    M7 beacon and registered-key VRF, and the audit path checks that
    derivation separately.
    """
    if (
        not isinstance(dp_noise_seed, (bytes, bytearray))
        or len(dp_noise_seed) != DP_SEED_BYTES
    ):
        raise ValueError(f"dp_noise_seed must be exactly {DP_SEED_BYTES} bytes")
    return CommitmentBundle(
        quantized_norm=quantized_norm,
        dp_noise_commitment=_dp_noise_commitment(
            bytes(dp_noise_seed), dp_sigma, dp_policy
        ),
        shard_index=shard_index,
        dp_sigma_quantized=quantize_dp_sigma(dp_sigma),
        dp_policy=dp_policy,
        proof_worker=bytes(proof_worker),
    )
