"""Off-chain DP attestation consistency checks.

Given a worker's *revealed* DP seed and sigma, the auditor recomputes the
attestation and can optionally compare a noised statistic when an independent
re-execution supplies its clipped input. A mismatch is evidence of an invalid
reveal; a match alone is not proof that private training used DP-SGD.

Scope note: the auditor can reproduce a noise draw from the committed seed, but
this check is not given an independently derived full-round clipped statistic.
The selected PoTT steps are also insufficient to reconstruct the exact
all-step mean. Therefore the optional gradient-statistic comparison is sound
only when some future trusted/reproducible source supplies the same-semantic
full statistic. Without it, this function verifies only disclosure binding and
the on-chain sigma floor.
"""

from __future__ import annotations

from dataclasses import dataclass
import math

from .dp import (
    DpPolicy,
    derive_dp_noise_seed,
    quantize_dp_clip_norm,
    quantize_dp_sigma,
    reproduce_privatized_norm,
    verify_dp_noise_commitment,
)


@dataclass(frozen=True)
class DpAuditResult:
    """Outcome of a DP attestation consistency check."""

    passed: bool
    reason: str


def audit_dp_attestation(
    *,
    dp_noise_seed: bytes,
    dp_sigma: float,
    dp_noise_commitment: str | bytes,
    dp_sigma_quantized: int,
    min_dp_sigma_quantized: int = 0,
    max_dp_sigma_quantized: int | None = None,
    dp_policy: DpPolicy | None = None,
    local_entropy: bytes | None = None,
    chain_beacon: bytes | None = None,
    task_id: int | None = None,
    epoch: int | None = None,
    shard_index: int | None = None,
    reexecuted_clipped_norm: float | None = None,
    claimed_privatized_norm: float | None = None,
    max_gradient_norm: float | None = None,
    norm_tolerance: float = 1e-6,
) -> DpAuditResult:
    """Check consistency of a worker's disclosed DP attestation fields.

    Returns a :class:`DpAuditResult`; ``passed=False`` means the auditor should
    reject the reveal for the given commitment.

    Checks performed:
      1. The on-chain ``dp_noise_commitment`` binds the revealed ``(seed,
         sigma)`` — and, for M7 policy-bound commitments, the full revealed
         ``dp_policy`` (sample rate, clip norm, accountant id).
      2. The committed ``dp_sigma_quantized`` matches the revealed sigma.
      3. ``dp_sigma_quantized`` meets the required minimum (matches the on-chain
         ``MinDpSigmaQuantized`` gate) and optional maximum cap.
      4. (Optional) If an independent verifier supplies a re-executed clipped
         norm, cross-check ``max_gradient_norm`` against ``dp_policy.clip_norm_quantized``
         (when ``dp_policy`` is present), reproduce the claimed privatized norm
         from the seed, and compare.
    """
    try:
        revealed_sigma_quantized = quantize_dp_sigma(dp_sigma)
    except (OverflowError, TypeError, ValueError):
        return DpAuditResult(False, "dp_sigma must be a positive finite value")
    if not isinstance(dp_noise_seed, (bytes, bytearray)) or len(dp_noise_seed) != 32:
        return DpAuditResult(False, "dp_noise_seed must be exactly 32 bytes")
    normalized_seed = bytes(dp_noise_seed)
    if not isinstance(dp_noise_commitment, (str, bytes, bytearray)):
        return DpAuditResult(False, "dp_noise_commitment has an invalid type")
    if isinstance(dp_sigma_quantized, bool) or not isinstance(dp_sigma_quantized, int):
        return DpAuditResult(False, "dp_sigma_quantized must be an integer")
    if not 1 <= dp_sigma_quantized <= (1 << 64) - 1:
        return DpAuditResult(False, "dp_sigma_quantized must be a positive u64")
    if (
        isinstance(min_dp_sigma_quantized, bool)
        or not isinstance(min_dp_sigma_quantized, int)
        or not 0 <= min_dp_sigma_quantized <= (1 << 64) - 1
    ):
        return DpAuditResult(False, "min_dp_sigma_quantized must be a uint64")
    if max_dp_sigma_quantized is not None and (
        isinstance(max_dp_sigma_quantized, bool)
        or not isinstance(max_dp_sigma_quantized, int)
        or not 0 <= max_dp_sigma_quantized <= (1 << 64) - 1
    ):
        return DpAuditResult(False, "max_dp_sigma_quantized must be a uint64")

    if dp_policy is not None:
        derivation = (
            local_entropy,
            chain_beacon,
            task_id,
            epoch,
            shard_index,
        )
        if any(value is None for value in derivation):
            return DpAuditResult(
                False, "policy-bound audit is missing chain-beacon derivation"
            )
        if (
            not isinstance(local_entropy, (bytes, bytearray))
            or not isinstance(chain_beacon, (bytes, bytearray))
            or isinstance(task_id, bool)
            or not isinstance(task_id, int)
            or isinstance(epoch, bool)
            or not isinstance(epoch, int)
            or isinstance(shard_index, bool)
            or not isinstance(shard_index, int)
        ):
            return DpAuditResult(False, "invalid chain-beacon derivation types")
        try:
            expected_seed = derive_dp_noise_seed(
                bytes(local_entropy),
                bytes(chain_beacon),
                task_id=task_id,
                epoch=epoch,
                shard_index=shard_index,
            )
        except (OverflowError, TypeError, ValueError) as exc:
            return DpAuditResult(False, f"invalid chain-beacon derivation ({exc})")
        if expected_seed != normalized_seed:
            return DpAuditResult(
                False, "DP seed is not derived from the disclosed chain beacon"
            )

    if not verify_dp_noise_commitment(
        dp_noise_seed=normalized_seed,
        dp_sigma=dp_sigma,
        dp_noise_commitment=dp_noise_commitment,
        dp_policy=dp_policy,
    ):
        return DpAuditResult(
            False,
            "dp_noise_commitment does not match the revealed (seed, sigma"
            + (", policy)" if dp_policy is not None else ")"),
        )

    if revealed_sigma_quantized != dp_sigma_quantized:
        return DpAuditResult(
            False,
            "declared dp_sigma_quantized does not match the committed sigma "
            f"(declared {dp_sigma_quantized}, revealed {revealed_sigma_quantized})",
        )

    if dp_sigma_quantized < min_dp_sigma_quantized:
        return DpAuditResult(
            False,
            f"dp_sigma_quantized {dp_sigma_quantized} is below the required "
            f"minimum {min_dp_sigma_quantized}",
        )

    if (
        max_dp_sigma_quantized is not None
        and max_dp_sigma_quantized > 0
        and dp_sigma_quantized > max_dp_sigma_quantized
    ):
        return DpAuditResult(
            False,
            f"dp_sigma_quantized {dp_sigma_quantized} exceeds the allowed "
            f"maximum {max_dp_sigma_quantized}",
        )

    norm_fields = (
        reexecuted_clipped_norm,
        claimed_privatized_norm,
        max_gradient_norm,
    )
    if any(value is not None for value in norm_fields) and not all(
        value is not None for value in norm_fields
    ):
        return DpAuditResult(False, "all gradient-norm audit fields are required")
    if all(value is not None for value in norm_fields):
        numeric_fields = (*norm_fields, norm_tolerance)
        if any(
            isinstance(value, bool) or not isinstance(value, (int, float))
            for value in numeric_fields
        ):
            return DpAuditResult(False, "gradient-norm audit fields must be finite")
        try:
            clipped_f = float(reexecuted_clipped_norm)
            claimed_f = float(claimed_privatized_norm)
            max_norm_f = float(max_gradient_norm)
            tol_f = float(norm_tolerance)
        except (OverflowError, TypeError, ValueError):
            return DpAuditResult(False, "gradient-norm audit fields must be finite")
        if (
            not math.isfinite(clipped_f)
            or not math.isfinite(claimed_f)
            or not math.isfinite(max_norm_f)
            or max_norm_f <= 0.0
            or not math.isfinite(tol_f)
            or tol_f < 0.0
        ):
            return DpAuditResult(False, "gradient-norm audit fields must be finite")
        if dp_policy is not None:
            try:
                revealed_clip_quantized = quantize_dp_clip_norm(max_norm_f)
            except (OverflowError, TypeError, ValueError):
                return DpAuditResult(
                    False,
                    "max_gradient_norm cannot be quantized for policy cross-check",
                )
            if revealed_clip_quantized != dp_policy.clip_norm_quantized:
                return DpAuditResult(
                    False,
                    "max_gradient_norm does not match dp_policy.clip_norm_quantized "
                    f"(policy {dp_policy.clip_norm_quantized}, "
                    f"revealed {revealed_clip_quantized})",
                )
        try:
            expected = reproduce_privatized_norm(
                dp_noise_seed,
                dp_sigma=dp_sigma,
                max_gradient_norm=max_norm_f,
                clipped_norm=clipped_f,
            )
        except (OverflowError, TypeError, ValueError) as exc:
            return DpAuditResult(False, f"invalid gradient-norm audit fields ({exc})")
        if abs(expected - claimed_f) > tol_f:
            return DpAuditResult(
                False,
                "privatized norm mismatch on re-execution: "
                f"expected {expected}, claimed {claimed_f}",
            )

    return DpAuditResult(True, "ok")
