"""Off-chain DP audit re-execution.

Closes the differential-privacy half of the probabilistic audit: given a
worker's *revealed* DP seed and sigma, the auditor recomputes the attestation
and (optionally) the exact noised gradient statistic and compares them to what
the worker committed on-chain. Any mismatch is a slashable ``AuditFailure``.

Scope note (FL privacy model): the auditor can reproduce the DP *noise* exactly
from the committed seed, but the *clipped* true norm depends on the worker's
private data, which never leaves the silo. The gradient-statistic check
(``reexecuted_clipped_norm``) is therefore only available when the audit
protocol has the worker re-execute on an agreed, revealed sample; when it is not
supplied, the audit still verifies the seed/sigma binding and the on-chain
sigma floor, which is what prevents a worker from claiming a high sigma while
using a lower one.
"""

from __future__ import annotations

from dataclasses import dataclass

from .dp import derive_dp_noise_seed, reproduce_privatized_norm
from .vss_prover import DpPolicy, quantize_dp_sigma, verify_dp_noise_commitment


@dataclass(frozen=True)
class DpAuditResult:
    """Outcome of a DP audit re-execution."""

    passed: bool
    reason: str


def audit_dp_attestation(
    *,
    dp_noise_seed: bytes,
    dp_sigma: float,
    dp_noise_commitment: str | bytes,
    dp_sigma_quantized: int,
    min_dp_sigma_quantized: int = 0,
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
    """Re-execute and verify a worker's DP attestation.

    Returns a :class:`DpAuditResult`; ``passed=False`` means the auditor should
    record a slashable ``AuditFailure`` for the given commitment.

    Checks performed:
      1. The on-chain ``dp_noise_commitment`` binds the revealed ``(seed,
         sigma)`` — and, for M7 policy-bound commitments, the full revealed
         ``dp_policy`` (sample rate, clip norm, accountant id).
      2. The committed ``dp_sigma_quantized`` matches the revealed sigma.
      3. ``dp_sigma_quantized`` meets the required minimum (matches the on-chain
         ``MinDpSigmaQuantized`` gate).
      4. (Optional) If the auditor supplies a re-executed clipped norm, the
         claimed privatized norm is reproduced exactly from the seed and compared.
    """
    if dp_policy is not None:
        derivation = (
            local_entropy,
            chain_beacon,
            task_id,
            epoch,
            shard_index,
        )
        if any(value is None for value in derivation):
            return DpAuditResult(False, "policy-bound audit is missing chain-beacon derivation")
        expected_seed = derive_dp_noise_seed(
            bytes(local_entropy),
            bytes(chain_beacon),
            task_id=int(task_id),
            epoch=int(epoch),
            shard_index=int(shard_index),
        )
        if expected_seed != bytes(dp_noise_seed):
            return DpAuditResult(False, "DP seed is not derived from the disclosed chain beacon")

    if not verify_dp_noise_commitment(
        dp_noise_seed=dp_noise_seed,
        dp_sigma=dp_sigma,
        dp_noise_commitment=dp_noise_commitment,
        dp_policy=dp_policy,
    ):
        return DpAuditResult(
            False,
            "dp_noise_commitment does not match the revealed (seed, sigma"
            + (", policy)" if dp_policy is not None else ")"),
        )

    if quantize_dp_sigma(dp_sigma) != int(dp_sigma_quantized):
        return DpAuditResult(
            False,
            "declared dp_sigma_quantized does not match the committed sigma "
            f"(declared {int(dp_sigma_quantized)}, revealed {quantize_dp_sigma(dp_sigma)})",
        )

    if int(dp_sigma_quantized) < int(min_dp_sigma_quantized):
        return DpAuditResult(
            False,
            f"dp_sigma_quantized {int(dp_sigma_quantized)} is below the required "
            f"minimum {int(min_dp_sigma_quantized)}",
        )

    if (
        reexecuted_clipped_norm is not None
        and claimed_privatized_norm is not None
        and max_gradient_norm is not None
    ):
        expected = reproduce_privatized_norm(
            dp_noise_seed,
            dp_sigma=dp_sigma,
            max_gradient_norm=max_gradient_norm,
            clipped_norm=reexecuted_clipped_norm,
        )
        if abs(expected - float(claimed_privatized_norm)) > norm_tolerance:
            return DpAuditResult(
                False,
                "privatized norm mismatch on re-execution: "
                f"expected {expected}, claimed {float(claimed_privatized_norm)}",
            )

    return DpAuditResult(True, "ok")
