"""Tests for the off-chain DP audit re-execution (flchain_fl.dp_audit)."""

import pytest

from flchain_fl.dp import DP_SEED_BYTES, DifferentialPrivacy, reproduce_privatized_norm
from flchain_fl.dp_audit import audit_dp_attestation
from flchain_fl.dp import _dp_noise_commitment, quantize_dp_sigma


def _attest(sigma: float, gradient_norm: float, max_grad_norm: float):
    dp = DifferentialPrivacy(max_gradient_norm=max_grad_norm, sigma=sigma)
    # HIGH-1: the DP noise seed is the M7 chain-derived seed (a fixed 32-byte
    # stand-in here); the audit verifies the commitment is reproducible from it.
    seed = b"\x01" * DP_SEED_BYTES
    privatized, returned = dp.privatize_norm(gradient_norm, seed=seed)
    assert returned == seed
    commitment = _dp_noise_commitment(seed, sigma)
    return seed, privatized, commitment


def test_honest_attestation_passes():
    seed, privatized, commitment = _attest(0.8, 1.5, 1.0)
    result = audit_dp_attestation(
        dp_noise_seed=seed,
        dp_sigma=0.8,
        dp_noise_commitment=commitment,
        dp_sigma_quantized=quantize_dp_sigma(0.8),
        min_dp_sigma_quantized=quantize_dp_sigma(0.1),
    )
    assert result.passed, result.reason


@pytest.mark.parametrize("malformed_seed", [None, "seed", object(), b"x" * 31])
def test_malformed_seed_returns_failure_instead_of_raising(malformed_seed):
    seed, _, commitment = _attest(0.8, 1.5, 1.0)
    result = audit_dp_attestation(
        dp_noise_seed=malformed_seed,
        dp_sigma=0.8,
        dp_noise_commitment=commitment,
        dp_sigma_quantized=quantize_dp_sigma(0.8),
    )

    assert not result.passed
    assert "dp_noise_seed" in result.reason


def test_independently_supplied_norm_matches_claim():
    # This optional helper is sound only when the caller supplies a genuinely
    # independent clipped norm. Production spec 39 does not treat the worker's
    # historical same-source field as re-execution evidence.
    max_grad_norm = 2.0
    seed, privatized, commitment = _attest(1.1, 1.3, max_grad_norm)
    clipped = min(1.3, max_grad_norm)
    result = audit_dp_attestation(
        dp_noise_seed=seed,
        dp_sigma=1.1,
        dp_noise_commitment=commitment,
        dp_sigma_quantized=quantize_dp_sigma(1.1),
        reexecuted_clipped_norm=clipped,
        claimed_privatized_norm=privatized,
        max_gradient_norm=max_grad_norm,
    )
    assert result.passed, result.reason
    # Sanity: the recomputation is deterministic and exact.
    assert (
        reproduce_privatized_norm(
            seed, dp_sigma=1.1, max_gradient_norm=max_grad_norm, clipped_norm=clipped
        )
        == privatized
    )


def test_partial_norm_evidence_fails_closed():
    seed, privatized, commitment = _attest(0.8, 0.5, 1.0)
    result = audit_dp_attestation(
        dp_noise_seed=seed,
        dp_sigma=0.8,
        dp_noise_commitment=commitment,
        dp_sigma_quantized=quantize_dp_sigma(0.8),
        claimed_privatized_norm=privatized,
    )

    assert not result.passed
    assert "all gradient-norm audit fields" in result.reason


def test_wrong_sigma_fails_commitment_binding():
    seed, _, commitment = _attest(0.8, 1.5, 1.0)
    # Worker claims sigma=0.2 on-chain but the committed noise used sigma=0.8.
    result = audit_dp_attestation(
        dp_noise_seed=seed,
        dp_sigma=0.2,
        dp_noise_commitment=commitment,
        dp_sigma_quantized=quantize_dp_sigma(0.2),
    )
    assert not result.passed
    assert "commitment" in result.reason


def test_declared_quantized_sigma_mismatch_fails():
    seed, _, commitment = _attest(0.8, 1.5, 1.0)
    result = audit_dp_attestation(
        dp_noise_seed=seed,
        dp_sigma=0.8,
        dp_noise_commitment=commitment,
        dp_sigma_quantized=quantize_dp_sigma(0.9),  # inconsistent with the sigma
    )
    assert not result.passed
    assert "dp_sigma_quantized" in result.reason


def test_below_minimum_sigma_fails():
    seed, _, commitment = _attest(0.05, 1.5, 1.0)
    result = audit_dp_attestation(
        dp_noise_seed=seed,
        dp_sigma=0.05,
        dp_noise_commitment=commitment,
        dp_sigma_quantized=quantize_dp_sigma(0.05),
        min_dp_sigma_quantized=quantize_dp_sigma(0.1),
    )
    assert not result.passed
    assert "minimum" in result.reason


def test_privatized_norm_tampering_fails():
    max_grad_norm = 1.0
    seed, privatized, commitment = _attest(0.8, 0.9, max_grad_norm)
    clipped = min(0.9, max_grad_norm)
    result = audit_dp_attestation(
        dp_noise_seed=seed,
        dp_sigma=0.8,
        dp_noise_commitment=commitment,
        dp_sigma_quantized=quantize_dp_sigma(0.8),
        reexecuted_clipped_norm=clipped,
        claimed_privatized_norm=privatized + 5.0,  # worker inflated the result
        max_gradient_norm=max_grad_norm,
    )
    assert not result.passed
    assert "privatized norm mismatch" in result.reason


def test_huge_int_norm_fields_fail_cleanly_without_overflow():
    seed, _, commitment = _attest(0.8, 0.9, 1.0)
    result = audit_dp_attestation(
        dp_noise_seed=seed,
        dp_sigma=0.8,
        dp_noise_commitment=commitment,
        dp_sigma_quantized=quantize_dp_sigma(0.8),
        reexecuted_clipped_norm=10**400,
        claimed_privatized_norm=1.0,
        max_gradient_norm=1.0,
    )
    assert not result.passed
    assert "finite" in result.reason


def test_above_maximum_sigma_fails():
    seed, _, commitment = _attest(6.0, 0.9, 1.0)
    result = audit_dp_attestation(
        dp_noise_seed=seed,
        dp_sigma=6.0,
        dp_noise_commitment=commitment,
        dp_sigma_quantized=quantize_dp_sigma(6.0),
        max_dp_sigma_quantized=quantize_dp_sigma(5.0),
    )
    assert not result.passed
    assert "maximum" in result.reason


def test_policy_clip_norm_mismatch_fails():
    from flchain_fl.dp import DpPolicy, derive_dp_noise_seed

    policy = DpPolicy.from_floats(sample_rate=0.25, clip_norm=1.0)
    local_entropy = b"\x02" * 32
    chain_beacon = b"\x03" * 32
    seed = derive_dp_noise_seed(
        local_entropy, chain_beacon, task_id=1, epoch=2, shard_index=0
    )
    sigma = 0.8
    commitment = _dp_noise_commitment(seed, sigma, dp_policy=policy)
    # Supply max_gradient_norm=2.0 which disagrees with policy clip_norm=1.0.
    privatized = reproduce_privatized_norm(
        seed, dp_sigma=sigma, max_gradient_norm=2.0, clipped_norm=0.5
    )
    result = audit_dp_attestation(
        dp_noise_seed=seed,
        dp_sigma=sigma,
        dp_noise_commitment=commitment,
        dp_sigma_quantized=quantize_dp_sigma(sigma),
        dp_policy=policy,
        local_entropy=local_entropy,
        chain_beacon=chain_beacon,
        task_id=1,
        epoch=2,
        shard_index=0,
        reexecuted_clipped_norm=0.5,
        claimed_privatized_norm=privatized,
        max_gradient_norm=2.0,
    )
    assert not result.passed
    assert "clip_norm_quantized" in result.reason
