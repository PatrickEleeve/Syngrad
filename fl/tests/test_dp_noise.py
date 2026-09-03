"""Tests for the DP noise seed / reproducibility (security finding B4).

The on-chain `dp_noise_commitment` is only meaningful if the committed seed is a
genuine random value that deterministically produced the noise, so an auditor
can reproduce it. Regression guard against the previous low-entropy,
`%.6f`-rounded seed that was derived *from* the noise.
"""

from flchain_fl.dp import (
    DP_SEED_BYTES,
    DifferentialPrivacy,
    gaussian_from_seed,
    reproduce_privatized_norm,
)
from flchain_fl.vss_prover import verify_dp_noise_commitment, _dp_noise_commitment

import pytest


def test_privatize_norm_requires_and_returns_the_chain_derived_seed():
    dp = DifferentialPrivacy(max_gradient_norm=1.0, sigma=0.8)
    # HIGH-1: the legacy seed=None fresh-random path was removed — a caller
    # must pass the M7 chain-derived seed so the noise is bound to the
    # beacon/VRF the commitment is later judged against.
    with pytest.raises(ValueError, match="chain-derived DP noise seed"):
        dp.privatize_norm(1.5)
    # A caller-supplied 32-byte seed is returned unchanged.
    seed = b"\x01" * DP_SEED_BYTES
    _, returned = dp.privatize_norm(1.5, seed=seed)
    assert isinstance(returned, bytes)
    assert len(returned) == DP_SEED_BYTES == 32
    assert returned == seed
    # A short / self-chosen seed is rejected.
    with pytest.raises(ValueError, match="exactly 32 bytes"):
        dp.privatize_norm(1.5, seed=b"too-short")


def test_noise_is_reproducible_from_seed():
    dp = DifferentialPrivacy(max_gradient_norm=2.0, sigma=1.1)
    std = dp.noise_std()
    seed = b"\x02" * DP_SEED_BYTES
    # The noise that privatize_norm applied is exactly gaussian_from_seed(seed).
    privatized, _seed = dp.privatize_norm(1.0, seed=seed)
    assert _seed == seed
    clipped = min(1.0, 2.0)
    expected_noise = gaussian_from_seed(seed, 0.0, std)
    assert privatized == max(0.0, clipped + expected_noise)
    # Deterministic: recomputing from the same seed yields the same noise.
    assert gaussian_from_seed(seed, 0.0, std) == expected_noise
    # Different seeds give (overwhelmingly likely) different privatized norms.
    other_seed = b"\x03" * DP_SEED_BYTES
    other_privatized, _ = dp.privatize_norm(1.0, seed=other_seed)
    assert other_privatized != privatized


def test_dp_noise_commitment_binds_the_committed_seed():
    dp = DifferentialPrivacy(max_gradient_norm=1.0, sigma=0.8)
    seed = b"\x04" * DP_SEED_BYTES
    _, returned = dp.privatize_norm(0.9, seed=seed)
    assert returned == seed
    commitment = _dp_noise_commitment(seed, 0.8)
    assert verify_dp_noise_commitment(
        dp_noise_seed=seed, dp_sigma=0.8, dp_noise_commitment=commitment
    )
    # A different (claimed-but-not-used) sigma must not verify.
    assert not verify_dp_noise_commitment(
        dp_noise_seed=seed, dp_sigma=0.2, dp_noise_commitment=commitment
    )


@pytest.mark.parametrize("value", [float("nan"), float("inf"), float("-inf")])
def test_privatize_norm_rejects_non_finite_training_statistic(value):
    dp = DifferentialPrivacy(max_gradient_norm=1.0, sigma=0.8)

    with pytest.raises(ValueError, match="gradient_norm must be finite"):
        dp.privatize_norm(value, seed=b"\x05" * DP_SEED_BYTES)


@pytest.mark.parametrize("sigma", [0.0, -1.0, float("nan"), float("inf")])
def test_dp_configuration_rejects_invalid_sigma(sigma):
    with pytest.raises(ValueError, match="sigma"):
        DifferentialPrivacy(max_gradient_norm=1.0, sigma=sigma)


def test_reproduction_rejects_non_finite_or_out_of_range_norms():
    seed = b"\x06" * DP_SEED_BYTES
    for clipped_norm in (float("nan"), float("inf"), -0.1, 1.1):
        with pytest.raises(ValueError):
            reproduce_privatized_norm(
                seed,
                dp_sigma=0.8,
                max_gradient_norm=1.0,
                clipped_norm=clipped_norm,
            )
