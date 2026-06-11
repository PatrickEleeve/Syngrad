"""Tests for the DP noise seed / reproducibility (security finding B4).

The on-chain `dp_noise_commitment` is only meaningful if the committed seed is a
genuine random value that deterministically produced the noise, so an auditor
can reproduce it. Regression guard against the previous low-entropy,
`%.6f`-rounded seed that was derived *from* the noise.
"""

from flchain_fl.dp import DP_SEED_BYTES, DifferentialPrivacy, gaussian_from_seed
from flchain_fl.vss_prover import verify_dp_noise_commitment, _dp_noise_commitment


def test_privatize_norm_returns_full_width_random_seed():
    dp = DifferentialPrivacy(max_gradient_norm=1.0, sigma=0.8)
    _, seed_a = dp.privatize_norm(1.5)
    _, seed_b = dp.privatize_norm(1.5)
    assert isinstance(seed_a, bytes)
    assert len(seed_a) == DP_SEED_BYTES == 32
    # Genuine randomness: two draws must differ.
    assert seed_a != seed_b


def test_noise_is_reproducible_from_seed():
    dp = DifferentialPrivacy(max_gradient_norm=2.0, sigma=1.1)
    std = dp.noise_std()
    # The noise that privatize_norm applied is exactly gaussian_from_seed(seed).
    privatized, seed = dp.privatize_norm(1.0)
    clipped = min(1.0, 2.0)
    expected_noise = gaussian_from_seed(seed, 0.0, std)
    assert privatized == max(0.0, clipped + expected_noise)
    # Deterministic: recomputing from the same seed yields the same noise.
    assert gaussian_from_seed(seed, 0.0, std) == expected_noise


def test_dp_noise_commitment_binds_the_committed_seed():
    dp = DifferentialPrivacy(max_gradient_norm=1.0, sigma=0.8)
    _, seed = dp.privatize_norm(0.9)
    commitment = _dp_noise_commitment(seed, 0.8)
    assert verify_dp_noise_commitment(
        dp_noise_seed=seed, dp_sigma=0.8, dp_noise_commitment=commitment
    )
    # A different (claimed-but-not-used) sigma must not verify.
    assert not verify_dp_noise_commitment(
        dp_noise_seed=seed, dp_sigma=0.2, dp_noise_commitment=commitment
    )
