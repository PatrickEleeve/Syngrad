import pytest

from flchain_fl.config import VerificationConfig, required_secret_bits


def test_required_secret_bits_accounts_for_norm_and_quantization():
    assert required_secret_bits(max_l2_norm=10.0, quantization_bits=24) == 64
    assert required_secret_bits(max_l2_norm=2**80, quantization_bits=24) == 120


def test_verification_config_exposes_required_secret_bits():
    config = VerificationConfig(max_l2_norm=2**80, v2_quantization_bits=24)

    assert config.required_secret_bits == 120


def test_required_secret_bits_rejects_invalid_inputs():
    with pytest.raises(ValueError):
        required_secret_bits(max_l2_norm=0.0, quantization_bits=24)
    with pytest.raises(ValueError):
        required_secret_bits(max_l2_norm=10.0, quantization_bits=-1)


@pytest.mark.parametrize("bits", [True, 1.5, 0, 65])
def test_verification_quantization_bits_match_runtime_range(bits):
    with pytest.raises(ValueError, match="v2_quantization_bits"):
        VerificationConfig(v2_quantization_bits=bits)


@pytest.mark.parametrize("sketch_dim", [True, 1.5, 63, 257])
def test_sketch_dimension_matches_runtime_range(sketch_dim):
    with pytest.raises(ValueError, match="sketch_dim"):
        VerificationConfig(sketch_dim=sketch_dim)


@pytest.mark.parametrize("opened", [True, 1.5, 63, 4097])
def test_opened_coordinate_count_matches_runtime_range(opened):
    with pytest.raises(ValueError, match="opened_coords_per_round"):
        VerificationConfig(opened_coords_per_round=opened)


@pytest.mark.parametrize("stake", [True, 1.5, -1, 1 << 128])
def test_min_worker_stake_must_fit_runtime_u128(stake):
    with pytest.raises(ValueError, match="min_worker_stake"):
        VerificationConfig(min_worker_stake=stake)


def test_max_l2_quantization_must_fit_signed_coordinate():
    with pytest.raises(ValueError, match="signed 128-bit coordinate"):
        VerificationConfig(max_l2_norm=float(1 << 100), v2_quantization_bits=64)
