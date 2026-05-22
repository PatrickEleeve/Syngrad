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
