"""M7 (spec 16): policy-bound DP noise attestation + chain-mixed seed."""

from __future__ import annotations

import pytest

from flchain_fl.dp import (
    DP_ACCOUNTANT_ID_RDP,
    DPConfig,
    DP_SEED_BYTES,
    DifferentialPrivacy,
    DpPolicy,
    _dp_noise_commitment,
    derive_dp_noise_seed,
    quantize_dp_clip_norm,
    verify_dp_noise_commitment,
)
from flchain_fl.dp_audit import audit_dp_attestation

SEED = bytes(range(32))
POLICY = DpPolicy(sample_rate_milli=250, clip_norm_quantized=1_000_000, accountant_id=1)


def test_dp_sgd_accountant_name_is_validated_at_configuration_time():
    assert DPConfig(accountant_type=" RDP ").accountant_type == "rdp"
    with pytest.raises(ValueError, match="accountant_type"):
        DPConfig(accountant_type="unknown")


def test_policy_bound_commitment_accepts_matching_policy():
    commitment = _dp_noise_commitment(SEED, 0.8, POLICY)
    assert verify_dp_noise_commitment(
        dp_noise_seed=SEED,
        dp_sigma=0.8,
        dp_noise_commitment=commitment,
        dp_policy=POLICY,
    )


def test_policy_bound_commitment_rejects_any_policy_mismatch():
    commitment = _dp_noise_commitment(SEED, 0.8, POLICY)
    mismatches = [
        DpPolicy(sample_rate_milli=251, clip_norm_quantized=1_000_000, accountant_id=1),
        DpPolicy(sample_rate_milli=250, clip_norm_quantized=999_999, accountant_id=1),
        None,  # legacy verification of a policy-bound commitment must fail
    ]
    for wrong in mismatches:
        assert not verify_dp_noise_commitment(
            dp_noise_seed=SEED,
            dp_sigma=0.8,
            dp_noise_commitment=commitment,
            dp_policy=wrong,
        )


def test_legacy_none_path_is_preserved():
    legacy = _dp_noise_commitment(SEED, 0.8)
    assert verify_dp_noise_commitment(
        dp_noise_seed=SEED, dp_sigma=0.8, dp_noise_commitment=legacy
    )
    # ... and a policy-bound verifier rejects the legacy commitment.
    assert not verify_dp_noise_commitment(
        dp_noise_seed=SEED, dp_sigma=0.8, dp_noise_commitment=legacy, dp_policy=POLICY
    )


def test_preimage_byte_spec_is_stable():
    # Byte-level regression guard for the documented preimage layout.
    import hashlib

    expected = hashlib.sha256(
        SEED
        + (800_000).to_bytes(8, "big")
        + b"0.800000"
        + (250).to_bytes(4, "big")
        + (1_000_000).to_bytes(8, "big")
        + (1).to_bytes(1, "big")
    ).hexdigest()
    assert _dp_noise_commitment(SEED, 0.8, POLICY) == expected


def test_dp_audit_verifies_policy_bound_attestation():
    local_entropy = b"l" * 32
    chain_beacon = b"b" * 32
    seed = derive_dp_noise_seed(
        local_entropy, chain_beacon, task_id=7, epoch=3, shard_index=1
    )
    commitment = _dp_noise_commitment(seed, 0.8, POLICY)
    result = audit_dp_attestation(
        dp_noise_seed=seed,
        dp_sigma=0.8,
        dp_noise_commitment=commitment,
        dp_sigma_quantized=800_000,
        dp_policy=POLICY,
        local_entropy=local_entropy,
        chain_beacon=chain_beacon,
        task_id=7,
        epoch=3,
        shard_index=1,
    )
    assert result.passed, result.reason

    wrong = audit_dp_attestation(
        dp_noise_seed=seed,
        dp_sigma=0.8,
        dp_noise_commitment=commitment,
        dp_sigma_quantized=800_000,
        dp_policy=DpPolicy(
            sample_rate_milli=999, clip_norm_quantized=1, accountant_id=1
        ),
        local_entropy=local_entropy,
        chain_beacon=chain_beacon,
        task_id=7,
        epoch=3,
        shard_index=1,
    )
    assert not wrong.passed


def test_dp_policy_from_floats_validates_and_quantizes():
    policy = DpPolicy.from_floats(sample_rate=0.25, clip_norm=1.0)
    assert policy.sample_rate_milli == 250
    assert policy.clip_norm_quantized == quantize_dp_clip_norm(1.0) == 1_000_000
    assert policy.accountant_id == DP_ACCOUNTANT_ID_RDP
    with pytest.raises(ValueError, match="sample_rate"):
        DpPolicy.from_floats(sample_rate=0.0, clip_norm=1.0)
    with pytest.raises(ValueError, match="sample_rate"):
        DpPolicy.from_floats(sample_rate=5.0, clip_norm=1.0)
    with pytest.raises(ValueError, match="sample_rate"):
        DpPolicy.from_floats(sample_rate=True, clip_norm=1.0)


def test_sample_rate_wire_quantization_rounds_up_conservatively():
    assert (
        DpPolicy.from_floats(sample_rate=0.250_001, clip_norm=1.0).sample_rate_milli
        == 251
    )
    assert DpPolicy.from_floats(sample_rate=1e-12, clip_norm=1.0).sample_rate_milli == 1


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("sample_rate_milli", 1.5),
        ("sample_rate_milli", True),
        ("clip_norm_quantized", 1.5),
        ("accountant_id", True),
        ("accountant_id", 2),
    ],
)
def test_dp_policy_wire_fields_require_exact_integers(field, value):
    values = {
        "sample_rate_milli": 250,
        "clip_norm_quantized": 1_000_000,
        "accountant_id": 1,
    }
    values[field] = value

    with pytest.raises(ValueError, match=field):
        DpPolicy(**values)


# --- chain-mixed noise seed -------------------------------------------------


def test_derive_dp_noise_seed_is_deterministic_and_mixes_all_inputs():
    entropy = bytes([7]) * 32
    round_seed = bytes([9]) * 32
    base = derive_dp_noise_seed(entropy, round_seed, task_id=1, epoch=2, shard_index=3)
    assert len(base) == DP_SEED_BYTES
    assert base == derive_dp_noise_seed(
        entropy, round_seed, task_id=1, epoch=2, shard_index=3
    )
    variants = [
        derive_dp_noise_seed(
            bytes([8]) * 32, round_seed, task_id=1, epoch=2, shard_index=3
        ),
        derive_dp_noise_seed(
            entropy, bytes([1]) * 32, task_id=1, epoch=2, shard_index=3
        ),
        derive_dp_noise_seed(entropy, round_seed, task_id=2, epoch=2, shard_index=3),
        derive_dp_noise_seed(entropy, round_seed, task_id=1, epoch=3, shard_index=3),
        derive_dp_noise_seed(entropy, round_seed, task_id=1, epoch=2, shard_index=4),
    ]
    assert len({base, *variants}) == len(variants) + 1


def test_derive_dp_noise_seed_requires_real_entropy():
    with pytest.raises(ValueError):
        derive_dp_noise_seed(b"short", bytes(32), task_id=1, epoch=1, shard_index=0)


def test_privatize_norm_accepts_derived_seed_and_stays_reproducible():
    dp = DifferentialPrivacy(max_gradient_norm=1.0, sigma=0.8)
    seed = derive_dp_noise_seed(
        bytes([3]) * 32, bytes([4]) * 32, task_id=1, epoch=1, shard_index=0
    )
    norm_a, seed_a = dp.privatize_norm(1.5, seed=seed)
    norm_b, seed_b = dp.privatize_norm(1.5, seed=seed)
    assert seed_a == seed_b == seed
    assert norm_a == norm_b
    with pytest.raises(ValueError):
        dp.privatize_norm(1.5, seed=b"too-short")


def test_attach_dp_to_model_requires_rdp_accountant():
    from flchain_fl.dp import DPConfig, attach_dp_to_model

    cfg = DPConfig(accountant_type="prv")
    with pytest.raises(ValueError, match="accountant_type='rdp'"):
        attach_dp_to_model(None, None, None, cfg)
