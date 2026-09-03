import pytest

from flchain_fl.vss_prover import (
    DP_SIGMA_QUANT_SCALE,
    ProofContext,
    PublicParams,
    VSSConfig,
    VSSProver,
    quantize_dp_sigma,
    verify_dp_noise_commitment,
)


def test_commitment_bundle_verifies():
    config = VSSConfig(quantization_bits=8, crt_primes=(59, 61, 67, 71))
    params = PublicParams.demo(config.crt_primes)
    prover = VSSProver(params=params, config=config)

    bundle = prover.commit_and_prove(
        gradient_norm=1.5,
        shard_index=2,
        dp_noise_seed=b"\x01" * 32,
        dp_sigma=0.8,
    )

    assert bundle.quantized_norm == 384
    assert bundle.verify(params)


def test_commitment_bundle_rejects_out_of_range_secret():
    config = VSSConfig(quantization_bits=16, crt_primes=(59, 61, 67))
    params = PublicParams.demo(config.crt_primes)
    prover = VSSProver(params=params, config=config)

    with pytest.raises(ValueError, match="exceeds VSS range"):
        prover.commit_and_prove(
            gradient_norm=4.0,
            shard_index=0,
            dp_noise_seed=b"\x01" * 32,
            dp_sigma=0.8,
        )


def test_commitment_exposes_and_binds_quantized_dp_sigma():
    config = VSSConfig(quantization_bits=8, crt_primes=(59, 61, 67, 71))
    params = PublicParams.demo(config.crt_primes)
    prover = VSSProver(params=params, config=config)

    seed = b"\x01" * 32
    bundle = prover.commit_and_prove(
        gradient_norm=1.5, shard_index=2, dp_noise_seed=seed, dp_sigma=0.8
    )

    # The public sigma claim is committed at the agreed fixed-point scale.
    assert (
        bundle.dp_sigma_quantized
        == quantize_dp_sigma(0.8)
        == int(0.8 * DP_SIGMA_QUANT_SCALE)
    )

    # The attestation binds the revealed declaration: recomputing with a
    # different sigma does not match. It does not prove which sigma training
    # actually used.
    assert verify_dp_noise_commitment(
        dp_noise_seed=seed, dp_sigma=0.8, dp_noise_commitment=bundle.dp_noise_commitment
    )
    assert not verify_dp_noise_commitment(
        dp_noise_seed=seed, dp_sigma=0.1, dp_noise_commitment=bundle.dp_noise_commitment
    )


@pytest.mark.parametrize("sigma", [0.0, -1.0, 1e-12, 1e308, float("nan"), float("inf")])
def test_dp_sigma_quantization_fails_closed(sigma):
    with pytest.raises(ValueError, match="dp_sigma"):
        quantize_dp_sigma(sigma)


def test_dp_sigma_quantization_rounds_down_for_conservative_chain_billing():
    assert quantize_dp_sigma(0.800_000_9) == 800_000
    assert quantize_dp_sigma(0.100_000_9) == 100_000


@pytest.mark.parametrize("shard_index", [-1, True, 4, 1.5])
def test_commitment_rejects_invalid_shard_before_proving(shard_index):
    config = VSSConfig(quantization_bits=8, crt_primes=(59, 61, 67, 71))
    params = PublicParams.demo(config.crt_primes)
    prover = VSSProver(params=params, config=config)

    with pytest.raises(ValueError, match="shard_index"):
        prover.commit_and_prove(
            gradient_norm=1.0,
            shard_index=shard_index,
            dp_noise_seed=b"\x01" * 32,
            dp_sigma=0.8,
        )


def test_vss_config_primes_must_match_public_parameters():
    params = PublicParams.demo((59, 61, 67, 71))
    with pytest.raises(ValueError, match="crt_primes"):
        VSSProver(
            params=params,
            config=VSSConfig(crt_primes=(59, 61, 67, 73)),
        )


def test_vss_config_rejects_non_coprime_crt_moduli():
    with pytest.raises(ValueError, match="pairwise coprime"):
        VSSConfig(crt_primes=(59, 6, 10))


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("task_id", True),
        ("task_id", -1),
        ("epoch", 1.5),
        ("epoch", 1 << 32),
        ("shard_index", -1),
        ("shard_index", 1 << 16),
        ("worker", b""),
        ("model_hash", b"short"),
    ],
)
def test_proof_context_rejects_invalid_wire_fields(field, value):
    arguments = {
        "task_id": 1,
        "epoch": 1,
        "shard_index": 0,
        "worker": b"worker",
        "model_hash": b"m" * 32,
    }
    arguments[field] = value
    with pytest.raises(ValueError, match=field):
        ProofContext(**arguments)


def test_commitment_rejects_non_finite_gradient_before_proving():
    config = VSSConfig(quantization_bits=8, crt_primes=(59, 61, 67, 71))
    params = PublicParams.demo(config.crt_primes)
    prover = VSSProver(params=params, config=config)

    with pytest.raises(ValueError, match="gradient_norm must be finite"):
        prover.commit_and_prove(
            gradient_norm=float("nan"),
            shard_index=0,
            dp_noise_seed=b"\x01" * 32,
            dp_sigma=0.8,
        )


def test_demo_params_are_not_production_valid():
    params = PublicParams.demo((59, 61, 67, 71))

    assert params.validate(allow_insecure_demo=True)
    with pytest.raises(ValueError, match="2048"):
        params.validate()


def test_vss_deployment_mode_typo_fails_closed(monkeypatch):
    monkeypatch.setenv("FLCHAIN_DEPLOYMENT_MODE", "prodution")
    config = VSSConfig(quantization_bits=8, crt_primes=(59, 61, 67, 71))
    params = PublicParams.demo(config.crt_primes)

    with pytest.raises(ValueError, match="FLCHAIN_DEPLOYMENT_MODE"):
        VSSProver(params=params, config=config)


def test_rust_backend_bundle_verifies():
    pytest.importorskip("flchain_privacy")

    config = VSSConfig(
        quantization_bits=8,
        crt_primes=(59, 61, 67, 71),
        use_rust_backend=True,
    )
    params = PublicParams.demo(config.crt_primes)
    prover = VSSProver(params=params, config=config)

    bundle = prover.commit_and_prove(
        gradient_norm=1.5,
        shard_index=2,
        dp_noise_seed=b"\x01" * 32,
        dp_sigma=0.8,
    )

    assert bundle.backend == "rust"
    assert bundle.quantized_norm == 384
    assert bundle.verify(params)


def test_production_requires_rust_vss(monkeypatch):
    monkeypatch.setenv("FLCHAIN_DEPLOYMENT_MODE", "production")
    monkeypatch.delenv("FLCHAIN_ALLOW_PYTHON_VSS_FALLBACK", raising=False)
    config = VSSConfig(quantization_bits=8, crt_primes=(59, 61, 67, 71))
    params = PublicParams.demo(config.crt_primes)

    with pytest.raises(RuntimeError, match="requires the Rust backend"):
        VSSProver(params=params, config=config)


def test_local_python_vss_fallback_can_be_explicitly_allowed(monkeypatch):
    monkeypatch.delenv("FLCHAIN_DEPLOYMENT_MODE", raising=False)
    monkeypatch.setenv("USE_RUST_VSS", "1")
    monkeypatch.setenv("FLCHAIN_ALLOW_PYTHON_VSS_FALLBACK", "1")
    config = VSSConfig(quantization_bits=8, crt_primes=(59, 61, 67, 71))
    params = PublicParams.demo(config.crt_primes)

    prover = VSSProver(params=params, config=config)
    bundle = prover.commit_and_prove(
        gradient_norm=1.5,
        shard_index=0,
        dp_noise_seed=b"\x01" * 32,
        dp_sigma=0.8,
    )

    assert bundle.backend == "python"
