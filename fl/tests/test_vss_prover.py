import pytest

from flchain_fl.vss_prover import PublicParams, VSSConfig, VSSProver


def test_commitment_bundle_verifies():
    config = VSSConfig(quantization_bits=8, crt_primes=(59, 61, 67, 71))
    params = PublicParams.demo(config.crt_primes)
    prover = VSSProver(params=params, config=config)

    bundle = prover.commit_and_prove(
        gradient_norm=1.5,
        shard_index=2,
        dp_noise_seed=b"seed",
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
            dp_noise_seed=b"seed",
            dp_sigma=0.8,
        )


def test_demo_params_are_not_production_valid():
    params = PublicParams.demo((59, 61, 67, 71))

    assert params.validate(allow_insecure_demo=True)
    with pytest.raises(ValueError, match="2048 bits"):
        params.validate()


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
        dp_noise_seed=b"seed",
        dp_sigma=0.8,
    )

    assert bundle.backend == "rust"
    assert bundle.quantized_norm == 384
    assert bundle.verify(params)
