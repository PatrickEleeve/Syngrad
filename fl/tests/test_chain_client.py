import pytest

from flchain_fl.chain_client import (
    _blob,
    _bounded_vec,
    _runtime_mod_proof,
    _runtime_range_proof,
)
from flchain_fl.vss_prover import PublicParams, VSSConfig, VSSProver


def _make_rust_bundle():
    pytest.importorskip("flchain_privacy")
    params = PublicParams.demo((59, 61, 67, 71), threshold=2)
    prover = VSSProver(
        params=params,
        config=VSSConfig(
            quantization_bits=16,
            crt_primes=params.crt_primes,
            use_rust_backend=True,
        ),
    )
    bundle = prover.commit_and_prove(
        gradient_norm=0.05,
        shard_index=0,
        dp_noise_seed=b"chain-client-test",
        dp_sigma=0.8,
    )
    return params, bundle


def test_bounded_vec_helpers_wrap_inner_sequence():
    assert _bounded_vec([1, 2, 3]) == [[1, 2, 3]]
    assert _blob(b"\x01\x02\x03") == [[1, 2, 3]]


def test_runtime_vss_payload_uses_blob_wrappers_but_keeps_fixed_arrays():
    _, bundle = _make_rust_bundle()

    runtime_range = _runtime_range_proof(bundle.range_proof, bundle.quantized_norm)
    runtime_mod = _runtime_mod_proof(bundle.mod_proof, bundle.quantized_norm)

    assert len(runtime_range["lower"]) == 4
    assert len(runtime_range["upper"]) == 4
    assert runtime_range["lower"][0]["value"][0]
    assert isinstance(runtime_range["lower"][0]["value"][0][0], int)
    assert len(runtime_mod["commitment_t"]) == 1
    assert len(runtime_mod["response_zk"]) == 1
    assert len(runtime_mod["response_zr"]) == 1
