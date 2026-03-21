"""Property-based tests using Hypothesis for FLChain.

These tests verify algebraic and correctness properties across random inputs.
"""

import pytest

hypothesis = pytest.importorskip("hypothesis")
from hypothesis import given, settings, assume
from hypothesis import strategies as st

from flchain_fl.gradient_quantizer import GradientQuantizer
from flchain_fl.secure_agg import SimpleMaskingProtocol
from flchain_fl.vss_prover import PublicParams, VSSConfig, VSSProver


class TestQuantizeDequantizeApproximate:
    """For any positive float, dequantize(quantize(x)) should approximate x."""

    @given(x=st.floats(min_value=0.001, max_value=1000.0, allow_nan=False, allow_infinity=False))
    def test_quantize_dequantize_approximate(self, x):
        bits = 16
        quantizer = GradientQuantizer(quantization_bits=bits)
        quantized = quantizer.quantize_norm(x)
        recovered = quantizer.dequantize_norm(quantized)

        # Precision: 1 / 2^bits per unit. For 16 bits, max error ~ x / 65536.
        max_error = 1.0 / quantizer.scale + 1e-9
        assert abs(recovered - x) <= max_error + 0.5 / quantizer.scale, (
            f"Roundtrip error too large: x={x}, recovered={recovered}, diff={abs(recovered - x)}"
        )

    @given(x=st.floats(min_value=0.0, max_value=50.0, allow_nan=False, allow_infinity=False))
    def test_quantize_is_non_negative(self, x):
        quantizer = GradientQuantizer(quantization_bits=16)
        assert quantizer.quantize_norm(x) >= 0

    @given(bits=st.integers(min_value=4, max_value=24))
    def test_higher_precision_means_smaller_error(self, bits):
        x = 3.14159
        q_low = GradientQuantizer(quantization_bits=bits)
        q_high = GradientQuantizer(quantization_bits=bits + 4)

        err_low = abs(q_low.dequantize_norm(q_low.quantize_norm(x)) - x)
        err_high = abs(q_high.dequantize_norm(q_high.quantize_norm(x)) - x)

        assert err_high <= err_low + 1e-12


class TestMaskCancellationAnyValues:
    """For any list of values and worker count, masked sum == original sum."""

    @given(
        values=st.lists(
            st.integers(min_value=-10_000, max_value=10_000),
            min_size=2,
            max_size=6,
        ),
        round_id=st.integers(min_value=0, max_value=1000),
    )
    def test_mask_cancellation_any_values(self, values, round_id):
        n = len(values)
        worker_ids = [f"w{i}" for i in range(n)]

        masked_sum = 0
        for i, wid in enumerate(worker_ids):
            peers = [pid for pid in worker_ids if pid != wid]
            masked = SimpleMaskingProtocol.mask_value(wid, peers, round_id, values[i])
            masked_sum += masked

        assert masked_sum == sum(values), (
            f"Mask cancellation failed: masked_sum={masked_sum}, expected={sum(values)}"
        )

    @given(
        val_a=st.integers(min_value=-100_000, max_value=100_000),
        val_b=st.integers(min_value=-100_000, max_value=100_000),
        round_id=st.integers(min_value=0, max_value=10_000),
    )
    def test_two_worker_mask_cancellation(self, val_a, val_b, round_id):
        masked_a = SimpleMaskingProtocol.mask_value("alice", ["bob"], round_id, val_a)
        masked_b = SimpleMaskingProtocol.mask_value("bob", ["alice"], round_id, val_b)
        assert masked_a + masked_b == val_a + val_b


class TestCommitmentVerifyRoundtrip:
    """For any small gradient norm, commit+prove -> verify should succeed."""

    @given(
        gradient_norm=st.floats(min_value=0.01, max_value=3.0, allow_nan=False, allow_infinity=False),
        shard_index=st.integers(min_value=0, max_value=3),
    )
    @settings(max_examples=50)
    def test_commitment_verify_roundtrip(self, gradient_norm, shard_index):
        crt_primes = (59, 61, 67, 71)
        config = VSSConfig(quantization_bits=8, crt_primes=crt_primes)
        params = PublicParams.demo(crt_primes)
        prover = VSSProver(params=params, config=config)

        # Quantize and check it's within p_min before committing.
        quantized = prover.quantize_gradient_norm(gradient_norm)
        assume(quantized < params.p_min)

        bundle = prover.commit_and_prove(
            gradient_norm=gradient_norm,
            shard_index=shard_index,
            dp_noise_seed=b"test-seed",
            dp_sigma=0.8,
        )

        assert bundle.verify(params), (
            f"Verification failed for gradient_norm={gradient_norm}, shard_index={shard_index}"
        )

    @given(
        gradient_norm=st.floats(min_value=0.1, max_value=2.0, allow_nan=False, allow_infinity=False),
    )
    @settings(max_examples=30)
    def test_commitment_quantized_norm_is_positive(self, gradient_norm):
        crt_primes = (59, 61, 67, 71)
        config = VSSConfig(quantization_bits=8, crt_primes=crt_primes)
        params = PublicParams.demo(crt_primes)
        prover = VSSProver(params=params, config=config)

        bundle = prover.commit_and_prove(
            gradient_norm=gradient_norm,
            shard_index=0,
            dp_noise_seed=b"prop-seed",
            dp_sigma=0.8,
        )

        assert bundle.quantized_norm > 0
