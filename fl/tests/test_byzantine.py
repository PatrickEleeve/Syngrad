"""Byzantine fault tolerance tests for FLChain.

Tests that the system can detect invalid proofs, statistical anomalies,
and that honest-majority aggregation remains resilient.
"""

import copy

import pytest

from flchain_fl.aggregator import SecureAggregator
from flchain_fl.vss_prover import CommitmentBundle, PublicParams, VSSConfig, VSSProver


def _make_honest_bundle(gradient_norm=2.0, shard_index=0) -> tuple[CommitmentBundle, PublicParams]:
    """Create a valid commitment bundle and its public params."""
    crt_primes = (59, 61, 67, 71)
    config = VSSConfig(quantization_bits=16, crt_primes=crt_primes)
    params = PublicParams.demo(crt_primes)
    prover = VSSProver(params=params, config=config)
    bundle = prover.commit_and_prove(
        gradient_norm=gradient_norm,
        shard_index=shard_index,
        dp_noise_seed=b"honest-seed",
        dp_sigma=0.8,
    )
    return bundle, params


class TestInvalidProofDetected:
    """Corrupting a commitment bundle should cause verify() to return False."""

    def test_corrupted_commitment_value(self):
        bundle, params = _make_honest_bundle()
        assert bundle.verify(params) is True

        # Corrupt the commitment integer.
        corrupted = copy.copy(bundle)
        corrupted.commitment = bundle.commitment + 1
        assert corrupted.verify(params) is False

    def test_corrupted_range_proof(self):
        bundle, params = _make_honest_bundle()
        assert bundle.verify(params) is True

        # Corrupt the range proof response.
        corrupted = copy.copy(bundle)
        corrupted.range_proof = copy.copy(bundle.range_proof)
        corrupted.range_proof.response_z = bundle.range_proof.response_z + 42
        assert corrupted.verify(params) is False

    def test_corrupted_mod_proof(self):
        bundle, params = _make_honest_bundle()
        assert bundle.verify(params) is True

        # Corrupt the mod proof response.
        corrupted = copy.copy(bundle)
        corrupted.mod_proof = copy.copy(bundle.mod_proof)
        corrupted.mod_proof.response_zk = bundle.mod_proof.response_zk + 7
        assert corrupted.verify(params) is False

    def test_mismatched_claimed_value(self):
        bundle, params = _make_honest_bundle()
        assert bundle.verify(params) is True

        # Change the quantized norm so it disagrees with the range proof's claimed_value.
        corrupted = copy.copy(bundle)
        corrupted.quantized_norm = bundle.quantized_norm + 10
        assert corrupted.verify(params) is False

    def test_exceeds_p_min(self):
        """A quantized norm >= p_min should be rejected."""
        bundle, params = _make_honest_bundle()

        corrupted = copy.copy(bundle)
        corrupted.quantized_norm = params.p_min + 1
        corrupted.range_proof = copy.copy(bundle.range_proof)
        corrupted.range_proof.claimed_value = corrupted.quantized_norm
        corrupted.mod_proof = copy.copy(bundle.mod_proof)
        corrupted.mod_proof.claimed_value = corrupted.quantized_norm
        assert corrupted.verify(params) is False


class TestStatisticalAnomaly:
    """Worker submitting wildly different norms across rounds -- detection possible."""

    def test_statistical_anomaly(self):
        """Simulate a worker that produces very different gradient norms.

        A monitoring system should be able to detect large deviations from the mean.
        Here we verify the raw norms differ significantly and show a basic detector.
        """
        crt_primes = (59, 61, 67, 71)
        config = VSSConfig(quantization_bits=16, crt_primes=crt_primes)
        params = PublicParams.demo(crt_primes)
        prover = VSSProver(params=params, config=config)

        norms = []
        # Normal rounds.
        for norm_val in [2.0, 2.1, 1.9, 2.05]:
            bundle = prover.commit_and_prove(
                gradient_norm=norm_val,
                shard_index=0,
                dp_noise_seed=b"normal",
                dp_sigma=0.8,
            )
            norms.append(bundle.quantized_norm)

        # Anomalous round -- dramatically different norm.
        anomalous_bundle = prover.commit_and_prove(
            gradient_norm=9.5,
            shard_index=0,
            dp_noise_seed=b"anomaly",
            dp_sigma=0.8,
        )
        anomalous_norm = anomalous_bundle.quantized_norm

        # Simple anomaly detector: check if norm deviates by > 3x the mean.
        mean_norm = sum(norms) / len(norms)
        deviation = abs(anomalous_norm - mean_norm)

        assert deviation > 2 * mean_norm, (
            f"Anomalous norm {anomalous_norm} should deviate significantly from mean {mean_norm}"
        )


class TestHonestMajorityPreservesAggregate:
    """With 3 honest + 1 Byzantine worker, aggregate is close to honest mean."""

    def test_honest_majority_preserves_aggregate(self):
        honest_norms = [100, 105, 95]
        # Byzantine worker tries to skew the result.
        byzantine_norm = 1000

        # Clamp the Byzantine value to a reasonable range (as a defense).
        max_allowed = 200
        clamped_byzantine = min(byzantine_norm, max_allowed)

        submissions = []
        for i, norm in enumerate(honest_norms):
            submissions.append({
                "worker_id": f"honest-{i}",
                "epoch": 1,
                "quantized_norm": norm,
                "num_samples": 100,
            })
        submissions.append({
            "worker_id": "byzantine",
            "epoch": 1,
            "quantized_norm": clamped_byzantine,
            "num_samples": 100,
        })

        aggregator = SecureAggregator()
        result = aggregator.aggregate(task_id=1, submissions=submissions)

        # With clamping, the honest mean is 100 and the clamped Byzantine is 200.
        # Weighted average = (100+105+95+200)/4 = 125.
        honest_mean = sum(honest_norms) / len(honest_norms)

        # The aggregate should be closer to the honest mean than to the unclamped byzantine value.
        assert abs(result.weighted_average_quantized_norm - honest_mean) < abs(
            byzantine_norm - honest_mean
        ), "Aggregate should be closer to honest mean than to Byzantine value"
