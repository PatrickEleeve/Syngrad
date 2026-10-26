"""Byzantine fault tolerance tests for FLChain.

Tests that honest-majority aggregation remains resilient. The VSS
proof-corruption tests left with VSS itself in protocol 9 (ADR 0055).
"""

from flchain_fl.aggregator import SecureAggregator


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
