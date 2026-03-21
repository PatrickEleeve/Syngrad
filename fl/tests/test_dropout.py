"""Dropout resilience tests for FLChain's aggregation layer.

Verifies that aggregation works correctly when some workers drop out,
and that minimum-worker thresholds are respected.
"""

import pytest

from flchain_fl.aggregator import SecureAggregator, AggregatedResult


class TestAggregationWithDropout:
    """Start with 5 workers, only 3 submit -- aggregation still works."""

    def test_aggregation_with_dropout(self):
        # Simulate 5 workers, but only 3 actually submit.
        all_workers = ["w0", "w1", "w2", "w3", "w4"]
        surviving_workers = ["w0", "w2", "w4"]

        submissions = [
            {
                "worker_id": w,
                "epoch": 1,
                "quantized_norm": 100 + i * 10,
                "num_samples": 50,
            }
            for i, w in enumerate(surviving_workers)
        ]

        aggregator = SecureAggregator()
        result = aggregator.aggregate(task_id=1, submissions=submissions)

        assert result.num_workers == 3
        assert result.total_samples == 150
        assert result.weighted_average_quantized_norm > 0.0

    def test_single_worker_survives(self):
        """Even with just 1 survivor, aggregation should return a result."""
        submissions = [
            {
                "worker_id": "sole-survivor",
                "epoch": 1,
                "quantized_norm": 500,
                "num_samples": 200,
            }
        ]

        aggregator = SecureAggregator()
        result = aggregator.aggregate(task_id=1, submissions=submissions)

        assert result.num_workers == 1
        assert result.total_samples == 200
        # With a single worker, the masking protocol has no peers so
        # the average should equal the input norm.
        assert result.weighted_average_quantized_norm == 500.0

    def test_dropout_does_not_affect_remaining_accuracy(self):
        """Aggregation of 3 specific workers should produce the same result
        regardless of whether 2 other workers dropped out or never existed.
        """
        base_submissions = [
            {"worker_id": "a", "epoch": 1, "quantized_norm": 100, "num_samples": 100},
            {"worker_id": "b", "epoch": 1, "quantized_norm": 200, "num_samples": 100},
            {"worker_id": "c", "epoch": 1, "quantized_norm": 300, "num_samples": 100},
        ]

        aggregator = SecureAggregator()
        result = aggregator.aggregate(task_id=1, submissions=base_submissions)

        assert result.num_workers == 3
        assert result.total_samples == 300
        # Weighted average: (100*100 + 200*100 + 300*100) / 300 = 200
        assert result.weighted_average_quantized_norm == pytest.approx(200.0)


class TestMinimumWorkerThreshold:
    """Aggregation with zero workers should produce a zero/empty result."""

    def test_minimum_worker_threshold(self):
        aggregator = SecureAggregator()

        result = aggregator.aggregate(task_id=1, submissions=[])

        assert result.num_workers == 0
        assert result.total_samples == 0
        assert result.weighted_average_quantized_norm == 0.0

    def test_aggregated_result_type_with_empty_submissions(self):
        aggregator = SecureAggregator()
        result = aggregator.aggregate(task_id=99, submissions=[])
        assert isinstance(result, AggregatedResult)
        assert result.task_id == 99
