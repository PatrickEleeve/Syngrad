from flchain_fl.aggregator import SecureAggregator


def test_aggregator_computes_weighted_average():
    aggregator = SecureAggregator()
    result = aggregator.aggregate(
        task_id=1,
        submissions=[
            {"worker_id": "a", "epoch": 1, "quantized_norm": 100, "num_samples": 10},
            {"worker_id": "b", "epoch": 1, "quantized_norm": 200, "num_samples": 30},
        ],
    )

    assert result.num_workers == 2
    assert result.total_samples == 40
    assert result.weighted_average_quantized_norm == 175.0

