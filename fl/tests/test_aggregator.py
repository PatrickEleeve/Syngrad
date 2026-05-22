import pytest

from flchain_fl.aggregator import AggregatorWorkerService, SecureAggregator
from flchain_fl.ipfs_client import LocalFileStorage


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


def test_aggregator_rejects_duplicate_worker_submissions():
    aggregator = SecureAggregator()

    with pytest.raises(ValueError, match="duplicate"):
        aggregator.aggregate(
            task_id=1,
            submissions=[
                {"worker_id": "a", "epoch": 1, "quantized_norm": 100, "num_samples": 10},
                {"worker_id": "a", "epoch": 1, "quantized_norm": 200, "num_samples": 30},
            ],
        )


def test_aggregator_rejects_mixed_masked_and_unmasked_submissions():
    aggregator = SecureAggregator()

    with pytest.raises(ValueError, match="cannot mix"):
        aggregator.aggregate(
            task_id=1,
            submissions=[
                {"worker_id": "a", "epoch": 1, "masked_norm": 100, "num_samples": 10},
                {"worker_id": "b", "epoch": 1, "quantized_norm": 200, "num_samples": 30},
            ],
        )


def test_aggregator_rejects_zero_sample_submission():
    aggregator = SecureAggregator()

    with pytest.raises(ValueError, match="num_samples"):
        aggregator.aggregate(
            task_id=1,
            submissions=[
                {"worker_id": "a", "epoch": 1, "quantized_norm": 100, "num_samples": 0},
            ],
        )


def test_aggregator_persists_checkpoint_and_restores_it(tmp_path):
    store = LocalFileStorage(base_path=str(tmp_path / "checkpoints"))
    aggregator = SecureAggregator(checkpoint_store=store, checkpoint_retention=2)

    result = aggregator.aggregate(
        task_id=7,
        submissions=[
            {"worker_id": "a", "epoch": 4, "quantized_norm": 100, "num_samples": 10},
            {"worker_id": "b", "epoch": 4, "quantized_norm": 200, "num_samples": 30},
        ],
        epoch=4,
        model_state={"layer.weight": [1.0, 2.0]},
        metadata={"loss": 0.125},
    )

    assert result.checkpoint_cid is not None
    restored = aggregator.load_checkpoint(result.checkpoint_cid)
    assert restored["task_id"] == 7
    assert restored["epoch"] == 4
    assert restored["metadata"] == {"loss": 0.125}
    assert restored["model_state"] == {"layer.weight": [1.0, 2.0]}
    assert aggregator.latest_checkpoint_cid(7) == result.checkpoint_cid


def test_checkpoint_retention_unpins_old_epochs(tmp_path):
    store = LocalFileStorage(base_path=str(tmp_path / "checkpoints"))
    aggregator = SecureAggregator(checkpoint_store=store, checkpoint_retention=2)

    cid_epoch_1 = aggregator.aggregate(
        task_id=9,
        submissions=[{"worker_id": "a", "epoch": 1, "quantized_norm": 10, "num_samples": 1}],
        epoch=1,
    ).checkpoint_cid
    aggregator.aggregate(
        task_id=9,
        submissions=[{"worker_id": "a", "epoch": 2, "quantized_norm": 20, "num_samples": 1}],
        epoch=2,
    )
    latest = aggregator.aggregate(
        task_id=9,
        submissions=[{"worker_id": "a", "epoch": 3, "quantized_norm": 30, "num_samples": 1}],
        epoch=3,
    )

    assert latest.checkpoint_cid is not None
    assert aggregator.latest_checkpoint_cid(9) == latest.checkpoint_cid
    assert set(aggregator.checkpoint_history(9)) == {2, 3}
    with pytest.raises(FileNotFoundError):
        store.download_checkpoint(cid_epoch_1)


def test_aggregator_service_aggregate_round_persists_checkpoint(tmp_path):
    store = LocalFileStorage(base_path=str(tmp_path / "checkpoints"))
    service = AggregatorWorkerService(
        secure_aggregator=SecureAggregator(checkpoint_store=store),
    )
    service._submissions_by_round[(3, 5)] = {
        "worker-a": {
            "worker_id": "worker-a",
            "task_id": 3,
            "epoch": 5,
            "quantized_norm": 40,
            "num_samples": 2,
        },
        "worker-b": {
            "worker_id": "worker-b",
            "task_id": 3,
            "epoch": 5,
            "quantized_norm": 80,
            "num_samples": 2,
        },
    }

    result = service.aggregate_round(
        task_id=3,
        epoch=5,
        model_state={"head.bias": [0.1]},
        metadata={"source": "unit-test"},
    )

    assert result.checkpoint_cid is not None
    restored = service.load_checkpoint(result.checkpoint_cid)
    assert restored["metadata"] == {"source": "unit-test"}
    assert restored["aggregated_result"]["num_workers"] == 2
