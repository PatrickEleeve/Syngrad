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


# --- ShareKey re-keying after worker restart ---


class _ShareKeyAbort(Exception):
    def __init__(self, code, details):
        super().__init__(details)
        self.code = code
        self.details = details


class _FakeContext:
    """Minimal grpc.ServicerContext for direct servicer-method calls."""

    def abort(self, code, details):
        raise _ShareKeyAbort(code, details)

    def invocation_metadata(self):
        return []


def _dh_service_with_worker(worker_id="worker-a", epoch=5):
    from flchain_fl.aggregator import RegisteredWorker

    service = AggregatorWorkerService(secure_agg_protocol="dh")
    service._workers_by_epoch[epoch] = {
        worker_id: RegisteredWorker(
            worker_id=worker_id,
            epoch=epoch,
            capability={},
            assignment_index=0,
        )
    }
    return service


def _share_key(service, worker_id, epoch, key):
    from flchain_fl.proto import worker_pb2

    request = worker_pb2.KeyShareRequest(
        worker_id=worker_id,
        epoch=epoch,
        dh_public_key=key,
    )
    return service.ShareKey(request, _FakeContext())


def test_share_key_is_idempotent_for_same_key():
    pytest.importorskip("grpc")
    service = _dh_service_with_worker()
    key = b"\x01" * 32

    _share_key(service, "worker-a", 5, key)
    response = _share_key(service, "worker-a", 5, key)

    assert response.accepted


def test_share_key_allows_rekey_before_any_masked_payload():
    # A restarted worker lost its DH private key; before any masked payload
    # exists for the epoch no mask can reference the old key (workers fetch
    # peer keys at submission time), so replacing it is safe and lets the
    # worker rejoin the epoch instead of sitting it out.
    pytest.importorskip("grpc")
    service = _dh_service_with_worker()

    _share_key(service, "worker-a", 5, b"\x01" * 32)
    response = _share_key(service, "worker-a", 5, b"\x02" * 32)

    assert response.accepted
    assert service._public_keys_by_epoch[5]["worker-a"] == b"\x02" * 32


def test_share_key_rejects_rekey_after_masked_submission_exists():
    # Once any masked payload for the epoch is on file, a peer's masks may
    # reference the old key; replacing it would silently break cancellation.
    pytest.importorskip("grpc")
    import grpc

    service = _dh_service_with_worker()
    _share_key(service, "worker-a", 5, b"\x01" * 32)
    service._submissions_by_round[(1, 5)] = {"worker-b": {"masked_norm": 7}}

    with pytest.raises(_ShareKeyAbort) as excinfo:
        _share_key(service, "worker-a", 5, b"\x02" * 32)

    assert excinfo.value.code == grpc.StatusCode.ALREADY_EXISTS
    # The old key stays authoritative.
    assert service._public_keys_by_epoch[5]["worker-a"] == b"\x01" * 32
