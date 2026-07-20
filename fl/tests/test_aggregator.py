import json
import time

import pytest

from flchain_fl.aggregator import AggregatorWorkerService, SecureAggregator
from flchain_fl.ipfs_client import LocalFileStorage
from flchain_fl.ops_report import OpsReportWriter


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


def test_checkpoint_operations_write_storage_health_metrics(tmp_path):
    report_path = tmp_path / "ops.json"
    aggregator = SecureAggregator(
        checkpoint_store=LocalFileStorage(base_path=str(tmp_path / "checkpoints")),
        ops_report=OpsReportWriter(report_path, "aggregator"),
    )

    result = aggregator.aggregate(
        task_id=7,
        submissions=[
            {"worker_id": "a", "epoch": 4, "quantized_norm": 100, "num_samples": 10}
        ],
        epoch=4,
    )
    aggregator.load_checkpoint(result.checkpoint_cid)

    summary = json.loads(report_path.read_text(encoding="utf-8"))["summary"]
    assert summary["checkpoint_recovery_success"] == 1
    assert summary["object_store_available"]["aggregator:checkpoint:local"] == 1


def test_failed_checkpoint_operation_is_not_overridden_by_shallow_healthcheck(tmp_path):
    class WriteDeniedStore:
        backend_name = "s3"

        def healthcheck(self):
            return True

        def upload_checkpoint(self, _checkpoint):
            raise PermissionError("PutObject denied")

    report_path = tmp_path / "ops.json"
    aggregator = SecureAggregator(
        checkpoint_store=WriteDeniedStore(),
        ops_report=OpsReportWriter(report_path, "aggregator"),
    )

    with pytest.raises(PermissionError, match="PutObject denied"):
        aggregator.aggregate(
            task_id=7,
            submissions=[
                {"worker_id": "a", "epoch": 4, "quantized_norm": 100, "num_samples": 10}
            ],
            epoch=4,
        )

    summary = json.loads(report_path.read_text(encoding="utf-8"))["summary"]
    assert summary["object_store_available"]["aggregator:checkpoint:s3"] == 0


def test_checkpoint_pin_failure_marks_backend_unavailable(tmp_path):
    class PinFailureStore:
        backend_name = "ipfs"

        def upload_checkpoint(self, _checkpoint):
            return "bafy-checkpoint"

        def pin(self, _cid):
            raise RuntimeError("pin failed")

    report_path = tmp_path / "ops.json"
    aggregator = SecureAggregator(
        checkpoint_store=PinFailureStore(),
        ops_report=OpsReportWriter(report_path, "aggregator"),
    )

    with pytest.raises(RuntimeError, match="pin failed"):
        aggregator.aggregate(
            task_id=7,
            submissions=[
                {"worker_id": "a", "epoch": 4, "quantized_norm": 100, "num_samples": 10}
            ],
            epoch=4,
        )

    summary = json.loads(report_path.read_text(encoding="utf-8"))["summary"]
    assert summary["object_store_available"]["aggregator:checkpoint:ipfs"] == 0


def test_chunk_throughput_observations_are_throttled(monkeypatch):
    service = AggregatorWorkerService()
    service._ops_started_at = 0.0
    service._ops_window_started_at = 0.0
    service._ops_report_interval_seconds = 5.0
    samples = iter((1.0, 2.0, 7.0))
    monkeypatch.setattr(time, "monotonic", lambda: next(samples))

    assert service._observe_chunk_bytes_locked(100) == 100.0
    assert service._observe_chunk_bytes_locked(100) is None
    assert service._observe_chunk_bytes_locked(100) == pytest.approx(200 / 6)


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


def test_cleanup_prunes_v2_round_results_and_seeds():
    # Round results and fixed seeds are keyed (task_id, epoch) and must be
    # pruned with the rest of the per-round state once the epoch falls outside
    # the retention window; otherwise round results grow unbounded and an
    # abandoned round's secret seed leaks indefinitely.
    service = AggregatorWorkerService(session_retention_epochs=2)
    service._round_seed_by_round[(9, 1)] = b"\x00" * 32
    service._v2_round_results[(9, 1)] = {"survivors": 3}
    service._round_seed_by_round[(9, 5)] = b"\x11" * 32
    service._v2_round_results[(9, 5)] = {"survivors": 4}

    service._max_seen_epoch = 5
    service._cleanup_epoch_state_locked()  # cutoff = 5 - 2 = 3

    assert (9, 1) not in service._round_seed_by_round
    assert (9, 1) not in service._v2_round_results
    assert (9, 5) in service._round_seed_by_round
    assert (9, 5) in service._v2_round_results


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


# === Global-model state persistence (AGGREGATOR_STATE_FILE) ==============


def test_global_model_state_persists_and_restores_across_restart(tmp_path):
    state_file = str(tmp_path / "v2_global_model.json")
    service = AggregatorWorkerService(state_file=state_file)
    assert service._global_model is None  # no file yet

    service._global_model = {
        "rounds": 3,
        "vector_length": 4,
        "delta": [0.5, -0.25, 0.0, 1.5],
    }
    with service._lock:
        service._persist_global_model_locked()

    restarted = AggregatorWorkerService(state_file=state_file)
    assert restarted._global_model == {
        "rounds": 3,
        "vector_length": 4,
        "delta": [0.5, -0.25, 0.0, 1.5],
    }


def test_global_model_state_load_survives_corrupt_file(tmp_path):
    state_file = tmp_path / "v2_global_model.json"
    state_file.write_text("{not json", encoding="utf-8")

    service = AggregatorWorkerService(state_file=str(state_file))

    # Corrupt state is loud (aggregator_state_load_error) but never bricks
    # startup — the aggregator starts fresh instead.
    assert service._global_model is None


def test_global_model_state_load_rejects_inconsistent_vector(tmp_path):
    state_file = tmp_path / "v2_global_model.json"
    state_file.write_text(
        json.dumps({"rounds": 2, "vector_length": 3, "delta": [1.0]}),
        encoding="utf-8",
    )

    service = AggregatorWorkerService(state_file=str(state_file))

    assert service._global_model is None


def test_global_model_state_disabled_without_state_file():
    service = AggregatorWorkerService()
    service._global_model = {"rounds": 1, "vector_length": 1, "delta": [1.0]}
    # No state_file configured: persist is a no-op and must not raise.
    with service._lock:
        service._persist_global_model_locked()
