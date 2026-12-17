import json
import threading
import time

import grpc
import pytest

from flchain_fl.aggregator import (
    AggregatorWorkerService,
    RegisteredWorker,
    SecureAggregator,
    _LivenessContext,
    _is_transient_finalize_error,
)
from flchain_fl.worker import _extend_watch_deadline, _v2_post_opening_watch_seconds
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


def test_pending_finalize_is_restored_when_aggregation_raises():
    # Codex P1: popping the snapshot before finalize means a persist/abort
    # failure would leave GetRoundAnchor unready with no retry path.
    class _Stub:
        def __init__(self):
            self._finalize_lock = threading.Lock()
            self._lock = threading.Lock()
            self._pending_finalize = {(0, 1): {"round_seed": b"s"}}
            self._in_flight_finalize = set()
            self._v2_round_results = {}

        def _finalize_v2_round_from_snapshot(self, key, snapshot, context):
            raise RuntimeError("persist failed")

    stub = _Stub()
    with pytest.raises(RuntimeError, match="persist failed"):
        AggregatorWorkerService._run_pending_finalize(stub, (0, 1), None)
    assert stub._pending_finalize[(0, 1)]["round_seed"] == b"s"


def test_deterministic_finalize_failure_is_not_requeued():
    class _Abort(Exception):
        def code(self):
            return grpc.StatusCode.FAILED_PRECONDITION

    class _Stub:
        def __init__(self):
            self._finalize_lock = threading.Lock()
            self._lock = threading.Lock()
            self._pending_finalize = {(0, 1): {"round_seed": b"s"}}
            self._in_flight_finalize = set()
            self._v2_round_results = {}

        def _finalize_v2_round_from_snapshot(self, key, snapshot, context):
            raise _Abort("aggregate sketch mismatch")

    stub = _Stub()
    with pytest.raises(_Abort):
        AggregatorWorkerService._run_pending_finalize(stub, (0, 1), None)
    assert (0, 1) not in stub._pending_finalize
    assert stub._v2_round_results[(0, 1)]["finalize_failed"] is True


def test_liveness_abort_preserves_grpc_status_and_is_not_requeued():
    context = _LivenessContext()
    with pytest.raises(Exception) as exc_info:
        context.abort(grpc.StatusCode.FAILED_PRECONDITION, "aggregate sketch mismatch")
    assert exc_info.value.code() == grpc.StatusCode.FAILED_PRECONDITION
    assert _is_transient_finalize_error(exc_info.value) is False


def test_liveness_finalize_requeues_when_receipt_authority_is_invalidated():
    class _Signer:
        public_key = b"s" * 32

        @staticmethod
        def sign(digest):
            return bytes(digest) * 2

    service = AggregatorWorkerService(
        require_payload_commitment=True, receipt_signer=_Signer()
    )
    key = (17, 3)
    snapshot = {"epoch": key[1], "masking_group_by_worker": {"worker-a": 0}}
    service._pending_finalize[key] = snapshot

    def authority_gate(task_key, pending, context):
        with service._lock:
            service._require_finalize_authority_locked(
                task_key[0], pending, context
            )

    service._finalize_v2_round_from_snapshot = authority_gate
    with pytest.raises(Exception) as exc_info:
        service._run_pending_finalize(key, _LivenessContext())
    assert exc_info.value.code() == grpc.StatusCode.UNAVAILABLE
    assert service._pending_finalize[key] is snapshot
    assert service._global_model is None

    class _Stub:
        def __init__(self):
            self._finalize_lock = threading.Lock()
            self._lock = threading.Lock()
            self._pending_finalize = {(0, 1): {"round_seed": b"s"}}
            self._in_flight_finalize = set()
            self._v2_round_results = {}

        def _finalize_v2_round_from_snapshot(self, key, snapshot, context):
            context.abort(grpc.StatusCode.FAILED_PRECONDITION, "aggregate sketch mismatch")

    stub = _Stub()
    with pytest.raises(Exception, match="aggregate sketch mismatch"):
        AggregatorWorkerService._run_pending_finalize(stub, (0, 1), _LivenessContext())
    assert (0, 1) not in stub._pending_finalize
    assert stub._v2_round_results[(0, 1)]["finalize_failed"] is True


def test_pending_finalize_reserves_round_until_heavy_fold_finishes():
    started = threading.Event()
    release = threading.Event()

    class _Stub:
        def __init__(self):
            self._finalize_lock = threading.Lock()
            self._lock = threading.Lock()
            self._pending_finalize = {(0, 1): {"round_seed": b"s"}}
            self._in_flight_finalize = set()
            self._v2_round_results = {}
            self.finalize_calls = 0

        def _finalize_v2_round_from_snapshot(self, key, snapshot, context):
            self.finalize_calls += 1
            started.set()
            assert release.wait(timeout=5)

    stub = _Stub()
    thread = threading.Thread(
        target=AggregatorWorkerService._run_pending_finalize,
        args=(stub, (0, 1), None),
    )
    thread.start()
    assert started.wait(timeout=5)

    with stub._lock:
        assert (0, 1) in stub._in_flight_finalize
        # Mirror the eligibility gate: it must not recreate the snapshot
        # while the lock-free fold is still running.
        if (
            (0, 1) not in stub._v2_round_results
            and (0, 1) not in stub._pending_finalize
            and (0, 1) not in stub._in_flight_finalize
        ):
            stub._pending_finalize[(0, 1)] = {"round_seed": b"duplicate"}

    AggregatorWorkerService._run_pending_finalize(stub, (0, 1), None)
    release.set()
    thread.join(timeout=5)

    assert not thread.is_alive()
    assert stub.finalize_calls == 1
    assert (0, 1) not in stub._pending_finalize
    assert (0, 1) not in stub._in_flight_finalize


def test_unknown_finalize_error_fails_closed_except_persist_and_oserror():
    assert _is_transient_finalize_error(RuntimeError("boom")) is False
    assert _is_transient_finalize_error(RuntimeError("persist failed")) is True
    assert _is_transient_finalize_error(OSError("disk full")) is True
    assert _is_transient_finalize_error(TimeoutError("ipfs")) is True


class _FakeCommitment:
    def __init__(self, worker_id: str, task_id: int, epoch: int):
        self.worker_id = worker_id
        self.task_id = task_id
        self.epoch = epoch
        self.num_samples = 1
        self.num_steps = 1
        self.gradient_norm_quantized = 1
        self.model_hash = b"demo"
        self.dp_noise_commitment = b"\x01" * 32
        self.shard_index = 0
        self.proof_worker = worker_id.encode("ascii")

    def SerializeToString(self, deterministic=True):  # noqa: ARG002
        return b"commitment"


def _masked_request(worker_id: str, peers: list[str], *, task_id: int = 1, epoch: int = 1):
    return type(
        "Req",
        (),
        {
            "worker_id": worker_id,
            "task_id": task_id,
            "epoch": epoch,
            "num_samples": 1,
            "masked_norm": 1,
            "commitment": _FakeCommitment(worker_id, task_id, epoch),
            "unmask_commitments": {peer: b"\x02" * 32 for peer in peers},
        },
    )()


def _register_dh_worker(service, worker_id: str, epoch: int, assignment_index: int) -> None:
    service._workers_by_epoch.setdefault(epoch, {})[worker_id] = RegisteredWorker(
        worker_id=worker_id,
        epoch=epoch,
        capability={},
        assignment_index=assignment_index,
        declared_shard=0,
    )
    service._public_keys_by_epoch.setdefault(epoch, {})[worker_id] = f"pk-{worker_id}".encode()


def test_first_accepted_dh_submit_freezes_the_first_lock_cohort(monkeypatch):
    monkeypatch.setattr(
        "flchain_fl.aggregator._validate_proto_commitment",
        lambda *_args, **_kwargs: (True, ""),
    )
    service = AggregatorWorkerService(min_steps=1, secure_agg_protocol="dh")
    _register_dh_worker(service, "a", 1, 0)
    _register_dh_worker(service, "b", 1, 1)

    response = service.SubmitMaskedGradient(_masked_request("a", ["b"]), _FakeContext())
    assert response.accepted is True
    assert service._frozen_mask_cohort[(1, 0)] == {"a", "b"}

    _register_dh_worker(service, "c", 1, 2)
    with pytest.raises(_ShareKeyAbort, match="not in this round"):
        service.SubmitMaskedGradient(_masked_request("c", ["a", "b"]), _FakeContext())


def test_dh_submit_aborts_when_live_group_grows_during_verify(monkeypatch):
    service = AggregatorWorkerService(min_steps=1, secure_agg_protocol="dh")
    _register_dh_worker(service, "a", 1, 0)
    _register_dh_worker(service, "b", 1, 1)

    def _verify_and_join(*_args, **_kwargs):
        _register_dh_worker(service, "c", 1, 2)
        return True, ""

    monkeypatch.setattr("flchain_fl.aggregator._validate_proto_commitment", _verify_and_join)

    with pytest.raises(_ShareKeyAbort, match="cohort changed"):
        service.SubmitMaskedGradient(_masked_request("a", ["b"]), _FakeContext())
    assert (1, 0) not in service._frozen_mask_cohort
    assert "a" not in service._submissions_by_round.get((1, 1), {})


def test_post_opening_watch_covers_host_deadline_and_abort_cap(monkeypatch):
    monkeypatch.setenv("AGGREGATOR_V2_ROUND_DEADLINE_SECONDS", "120")
    monkeypatch.setenv("AGGREGATOR_ROUND_ABORT_SECONDS", "600")
    assert _v2_post_opening_watch_seconds(60) == 600.0
    monkeypatch.setenv("AGGREGATOR_ROUND_ABORT_SECONDS", "0")
    assert _v2_post_opening_watch_seconds(60) == 120.0


def test_watch_deadline_refreshes_after_a_new_dropout():
    assert _extend_watch_deadline(10.0, 5.0, now=12.0) == 17.0
    assert _extend_watch_deadline(20.0, 5.0, now=12.0) == 20.0


def test_drop_non_openers_resets_the_reveal_window():
    service = AggregatorWorkerService(min_steps=1, v2_round_deadline_seconds=0.0)
    key = (1, 1)
    service._v2_seed_fixed_at[key] = time.monotonic() - 1.0
    service._v2_survivors_by_round[key] = {"a", "b"}
    service._v2_dropped_by_round[key] = set()
    service._sketch_openings_by_round[key] = {"a": {}}
    service._v2_stream_hashes_by_round[key] = {"a": {"b": b"h"}}
    service._workers_by_epoch[1] = {}
    service._v2_reveal_phase_at[key] = 1.0
    service._maybe_drop_non_openers_locked(key)
    assert "b" in service._v2_dropped_by_round[key]
    assert service._v2_reveal_phase_at[key] > 1.0


def test_persist_global_model_reraises_so_the_fold_can_roll_back(tmp_path):
    blocker = tmp_path / "not-a-dir"
    blocker.write_text("x")
    service = AggregatorWorkerService(min_steps=1, state_file=str(blocker / "model.json"))
    service._global_model = {"rounds": 1, "vector_length": 1, "delta": [0.0]}
    with pytest.raises(Exception):
        service._persist_global_model_locked()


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


def test_get_global_model_clamps_explicit_oversize_limit(monkeypatch):
    import flchain_fl.aggregator as agg
    from flchain_fl.proto import worker_pb2

    monkeypatch.setattr(agg, "DEFAULT_GLOBAL_MODEL_PAGE_SIZE", 4)
    service = AggregatorWorkerService(min_steps=1)
    service._global_model = {
        "rounds": 2,
        "vector_length": 10,
        "delta": [float(i) for i in range(10)],
    }
    response = service.GetGlobalModel(
        worker_pb2.GlobalModelRequest(
            worker_id="worker-a",
            task_id=1,
            offset=0,
            limit=10,
        ),
        _FakeContext(),
    )
    assert list(response.accumulated_delta) == [0.0, 1.0, 2.0, 3.0]


def test_global_model_state_disabled_without_state_file():
    service = AggregatorWorkerService()
    service._global_model = {"rounds": 1, "vector_length": 1, "delta": [1.0]}
    # No state_file configured: persist is a no-op and must not raise.
    with service._lock:
        service._persist_global_model_locked()


# === Chain-declared shard at registration ================================


def _register(service, worker_id, epoch, shard=None):
    from flchain_fl.proto import flchain_pb2, worker_pb2

    request = worker_pb2.WorkerRegisterRequest(
        worker_id=worker_id,
        epoch=epoch,
        capability=flchain_pb2.WorkerCapability(
            worker_id=worker_id, max_concurrent_shards=1, active=True
        ),
    )
    if shard is not None:
        request.chain_shard_index = shard
    return service.Register(request, _FakeContext())


def test_register_adopts_chain_declared_shard():
    # Live-found on the 2-worker smoke: the chain scheduler assigned
    # worker-1 -> shard 0 and worker-2 -> shard 1, while the aggregator's
    # registration-order assignment expected the reverse — both workers'
    # submissions were rejected. The worker now declares its chain shard.
    pytest.importorskip("grpc")
    service = AggregatorWorkerService()

    # Registration order is the OPPOSITE of the declared shards.
    first = _register(service, "worker-b", 1, shard=1)
    second = _register(service, "worker-a", 1, shard=0)

    assert first.assignment.shard_index == 1
    assert second.assignment.shard_index == 0
    records = service._workers_by_epoch[1]
    assert service._expected_shard_for(records["worker-b"]) == 1
    assert service._expected_shard_for(records["worker-a"]) == 0
    assert service._shard_index_acceptable(1, records["worker-b"])
    assert not service._shard_index_acceptable(0, records["worker-b"])


def test_register_without_declared_shard_keeps_registration_order():
    pytest.importorskip("grpc")
    service = AggregatorWorkerService()

    first = _register(service, "worker-a", 1)
    second = _register(service, "worker-b", 1)

    records = service._workers_by_epoch[1]
    assert records["worker-a"].declared_shard is None
    assert service._expected_shard_for(records["worker-a"]) == first.assignment.shard_index
    assert service._expected_shard_for(records["worker-b"]) == second.assignment.shard_index


def test_register_rejects_out_of_range_declared_shard():
    pytest.importorskip("grpc")
    import grpc

    service = AggregatorWorkerService()

    with pytest.raises(_ShareKeyAbort) as excinfo:
        _register(service, "worker-a", 1, shard=4)  # demo group has 4 shards

    assert excinfo.value.code == grpc.StatusCode.INVALID_ARGUMENT


def test_reregister_may_change_declared_shard_only_before_payloads():
    pytest.importorskip("grpc")
    import grpc

    service = AggregatorWorkerService()
    _register(service, "worker-a", 1, shard=0)

    # Before any masked payload: the changed declaration is adopted.
    _register(service, "worker-a", 1, shard=2)
    assert service._workers_by_epoch[1]["worker-a"].declared_shard == 2

    # After a masked payload exists, earlier submissions were validated
    # against the old expectation — a change is rejected.
    service._submissions_by_round[(1, 1)] = {"worker-a": {"masked_norm": 7}}
    with pytest.raises(_ShareKeyAbort) as excinfo:
        _register(service, "worker-a", 1, shard=3)
    assert excinfo.value.code == grpc.StatusCode.ALREADY_EXISTS
    # Re-registering with the SAME declaration stays idempotent.
    response = _register(service, "worker-a", 1, shard=2)
    assert response.accepted


# === spec-46: authenticated chain_pubkey registration ====================


def _signed_register_request(
    worker_id,
    epoch,
    keypair,
    *,
    shard=None,
    signature=None,
):
    from flchain_fl._encoding import worker_registration_digest
    from flchain_fl.proto import flchain_pb2, worker_pb2

    request = worker_pb2.WorkerRegisterRequest(
        worker_id=worker_id,
        epoch=epoch,
        chain_pubkey=bytes(keypair.public_key),
        capability=flchain_pb2.WorkerCapability(
            worker_id=worker_id, max_concurrent_shards=1, active=True
        ),
    )
    if shard is not None:
        request.chain_shard_index = shard
    if signature is None:
        signature = keypair.sign(worker_registration_digest(request))
    request.registration_signature = bytes(signature)
    return request


def test_register_rejects_unsigned_chain_pubkey():
    """A declared chain_pubkey with no proof-of-possession is rejected."""
    pytest.importorskip("grpc")
    import grpc

    substrate = pytest.importorskip("flchain_fl._substrate")
    service = AggregatorWorkerService()
    keypair = substrate.Keypair.create_from_uri("//Alice")
    request = _signed_register_request("worker-a", 1, keypair)
    request.registration_signature = b""

    with pytest.raises(_ShareKeyAbort) as excinfo:
        service.Register(request, _FakeContext())
    assert excinfo.value.code == grpc.StatusCode.PERMISSION_DENIED
    assert "worker-a" not in service._workers_by_epoch.get(1, {})


def test_register_rejects_signature_from_another_key():
    """A signature made by a different key must not authenticate the key."""
    pytest.importorskip("grpc")
    import grpc

    substrate = pytest.importorskip("flchain_fl._substrate")
    service = AggregatorWorkerService()
    victim = substrate.Keypair.create_from_uri("//Alice")
    attacker = substrate.Keypair.create_from_uri("//Eve")
    # The attacker signs the victim's declared binding with THEIR OWN key.
    request = _signed_register_request(
        "worker-a", 1, victim, signature=attacker.sign(b"\x00" * 32)
    )

    with pytest.raises(_ShareKeyAbort) as excinfo:
        service.Register(request, _FakeContext())
    assert excinfo.value.code == grpc.StatusCode.PERMISSION_DENIED
    assert "worker-a" not in service._workers_by_epoch.get(1, {})


def test_register_signature_binds_declared_shard():
    """A signature for shard 0 cannot be replayed as a shard-1 declaration."""
    pytest.importorskip("grpc")
    import grpc

    substrate = pytest.importorskip("flchain_fl._substrate")
    service = AggregatorWorkerService()
    keypair = substrate.Keypair.create_from_uri("//Alice")
    request = _signed_register_request("worker-a", 1, keypair, shard=0)
    request.chain_shard_index = 1

    with pytest.raises(_ShareKeyAbort) as excinfo:
        service.Register(request, _FakeContext())
    assert excinfo.value.code == grpc.StatusCode.PERMISSION_DENIED


def test_register_accepts_valid_proof_of_possession():
    pytest.importorskip("grpc")

    substrate = pytest.importorskip("flchain_fl._substrate")
    service = AggregatorWorkerService()
    keypair = substrate.Keypair.create_from_uri("//Alice")
    response = service.Register(
        _signed_register_request("worker-a", 1, keypair, shard=0),
        _FakeContext(),
    )
    assert response.accepted
    record = service._workers_by_epoch[1]["worker-a"]
    assert record.chain_pubkey == bytes(keypair.public_key)
    # Re-registration with the same proven key stays idempotent.
    again = service.Register(
        _signed_register_request("worker-a", 1, keypair, shard=0),
        _FakeContext(),
    )
    assert again.accepted


def test_malicious_registration_cannot_squat_worker_binding():
    """A forged binding squat never lands, so the real worker registers."""
    pytest.importorskip("grpc")

    substrate = pytest.importorskip("flchain_fl._substrate")
    service = AggregatorWorkerService()
    victim = substrate.Keypair.create_from_uri("//Alice")
    attacker = substrate.Keypair.create_from_uri("//Eve")

    # Attack: squat worker-a's id by pinning the VICTIM's pubkey — the
    # attacker cannot produce the victim's signature, so the record must
    # never be created.
    forged = _signed_register_request(
        "worker-a", 1, victim, signature=attacker.sign(b"forged")
    )
    with pytest.raises(_ShareKeyAbort):
        service.Register(forged, _FakeContext())

    # The legitimate worker then registers with its own proof.
    response = service.Register(
        _signed_register_request("worker-a", 1, victim),
        _FakeContext(),
    )
    assert response.accepted
    assert (
        service._workers_by_epoch[1]["worker-a"].chain_pubkey
        == bytes(victim.public_key)
    )


def test_register_empty_chain_pubkey_keeps_in_memory_fallback():
    """In-memory/local workers declare no key and need no signature."""
    pytest.importorskip("grpc")

    service = AggregatorWorkerService()
    response = _register(service, "worker-a", 1)
    assert response.accepted
    assert service._workers_by_epoch[1]["worker-a"].chain_pubkey == b""


# === Shard-range fold resolution (per-shard rounds phase 1) ===============


def test_resolve_shard_fold_scatters_single_window():
    from flchain_fl.aggregator import _resolve_shard_fold

    scatter, tracked, offset = _resolve_shard_fold(
        {2}, 4, 10, shard_ranges=True, declared_full=0
    )
    assert (scatter, tracked, offset) == (2, 40, 20)
    # An explicitly declared full length wins over the num_shards estimate.
    _, tracked, _ = _resolve_shard_fold(
        {2}, 4, 10, shard_ranges=True, declared_full=37
    )
    assert tracked == 37


def test_resolve_shard_fold_rejects_mixed_windows():
    from flchain_fl.aggregator import MixedShardRoundError, _resolve_shard_fold

    # Pairwise masks only cancel over the FULL survivor sum: mixed windows
    # cannot be separated, and folding them corrupted the global model
    # silently before phase 1 of docs/PER_SHARD_ROUNDS.md.
    with pytest.raises(MixedShardRoundError):
        _resolve_shard_fold({0, 1}, 4, 10, shard_ranges=True, declared_full=0)


def test_resolve_shard_fold_legacy_whole_vector_paths():
    from flchain_fl.aggregator import _resolve_shard_fold

    # Shard-range mode off: whole-vector fold even when shards differ.
    assert _resolve_shard_fold({0, 1}, 4, 10, shard_ranges=False, declared_full=0) == (
        None,
        10,
        0,
    )
    # Single-shard groups (num_shards == 1) never scatter.
    assert _resolve_shard_fold({0}, 1, 10, shard_ranges=True, declared_full=0) == (
        None,
        10,
        0,
    )


def test_dropout_demotion_is_scoped_to_the_shard_group(monkeypatch):
    # Regression: _demote_unrecoverable_survivors_locked compared every
    # survivor against the FULL cross-group dropped set. Since masking (and
    # therefore the precommitted unmask hashes) is same-group only, one
    # straggler in group 1 demoted every group-0 survivor, cascaded through
    # the rest and emptied the survivor set — any dropout stalled a
    # multi-shard-group round forever.
    pytest.importorskip("grpc")
    monkeypatch.setenv("FLCHAIN_SHARD_RANGES", "1")
    service = AggregatorWorkerService()
    members = {"w-a0": 0, "w-b0": 0, "w-c1": 1, "w-d1": 1}
    for worker_id, shard in members.items():
        _register(service, worker_id, 1, shard=shard)
    workers = service._workers_by_epoch[1]
    key = (0, 1)
    # Everyone precommitted hashes for their OWN group's peers only.
    service._v2_stream_hashes_by_round[key] = {
        "w-a0": {"w-b0": b"h"},
        "w-b0": {"w-a0": b"h"},
        "w-c1": {"w-d1": b"h"},
    }

    # w-d1 (group 1) drops out.
    survivors = service._demote_unrecoverable_survivors_locked(
        key, {"w-a0", "w-b0", "w-c1"}, {"w-d1"}, workers=workers
    )

    # Group 0 is untouched; w-c1 survives because it holds w-d1's hash.
    assert survivors == {"w-a0", "w-b0", "w-c1"}

    # A same-group survivor WITHOUT the dropped peer's hash is still demoted.
    service._v2_stream_hashes_by_round[key]["w-c1"] = {}
    survivors = service._demote_unrecoverable_survivors_locked(
        key, {"w-a0", "w-b0", "w-c1"}, {"w-d1"}, workers=workers
    )
    assert survivors == {"w-a0", "w-b0"}


def test_shard_range_seed_waits_for_every_prepared_cohort(monkeypatch):
    """The fastest shard must not freeze out a sibling in the same epoch.

    Shard-range aggregation is one atomic model fold.  Before this regression
    guard, the first complete cohort fixed the shared seed while the second
    cohort was still preparing; every later chunk from that cohort was then
    rejected as a dropped worker.
    """

    monkeypatch.setenv("FLCHAIN_SHARD_RANGES", "1")
    service = AggregatorWorkerService(
        num_shards=2,
        v2_round_abort_seconds=0,
    )
    key = (7, 1)
    cohorts = {
        0: {"w-a0", "w-b0", "w-c0"},
        1: {"w-a1", "w-b1", "w-c1"},
    }
    for shard, members in cohorts.items():
        for worker_id in sorted(members):
            _register(service, worker_id, 1, shard=shard)

    def complete_chunk(shard):
        return {0: {"total_chunks": 1, "shard_index": shard}}

    with service._lock:
        service._prepared_vector_cohorts[(7, 1, 0)] = {
            "workers": set(cohorts[0])
        }
        service._chunks_by_round[key] = {
            worker_id: complete_chunk(0) for worker_id in cohorts[0]
        }
        service._v2_first_chunk_at[key] = time.monotonic()
        service._maybe_fix_round_seed_locked(key)
        assert key not in service._round_seed_by_round

        service._prepared_vector_cohorts[(7, 1, 1)] = {
            "workers": set(cohorts[1])
        }
        service._maybe_fix_round_seed_locked(key)
        assert key not in service._round_seed_by_round

        service._chunks_by_round[key].update(
            {
                worker_id: complete_chunk(1)
                for worker_id in cohorts[1]
            }
        )
        service._maybe_fix_round_seed_locked(key)

        assert len(service._round_seed_by_round[key]) == 32
        assert service._v2_survivors_by_round[key] == set().union(*cohorts.values())
        assert service._v2_dropped_by_round[key] == set()


def test_admission_and_cached_refresher_share_one_serial_reader(monkeypatch):
    from concurrent.futures import ThreadPoolExecutor
    from threading import Event

    from flchain_fl import aggregator, chain_client

    entered, resume, polling, observed = (Event() for _ in range(4))

    class Reader:
        def get_task_shard_workers(self, task_id, shard_index):
            entered.set()
            assert resume.wait(5)
            return {b"worker"}

        def get_finalized_receipt_authority(self, task_id, *, shard_index):
            observed.set()
            return dict(round_id=7, attempt=3, task_epoch=1, phase="SeedFinalized")

    monkeypatch.setenv("CHAIN_RPC_URL", "ws://127.0.0.1:9944")
    monkeypatch.setattr(chain_client, "SubstrateRPCClient", lambda *a, **kw: Reader())
    reader = aggregator._build_aggregator_chain_reader()
    service = AggregatorWorkerService(chain_reader=reader)
    service._receipt_context_tasks.add(0)
    refresher = aggregator.ReceiptContextRefresher(service, reader, shards=[0])

    def poll():
        polling.set()
        return refresher.refresh_once()

    with ThreadPoolExecutor(max_workers=2) as pool:
        admission = pool.submit(reader.get_task_shard_workers, 0, 0)
        try:
            assert entered.wait(5)
            update = pool.submit(poll)
            assert polling.wait(5)
            assert not observed.wait(0.1)
        finally:
            resume.set()
        assert admission.result(timeout=5) == {b"worker"}
        assert update.result(timeout=5) == 1
    assert observed.is_set()
    assert service._receipt_context[(0, 0)] == (7, 3, 1)


def test_aggregator_reader_releases_after_error_and_preserves_missing_methods():
    from flchain_fl.aggregator import _SerializedChainReader

    class Reader:
        def get_genesis_hash(self):
            raise ConnectionError("temporary metadata failure")

        def is_task_epoch_settled(self, task_id, epoch):
            return (task_id, epoch) == (2, 4)

        def submit_call(self):
            raise AssertionError("the reader must not expose dispatch")

    reader = _SerializedChainReader(Reader())
    assert getattr(reader, "get_round_exclusion_verdict", None) is None
    assert getattr(reader, "submit_call", None) is None
    with pytest.raises(ConnectionError, match="temporary metadata"):
        reader.get_genesis_hash()
    assert not reader._lock.locked()
    assert reader.is_task_epoch_settled(2, epoch=4)


def test_receipt_context_refresher_binds_receipts_to_the_live_round():
    # Regression: set_receipt_context was called by NO shipped daemon, so
    # production receipts were signed with (round_id=0, attempt=0) and the
    # on-chain SelectiveOmission challenge they exist to support could never
    # verify. The aggregator now polls the chain for the live round itself.
    pytest.importorskip("grpc")
    from flchain_fl.aggregator import ReceiptContextRefresher

    service = AggregatorWorkerService()
    _register(service, "w-1", 1, shard=0)
    service._receipt_context_tasks.add(0)

    class _Chain:
        def __init__(self):
            self.calls = []

        def get_finalized_receipt_authority(self, task_id, *, shard_index=0):
            self.calls.append((task_id, shard_index))
            return {
                "round_id": 7,
                "attempt": 3,
                "task_epoch": 1,
                "phase": "SeedFinalized",
            }

    chain = _Chain()
    refresher = ReceiptContextRefresher(service, chain, shards=[0])
    assert refresher.refresh_once() == 1
    assert chain.calls == [(0, 0)]
    assert service._receipt_context[(0, 0)] == (7, 3, 1)

    # A chain that has no finalized round invalidates any old authority.
    class _NoRound:
        def get_finalized_receipt_authority(self, task_id, *, shard_index=0):
            return None

    service.set_receipt_context(0, 7, 3, shard_index=0)
    assert ReceiptContextRefresher(service, _NoRound(), shards=[0]).refresh_once() == 0
    assert service._receipt_context == {}


@pytest.mark.parametrize(
    "state",
    [
        {"attempt": 0, "phase": "SeedFinalized"},
        {"round_id": "0", "attempt": 0, "phase": "SeedFinalized"},
        {"round_id": 0, "attempt": True, "phase": "SeedFinalized"},
        {"round_id": 2**32, "attempt": 0, "phase": "SeedFinalized"},
    ],
)
def test_receipt_context_refresher_rejects_malformed_authority(state):
    from flchain_fl.aggregator import ReceiptContextRefresher

    service = AggregatorWorkerService()
    service._receipt_context_tasks.add(5)
    service.set_receipt_context(5, 7, 3, shard_index=0)
    service.set_round_exclusion(5, [b"x" * 32], shard_index=0, known=True)

    class _Chain:
        def get_finalized_receipt_authority(self, task_id, *, shard_index=0):
            return {**state, "task_epoch": 1}

    assert ReceiptContextRefresher(service, _Chain(), shards=[0]).refresh_once() == 0
    assert service._receipt_context == {}
    assert service._round_exclusion[(5, 0)] == (False, set())


def test_exclusion_poll_failure_marks_verdict_unknown():
    from flchain_fl.aggregator import ReceiptContextRefresher

    service = AggregatorWorkerService()
    service._receipt_context_tasks.add(5)
    service.set_round_exclusion(5, [b"x" * 32], shard_index=0, known=True)

    class _Chain:
        def get_finalized_receipt_authority(self, task_id, *, shard_index=0):
            return {
                "round_id": 0,
                "attempt": 0,
                "task_epoch": 1,
                "phase": "Finalized",
            }

        def get_round_excluded(self, task_id, *, shard_index=0):
            raise OSError("finalized read unavailable")

    assert ReceiptContextRefresher(service, _Chain(), shards=[0]).refresh_once() == 1
    # A real first round may be 0/0; field presence and canonical integer
    # typing distinguish it from malformed fallback authority.
    assert service._receipt_context[(5, 0)] == (0, 0, 1)
    assert service._round_exclusion[(5, 0)] == (False, set())


def test_unauthenticated_threshold_setup_cannot_bootstrap_receipt_polling(monkeypatch):
    from flchain_fl.proto import worker_pb2

    class _Signer:
        public_key = b"s" * 32

        @staticmethod
        def sign(digest):
            return bytes(digest) * 2

    monkeypatch.setenv("FLCHAIN_THRESHOLD_UNMASK", "1")
    service = AggregatorWorkerService(
        secure_agg_protocol="dh",
        require_payload_commitment=True,
        receipt_signer=_Signer(),
    )
    request = worker_pb2.PrepareThresholdUnmaskRequest(
        worker_id="worker-a",
        task_id=77,
        epoch=1,
        shard_index=0,
        protocol_version=8,
        dh_public_key=b"d" * 32,
        identity_public_key=b"i" * 32,
        relay_public_key=b"r" * 32,
        self_mask_commitment=b"s" * 32,
        genesis_hash=b"g" * 32,
        chain_round_id=4,
        attempt=2,
    )

    with pytest.raises(_ShareKeyAbort) as exc_info:
        service.PrepareThresholdUnmask(request, _FakeContext())
    assert exc_info.value.code == grpc.StatusCode.UNAVAILABLE
    assert service.receipt_context_tasks() == set()


def test_masking_peers_scoped_to_shard_group(monkeypatch):
    # Per-shard phase 2 (docs/PER_SHARD_ROUNDS.md): with shard ranges on,
    # a worker only ever SEES its own shard group's peers/keys, so pairwise
    # masks cancel within each group and multi-window rounds aggregate.
    pytest.importorskip("grpc")
    from flchain_fl.proto import worker_pb2

    monkeypatch.setenv("FLCHAIN_SHARD_RANGES", "1")
    service = AggregatorWorkerService()
    for worker_id, shard in (("w-a0", 0), ("w-b0", 0), ("w-c1", 1), ("w-d1", 1)):
        _register(service, worker_id, 1, shard=shard)

    # Register response peer lists: same-group only.
    response = _register(service, "w-a0", 1, shard=0)
    assert list(response.peer_worker_ids) == ["w-b0"]

    # ShareKey responses: only same-group keys are ever visible.
    for worker_id in ("w-a0", "w-b0", "w-c1", "w-d1"):
        service.ShareKey(
            worker_pb2.KeyShareRequest(
                worker_id=worker_id, epoch=1, dh_public_key=worker_id.encode() * 8
            ),
            _FakeContext(),
        )
    keys = service.ShareKey(
        worker_pb2.KeyShareRequest(
            worker_id="w-a0", epoch=1, dh_public_key=b"w-a0" * 8
        ),
        _FakeContext(),
    )
    assert set(keys.peer_public_keys) == {"w-b0"}

    # Without shard ranges the legacy full-epoch peer set is unchanged.
    monkeypatch.setenv("FLCHAIN_SHARD_RANGES", "0")
    legacy = _register(service, "w-a0", 1, shard=0)
    assert set(legacy.peer_worker_ids) == {"w-b0", "w-c1", "w-d1"}


def test_abandoned_tombstone_clears_when_a_new_attempt_opens():
    service = AggregatorWorkerService(min_steps=1)
    key = (7, 3)
    other_task = (8, 3)
    live_epoch = (7, 4)
    with service._lock:
        service._abandon_round_locked(key, 3, {"worker-0": object()})
        assert service._v2_round_results[key]["abandoned"] is True
        # Leftover from the abandoned attempt (or an in-flight retry): a
        # new seed would otherwise collide with these records.
        service._sketch_openings_by_round[key] = {"worker-0": {"opening_bytes": b"old"}}
        service._submissions_by_round[key] = {"worker-0": {"epoch": 3}}
        service._sketch_openings_by_round[other_task] = {"other": {"opening_bytes": b"keep"}}
        service._sketch_openings_by_round[live_epoch] = {"live": {"opening_bytes": b"keep"}}
    # Same attempt: tombstone stays (no receipt-context change).
    service.set_receipt_context(7, round_id=1, attempt=1)
    with service._lock:
        assert service._v2_round_results[key]["abandoned"] is True
        assert key in service._sketch_openings_by_round
    # crank_round opened a new attempt: workers may upload again.
    service.set_receipt_context(7, round_id=1, attempt=2)
    with service._lock:
        assert key not in service._v2_round_results
        assert key not in service._sketch_openings_by_round
        assert key not in service._submissions_by_round
        assert other_task in service._sketch_openings_by_round
        assert live_epoch in service._sketch_openings_by_round


def test_drop_non_revealers_resets_the_reveal_window():
    service = AggregatorWorkerService(min_steps=1, v2_round_deadline_seconds=0.0)
    key = (1, 1)
    service._v2_survivors_by_round[key] = {"a", "b"}
    service._v2_dropped_by_round[key] = {"c"}
    service._v2_stream_hashes_by_round[key] = {"a": {"b": b"h", "c": b"h"}}
    service._v2_unmask_streams_by_round[key] = {("a", "c"): b"stream"}
    service._workers_by_epoch[1] = {}
    service._v2_reveal_phase_at[key] = 1.0
    service._maybe_drop_non_revealers_locked(key)
    assert "b" in service._v2_dropped_by_round[key]
    assert "a" in service._v2_survivors_by_round[key]
    assert service._v2_reveal_phase_at[key] > 1.0
