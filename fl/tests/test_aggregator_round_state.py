"""Durability and corruption tests for the aggregator active-round journal."""

from __future__ import annotations

import json
import os
import sqlite3

import pytest

grpc = pytest.importorskip("grpc")

from flchain_fl.aggregator import AggregatorWorkerService
from flchain_fl import aggregator_round_state as round_state_module
from flchain_fl.aggregator_round_state import (
    AggregatorRoundStateError,
    AggregatorRoundStateStore,
)
from flchain_fl.proto import worker_pb2
from flchain_fl.threshold_unmask_relay_state import ThresholdUnmaskRelayStateStore


class _RpcAbort(RuntimeError):
    def __init__(self, code, details):
        super().__init__(details)
        self.code = code


class _DirectContext:
    def abort(self, code, details):
        raise _RpcAbort(code, details)

    @staticmethod
    def invocation_metadata():
        return []


def _result(task_id: int = 7, epoch: int = 9) -> dict:
    return {
        "task_id": task_id,
        "epoch": epoch,
        "num_workers": 3,
        "vector_length": 4,
        "shard_ranges": False,
        "round_seed": b"s" * 32,
        "survivors": ["worker-a", "worker-b", "worker-c"],
        "dropped": [],
        "participant_set_hash": b"p" * 32,
        "transcript_hash": b"t" * 32,
        "aggregate_sketch_hash": b"a" * 32,
    }


def test_validated_records_are_durable_and_duplicate_replay_is_exact(tmp_path):
    path = tmp_path / "private-rounds" / "rounds.sqlite3"
    store = AggregatorRoundStateStore(path)
    assert store.put_submission(7, 9, "worker-a", b"scalar-request") is True
    assert store.put_chunk(
        7,
        9,
        "worker-a",
        0,
        b"chunk-request",
        first_chunk_at=1_800_000_000.0,
    ) is True
    assert store.put_opening(7, 9, "worker-a", b"opening-request") is True
    assert store.put_chunk(
        7,
        9,
        "worker-a",
        0,
        b"chunk-request",
        first_chunk_at=1_800_000_001.0,
    ) is False
    with pytest.raises(AggregatorRoundStateError, match="different bytes"):
        store.put_chunk(
            7,
            9,
            "worker-a",
            0,
            b"different-request",
            first_chunk_at=1_800_000_001.0,
        )
    store.close()

    restored = AggregatorRoundStateStore(path)
    round_state = restored.load()[0]
    assert round_state.status == "active"
    assert round_state.first_chunk_at == 1_800_000_000.0
    assert round_state.submissions == (b"scalar-request",)
    assert round_state.chunks == (b"chunk-request",)
    assert round_state.openings == (b"opening-request",)
    assert os.stat(path).st_mode & 0o777 == 0o600
    for suffix in ("-wal", "-shm"):
        sidecar = str(path) + suffix
        if os.path.exists(sidecar):
            assert os.stat(sidecar).st_mode & 0o777 == 0o600
    restored.close()


def test_finalization_is_two_phase_and_keeps_anchor_until_settlement(tmp_path):
    path = tmp_path / "private-rounds" / "rounds.sqlite3"
    store = AggregatorRoundStateStore(path)
    store.put_chunk(
        7, 9, "worker-a", 0, b"chunk", first_chunk_at=1_800_000_000.0
    )
    store.begin_finalize(7, 9, _result())
    finalizing = store.load()[0]
    assert finalizing.status == "finalizing"
    assert finalizing.chunks == (b"chunk",)
    assert finalizing.result == _result()
    store.close()

    restarted = AggregatorRoundStateStore(path)
    assert restarted.load()[0].status == "finalizing"
    # Idempotent replay of the exact prepared anchor is allowed.
    restarted.begin_finalize(7, 9, _result())
    restarted.complete_finalize(7, 9)
    completed = restarted.load()[0]
    assert completed.status == "complete"
    assert completed.result == _result()
    assert completed.chunks == ()
    assert restarted.delete_settled({(7, 9)}) == 1
    assert restarted.load() == ()
    assert restarted.settled_rounds() == frozenset({(7, 9)})
    with pytest.raises(AggregatorRoundStateError, match="durably settled"):
        restarted.put_chunk(
            7, 9, "worker-a", 0, b"replay", first_chunk_at=1_800_000_001.0
        )
    restarted.close()


def test_completion_attempt_history_survives_finalize_until_settlement(tmp_path):
    path = tmp_path / "private-rounds" / "rounds.sqlite3"
    store = AggregatorRoundStateStore(path)
    assert store.put_opening_completion(
        7, 9, "worker-a", 0, 0, b"opening", b"completion-a"
    )
    assert store.put_opening_completion(
        7, 9, "worker-a", 0, 1, b"opening", b"completion-b"
    )
    assert not store.put_opening_completion(
        7, 9, "worker-a", 0, 1, b"opening", b"completion-b"
    )
    active = store.load()[0]
    assert active.openings == (b"opening",)
    assert active.completions == (b"completion-a", b"completion-b")
    store.begin_finalize(7, 9, _result())
    store.complete_finalize(7, 9)
    completed = store.load()[0]
    assert completed.openings == ()
    assert completed.completions == (b"completion-a", b"completion-b")

    # A newer authority may be appended after the large round inputs were
    # retired, but a new worker binding cannot be invented post-finalize.
    assert store.put_opening_completion(
        7, 9, "worker-a", 2**32 - 1, 2**32 - 1,
        b"opening", b"completion-c"
    )
    with pytest.raises(AggregatorRoundStateError, match="existing binding"):
        store.put_opening_completion(
            7, 9, "worker-b", 0, 0, b"opening-b", b"completion-b0"
        )
    assert len(store.load()[0].completions) == 3
    store.delete_settled({(7, 9)})
    assert store.load() == ()
    assert store.settled_rounds() == frozenset({(7, 9)})
    store.close()


def test_record_hash_corruption_fails_closed(tmp_path):
    path = tmp_path / "private-rounds" / "rounds.sqlite3"
    store = AggregatorRoundStateStore(path)
    store.put_submission(7, 9, "worker-a", b"validated-request")
    store.close()
    connection = sqlite3.connect(path)
    connection.execute("UPDATE records SET payload=?", (b"tampered",))
    connection.commit()
    connection.close()

    reopened = AggregatorRoundStateStore(path)
    with pytest.raises(AggregatorRoundStateError, match="record hash mismatch"):
        reopened.load()
    reopened.close()


def test_legacy_unsigned_journal_schema_fails_closed(tmp_path):
    path = tmp_path / "private-rounds" / "rounds.sqlite3"
    store = AggregatorRoundStateStore(path)
    store.close()
    connection = sqlite3.connect(path)
    connection.execute(
        "UPDATE metadata SET value='2' WHERE key='schema_version'"
    )
    connection.commit()
    connection.close()

    with pytest.raises(AggregatorRoundStateError, match="schema is unsupported"):
        AggregatorRoundStateStore(path)


def test_record_limit_is_enforced_before_insert(monkeypatch, tmp_path):
    monkeypatch.setattr(round_state_module, "MAX_DURABLE_RECORDS", 1)
    store = AggregatorRoundStateStore(
        tmp_path / "private-rounds" / "rounds.sqlite3"
    )
    store.put_submission(7, 9, "worker-a", b"first")
    with pytest.raises(AggregatorRoundStateError, match="record limit"):
        store.put_submission(7, 9, "worker-b", b"second")
    assert store.load()[0].submissions == (b"first",)
    store.close()


@pytest.mark.skipif(os.name != "posix", reason="POSIX symlink hardening")
def test_round_state_rejects_symlinked_ancestor(tmp_path):
    private = tmp_path / "private"
    private.mkdir(mode=0o700)
    alias = tmp_path / "alias"
    alias.symlink_to(private, target_is_directory=True)

    with pytest.raises(AggregatorRoundStateError, match="traverse a symlink"):
        AggregatorRoundStateStore(alias / "rounds" / "rounds.sqlite3")


def test_round_state_rejects_database_or_sidecar_replacement(tmp_path):
    path = tmp_path / "private-rounds" / "rounds.sqlite3"
    store = AggregatorRoundStateStore(path)
    store.put_submission(7, 9, "worker-a", b"first")

    displaced = path.with_name("displaced.sqlite3")
    os.replace(path, displaced)
    path.touch(mode=0o600)
    os.chmod(path, 0o600)
    with pytest.raises(AggregatorRoundStateError, match="database identity changed"):
        store.put_submission(7, 9, "worker-b", b"second")
    store.close()

    os.unlink(path)
    os.replace(displaced, path)
    reopened = AggregatorRoundStateStore(path)
    reopened.put_submission(7, 9, "worker-b", b"second")
    wal = path.with_name(path.name + "-wal")
    assert wal.exists()
    displaced_wal = wal.with_name("displaced-wal")
    os.replace(wal, displaced_wal)
    wal.touch(mode=0o600)
    os.chmod(wal, 0o600)
    with pytest.raises(AggregatorRoundStateError, match="sidecar identity changed"):
        reopened.put_submission(7, 9, "worker-c", b"third")
    reopened.close()


@pytest.mark.parametrize(
    ("task_id", "epoch"),
    [("7", 9), (True, 9), (7, "9"), (7, False)],
)
def test_round_keys_require_canonical_integer_types(tmp_path, task_id, epoch):
    store = AggregatorRoundStateStore(
        tmp_path / "private-rounds" / "rounds.sqlite3"
    )
    with pytest.raises(AggregatorRoundStateError, match="fit u(64|32)"):
        store.put_submission(task_id, epoch, "worker-a", b"payload")
    assert store.load() == ()
    store.close()


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("task_id", "7"),
        ("epoch", "9"),
        ("num_workers", "3"),
        ("vector_length", True),
        ("shard_ranges", 0),
    ],
)
def test_final_result_rejects_coerced_scalar_types(tmp_path, field, value):
    store = AggregatorRoundStateStore(
        tmp_path / "private-rounds" / "rounds.sqlite3"
    )
    store.put_chunk(
        7, 9, "worker-a", 0, b"chunk", first_chunk_at=1_800_000_000.0
    )
    result = _result()
    result[field] = value
    with pytest.raises(AggregatorRoundStateError):
        store.begin_finalize(7, 9, result)
    assert store.load()[0].status == "active"
    store.close()


def test_corrupt_global_model_is_fatal_with_active_round_journal(
    monkeypatch, tmp_path
):
    relay_path = tmp_path / "relay" / "state.json"
    relay = ThresholdUnmaskRelayStateStore(relay_path)
    relay.load_or_initialize()
    round_path = tmp_path / "rounds" / "rounds.sqlite3"
    model_path = tmp_path / "model" / "global-model.json"
    model_path.parent.mkdir(mode=0o700)
    model_path.write_text("{not-json", encoding="utf-8")
    monkeypatch.setenv("FLCHAIN_DEPLOYMENT_MODE", "local")
    monkeypatch.setenv("FLCHAIN_THRESHOLD_UNMASK", "1")
    monkeypatch.setenv("FLCHAIN_UNMASK_RELAY_STATE_FILE", str(relay_path))

    with pytest.raises(RuntimeError, match="global-model state is corrupt"):
        AggregatorWorkerService(
            min_steps=1,
            secure_agg_protocol="dh",
            state_file=str(model_path),
            round_state_file=str(round_path),
        )


def test_applied_marker_completes_interrupted_journal_cleanup(
    monkeypatch, tmp_path
):
    relay_path = tmp_path / "relay" / "state.json"
    ThresholdUnmaskRelayStateStore(relay_path).load_or_initialize()
    round_path = tmp_path / "rounds" / "rounds.sqlite3"
    store = AggregatorRoundStateStore(round_path)
    store.put_chunk(
        7, 9, "worker-a", 0, b"chunk", first_chunk_at=1_800_000_000.0
    )
    store.begin_finalize(7, 9, _result())
    store.close()
    model_path = tmp_path / "model" / "global-model.json"
    model_path.parent.mkdir(mode=0o700)
    model_path.write_text(
        json.dumps(
            {
                "rounds": 1,
                "vector_length": 4,
                "delta": [0.0, 0.0, 0.0, 0.0],
                "applied_rounds": [{"task_id": "7", "epoch": 9}],
            }
        ),
        encoding="utf-8",
    )
    monkeypatch.setenv("FLCHAIN_DEPLOYMENT_MODE", "local")
    monkeypatch.setenv("FLCHAIN_THRESHOLD_UNMASK", "1")
    monkeypatch.setenv("FLCHAIN_UNMASK_RELAY_STATE_FILE", str(relay_path))

    service = AggregatorWorkerService(
        min_steps=1,
        secure_agg_protocol="dh",
        state_file=str(model_path),
        round_state_file=str(round_path),
    )
    assert service.v2_round_result(7, 9) == _result()
    completed = service._round_state_store.load()[0]
    assert completed.status == "complete"
    assert completed.chunks == ()
    service.close()


def test_completed_round_without_applied_marker_fails_startup(
    monkeypatch, tmp_path
):
    round_path = tmp_path / "rounds" / "rounds.sqlite3"
    store = AggregatorRoundStateStore(round_path)
    store.put_chunk(
        7, 9, "worker-a", 0, b"chunk", first_chunk_at=1_800_000_000.0
    )
    store.begin_finalize(7, 9, _result())
    store.complete_finalize(7, 9)
    store.close()
    monkeypatch.setenv("FLCHAIN_DEPLOYMENT_MODE", "local")
    monkeypatch.setenv("FLCHAIN_THRESHOLD_UNMASK", "1")

    with pytest.raises(RuntimeError, match="missing its global-model marker"):
        AggregatorWorkerService(
            min_steps=1,
            secure_agg_protocol="dh",
            state_file=str(tmp_path / "model" / "global-model.json"),
            round_state_file=str(round_path),
        )


def test_active_round_with_applied_marker_fails_startup(monkeypatch, tmp_path):
    round_path = tmp_path / "rounds" / "rounds.sqlite3"
    store = AggregatorRoundStateStore(round_path)
    store.put_chunk(
        7, 9, "worker-a", 0, b"chunk", first_chunk_at=1_800_000_000.0
    )
    store.close()
    model_path = tmp_path / "model" / "global-model.json"
    model_path.parent.mkdir(mode=0o700)
    model_path.write_text(
        json.dumps(
            {
                "rounds": 1,
                "vector_length": 4,
                "delta": [0.0] * 4,
                "applied_rounds": [{"task_id": "7", "epoch": 9}],
            }
        ),
        encoding="utf-8",
    )
    monkeypatch.setenv("FLCHAIN_DEPLOYMENT_MODE", "local")
    monkeypatch.setenv("FLCHAIN_THRESHOLD_UNMASK", "1")

    with pytest.raises(RuntimeError, match="disagrees with global-model"):
        AggregatorWorkerService(
            min_steps=1,
            secure_agg_protocol="dh",
            state_file=str(model_path),
            round_state_file=str(round_path),
        )


def test_orphan_applied_marker_remains_a_settlement_prune_candidate(
    monkeypatch, tmp_path
):
    model_path = tmp_path / "model" / "global-model.json"
    model_path.parent.mkdir(mode=0o700)
    model_path.write_text(
        json.dumps(
            {
                "rounds": 1,
                "vector_length": 1,
                "delta": [0.0],
                "applied_rounds": [{"task_id": "7", "epoch": 9}],
            }
        ),
        encoding="utf-8",
    )
    monkeypatch.setenv("FLCHAIN_DEPLOYMENT_MODE", "local")
    monkeypatch.setenv("FLCHAIN_THRESHOLD_UNMASK", "1")
    monkeypatch.delenv("FLCHAIN_UNMASK_RELAY_STATE_FILE", raising=False)

    service = AggregatorWorkerService(
        min_steps=1,
        secure_agg_protocol="dh",
        state_file=str(model_path),
    )

    class SettlementReader:
        @staticmethod
        def is_task_epoch_settled(task_id, epoch):
            assert (task_id, epoch) == (7, 9)
            return True

    # Simulates a crash after the active-round and relay journals were
    # retired but before the independently fsynced global marker was pruned.
    assert service.prune_settled_threshold_contexts(SettlementReader()) == 1
    assert service._applied_v2_rounds == set()
    persisted = json.loads(model_path.read_text(encoding="utf-8"))
    assert persisted["applied_rounds"] == []
    service.close()


def test_settled_tombstone_survives_restart_and_rejects_new_setup(
    monkeypatch, tmp_path
):
    round_path = tmp_path / "rounds" / "rounds.sqlite3"
    store = AggregatorRoundStateStore(round_path)
    assert store.delete_settled({(7, 9)}) == 1
    store.close()
    monkeypatch.setenv("FLCHAIN_DEPLOYMENT_MODE", "local")
    monkeypatch.setenv("FLCHAIN_THRESHOLD_UNMASK", "1")

    service = AggregatorWorkerService(
        min_steps=1,
        secure_agg_protocol="dh",
        state_file=str(tmp_path / "model" / "global-model.json"),
        round_state_file=str(round_path),
    )
    assert service._settled_v2_rounds == {(7, 9)}
    with pytest.raises(_RpcAbort) as exc_info:
        service.PrepareVectorUpload(
            worker_pb2.VectorPrepareRequest(
                worker_id="worker-a",
                task_id=7,
                epoch=9,
                shard_index=0,
                dh_public_key=b"d" * 32,
                vector_length=1,
                total_chunks=1,
                protocol_version=5,
            ),
            _DirectContext(),
        )
    assert exc_info.value.code == grpc.StatusCode.FAILED_PRECONDITION
    assert service._round_state_store.settled_rounds() == frozenset({(7, 9)})
    service.close()


def test_applied_tombstone_requires_global_model_after_large_row_pruned(
    monkeypatch, tmp_path
):
    round_path = tmp_path / "rounds" / "rounds.sqlite3"
    store = AggregatorRoundStateStore(round_path)
    store.put_chunk(
        7, 9, "worker-a", 0, b"chunk", first_chunk_at=1_800_000_000.0
    )
    store.begin_finalize(7, 9, _result())
    store.complete_finalize(7, 9)
    assert store.delete_settled({(7, 9)}, applied_rounds={(7, 9)}) == 1
    assert store.load() == ()
    assert store.settled_state() == {(7, 9): True}
    store.close()
    monkeypatch.setenv("FLCHAIN_DEPLOYMENT_MODE", "local")
    monkeypatch.setenv("FLCHAIN_THRESHOLD_UNMASK", "1")

    with pytest.raises(
        RuntimeError, match="applied-round history is missing its global-model"
    ):
        AggregatorWorkerService(
            min_steps=1,
            secure_agg_protocol="dh",
            state_file=str(tmp_path / "model" / "global-model.json"),
            round_state_file=str(round_path),
        )
