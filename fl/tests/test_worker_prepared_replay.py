"""Crash/restart tests for the worker's durable V2 replay envelope."""

from __future__ import annotations

import hashlib
import json
import os
import subprocess
import sys
import threading
import time
from pathlib import Path
from types import SimpleNamespace

import pytest

pytest.importorskip("grpc")

import flchain_fl.prepared_payload as prepared_payload_module
from flchain_fl.chain_client import InMemoryChainClient
from flchain_fl.chain_openings import ChainOpeningsSubmitter
from flchain_fl.config import FLConfig
from flchain_fl.payload_manifest import (
    PAYLOAD_PROTOCOL_VERSION,
    build_payload_manifest,
)
from flchain_fl.prepared_payload import (
    PreparedPayloadRecoveryError,
    PreparedPayloadStore,
    _encode_replay,
)
from flchain_fl.sketch import chunk_vector
from flchain_fl.worker import (
    AggregatorClient,
    FLWorker,
    _aggregator_commitment_for_submit,
    _retain_chain_openings_for_result,
    _submit_v2_data_plane,
    build_sketch_opening,
)

WORKER_ID = "worker-restart"
TASK_ID = 41
EPOCH = 7
SHARD = 0
VALUES = [7, -11, 19, 23]
THRESHOLD_CONTEXT_ID = 123


def _prepared_payload(
    *, task_id: int = TASK_ID, epoch: int = EPOCH, context_id: int = 0
) -> dict[str, object]:
    chunks = tuple(chunk_vector(VALUES, chunk_size=2))
    manifest = build_payload_manifest(
        chunks,
        protocol_version=PAYLOAD_PROTOCOL_VERSION,
        task_id=task_id,
        epoch=epoch,
        shard_index=SHARD,
        vector_len=len(VALUES),
    )
    return {
        "protocol_version": PAYLOAD_PROTOCOL_VERSION,
        "cohort_hash": b"d" * 32,
        "payload_root": manifest.root,
        "masked_payload_hash": hashlib.sha256(b"".join(chunks)).digest(),
        "chunks": chunks,
        "payload_hashes": tuple(manifest.chunk_hashes),
        "payload_proofs": tuple(
            tuple(manifest.proof(index)) for index in range(len(chunks))
        ),
        "stream_hashes": {},
        "vector_length": len(VALUES),
        "total_chunks": len(chunks),
        "threshold_context_id": context_id,
    }


def _committed_round(monkeypatch, tmp_path):
    monkeypatch.setenv("FLCHAIN_DEPLOYMENT_MODE", "local")
    monkeypatch.setenv(
        "FLCHAIN_PREPARED_PAYLOAD_DIR", str(tmp_path / "prepared-payloads")
    )
    monkeypatch.setenv("FLCHAIN_VRF_SEED_FILE", str(tmp_path / "vrf-seed"))
    config = FLConfig()
    config.chain.task_id = TASK_ID
    config.worker.worker_id = WORKER_ID
    config.privacy.dp_target_epsilon = 1000.0
    chain = InMemoryChainClient()
    worker = FLWorker(config, chain)
    chain.task_assignments[TASK_ID] = [
        {"worker_id": WORKER_ID.encode(), "shard_index": SHARD}
    ]
    result = worker.process_v2_vector_round(
        gradient_norm=1.2,
        quantized_values=list(VALUES),
        shard_index=SHARD,
        num_samples=5,
        epoch=EPOCH,
        num_steps=3,
        loss=0.25,
        prepared_payload=_prepared_payload(context_id=THRESHOLD_CONTEXT_ID),
    )
    return config, chain, worker, result


class _ReplayStub:
    def __init__(self, cohort_hash: bytes) -> None:
        self.cohort_hash = bytes(cohort_hash)
        self.prepare_requests = []
        self.chunk_requests = []

    def PrepareVectorUpload(self, request, **_kwargs):
        self.prepare_requests.append(request)
        return SimpleNamespace(
            ready=True,
            message="ready",
            cohort_hash=self.cohort_hash,
            peer_public_keys={},
        )

    def SubmitGradientChunk(self, request, **_kwargs):
        self.chunk_requests.append(request)
        return SimpleNamespace(
            payload_root=bytes(request.payload_root),
            protocol_version=int(request.protocol_version),
            receipt_signature=b"",
        )


class _RolloverDataPlaneClient:
    threshold_unmask_enabled = True

    def __init__(self, *, round_id: int, attempt: int, sketch_seed: bytes) -> None:
        self.round_id = int(round_id)
        self.attempt = int(attempt)
        self.sketch_seed = bytes(sketch_seed)
        self.prepared_payload = None
        self.opening = None

    def submit_v2_vector(self, **kwargs):
        self.prepared_payload = kwargs["prepared_payload"]
        return len(self.prepared_payload["chunks"])

    def wait_for_round_sketch(self, **_kwargs):
        return self.sketch_seed, []

    def submit_sketch_opening(self, **kwargs):
        self.opening = kwargs["opening"]
        return SimpleNamespace(
            accepted=True,
            receipt_round_id=self.round_id,
            receipt_attempt=self.attempt,
        )

    def reveal_threshold_shares(self, **_kwargs):
        return SimpleNamespace(accepted=True, complete=False)

    def get_round_sketch_seed(self, **_kwargs):
        return SimpleNamespace(ready=True, dropped_worker_ids=[])

    def get_round_anchor(self, **_kwargs):
        return SimpleNamespace(ready=True)


class _OpeningChain:
    def __init__(self, *, round_id: int, attempt: int) -> None:
        self.round_id = int(round_id)
        self.attempt = int(attempt)
        self.submissions = []

    def get_round(self, task_id):
        assert task_id == TASK_ID
        return {
            "phase": "SeedFinalized",
            "round_id": self.round_id,
            "attempt": self.attempt,
            "seed": b"c" * 32,
        }

    def get_task_epoch(self, task_id):
        assert task_id == TASK_ID
        return EPOCH

    def get_round_context_hash(self, task_id):
        assert task_id == TASK_ID
        return b"h" * 32

    def submit_openings(self, task_id, openings):
        assert task_id == TASK_ID
        self.submissions.append(openings)


def _replay_client(recovered, *, context_id: int):
    client = object.__new__(AggregatorClient)
    client._registration_signers = {}
    client._chain_client = None
    client._secure_agg_protocol = "dh"
    client._threshold_unmask_enabled = True
    client._receipt_store = None
    client._cleanup_session_state = lambda _epoch: None
    client._rpc_call_kwargs = dict
    client._call_with_retry = lambda _name, operation: operation()
    client._stub = _ReplayStub(recovered.v2_update["prepared_payload"]["cohort_hash"])
    prepare_calls = []

    def prepare_threshold_unmask(**kwargs):
        prepare_calls.append(dict(kwargs))
        return {
            "context_id": int(context_id),
            "mask_public": b"m" * 32,
            "participants_by_id": {WORKER_ID: {"dh_public_key": b"m" * 32}},
        }

    client.prepare_threshold_unmask = prepare_threshold_unmask
    return client, prepare_calls


def _set_receipt_authority(
    chain,
    *,
    round_id: int,
    attempt: int,
    leader: str = "leader-current",
    epoch: int = EPOCH,
):
    def authority(task_id, *, shard_index=0, round_id=None):
        assert task_id == TASK_ID
        assert shard_index == SHARD
        if round_id is not None:
            assert round_id == authority.round_id
        return {
            "round_id": int(authority.round_id),
            "attempt": int(authority.attempt),
            "shard_index": SHARD,
            "task_epoch": int(epoch),
            "phase": "Open",
            "leader": leader,
        }

    authority.round_id = int(round_id)
    authority.attempt = int(attempt)
    chain.get_finalized_receipt_authority = authority


def test_restart_recovers_result_reprepares_context_and_replays_exact_chunks(
    monkeypatch, tmp_path
):
    config, chain, _worker, original = _committed_round(monkeypatch, tmp_path)
    restarted = FLWorker(config, chain)
    recovered = restarted.recover_prepared_v2_round(epoch=EPOCH, shard_index=SHARD)

    assert recovered is not None
    assert recovered.num_samples == original.num_samples == 5
    assert recovered.num_steps == original.num_steps == 3
    assert recovered.quantized_norm == original.quantized_norm
    assert recovered.v2_update["prepared_payload"]["threshold_context_id"] == 123
    exact = _aggregator_commitment_for_submit(
        worker_id=WORKER_ID,
        task_id=TASK_ID,
        epoch=EPOCH,
        shard_index=SHARD,
        bundle=recovered.bundle,
        num_samples=recovered.num_samples,
        num_steps=recovered.num_steps,
        model_hash=config.chain.model_hash,
        v2_update=recovered.v2_update,
    ).SerializeToString(deterministic=True)
    assert exact == recovered.v2_update["replay_commitment_proto"]

    client, prepare_calls = _replay_client(recovered, context_id=THRESHOLD_CONTEXT_ID)
    assert (
        client.submit_v2_vector(
            worker_id=WORKER_ID,
            task_id=TASK_ID,
            epoch=EPOCH,
            shard_index=SHARD,
            quantized_values=recovered.v2_update["quantized_values"],
            commitment_ref=recovered.v2_update["update_root"],
            prepared_payload=recovered.v2_update["prepared_payload"],
        )
        == 2
    )
    assert len(prepare_calls) == 1
    assert len(client._stub.prepare_requests) == 1
    assert [
        bytes(request.masked_chunk) for request in client._stub.chunk_requests
    ] == list(recovered.v2_update["prepared_payload"]["chunks"])


def test_restart_before_chain_opening_repopulates_submitter_and_submits(
    monkeypatch, tmp_path
):
    config, chain, _worker, _original = _committed_round(monkeypatch, tmp_path)
    recovered = FLWorker(config, chain).recover_prepared_v2_round(
        epoch=EPOCH, shard_index=SHARD
    )
    opening_chain = _OpeningChain(round_id=8, attempt=1)
    submitter = ChainOpeningsSubmitter(
        opening_chain,
        TASK_ID,
        sketch_dim=config.verification.sketch_dim,
    )

    _retain_chain_openings_for_result(submitter, EPOCH, recovered)
    event = submitter.poll()

    assert event["round_id"] == 8
    assert event["attempt"] == 1
    assert len(opening_chain.submissions) == 1
    assert opening_chain.submissions[0]


def test_running_worker_replays_delivered_payload_after_attempt_rollover(
    monkeypatch, tmp_path
):
    _config, chain, worker, original = _committed_round(monkeypatch, tmp_path)
    _set_receipt_authority(chain, round_id=8, attempt=1)
    worker.mark_prepared_v2_delivered(original, round_id=8, attempt=1)

    # The exact authority is idempotently complete, but the durable payload is
    # retained until settlement rather than deleted or forgotten.
    assert worker.recover_prepared_v2_round(epoch=EPOCH, shard_index=SHARD) is None
    persisted = worker._prepared_payload_store.load_replay(
        worker_id=WORKER_ID,
        task_id=TASK_ID,
        epoch=EPOCH,
        shard_index=SHARD,
    )
    assert persisted["replay"]["delivered_round_id"] == 8
    assert persisted["replay"]["delivered_attempt"] == 1

    _set_receipt_authority(chain, round_id=8, attempt=2, leader="leader-rotated")
    recovered = worker.recover_prepared_v2_round(epoch=EPOCH, shard_index=SHARD)

    assert recovered is not None
    assert recovered.v2_update["replay_delivery_rollover"] == {
        "round_id": 8,
        "attempt": 2,
        "leader": "leader-rotated",
    }
    assert (
        recovered.v2_update["replay_commitment_proto"]
        == original.v2_update["replay_commitment_proto"]
    )
    assert (
        recovered.v2_update["prepared_payload"]["chunks"]
        == original.v2_update["prepared_payload"]["chunks"]
    )
    assert len(chain.list_commitments(TASK_ID)) == 1

    # Drive the actual retry path. The new attempt can choose a new sketch
    # seed, but its opening must be reconstructed from the exact durable
    # values/salts committed before the rollover.
    retry_seed = b"r" * 32
    retry_client = _RolloverDataPlaneClient(
        round_id=8, attempt=2, sketch_seed=retry_seed
    )
    response = _submit_v2_data_plane(
        retry_client,
        worker_id=WORKER_ID,
        task_id=TASK_ID,
        epoch=EPOCH,
        shard_index=SHARD,
        v2_update=recovered.v2_update,
        sketch_dim=worker.config.verification.sketch_dim,
        seed_timeout=0.1,
    )
    expected_opening = build_sketch_opening(
        worker_id=WORKER_ID,
        task_id=TASK_ID,
        epoch=EPOCH,
        shard_index=SHARD,
        quantized_values=original.v2_update["quantized_values"],
        salts=original.v2_update["salts"],
        update_root=original.v2_update["update_root"],
        sketch_seed=retry_seed,
        sketch_dim=worker.config.verification.sketch_dim,
    )
    assert (
        retry_client.prepared_payload["chunks"]
        == original.v2_update["prepared_payload"]["chunks"]
    )
    assert retry_client.opening.SerializeToString(deterministic=True) == (
        expected_opening.SerializeToString(deterministic=True)
    )

    worker.mark_prepared_v2_delivered(
        recovered,
        round_id=response.receipt_round_id,
        attempt=response.receipt_attempt,
    )
    assert worker.recover_prepared_v2_round(epoch=EPOCH, shard_index=SHARD) is None


def test_restarted_worker_replays_delivered_payload_after_attempt_rollover(
    monkeypatch, tmp_path
):
    config, chain, worker, original = _committed_round(monkeypatch, tmp_path)
    _set_receipt_authority(chain, round_id=9, attempt=3)
    worker.mark_prepared_v2_delivered(original, round_id=9, attempt=3)

    _set_receipt_authority(chain, round_id=9, attempt=4, leader="leader-after-restart")
    restarted = FLWorker(config, chain)
    recovered = restarted.recover_prepared_v2_round(epoch=EPOCH, shard_index=SHARD)

    assert recovered is not None
    assert recovered.submission_index == str(original.submission_index)
    assert recovered.v2_update["replay_delivery_rollover"]["attempt"] == 4
    assert (
        recovered.v2_update["replay_commitment_proto"]
        == original.v2_update["replay_commitment_proto"]
    )
    assert len(chain.list_commitments(TASK_ID)) == 1

    opening_chain = _OpeningChain(round_id=9, attempt=4)
    submitter = ChainOpeningsSubmitter(
        opening_chain,
        TASK_ID,
        sketch_dim=config.verification.sketch_dim,
    )
    _retain_chain_openings_for_result(submitter, EPOCH, recovered)
    event = submitter.poll()
    assert event["round_id"] == 9
    assert event["attempt"] == 4
    assert len(opening_chain.submissions) == 1


def test_legacy_unscoped_delivery_replays_conservatively(monkeypatch, tmp_path):
    config, chain, worker, original = _committed_round(monkeypatch, tmp_path)
    _set_receipt_authority(chain, round_id=10, attempt=2)
    worker.mark_prepared_v2_delivered(original, round_id=10, attempt=2)
    replay_path = os.path.join(
        original.v2_update["prepared_payload_path"], "replay.json"
    )
    with open(replay_path, encoding="utf-8") as handle:
        journal = json.load(handle)
    journal.pop("delivered_round_id")
    journal.pop("delivered_attempt")
    with open(replay_path, "wb") as handle:
        handle.write(_encode_replay(journal))

    recovered = FLWorker(config, chain).recover_prepared_v2_round(
        epoch=EPOCH, shard_index=SHARD
    )

    assert recovered is not None
    assert recovered.v2_update["replay_delivery_rollover"] == {
        "round_id": 10,
        "attempt": 2,
        "leader": "leader-current",
    }
    assert (
        recovered.v2_update["replay_commitment_proto"]
        == original.v2_update["replay_commitment_proto"]
    )


def test_partial_delivery_scope_parks_as_corrupt(monkeypatch, tmp_path):
    config, chain, worker, original = _committed_round(monkeypatch, tmp_path)
    _set_receipt_authority(chain, round_id=10, attempt=2)
    worker.mark_prepared_v2_delivered(original, round_id=10, attempt=2)
    replay_path = os.path.join(
        original.v2_update["prepared_payload_path"], "replay.json"
    )
    with open(replay_path, encoding="utf-8") as handle:
        journal = json.load(handle)
    journal.pop("delivered_attempt")
    with open(replay_path, "wb") as handle:
        handle.write(_encode_replay(journal))

    with pytest.raises(PreparedPayloadRecoveryError, match="delivery scope"):
        FLWorker(config, chain).recover_prepared_v2_round(
            epoch=EPOCH, shard_index=SHARD
        )


def test_recovered_payload_rejects_live_threshold_context_mismatch(
    monkeypatch, tmp_path
):
    config, chain, _worker, _original = _committed_round(monkeypatch, tmp_path)
    recovered = FLWorker(config, chain).recover_prepared_v2_round(
        epoch=EPOCH, shard_index=SHARD
    )
    client, prepare_calls = _replay_client(
        recovered, context_id=THRESHOLD_CONTEXT_ID + 1
    )

    with pytest.raises(RuntimeError, match="another threshold contribution context"):
        client.submit_v2_vector(
            worker_id=WORKER_ID,
            task_id=TASK_ID,
            epoch=EPOCH,
            shard_index=SHARD,
            quantized_values=recovered.v2_update["quantized_values"],
            commitment_ref=recovered.v2_update["update_root"],
            prepared_payload=recovered.v2_update["prepared_payload"],
        )
    assert len(prepare_calls) == 1
    assert client._stub.prepare_requests == []
    assert client._stub.chunk_requests == []


@pytest.mark.parametrize("damage", ["missing", "corrupt", "typed-string"])
def test_restart_parks_incomplete_or_corrupt_replay_journal(
    monkeypatch, tmp_path, damage
):
    config, chain, worker, result = _committed_round(monkeypatch, tmp_path)
    replay_path = os.path.join(result.v2_update["prepared_payload_path"], "replay.json")
    if damage == "missing":
        os.unlink(replay_path)
    elif damage == "corrupt":
        with open(replay_path, "r+", encoding="utf-8") as handle:
            journal = json.load(handle)
            journal["threshold_context_id"] += 1
            handle.seek(0)
            json.dump(journal, handle)
            handle.truncate()
    else:
        with open(replay_path, encoding="utf-8") as handle:
            journal = json.load(handle)
        journal["num_samples"] = "5"
        with open(replay_path, "wb") as handle:
            handle.write(_encode_replay(journal))
        os.chmod(replay_path, 0o600)

    with pytest.raises(PreparedPayloadRecoveryError):
        FLWorker(config, chain).recover_prepared_v2_round(
            epoch=EPOCH, shard_index=SHARD
        )
    # No recovery failure is interpreted as delivery.
    assert worker._prepared_payload_store is not None


def test_restart_parks_when_current_finalized_assignment_changed(monkeypatch, tmp_path):
    config, chain, worker, result = _committed_round(monkeypatch, tmp_path)
    replay_path = os.path.join(result.v2_update["prepared_payload_path"], "replay.json")
    with open(replay_path, encoding="utf-8") as handle:
        journal = json.load(handle)
    journal["state"] = "prepared"
    journal.pop("submission_index", None)
    with open(replay_path, "wb") as handle:
        handle.write(_encode_replay(journal))
    chain.task_assignments[TASK_ID] = [
        {"worker_id": b"another-worker", "shard_index": SHARD}
    ]

    with pytest.raises(PreparedPayloadRecoveryError, match="no longer"):
        FLWorker(config, chain).recover_prepared_v2_round(
            epoch=EPOCH, shard_index=SHARD
        )
    persisted = worker._prepared_payload_store.load_replay(
        worker_id=WORKER_ID,
        task_id=TASK_ID,
        epoch=EPOCH,
        shard_index=SHARD,
    )
    assert persisted["replay"]["state"] == "prepared"


def _save_store_payload(
    store: PreparedPayloadStore, *, task_id: int, epoch: int
) -> str:
    prepared = _prepared_payload(task_id=task_id, epoch=epoch)
    return store.save(
        worker_id=WORKER_ID,
        task_id=task_id,
        epoch=epoch,
        shard_index=SHARD,
        update_root=bytes([task_id % 251 + 1]) * 32,
        quantized_values=list(VALUES),
        salts=[bytes([index + 1]) * 16 for index in range(len(VALUES))],
        prepared_payload=prepared,
    )


def _seal_store_payload(store: PreparedPayloadStore, path: str) -> None:
    store.seal_replay(
        path,
        worker_id=WORKER_ID,
        task_id=TASK_ID,
        epoch=EPOCH,
        shard_index=SHARD,
        threshold_context_id=0,
        commitment_proto=b"test-commitment-protobuf",
        num_samples=5,
        num_steps=3,
        quantized_norm=17,
        loss=0.25,
        model_hash="model-v1",
        sketch_seed=b"s" * 32,
    )


def test_settled_prune_is_task_exact_and_unknown_results_retain(tmp_path):
    store = PreparedPayloadStore(str(tmp_path / "prepared"))
    _save_store_payload(store, task_id=41, epoch=7)
    _save_store_payload(store, task_id=42, epoch=7)
    worker = object.__new__(FLWorker)
    worker._prepared_payload_store = store
    worker.chain_client = SimpleNamespace(
        is_task_epoch_settled=lambda task_id, _epoch: True if task_id == 41 else "yes"
    )

    assert worker.prune_settled_prepared_payloads() == 1
    assert store.contribution_contexts() == {(42, 7, 0)}


def test_corrupt_payload_prevents_any_neighbor_prune(tmp_path):
    store = PreparedPayloadStore(str(tmp_path / "prepared"))
    selected = _save_store_payload(store, task_id=41, epoch=7)
    corrupt = _save_store_payload(store, task_id=42, epoch=7)
    chunk = os.path.join(corrupt, "chunks", "00000000.bin")
    with open(chunk, "ab") as handle:
        handle.write(b"corrupt")

    with pytest.raises(PreparedPayloadRecoveryError, match="corrupt state"):
        store.prune_contributions({(41, 7, 0)})
    assert os.path.isdir(selected)
    assert os.path.isdir(corrupt)


def test_retirement_tombstone_is_finished_on_restart(tmp_path):
    directory = tmp_path / "prepared"
    store = PreparedPayloadStore(str(directory))
    path = _save_store_payload(store, task_id=41, epoch=7)
    tombstone = directory / f".retired-{os.path.basename(path)}"
    os.rename(path, tombstone)

    restarted = PreparedPayloadStore(str(directory))
    assert not tombstone.exists()
    assert restarted.contribution_contexts() == set()


def test_prepared_store_rejects_symlink_and_unsafe_file_permissions(tmp_path):
    real = tmp_path / "real"
    real.mkdir(mode=0o700)
    link = tmp_path / "linked"
    link.symlink_to(real, target_is_directory=True)
    with pytest.raises(PreparedPayloadRecoveryError, match="symlink"):
        PreparedPayloadStore(str(link))

    ancestor = tmp_path / "real-ancestor"
    ancestor.mkdir(mode=0o700)
    ancestor_link = tmp_path / "ancestor-link"
    ancestor_link.symlink_to(ancestor, target_is_directory=True)
    with pytest.raises(PreparedPayloadRecoveryError, match="symlink"):
        PreparedPayloadStore(str(ancestor_link / "nested" / "prepared"))

    store = PreparedPayloadStore(str(tmp_path / "prepared"))
    path = _save_store_payload(store, task_id=41, epoch=7)
    manifest = os.path.join(path, "manifest.json")
    os.chmod(manifest, 0o644)
    with pytest.raises(PreparedPayloadRecoveryError, match="mode 0600"):
        store.load_path(path)


def test_initialized_store_rejects_root_swap_and_symlink_replacement(tmp_path):
    directory = tmp_path / "prepared"
    store = PreparedPayloadStore(str(directory))
    _save_store_payload(store, task_id=TASK_ID, epoch=EPOCH)
    original = tmp_path / "prepared-original"
    os.rename(directory, original)

    replacement_target = tmp_path / "replacement-target"
    replacement_target.mkdir(mode=0o700)
    directory.symlink_to(replacement_target, target_is_directory=True)
    with pytest.raises(PreparedPayloadRecoveryError, match="symlink"):
        store.contribution_contexts()
    assert not (replacement_target / ".store.lock").exists()

    directory.unlink()
    directory.mkdir(mode=0o700)
    with pytest.raises(PreparedPayloadRecoveryError, match="identity changed"):
        store.contribution_contexts()


def test_two_store_instances_serialize_monotone_replay_transitions(
    monkeypatch, tmp_path
):
    directory = tmp_path / "prepared"
    first = PreparedPayloadStore(str(directory))
    path = _save_store_payload(first, task_id=TASK_ID, epoch=EPOCH)
    _seal_store_payload(first, path)
    second = PreparedPayloadStore(str(directory))

    entered_replace = threading.Event()
    release_replace = threading.Event()
    original_replace = prepared_payload_module._replace_fsynced
    first_call = True

    def blocking_replace(target, data):
        nonlocal first_call
        if first_call and target.endswith("replay.json"):
            first_call = False
            entered_replace.set()
            assert release_replace.wait(timeout=5)
        return original_replace(target, data)

    monkeypatch.setattr(prepared_payload_module, "_replace_fsynced", blocking_replace)
    errors = []

    def transition(store, state):
        try:
            store.transition_replay(path, state)
        except Exception as exc:  # noqa: BLE001 - asserted below
            errors.append(exc)

    submitting = threading.Thread(target=transition, args=(first, "submitting"))
    committed = threading.Thread(target=transition, args=(second, "committed"))
    submitting.start()
    assert entered_replace.wait(timeout=5)
    committed.start()
    time.sleep(0.05)
    assert committed.is_alive()
    release_replace.set()
    submitting.join(timeout=5)
    committed.join(timeout=5)

    assert not submitting.is_alive()
    assert not committed.is_alive()
    assert errors == []
    recovered = first.load_replay(
        worker_id=WORKER_ID,
        task_id=TASK_ID,
        epoch=EPOCH,
        shard_index=SHARD,
    )
    assert recovered["replay"]["state"] == "committed"


def test_store_file_lock_blocks_a_second_worker_process(tmp_path):
    directory = tmp_path / "prepared"
    store = PreparedPayloadStore(str(directory))
    path = _save_store_payload(store, task_id=TASK_ID, epoch=EPOCH)
    _seal_store_payload(store, path)
    ready = tmp_path / "child-ready"
    done = tmp_path / "child-done"
    script = """import pathlib, sys
from flchain_fl.prepared_payload import PreparedPayloadStore
directory, payload, ready, done = sys.argv[1:]
pathlib.Path(ready).write_bytes(b'ready')
store = PreparedPayloadStore(directory)
store.transition_replay(payload, 'submitting')
pathlib.Path(done).write_bytes(b'done')
"""
    environment = dict(os.environ)
    package_root = str(Path(__file__).resolve().parents[1])
    environment["PYTHONPATH"] = os.pathsep.join(
        filter(None, (package_root, environment.get("PYTHONPATH", "")))
    )

    with store._exclusive():
        child = subprocess.Popen(
            [
                sys.executable,
                "-c",
                script,
                str(directory),
                path,
                str(ready),
                str(done),
            ],
            env=environment,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        deadline = time.monotonic() + 5
        while (
            not ready.exists() and child.poll() is None and time.monotonic() < deadline
        ):
            time.sleep(0.01)
        assert ready.exists()
        assert child.poll() is None
        assert not done.exists()

    stdout, stderr = child.communicate(timeout=5)
    assert child.returncode == 0, (stdout, stderr)
    assert done.read_bytes() == b"done"


def _submitting_journal(monkeypatch, tmp_path):
    _, _, worker, result = _committed_round(monkeypatch, tmp_path)
    path = result.v2_update["prepared_payload_path"]
    journal = Path(path, "replay.json")
    metadata = json.loads(journal.read_bytes())
    metadata["state"] = "submitting"
    metadata.pop("submission_index", None)
    journal.write_bytes(_encode_replay(metadata))
    leaf = {"commitment": {"epoch": EPOCH}, "signature": {"Sr25519": "0x" + "01" * 64}}
    return worker._prepared_payload_store, path, leaf, journal


@pytest.mark.parametrize("subprocesses", [False, True])
def test_batch_retry_serializes_competing_restarts(monkeypatch, tmp_path, subprocesses):
    from concurrent.futures import ThreadPoolExecutor

    store, path, leaf, journal = _submitting_journal(monkeypatch, tmp_path)
    store.bind_batch_leaf(path, leaf, accountant={"steps": 3})
    store.bind_batch_leaf(path, leaf, accountant={"steps": 3})
    with pytest.raises(PreparedPayloadRecoveryError, match="different batch"):
        store.bind_batch_leaf(
            path, dict(leaf, commitment={"epoch": EPOCH + 1}), accountant={"steps": 3}
        )

    def claim(_):
        directory = str(tmp_path / "prepared-payloads")
        if subprocesses:
            child = subprocess.run(
                [
                    sys.executable,
                    "-c",
                    """
import json, sys
from flchain_fl.prepared_payload import PreparedPayloadRecoveryError, PreparedPayloadStore
try:
    PreparedPayloadStore(sys.argv[1]).claim_batch_retry(sys.argv[2], json.loads(sys.argv[3]))
except PreparedPayloadRecoveryError as exc:
    if 'repeat' not in str(exc):
        raise
    sys.exit(42)
""",
                    directory,
                    path,
                    json.dumps(leaf),
                ],
                env=dict(
                    os.environ, PYTHONPATH=str(Path(__file__).resolve().parents[1])
                ),
                capture_output=True,
                timeout=30,
            )
            assert child.returncode in {0, 42}, child.stderr
            return child.returncode == 0
        restarted = PreparedPayloadStore(directory)
        try:
            restarted.claim_batch_retry(path, leaf)
        except PreparedPayloadRecoveryError as exc:
            assert "repeat" in str(exc)
            return False
        return True

    with ThreadPoolExecutor(max_workers=4) as pool:
        assert sum(pool.map(claim, range(4))) == 1
    persisted = json.loads(journal.read_bytes())
    assert persisted["batch_retry_started"] is True
    assert persisted["state"] == "submitting"
    assert persisted["batch_leaf"] == leaf
    store.transition_replay(path, "committed", submission_index="recovered")
    with pytest.raises(PreparedPayloadRecoveryError, match="submitting state"):
        store.bind_batch_leaf(path, leaf, accountant={"steps": 3})


@pytest.mark.parametrize("damage", ["checksum", "untagged", "partial", "marker"])
def test_batch_recovery_parks_damaged_intent(monkeypatch, tmp_path, damage):
    store, path, leaf, journal = _submitting_journal(monkeypatch, tmp_path)
    store.bind_batch_leaf(path, leaf, accountant={"steps": 3})
    data = json.loads(journal.read_bytes())
    if damage == "checksum":
        data["batch_leaf"]["commitment"]["epoch"] += 1
        journal.write_text(json.dumps(data), encoding="utf-8")
    else:
        if damage == "untagged":
            del data["batch_leaf"]
            data["batch_retry_started"] = True
        if damage == "partial":
            del data["batch_leaf"]["signature"]
        if damage == "marker":
            data["batch_retry_started"] = 1
        journal.write_bytes(_encode_replay(data))
    with pytest.raises(PreparedPayloadRecoveryError):
        store.claim_batch_retry(path, leaf)


@pytest.mark.parametrize(
    "case", ["ok", "later", "missing", "fewer-steps", "lower-cost", "no-path"]
)
def test_batch_accounting_floor_is_read_only_across_restart(tmp_path, case):
    from flchain_fl.dp import RDPAccountant

    state_file = tmp_path / "dp.json"
    owner = SimpleNamespace(
        _dp_state_file=str(state_file) if case != "no-path" else None
    )
    paid = RDPAccountant()
    paid.record_steps(5, sigma=1.0)
    snapshot = paid.state_dict()
    if case == "later":
        paid.record_steps(2, sigma=1.0)
    elif case in {"fewer-steps", "lower-cost"}:
        paid = RDPAccountant()
        paid.record_steps(
            4 if case == "fewer-steps" else 5,
            sigma=2.0 if case == "lower-cost" else 1.0,
        )
    if case != "missing":
        paid.save_state(state_file)
    previous = state_file.read_bytes() if state_file.exists() else None
    if case in {"ok", "later"}:
        FLWorker._check_batch_accountant(owner, snapshot, 5)
    else:
        with pytest.raises(ValueError, match="account"):
            FLWorker._check_batch_accountant(owner, snapshot, 5)
    assert (state_file.read_bytes() if state_file.exists() else None) == previous
