from __future__ import annotations

from concurrent import futures
import hashlib
import hmac
from dataclasses import dataclass
import json
import math
import os
import threading
from threading import Lock
import time
from typing import Any

from ._encoding import (
    bytes_to_int as _bytes_to_int,
    int_to_bytes as _int_to_bytes,
    model_hash_bytes as _model_hash_bytes,
    signed_i64_from_bytes as _signed_i64_from_bytes,
)
from .ipfs_client import IPFSClient, LocalFileStorage
from .model_sharding import ModelShard, shard_for_index
from .ops_report import OpsReportWriter
from .payload_manifest import PAYLOAD_PROTOCOL_VERSION, verify_payload_chunk
from .secure_agg import DHMaskingProtocol, reduce_centered
from .sketch import (
    aggregate_sketches,
    derive_signed_coordinates,
    verify_coordinate_opening,
)
from .vector_agg import aggregate_masked_vectors
from .vss_prover import CommitmentBundle, ModProof, ProofContext, PublicParams, RangeProof

try:
    import grpc
except ImportError:  # pragma: no cover - exercised only when grpc is missing
    grpc = None

if grpc is not None:
    from .proto import flchain_pb2, worker_pb2, worker_pb2_grpc
else:  # pragma: no cover - import guard for environments without grpcio
    flchain_pb2 = None
    worker_pb2 = None
    worker_pb2_grpc = None


class _AbortError(Exception):
    """gRPC-shaped abort so the liveness poller can classify the status."""

    def __init__(self, code, details):
        super().__init__(str(details))
        self._code = code
        self._details = details

    def code(self):
        return self._code

    def details(self):
        return str(self._details)


class _LivenessContext:
    """Stand-in gRPC context for lock-free finalize from the liveness poller."""

    def abort(self, code, details):
        raise _AbortError(code, details)


MAX_WORKER_ID_LEN = 128
MAX_WORKERS_PER_EPOCH = int(os.getenv("AGGREGATOR_MAX_WORKERS_PER_EPOCH", "1024"))
MAX_SUBMISSIONS_PER_ROUND = int(os.getenv("AGGREGATOR_MAX_SUBMISSIONS_PER_ROUND", "1024"))
MAX_TASK_ID = 2**64 - 1
MAX_EPOCH = 2**32 - 1
MAX_NUM_SAMPLES = 10_000_000
MAX_TRAIN_STEPS = 1_000_000
MAX_QUANTIZED_NORM = 2**128 - 1
MAX_MODEL_HASH_LEN = 256
MAX_MODEL_CID_LEN = 512
MAX_VECTOR_LENGTH = int(os.getenv("AGGREGATOR_MAX_VECTOR_LENGTH", str(2**32 - 1)))
DEFAULT_MAX_GRPC_MESSAGE_BYTES = int(
    os.getenv("AGGREGATOR_MAX_GRPC_MESSAGE_BYTES", str(4 * 1024 * 1024))
)
# M4 gRPC hardening: per-worker in-flight limits. A single worker may hold at
# most this many chunk records per round, and no single masked chunk may
# exceed this byte budget (independent of the transport-level message limit).
# The gRPC surface is covered by the seeded fuzz pass in
# fl/tests/test_grpc_fuzz.py (descriptor-driven random requests across every
# RPC; invariant = deliberate status codes only, never UNKNOWN/INTERNAL).
DEFAULT_MAX_CHUNKS_PER_WORKER = int(os.getenv("AGGREGATOR_MAX_CHUNKS_PER_WORKER", "4096"))
DEFAULT_MAX_CHUNK_BYTES = int(os.getenv("AGGREGATOR_MAX_CHUNK_BYTES", str(2 * 1024 * 1024)))
# MED-12: GetGlobalModel legacy limit=0 means "whole vector", which exceeds the
# gRPC message limit for large models. Both ends clamp limit=0 to this page
# size so a bounded page is served instead of an unbounded whole-vector reply.
DEFAULT_GLOBAL_MODEL_PAGE_SIZE = int(os.getenv("AGGREGATOR_GLOBAL_MODEL_PAGE_SIZE", "65536"))
# M6 streaming data plane: per-stream frame budget (backpressure — the sync
# server consumes frames serially off a bounded queue; past this budget the
# stream aborts with RESOURCE_EXHAUSTED and the client resumes via
# QueryUpload).
DEFAULT_MAX_STREAM_FRAMES = int(os.getenv("AGGREGATOR_MAX_STREAM_FRAMES", "65536"))
# Bounded upload-session table backing streaming resume support.
DEFAULT_MAX_UPLOAD_SESSIONS = int(os.getenv("AGGREGATOR_MAX_UPLOAD_SESSIONS", "4096"))


@dataclass(slots=True)
class AggregatedResult:
    task_id: int
    weighted_average_quantized_norm: float
    total_samples: int
    num_workers: int
    epoch: int | None = None
    checkpoint_cid: str | None = None
    participant_set_hash: bytes | None = None
    aggregation_transcript_hash: bytes | None = None
    aggregate_sketch: list[int] | None = None


class MixedShardRoundError(ValueError):
    """A shard-range round's survivors span multiple shard windows —
    pairwise masks only cancel over the full survivor sum, so the windows
    cannot be separated and folding would corrupt the global model."""


def _resolve_shard_fold(
    shard_indices: set[int],
    num_shards: int,
    vector_length: int,
    *,
    shard_ranges: bool,
    declared_full: int,
) -> tuple[int | None, int, int]:
    """How a V2 round's mean delta folds into the tracked global vector.

    Returns ``(scatter_shard, tracked_length, fold_offset)``. Shard-range
    mode with a single shard window scatters into the full-length vector;
    a MIXED window set in shard-range mode raises
    :class:`MixedShardRoundError` (previously it silently fell back to a
    semantically wrong whole-vector fold). Without shard-range mode the
    legacy whole-vector fold applies."""
    if shard_ranges and num_shards > 1 and len(shard_indices) > 1:
        raise MixedShardRoundError(
            f"survivors span shard windows {sorted(shard_indices)}"
        )
    if shard_ranges and num_shards > 1 and len(shard_indices) == 1:
        scatter_shard = int(next(iter(shard_indices)))
        tracked_length = declared_full or vector_length * num_shards
        return scatter_shard, tracked_length, scatter_shard * vector_length
    return None, vector_length, 0


def _account_key(account: "str | bytes") -> bytes:
    """Normalise a chain identity to raw public-key bytes for comparison.

    The chain returns ss58 strings; registrations carry raw 32-byte pubkeys.
    Comparing the two renderings as strings silently never matches — the
    exclusion would look like it worked while enforcing nothing — so decode
    when substrate-interface is available, and fall back to the UTF-8 bytes
    of the string only for in-memory doubles that use plain names."""
    if isinstance(account, (bytes, bytearray)):
        return bytes(account)
    text = str(account)
    try:
        from substrateinterface.utils.ss58 import ss58_decode

        return bytes.fromhex(ss58_decode(text))
    except Exception:  # noqa: BLE001 - not ss58 (in-memory worker names)
        return text.encode()


def _cohort_commitment(
    *,
    protocol_version: int,
    task_id: int,
    epoch: int,
    shard_index: int,
    vector_length: int,
    total_chunks: int,
    workers: set[str],
    public_keys: dict[str, bytes],
) -> bytes:
    """Hash the exact pre-commit masking cohort returned to every worker."""

    hasher = hashlib.sha256()
    hasher.update(b"FLCHAIN-MASK-COHORT-V1")
    hasher.update(int(protocol_version).to_bytes(4, "big"))
    hasher.update(int(task_id).to_bytes(8, "big"))
    hasher.update(int(epoch).to_bytes(4, "big"))
    hasher.update(int(shard_index).to_bytes(2, "big"))
    hasher.update(int(vector_length).to_bytes(4, "big"))
    hasher.update(int(total_chunks).to_bytes(4, "big"))
    hasher.update(len(workers).to_bytes(4, "big"))
    for worker_id in sorted(workers):
        encoded = worker_id.encode("ascii")
        public_key = bytes(public_keys[worker_id])
        if len(public_key) != 32:
            raise ValueError("cohort DH public keys must be 32 bytes")
        hasher.update(len(encoded).to_bytes(2, "big"))
        hasher.update(encoded)
        hasher.update(public_key)
    return hasher.digest()


def _runtime_hash32(value: Any, field: str) -> bytes:
    """Decode one hash from substrate-interface/in-memory storage output."""

    if isinstance(value, str):
        try:
            decoded = bytes.fromhex(value.removeprefix("0x"))
        except ValueError as exc:
            raise ValueError(f"on-chain {field} is not valid hex") from exc
    else:
        try:
            decoded = bytes(value)
        except (TypeError, ValueError) as exc:
            raise ValueError(f"on-chain {field} is not bytes") from exc
    if len(decoded) != 32:
        raise ValueError(f"on-chain {field} must be 32 bytes")
    return decoded


def _verified_chunks_bitmap(worker_chunks: dict[int, dict[str, Any]]) -> bytes:
    """Little-bit-order bitmap of Merkle-verified chunk indices."""

    if not worker_chunks:
        return b""
    total = int(next(iter(worker_chunks.values())).get("total_chunks", 0))
    if total <= 0:
        return b""
    bitmap = bytearray((total + 7) // 8)
    for index in worker_chunks:
        if 0 <= int(index) < total:
            bitmap[int(index) // 8] |= 1 << (int(index) % 8)
    return bytes(bitmap)


@dataclass(slots=True)
class RegisteredWorker:
    worker_id: str
    epoch: int
    capability: dict[str, Any]
    assignment_index: int
    # On-chain identity supplied at registration (e.g. sr25519 pubkey). When
    # non-empty this is the expected `proof_worker` for this worker_id; empty
    # falls back to deriving it from worker_id (in-memory backend).
    chain_pubkey: bytes = b""
    # The shard the worker declared at registration (its ON-CHAIN scheduler
    # assignment). When set, coordination checks expect THIS shard instead of
    # the aggregator's registration-order guess — the two orderings disagree
    # on multi-worker deployments. None = legacy registration-order mode.
    declared_shard: int | None = None


class SecureAggregator:
    def __init__(
        self,
        *,
        checkpoint_store: Any | None = None,
        checkpoint_retention: int = 5,
        pin_checkpoints: bool = True,
        secure_agg_protocol: str = "dh",
        max_submissions_per_round: int = MAX_SUBMISSIONS_PER_ROUND,
        object_store: Any | None = None,
        object_store_keep_last: int | None = None,
        ops_report: OpsReportWriter | None = None,
    ) -> None:
        self._checkpoint_store = checkpoint_store
        self._checkpoint_retention = checkpoint_retention
        self._pin_checkpoints = pin_checkpoints
        self._secure_agg_protocol = _select_secure_agg_protocol(secure_agg_protocol)
        self._max_submissions_per_round = max(1, int(max_submissions_per_round))
        self._checkpoint_history: dict[int, dict[int, str]] = {}
        self._checkpoint_lock = Lock()
        # M6 dual-layer DA: optional S3-compatible/local mirror of every
        # persisted checkpoint (second replica beside IPFS/local CID store).
        # Canonical checkpoints keep the newest N mirror objects
        # (FLCHAIN_CHECKPOINT_KEEP_LAST), retention-window permitting.
        self._object_store = object_store
        self._object_store_keep_last = int(
            object_store_keep_last
            if object_store_keep_last is not None
            else os.getenv("FLCHAIN_CHECKPOINT_KEEP_LAST", "5")
        )
        self._ops_report = ops_report or OpsReportWriter.from_env("aggregator")

    @property
    def ops_report(self) -> OpsReportWriter:
        return self._ops_report

    def aggregate(
        self,
        task_id: int,
        submissions: list[dict],
        *,
        epoch: int | None = None,
        model_state: dict[str, Any] | None = None,
        metadata: dict[str, Any] | None = None,
        persist_checkpoint: bool | None = None,
    ) -> AggregatedResult:
        _validate_uint_range(task_id, "task_id", 0, MAX_TASK_ID)
        if epoch is not None:
            _validate_uint_range(epoch, "epoch", 0, MAX_EPOCH)
        submissions = self._validate_submissions(submissions)
        if not submissions:
            result = AggregatedResult(
                task_id=task_id,
                weighted_average_quantized_norm=0.0,
                total_samples=0,
                num_workers=0,
                epoch=epoch,
            )
            if self._should_persist_checkpoint(epoch, persist_checkpoint):
                result.checkpoint_cid = self.persist_checkpoint(
                    task_id=task_id,
                    epoch=epoch or 0,
                    submissions=submissions,
                    result=result,
                    model_state=model_state,
                    metadata=metadata,
                )
            return result

        if all("masked_norm" in submission for submission in submissions):
            # Masks cancel modulo 2^k; reduce the survivor sum back into the
            # centered signed range before interpreting it as the true total.
            total_weighted_norm = reduce_centered(
                sum(int(submission["masked_norm"]) for submission in submissions)
            )
            total_samples = sum(int(submission["num_samples"]) for submission in submissions)
        else:
            total_weighted_norm = sum(
                int(submission["quantized_norm"]) * int(submission["num_samples"])
                for submission in submissions
            )
            total_samples = sum(int(submission["num_samples"]) for submission in submissions)

        average = total_weighted_norm / total_samples if total_samples else 0.0
        result = AggregatedResult(
            task_id=task_id,
            weighted_average_quantized_norm=average,
            total_samples=total_samples,
            num_workers=len(submissions),
            epoch=epoch,
        )
        if self._should_persist_checkpoint(epoch, persist_checkpoint):
            result.checkpoint_cid = self.persist_checkpoint(
                task_id=task_id,
                epoch=epoch or 0,
                submissions=submissions,
                result=result,
                model_state=model_state,
                metadata=metadata,
            )
        return result

    def _validate_submissions(self, submissions: list[dict]) -> list[dict[str, Any]]:
        if len(submissions) > self._max_submissions_per_round:
            raise ValueError("round submission limit exceeded")

        seen_workers: set[str] = set()
        masked_mode: bool | None = None
        validated: list[dict[str, Any]] = []
        for submission in submissions:
            if not isinstance(submission, dict):
                raise TypeError("submission must be a mapping")
            worker_id = str(submission.get("worker_id", ""))
            _validate_worker_id_value(worker_id)
            if worker_id in seen_workers:
                raise ValueError(f"duplicate submission for worker {worker_id}")
            seen_workers.add(worker_id)

            num_samples = _validate_uint_range(
                submission.get("num_samples"),
                "num_samples",
                1,
                MAX_NUM_SAMPLES,
            )
            has_masked_norm = "masked_norm" in submission
            if masked_mode is None:
                masked_mode = has_masked_norm
            elif masked_mode != has_masked_norm:
                raise ValueError("cannot mix masked and unmasked submissions in one aggregate")

            normalized = dict(submission)
            normalized["worker_id"] = worker_id
            normalized["num_samples"] = num_samples
            if has_masked_norm:
                normalized["masked_norm"] = _validate_int_range(
                    submission.get("masked_norm"),
                    "masked_norm",
                    -(2**63),
                    2**63 - 1,
                )
            else:
                normalized["quantized_norm"] = _validate_uint_range(
                    submission.get("quantized_norm"),
                    "quantized_norm",
                    0,
                    MAX_QUANTIZED_NORM,
                )
            validated.append(normalized)
        return validated

    def persist_checkpoint(
        self,
        *,
        task_id: int,
        epoch: int,
        submissions: list[dict[str, Any]],
        result: AggregatedResult,
        model_state: dict[str, Any] | None = None,
        metadata: dict[str, Any] | None = None,
    ) -> str:
        if self._checkpoint_store is None:
            raise RuntimeError("checkpoint persistence is not configured")
        _validate_uint_range(task_id, "task_id", 0, MAX_TASK_ID)
        _validate_uint_range(epoch, "epoch", 0, MAX_EPOCH)
        submissions = self._validate_submissions(submissions)

        checkpoint = {
            "task_id": task_id,
            "epoch": epoch,
            "created_at": int(time.time()),
            "aggregated_result": {
                "weighted_average_quantized_norm": result.weighted_average_quantized_norm,
                "total_samples": result.total_samples,
                "num_workers": result.num_workers,
            },
            "model_state": model_state or {},
            "metadata": metadata or {},
            "submissions": [
                {
                    "worker_id": submission.get("worker_id"),
                    "epoch": int(submission.get("epoch", epoch)),
                    "num_samples": int(submission.get("num_samples", 0)),
                    "quantized_norm": int(submission.get("quantized_norm", 0)),
                    "masked_norm": int(submission.get("masked_norm", 0))
                    if "masked_norm" in submission
                    else None,
                }
                for submission in submissions
            ],
        }
        checkpoint_backend = _storage_backend_name(self._checkpoint_store)
        checkpoint_metric = f"aggregator:checkpoint:{checkpoint_backend}"
        try:
            cid = self._checkpoint_store.upload_checkpoint(checkpoint)
            if self._pin_checkpoints and hasattr(self._checkpoint_store, "pin"):
                self._checkpoint_store.pin(cid)
        except Exception:
            self._record_store_availability(checkpoint_metric, False)
            raise
        self._record_store_availability(checkpoint_metric, True)
        self._mirror_checkpoint_to_object_store(task_id, epoch, checkpoint, cid)

        with self._checkpoint_lock:
            per_task = self._checkpoint_history.setdefault(task_id, {})
            previous = per_task.get(epoch)
            per_task[epoch] = cid
            if previous and previous != cid and hasattr(self._checkpoint_store, "unpin"):
                self._checkpoint_store.unpin(previous)
            self._enforce_checkpoint_retention_locked(task_id)
        return cid

    def _mirror_checkpoint_to_object_store(
        self, task_id: int, epoch: int, checkpoint: dict[str, Any], cid: str
    ) -> None:
        """Second DA replica: mirror the canonical-JSON checkpoint into the
        configured object store and prune to the newest N (retention-window
        permitting). Never fails the round."""
        if self._object_store is None:
            return
        backend = _storage_backend_name(self._object_store)
        mirror_metric = f"aggregator:mirror:{backend}"
        try:
            from .ipfs_client import _encode_checkpoint  # canonical JSON bytes

            payload = _encode_checkpoint({**checkpoint, "cid": cid})
            prefix = f"checkpoints/task-{int(task_id)}/"
            self._object_store.put(f"{prefix}epoch-{int(epoch):010d}.json", payload)
            if self._object_store_keep_last > 0 and hasattr(
                self._object_store, "prune_prefix_keep_last"
            ):
                self._object_store.prune_prefix_keep_last(
                    prefix, self._object_store_keep_last
                )
            self._record_store_availability(mirror_metric, True)
        except Exception as exc:  # noqa: BLE001 - DA mirror must not fail rounds
            self._record_store_availability(mirror_metric, False)
            print(
                json.dumps(
                    {"event": "checkpoint_mirror_failed", "error": str(exc)[:200]}
                ),
                flush=True,
            )

    def load_checkpoint(self, cid: str) -> dict[str, Any]:
        if self._checkpoint_store is None:
            raise RuntimeError("checkpoint persistence is not configured")
        backend = _storage_backend_name(self._checkpoint_store)
        checkpoint_metric = f"aggregator:checkpoint:{backend}"
        try:
            checkpoint = self._checkpoint_store.download_checkpoint(cid)
        except Exception:
            self._ops_report.set_gauge("checkpoint_recovery_success", 0)
            self._record_store_availability(checkpoint_metric, False)
            raise
        self._ops_report.set_gauge("checkpoint_recovery_success", 1)
        self._record_store_availability(checkpoint_metric, True)
        return checkpoint

    def _record_store_availability(
        self,
        metric_label: str,
        operation_succeeded: bool,
    ) -> None:
        # Record the actual application operation. A shallow health probe must
        # not turn a failed upload/download into a healthy signal (for example,
        # S3 HeadBucket may succeed while PutObject is denied).
        self._ops_report.set_mapping_value(
            "object_store_available", metric_label, int(operation_succeeded)
        )

    def latest_checkpoint_cid(self, task_id: int) -> str | None:
        with self._checkpoint_lock:
            per_task = self._checkpoint_history.get(task_id, {})
            if not per_task:
                return None
            latest_epoch = max(per_task)
            return per_task[latest_epoch]

    def checkpoint_history(self, task_id: int) -> dict[int, str]:
        with self._checkpoint_lock:
            return dict(self._checkpoint_history.get(task_id, {}))

    def _should_persist_checkpoint(
        self,
        epoch: int | None,
        persist_checkpoint: bool | None,
    ) -> bool:
        if self._checkpoint_store is None:
            return False
        if persist_checkpoint is not None:
            return persist_checkpoint
        return epoch is not None

    def _enforce_checkpoint_retention_locked(self, task_id: int) -> None:
        if self._checkpoint_retention <= 0:
            return

        per_task = self._checkpoint_history.get(task_id)
        if not per_task or len(per_task) <= self._checkpoint_retention:
            return

        keep_epochs = sorted(per_task.keys(), reverse=True)[: self._checkpoint_retention]
        keep = set(keep_epochs)
        stale_epochs = [epoch for epoch in list(per_task) if epoch not in keep]
        for epoch in stale_epochs:
            cid = per_task.pop(epoch)
            if hasattr(self._checkpoint_store, "unpin"):
                self._checkpoint_store.unpin(cid)


class AggregatorWorkerService(worker_pb2_grpc.WorkerServiceServicer if worker_pb2_grpc else object):
    """In-process gRPC service for worker registration and submission."""

    def __init__(
        self,
        public_params: PublicParams | None = None,
        min_steps: int = 50,
        *,
        secure_aggregator: SecureAggregator | None = None,
        session_retention_epochs: int = 2,
        model_layers: int = 0,
        model_cid: str = "",
        secure_agg_protocol: str = "dh",
        auth_token: str | None = None,
        v2_vector_length: int | None = None,
        v2_sketch_dim: int = 128,
        v2_int_bytes: int = 16,
        v2_quantization_bits: int = 24,
        v2_round_deadline_seconds: float | None = None,
        v2_round_abort_seconds: float | None = None,
        receipt_signer: Any | None = None,
        max_chunks_per_worker: int = DEFAULT_MAX_CHUNKS_PER_WORKER,
        max_chunk_bytes: int = DEFAULT_MAX_CHUNK_BYTES,
        state_file: str | None = None,
        chain_reader: Any | None = None,
        require_payload_commitment: bool | None = None,
    ) -> None:
        self.public_params = public_params or PublicParams.demo((59, 61, 67, 71))
        # Fail at construction for every call path, not only the CLI path
        # that loaded a params JSON file: the proof verifier below mirrors the
        # on-chain verifier and assumes structurally valid public parameters.
        self.public_params.validate(
            allow_insecure_demo=self.public_params.is_demo()
        )
        #: Path the accumulated V2 global model is persisted to after every
        #: fold (AGGREGATOR_STATE_FILE). Without it a restarted aggregator
        #: silently resets rounds_aggregated to 0 and loses the tracked
        #: mean delta — a single point of failure for the whole federation.
        self._state_file = str(state_file) if state_file else None
        self.min_steps = _validate_uint_range(min_steps, "min_steps", 1, MAX_TRAIN_STEPS)
        self._secure_agg_protocol = _select_secure_agg_protocol(secure_agg_protocol)
        self._secure_aggregator = secure_aggregator or SecureAggregator(
            secure_agg_protocol=self._secure_agg_protocol,
        )
        self._ops_report = self._secure_aggregator.ops_report
        self._ops_started_at = time.monotonic()
        self._ops_window_started_at = self._ops_started_at
        self._ops_window_chunk_bytes = 0
        self._ops_last_chunk_report_at: float | None = None
        self._ops_report_interval_seconds = max(
            0.1,
            float(os.getenv("FLCHAIN_OPS_REPORT_INTERVAL_SECONDS", "5")),
        )
        self._session_retention_epochs = max(1, session_retention_epochs)
        self._model_layers = max(0, model_layers)
        if len(model_cid) > MAX_MODEL_CID_LEN:
            raise ValueError("model_cid is too long")
        self._model_cid = model_cid
        self._v2_vector_length = (
            None
            if v2_vector_length is None
            else _validate_uint_range(v2_vector_length, "v2_vector_length", 1, MAX_VECTOR_LENGTH)
        )
        self._v2_sketch_dim = _validate_uint_range(v2_sketch_dim, "v2_sketch_dim", 1, 1_000_000)
        self._v2_int_bytes = _validate_uint_range(v2_int_bytes, "v2_int_bytes", 1, 64)
        self._v2_quantization_bits = _validate_uint_range(
            v2_quantization_bits, "v2_quantization_bits", 1, 64
        )
        self._auth_token = auth_token or os.getenv("AGGREGATOR_AUTH_TOKEN")
        # M4 signed receipts: an object with `.sign(bytes) -> bytes` and a
        # 32-byte `.public_key` (a substrateinterface Keypair satisfies
        # both). When None, responses carry no receipt fields.
        self._receipt_signer = receipt_signer
        # On-chain (round_id, attempt) the receipts are bound to, per
        # (task, shard) — per-shard rounds phase 5: a shard-partitioned
        # data plane issues each worker receipts against ITS shard's round.
        # Fed by `set_receipt_context` — either from the chain-backed
        # refresher started in `main()` (production: the aggregator polls
        # Aggregation.Rounds for every task it has seen) or directly by an
        # in-process driver like run_experiment.
        #
        # This MUST track the live round: a receipt signed with (0, 0) while
        # the chain round is (3, 1) hashes to a different digest, so the
        # on-chain SelectiveOmission challenge that the receipt exists to
        # support can never verify — the worker's evidence is worthless
        # exactly when it needs it.
        self._receipt_context: dict[tuple[int, int], tuple[int, int]] = {}
        #: S6b: (task, shard) -> (known, {chain account key}). `known=False`
        #: means the chain has not published a verdict for this round yet.
        self._round_exclusion: dict[tuple[int, int], tuple[bool, set[bytes]]] = {}
        # S6b enforcement is OPT-IN: without a chain-backed refresher feeding
        # `set_round_exclusion`, every round would look like "verdict missing"
        # and stall for `_exclusion_wait_seconds` before folding anyway.
        self._enforce_exclusion = (
            os.getenv("AGGREGATOR_ENFORCE_EXCLUSION", "0").strip() == "1"
        )
        self._exclusion_wait_seconds = float(
            os.getenv("AGGREGATOR_EXCLUSION_WAIT_SECONDS", "45") or 45
        )
        # Tasks seen in registrations — the refresher's poll set.
        self._receipt_context_tasks: set[int] = set()
        self._max_chunks_per_worker = max(1, int(max_chunks_per_worker))
        self._max_chunk_bytes = max(1, int(max_chunk_bytes))
        self._chain_reader = chain_reader
        production = (
            os.getenv("FLCHAIN_DEPLOYMENT_MODE", "local").strip().lower()
            == "production"
        )
        self._require_payload_commitment = (
            production
            if require_payload_commitment is None
            else bool(require_payload_commitment)
        )
        self._lock = Lock()
        self._max_seen_epoch = -1
        self._workers_by_epoch: dict[int, dict[str, RegisteredWorker]] = {}
        self._submissions_by_round: dict[tuple[int, int], dict[str, dict[str, Any]]] = {}
        self._chunks_by_round: dict[tuple[int, int], dict[str, dict[int, dict[str, Any]]]] = {}
        self._sketch_openings_by_round: dict[tuple[int, int], dict[str, dict[str, Any]]] = {}
        self._public_keys_by_epoch: dict[int, dict[str, bytes]] = {}
        self._unmask_commitments_by_round: dict[tuple[int, int], dict[str, dict[str, bytes]]] = {}
        # First accepted DH submission freezes the epoch's masking cohort so
        # a later registrant cannot expand pairwise masks (Codex P1).
        self._frozen_mask_cohort: dict[tuple[int, int], set[str]] = {}
        # FL-005: vector masking must be frozen *before* the chain commitment
        # is built.  Entries bind the exact task/epoch/shard, dimensions,
        # protocol version and DH keys returned by PrepareVectorUpload.
        self._prepared_vector_cohorts: dict[
            tuple[int, int, int], dict[str, Any]
        ] = {}
        self._verified_payload_bindings: dict[
            tuple[int, int, int, str], dict[str, Any]
        ] = {}
        self._unmask_shares_by_round: dict[tuple[int, int], dict[str, dict[str, int]]] = {}
        # V2 closed loop: delayed shared sketch seed per round, and the running
        # global model state per task (accumulated mean delta over rounds).
        self._round_seed_by_round: dict[tuple[int, int], bytes] = {}
        self._v2_round_results: dict[tuple[int, int], dict[str, Any]] = {}
        # V2 dropout recovery: rounds tolerate workers vanishing before their
        # chunks complete (or before opening) when a deadline is configured.
        # The survivor set freezes when the seed is fixed; survivors reveal the
        # signed mask streams they applied vs dropped peers so the uncancelled
        # masks can be subtracted from the aggregate.
        self._v2_round_deadline_seconds = (
            None if v2_round_deadline_seconds is None else max(0.0, float(v2_round_deadline_seconds))
        )
        self._v2_first_chunk_at: dict[tuple[int, int], float] = {}
        self._v2_seed_fixed_at: dict[tuple[int, int], float] = {}
        # When the first dropout is recorded, reveal obligations start. The
        # opening/reveal hard cap is measured from this instant (or from seed
        # fixation when workers were already dropped at seed time).
        self._v2_reveal_phase_at: dict[tuple[int, int], float] = {}
        self._v2_survivors_by_round: dict[tuple[int, int], set[str]] = {}
        self._v2_dropped_by_round: dict[tuple[int, int], set[str]] = {}
        # owner -> peer -> H(signed stream contribution), precommitted on chunk 0
        self._v2_stream_hashes_by_round: dict[tuple[int, int], dict[str, dict[str, bytes]]] = {}
        # (survivor, dropped) -> raw encoded signed stream (hash-verified)
        self._v2_unmask_streams_by_round: dict[tuple[int, int], dict[tuple[str, str], bytes]] = {}
        # Finalize is split into a lock-held snapshot collection and a
        # lock-free aggregation/fold so a large round's heavy numpy work
        # (chunk reassembly, sketch audit, state persistence) never blocks
        # the service lock. The snapshot is collected under ``self._lock``;
        # ``_run_pending_finalize`` executes it under ``self._finalize_lock``
        # so two RPC threads cannot double-finalize the same round.
        self._pending_finalize: dict[tuple[int, int], dict[str, Any]] = {}
        self._finalize_lock = Lock()
        self._liveness_stop: threading.Event | None = None
        self._liveness_thread: threading.Thread | None = None
        # Hard cap on how long a below-quorum round waits for stragglers
        # before it is abandoned and its state reclaimed
        # (AGGREGATOR_ROUND_ABORT_SECONDS).
        if v2_round_abort_seconds is None:
            abort_raw = os.getenv("AGGREGATOR_ROUND_ABORT_SECONDS", "600") or "600"
            self._v2_round_abort_seconds = max(0.0, float(abort_raw))
        else:
            self._v2_round_abort_seconds = max(0.0, float(v2_round_abort_seconds))
        # One aggregator instance serves one model architecture (model_cid is
        # fixed at construction), so the accumulated global state is a single
        # record even when on-chain tasks rotate per round. Restored from the
        # state file (if any) so restarts do not lose the federation's model.
        self._global_model: dict[str, Any] | None = self._load_global_model_state()

    def _load_global_model_state(self) -> dict[str, Any] | None:
        """Best-effort reload of the accumulated V2 global model."""
        if not self._state_file:
            return None
        try:
            with open(self._state_file, encoding="utf-8") as handle:
                raw = json.load(handle)
            state = {
                "rounds": int(raw["rounds"]),
                "vector_length": int(raw["vector_length"]),
                "delta": [float(x) for x in raw["delta"]],
            }
            if state["rounds"] < 0 or len(state["delta"]) != state["vector_length"]:
                raise ValueError("inconsistent global-model state")
            if not all(math.isfinite(value) for value in state["delta"]):
                raise ValueError("global-model state contains non-finite delta values")
        except FileNotFoundError:
            return None
        except Exception as exc:  # noqa: BLE001 - corrupt state must not brick startup
            print(
                json.dumps(
                    {
                        "event": "aggregator_state_load_error",
                        "state_file": self._state_file,
                        "error": str(exc)[:200],
                    }
                ),
                flush=True,
            )
            return None
        print(
            json.dumps(
                {
                    "event": "aggregator_global_model_restored",
                    "rounds": state["rounds"],
                    "vector_length": state["vector_length"],
                }
            ),
            flush=True,
        )
        return state

    def _persist_global_model_locked(self) -> None:
        """Atomically persist the accumulated global model (call under
        ``self._lock`` right after a fold). Failures are logged and
        re-raised so the caller can roll back the in-memory fold."""
        if not self._state_file or self._global_model is None:
            return
        try:
            parent = os.path.dirname(os.path.abspath(self._state_file))
            os.makedirs(parent, exist_ok=True)
            tmp_path = f"{self._state_file}.tmp"
            with open(tmp_path, "w", encoding="utf-8") as handle:
                json.dump(
                    {
                        "rounds": int(self._global_model["rounds"]),
                        "vector_length": int(self._global_model["vector_length"]),
                        "delta": [float(x) for x in self._global_model["delta"]],
                    },
                    handle,
                )
            os.replace(tmp_path, self._state_file)
        except Exception as exc:  # noqa: BLE001
            print(
                json.dumps(
                    {
                        "event": "aggregator_state_persist_error",
                        "state_file": self._state_file,
                        "error": str(exc)[:200],
                    }
                ),
                flush=True,
            )
            raise

    # === M4 signed receipts ================================================

    def set_receipt_context(
        self, task_id: int, round_id: int, attempt: int, *, shard_index: int = 0
    ) -> None:
        """Bind future receipts for ``(task_id, shard_index)`` to the
        on-chain aggregation round attempt (called by the operator/
        experiment loop when the chain round opens; per-shard rounds bind
        each shard's context independently)."""
        with self._lock:
            key = (int(task_id), int(shard_index))
            new_ctx = (int(round_id), int(attempt))
            previous = self._receipt_context.get(key)
            self._receipt_context[key] = new_ctx
            # A new on-chain attempt must drop the previous attempt's abort
            # tombstone so workers can upload again (Codex P1).
            if previous is not None and previous != new_ctx:
                self._clear_abandoned_results_locked(int(task_id))

    def receipt_context_tasks(self) -> set[int]:
        """Task ids this server has seen registrations for — the set the
        chain-backed receipt-context refresher polls."""
        with self._lock:
            return {int(task_id) for task_id in self._receipt_context_tasks}

    def set_chain_reader(self, chain_reader: Any) -> None:
        """Attach the finalized chain reader used by payload admission.

        This exists for embedded/in-memory drivers. Production passes the
        reader at construction so no upload can race server startup.
        """

        if chain_reader is None:
            raise ValueError("chain_reader must not be None")
        with self._lock:
            self._chain_reader = chain_reader

    def _resolve_chain_payload_commitment(
        self,
        *,
        task_id: int,
        worker_identity: bytes,
        epoch: int,
        shard_index: int,
        context,
    ) -> dict[str, Any] | None:
        reader = self._chain_reader
        if reader is None:
            if self._require_payload_commitment:
                context.abort(
                    grpc.StatusCode.UNAVAILABLE,
                    "authoritative chain payload resolver is unavailable",
                )
            return None
        resolver = getattr(reader, "get_vector_commitment", None)
        if not callable(resolver):
            context.abort(
                grpc.StatusCode.UNAVAILABLE,
                "chain reader has no exact vector commitment resolver",
            )
        try:
            record = resolver(
                int(task_id),
                bytes(worker_identity),
                int(epoch),
                int(shard_index),
            )
        except Exception as exc:  # noqa: BLE001 - infrastructure => retry/abstain
            context.abort(
                grpc.StatusCode.UNAVAILABLE,
                f"authoritative chain commitment lookup failed: {str(exc)[:160]}",
            )
        if record is None:
            context.abort(
                grpc.StatusCode.FAILED_PRECONDITION,
                "no finalized on-chain vector commitment exists for this upload",
            )
        if not isinstance(record, dict):
            try:
                record = dict(record)
            except Exception:  # noqa: BLE001
                context.abort(
                    grpc.StatusCode.UNAVAILABLE,
                    "chain commitment resolver returned malformed storage data",
                )
        return record

    @staticmethod
    def _validate_chain_payload_binding(request, record: dict[str, Any], context) -> bytes:
        try:
            vector_meta = record.get("vector_meta")
            if vector_meta is None:
                raise ValueError("vector_meta is absent")
            if not isinstance(vector_meta, dict):
                vector_meta = dict(vector_meta)
            chain_root = _runtime_hash32(
                vector_meta.get("payload_root"), "vector_meta.payload_root"
            )
            chain_update_root = _runtime_hash32(
                record.get("update_root"), "update_root"
            )
            masked_payload_hash = _runtime_hash32(
                record.get("masked_payload_hash"), "masked_payload_hash"
            )
            if chain_root != bytes(request.payload_root):
                raise ValueError("payload_root differs from the on-chain commitment")
            if chain_update_root != bytes(request.commitment_ref):
                raise ValueError("commitment_ref differs from on-chain update_root")
            if int(vector_meta.get("chunk_count", 0)) != int(request.total_chunks):
                raise ValueError("total_chunks differs from the on-chain commitment")
            if int(vector_meta.get("vector_len", 0)) != int(request.vector_length):
                raise ValueError("vector_length differs from the on-chain commitment")
        except (TypeError, ValueError, KeyError) as exc:
            context.abort(grpc.StatusCode.FAILED_PRECONDITION, str(exc))
        return masked_payload_hash

    # === S6b enforced exclusion ============================================

    def set_round_exclusion(
        self,
        task_id: int,
        accounts: "list[str] | list[bytes]",
        *,
        shard_index: int = 0,
        known: bool = True,
    ) -> None:
        """Publish S6a's on-chain exclusion set for ``(task, shard)``.

        Written by the chain-backed refresher OUTSIDE the service lock: the
        seed-fixing path reads this cache with a plain dict lookup, because
        an RPC under ``self._lock`` would serialise the entire data plane.

        ``known=False`` records "the chain has not decided yet", which is
        NOT the same as an empty exclusion set — the difference decides
        whether the aggregator waits or folds."""
        with self._lock:
            self._round_exclusion[(int(task_id), int(shard_index))] = (
                bool(known),
                {_account_key(account) for account in accounts},
            )

    def _excluded_worker_ids_locked(
        self, task_id: int, epoch: int, workers: dict[str, RegisteredWorker]
    ) -> "tuple[bool, set[str]]":
        """Map the cached chain exclusion onto this round's worker ids.

        Returns ``(known, worker_ids)``. The chain names ACCOUNTS and the
        data plane names gRPC worker_ids; the join is the registration's
        ``chain_pubkey``. A worker that registered no chain pubkey can never
        be matched, so it is never excluded — stated rather than silently
        tolerated, because it is a real enforcement hole on any deployment
        that skips pubkey registration.

        Exclusion is per-SHARD on chain, so each worker is looked up under
        the shard it declared; an all-shards barrier is implicit in reading
        every participating shard's entry before deciding."""
        shards = {self._expected_shard_for(record) for record in workers.values()}
        known = True
        excluded_accounts: set[bytes] = set()
        for shard in sorted(shards):
            entry = self._round_exclusion.get((int(task_id), int(shard)))
            if entry is None or not entry[0]:
                known = False  # this shard has not reported — barrier not met
                continue
            excluded_accounts |= entry[1]
        if not excluded_accounts:
            return known, set()
        matched: set[str] = set()
        for worker_id, record in workers.items():
            pubkey = bytes(getattr(record, "chain_pubkey", b"") or b"")
            if pubkey and _account_key(pubkey) in excluded_accounts:
                matched.add(worker_id)
        return known, matched

    def _receipt_fields(
        self,
        *,
        worker_record: RegisteredWorker,
        task_id: int,
        scope: int,
        index: int,
        payload_hash: bytes,
        payload_root: bytes | None = None,
        protocol_version: int | None = None,
        receipt_shard_index: int | None = None,
    ) -> dict[str, Any]:
        """Receipt response fields for one accepted submission (empty when
        no signing key is configured or the worker registered no chain
        pubkey — receipts bind chain identities, not gRPC worker_ids)."""
        signer = self._receipt_signer
        pubkey = bytes(worker_record.chain_pubkey or b"")
        if signer is None or len(pubkey) != 32:
            return {}
        from .receipts import receipt_digest, receipt_digest_v3

        # Per-shard rounds (phase 5): a shard-partitioned data plane binds
        # each worker's receipts to ITS shard's chain round; a task-scoped
        # data plane stays on the legacy shard-0 round for everyone.
        shard_index = (
            int(receipt_shard_index)
            if receipt_shard_index is not None
            else (
                self._expected_shard_for(worker_record)
                if self._shard_partitioned()
                else 0
            )
        )
        round_id, attempt = self._receipt_context.get(
            (int(task_id), int(shard_index)), (0, 0)
        )
        if payload_root is not None or protocol_version is not None:
            if payload_root is None or protocol_version is None:
                return {}
            digest = receipt_digest_v3(
                int(protocol_version),
                pubkey,
                int(task_id),
                int(shard_index),
                round_id,
                attempt,
                scope,
                bytes(payload_root),
                int(index),
                bytes(payload_hash),
            )
        else:
            digest = receipt_digest(
                pubkey,
                int(task_id),
                round_id,
                attempt,
                scope,
                index,
                bytes(payload_hash),
                shard_index=int(shard_index),
            )
        try:
            signature = bytes(signer.sign(digest))
            signer_pub = bytes(signer.public_key)
        except Exception:  # pragma: no cover - defensive: never fail a submit
            return {}
        fields = {
            "receipt_signature": signature,
            "receipt_signer": signer_pub,
            "receipt_round_id": round_id,
            "receipt_attempt": attempt,
            "receipt_shard_index": int(shard_index),
        }
        return fields

    def chunk_receipts_for(
        self, *, worker_id: str, task_id: int, epoch: int
    ) -> list[dict[str, Any]]:
        """Signed receipts for EVERY chunk currently stored for this worker's
        (task, epoch) round vector, ordered by chunk_index.

        The streaming plane needs this because an aborted stream never
        returns its ``UploadAck``: receipts for chunks that landed before the
        abort would otherwise be lost, so the resume stream's ack (and
        ``QueryUpload``) re-derive them here. Receipts are re-signed against
        the CURRENT receipt context — same binding rules as the unary path.
        Empty when no signing key is configured, the worker registered no
        chain pubkey, or the worker/round is unknown."""
        with self._lock:
            workers = self._workers_by_epoch.get(int(epoch), {})
            worker_record = workers.get(worker_id)
            if worker_record is None:
                return []
            worker_chunks = self._chunks_by_round.get(
                (int(task_id), int(epoch)), {}
            ).get(worker_id, {})
            receipts: list[dict[str, Any]] = []
            for index in sorted(worker_chunks):
                payload_hash = bytes(worker_chunks[index]["payload_hash"])
                fields = self._receipt_fields(
                    worker_record=worker_record,
                    task_id=int(task_id),
                    scope=0,  # receipts.SCOPE_CHUNK
                    index=int(index),
                    payload_hash=payload_hash,
                    payload_root=bytes(worker_chunks[index]["payload_root"]),
                    protocol_version=int(worker_chunks[index]["protocol_version"]),
                    receipt_shard_index=int(worker_chunks[index]["shard_index"]),
                )
                if not fields:
                    return []
                receipts.append(
                    {
                        "chunk_index": int(index),
                        "payload_hash": payload_hash,
                        "payload_root": bytes(worker_chunks[index]["payload_root"]),
                        "protocol_version": int(
                            worker_chunks[index]["protocol_version"]
                        ),
                        **fields,
                    }
                )
            return receipts

    def chunk_upload_progress(
        self, *, worker_id: str, task_id: int, epoch: int
    ) -> tuple[bytes, int, bytes]:
        """Root, protocol version and verified bitmap for resume responses."""

        with self._lock:
            worker_chunks = self._chunks_by_round.get(
                (int(task_id), int(epoch)), {}
            ).get(worker_id, {})
            if not worker_chunks:
                return b"", 0, b""
            sample = next(iter(worker_chunks.values()))
            return (
                bytes(sample["payload_root"]),
                int(sample["protocol_version"]),
                _verified_chunks_bitmap(worker_chunks),
            )

    def Register(self, request, context):  # noqa: N802
        self._authorize(context)
        _validate_worker_id(request.worker_id, context)
        _validate_uint_range(request.epoch, "epoch", 0, MAX_EPOCH, context)
        cap = request.capability
        if cap.gpu_memory_gb < 0 or cap.gpu_memory_gb > 1024:
            context.abort(grpc.StatusCode.INVALID_ARGUMENT, "gpu_memory_gb out of range [0, 1024]")
        if cap.bandwidth_mbps < 0 or cap.bandwidth_mbps > 1_000_000:
            context.abort(grpc.StatusCode.INVALID_ARGUMENT, "bandwidth_mbps out of range")
        if cap.reliability_bps < 0 or cap.reliability_bps > 10_000:
            context.abort(grpc.StatusCode.INVALID_ARGUMENT, "reliability_bps out of range [0, 10000]")
        if cap.max_concurrent_shards < 1 or cap.max_concurrent_shards > 256:
            context.abort(grpc.StatusCode.INVALID_ARGUMENT, "max_concurrent_shards out of range [1, 256]")

        declared_shard: int | None = None
        if request.HasField("chain_shard_index"):
            declared_shard = int(request.chain_shard_index)
            if declared_shard >= max(1, len(self.public_params.crt_primes)):
                context.abort(
                    grpc.StatusCode.INVALID_ARGUMENT,
                    "chain_shard_index is out of range for the parameter group",
                )

        with self._lock:
            self._prepare_epoch_locked(request.epoch, context)
            workers = self._workers_by_epoch.setdefault(request.epoch, {})
            existing = workers.get(request.worker_id)
            if existing is not None:
                assignment_index = existing.assignment_index
                # A worker may re-register within an epoch (e.g. after restart);
                # keep the chain identity consistent and reject a changed pubkey.
                new_pubkey = bytes(request.chain_pubkey)
                if new_pubkey and existing.chain_pubkey and new_pubkey != existing.chain_pubkey:
                    context.abort(
                        grpc.StatusCode.INVALID_ARGUMENT,
                        "chain_pubkey changed for an already-registered worker_id",
                    )
                if new_pubkey and not existing.chain_pubkey:
                    existing.chain_pubkey = new_pubkey
                if declared_shard is not None and declared_shard != existing.declared_shard:
                    # Mirror the rekey rule: earlier submissions were validated
                    # against the old expectation, so a changed declaration is
                    # only safe while the epoch has no masked payloads yet.
                    if (
                        existing.declared_shard is not None
                        and self._epoch_has_masked_payloads_locked(request.epoch)
                    ):
                        context.abort(
                            grpc.StatusCode.ALREADY_EXISTS,
                            "chain_shard_index changed after masked payloads exist",
                        )
                    existing.declared_shard = declared_shard
                declared_shard = existing.declared_shard
            else:
                if len(workers) >= MAX_WORKERS_PER_EPOCH:
                    context.abort(grpc.StatusCode.RESOURCE_EXHAUSTED, "epoch worker limit reached")
                assignment_index = len(workers)
                workers[request.worker_id] = RegisteredWorker(
                    worker_id=request.worker_id,
                    epoch=request.epoch,
                    assignment_index=assignment_index,
                    chain_pubkey=bytes(request.chain_pubkey),
                    declared_shard=declared_shard,
                    capability={
                        "gpu_memory_gb": request.capability.gpu_memory_gb,
                        "bandwidth_mbps": request.capability.bandwidth_mbps,
                        "reliability_bps": request.capability.reliability_bps,
                        "max_concurrent_shards": request.capability.max_concurrent_shards,
                        "active": request.capability.active,
                    },
                )
            peer_ids = self._group_peers_locked(workers, request.worker_id)
            shard = self._shard_for_assignment(
                declared_shard if declared_shard is not None else assignment_index
            )
            # Self-configuring poll set for the chain-backed receipt-context
            # refresher: receipts must bind THIS task's live round.
            self._receipt_context_tasks.add(int(getattr(request, "task_id", 0) or 0))

        return worker_pb2.WorkerRegisterResponse(
            accepted=True,
            assignment=flchain_pb2.ShardAssignment(
                shard_index=shard.shard_index if shard is not None else (
                    declared_shard
                    if declared_shard is not None
                    else assignment_index % max(1, len(self.public_params.crt_primes))
                ),
                worker_id=request.worker_id,
                start_layer=shard.start_layer if shard is not None else 0,
                end_layer=shard.end_layer if shard is not None else 0,
                model_cid=shard.model_cid if shard is not None else self._model_cid,
                min_steps=self.min_steps,
            ),
            peer_worker_ids=peer_ids,
            public_params=flchain_pb2.PublicParams(
                rsa_modulus=_int_to_bytes(self.public_params.rsa_modulus),
                generator_g=_int_to_bytes(self.public_params.generator_g),
                generator_h=_int_to_bytes(self.public_params.generator_h),
                crt_primes=list(self.public_params.crt_primes),
                threshold=self.public_params.threshold,
                p_min=_int_to_bytes(self.public_params.p_min),
                randomness_bound_l=self.public_params.randomness_bound_l,
                lift_prime=self.public_params.lift_prime,
            ),
        )

    def Heartbeat(self, request, context):  # noqa: N802
        self._authorize(context)
        _validate_worker_id(request.worker_id, context)
        _validate_uint_range(request.epoch, "epoch", 0, MAX_EPOCH, context)
        _validate_uint_range(request.current_step, "current_step", 0, MAX_TRAIN_STEPS, context)
        with self._lock:
            self._prepare_epoch_locked(request.epoch, context)
            workers = self._workers_by_epoch.get(request.epoch, {})
            if request.worker_id not in workers:
                context.abort(grpc.StatusCode.FAILED_PRECONDITION, "worker is not registered for epoch")
        return worker_pb2.HeartbeatAck(
            continue_training=True,
            updated_min_steps=self.min_steps,
        )

    def SubmitMaskedGradient(self, request, context):  # noqa: N802
        self._authorize(context)
        _validate_worker_id(request.worker_id, context)
        _validate_uint_range(request.task_id, "task_id", 0, MAX_TASK_ID, context)
        _validate_uint_range(request.epoch, "epoch", 0, MAX_EPOCH, context)
        _validate_uint_range(request.num_samples, "num_samples", 1, MAX_NUM_SAMPLES, context)
        _validate_int_range(request.masked_norm, "masked_norm", -(2**63), 2**63 - 1, context)
        _validate_uint_range(
            request.commitment.gradient_norm_quantized,
            "gradient_norm_quantized",
            0,
            MAX_QUANTIZED_NORM,
            context,
        )
        if len(request.commitment.model_hash) > MAX_MODEL_HASH_LEN:
            context.abort(grpc.StatusCode.INVALID_ARGUMENT, "model_hash is too long")
        if request.commitment.worker_id != request.worker_id:
            context.abort(grpc.StatusCode.INVALID_ARGUMENT, "commitment worker_id mismatch")
        if request.commitment.task_id != request.task_id:
            context.abort(grpc.StatusCode.INVALID_ARGUMENT, "commitment task_id mismatch")
        if request.commitment.epoch != request.epoch:
            context.abort(grpc.StatusCode.INVALID_ARGUMENT, "commitment epoch mismatch")
        if request.commitment.num_samples != request.num_samples:
            context.abort(grpc.StatusCode.INVALID_ARGUMENT, "commitment num_samples mismatch")
        if request.commitment.num_steps < self.min_steps:
            context.abort(
                grpc.StatusCode.INVALID_ARGUMENT,
                f"commitment num_steps below minimum {self.min_steps}",
            )
        if request.commitment.num_steps > MAX_TRAIN_STEPS:
            context.abort(grpc.StatusCode.INVALID_ARGUMENT, "commitment num_steps out of range")
        if (
            len(request.commitment.dp_noise_commitment) != 32
            or set(bytes(request.commitment.dp_noise_commitment)) == {0}
        ):
            context.abort(grpc.StatusCode.INVALID_ARGUMENT, "DP noise commitment is missing or invalid")
        key = (request.task_id, request.epoch)
        validated_cohort: set[str] | None = None
        with self._lock:
            self._prepare_epoch_locked(request.epoch, context)
            workers = self._workers_by_epoch.get(request.epoch, {})
            worker_record = workers.get(request.worker_id)
            if worker_record is None:
                context.abort(grpc.StatusCode.FAILED_PRECONDITION, "worker is not registered for epoch")
            if not _allow_external_proof_worker():
                # Prefer the chain identity captured at registration (sr25519
                # pubkey for the substrate backend); fall back to deriving it
                # from worker_id for the in-memory backend / legacy clients.
                registered_pubkey = bytes(getattr(worker_record, "chain_pubkey", b""))
                expected_worker = registered_pubkey or _expected_proof_worker_bytes(request.worker_id)
                if bytes(request.commitment.proof_worker) != expected_worker:
                    context.abort(
                        grpc.StatusCode.INVALID_ARGUMENT,
                        "proof_worker does not match the registered worker identity",
                    )
            expected_shard = self._expected_shard_for(worker_record)
            if not self._shard_index_acceptable(request.commitment.shard_index, worker_record):
                context.abort(
                    grpc.StatusCode.INVALID_ARGUMENT,
                    f"commitment shard_index mismatch: expected {expected_shard}",
                )
            if self._secure_agg_protocol == "dh":
                keys = self._public_keys_by_epoch.get(request.epoch, {})
                if request.worker_id not in keys:
                    context.abort(grpc.StatusCode.FAILED_PRECONDITION, "worker DH key share is missing")
                group = set(self._group_peers_locked(workers, request.worker_id))
                missing_peer_keys = sorted(
                    worker_id for worker_id in group if worker_id not in keys
                )
                if missing_peer_keys:
                    context.abort(
                        grpc.StatusCode.FAILED_PRECONDITION,
                        f"peer DH key shares are missing: {', '.join(missing_peer_keys)}",
                    )
                cohort_key = (int(request.epoch), int(expected_shard or 0))
                frozen = self._frozen_mask_cohort.get(cohort_key)
                if frozen is None:
                    expected_commitment_peers = set(group)
                    validated_cohort = set(group) | {request.worker_id}
                else:
                    if request.worker_id not in frozen:
                        context.abort(
                            grpc.StatusCode.FAILED_PRECONDITION,
                            "masking cohort is frozen; worker is not in this round",
                        )
                    expected_commitment_peers = set(frozen) - {request.worker_id}
                    validated_cohort = set(frozen)
                submitted_commitment_peers = set(request.unmask_commitments)
                missing_commitments = sorted(expected_commitment_peers - submitted_commitment_peers)
                unexpected_commitments = sorted(submitted_commitment_peers - expected_commitment_peers)
                if missing_commitments:
                    context.abort(
                        grpc.StatusCode.INVALID_ARGUMENT,
                        f"missing DH unmask commitments for peers: {', '.join(missing_commitments)}",
                    )
                if unexpected_commitments:
                    context.abort(
                        grpc.StatusCode.INVALID_ARGUMENT,
                        f"unexpected DH unmask commitments for peers: {', '.join(unexpected_commitments)}",
                    )
                bad_commitment_peers = sorted(
                    peer_id
                    for peer_id, commitment in request.unmask_commitments.items()
                    if len(commitment) != 32
                )
                if bad_commitment_peers:
                    context.abort(
                        grpc.StatusCode.INVALID_ARGUMENT,
                        f"DH unmask commitments must be 32 bytes: {', '.join(bad_commitment_peers)}",
                    )
            submissions = self._submissions_by_round.get(key)
            if submissions is not None:
                if len(submissions) >= MAX_SUBMISSIONS_PER_ROUND and request.worker_id not in submissions:
                    context.abort(grpc.StatusCode.RESOURCE_EXHAUSTED, "round submission limit reached")
                existing_submission = submissions.get(request.worker_id)
                if existing_submission is not None:
                    if _same_submission(request, existing_submission):
                        return worker_pb2.MaskedGradientResponse(
                            accepted=True,
                            total_received=len(submissions),
                        )
                    context.abort(grpc.StatusCode.ALREADY_EXISTS, "worker already submitted for this round")

        verified, reason = _verify_proto_commitment(request.commitment, self.public_params)
        if not verified:
            context.abort(grpc.StatusCode.INVALID_ARGUMENT, reason)

        with self._lock:
            # LOW-18: a submission that arrives after the round was finalized
            # can no longer affect the aggregate. Accept it as an idempotent
            # no-op rather than recreating orphan round state (``setdefault``)
            # that finalize already consumed and would never clean up.
            if key in self._v2_round_results:
                return worker_pb2.MaskedGradientResponse(accepted=True, total_received=0)
            submissions = self._submissions_by_round.setdefault(key, {})
            if len(submissions) >= MAX_SUBMISSIONS_PER_ROUND and request.worker_id not in submissions:
                context.abort(grpc.StatusCode.RESOURCE_EXHAUSTED, "round submission limit reached")
            existing_submission = submissions.get(request.worker_id)
            if existing_submission is not None:
                if _same_submission(request, existing_submission):
                    return worker_pb2.MaskedGradientResponse(
                        accepted=True,
                        total_received=len(submissions),
                    )
                context.abort(grpc.StatusCode.ALREADY_EXISTS, "worker already submitted for this round")
            if self._secure_agg_protocol == "dh" and validated_cohort is not None:
                live_workers = self._workers_by_epoch.get(request.epoch, {})
                worker_record = live_workers.get(request.worker_id)
                shard = (
                    self._expected_shard_for(worker_record)
                    if worker_record is not None
                    else 0
                )
                cohort_key = (int(request.epoch), int(shard or 0))
                existing_frozen = self._frozen_mask_cohort.get(cohort_key)
                live_group = set(self._group_peers_locked(live_workers, request.worker_id)) | {
                    request.worker_id
                }
                if existing_frozen is None:
                    if live_group != validated_cohort:
                        context.abort(
                            grpc.StatusCode.FAILED_PRECONDITION,
                            "masking cohort changed during verification; retry",
                        )
                    self._frozen_mask_cohort[cohort_key] = set(validated_cohort)
                elif existing_frozen != validated_cohort:
                    context.abort(
                        grpc.StatusCode.FAILED_PRECONDITION,
                        "masking cohort changed during verification; retry",
                    )
            submissions[request.worker_id] = {
                "worker_id": request.worker_id,
                "task_id": request.task_id,
                "epoch": request.epoch,
                "masked_norm": request.masked_norm,
                "quantized_norm": request.commitment.gradient_norm_quantized,
                "num_samples": request.num_samples,
                "commitment": request.commitment,
                "commitment_bytes": _proto_bytes(request.commitment),
                "unmask_commitments": {
                    peer_id: bytes(commitment)
                    for peer_id, commitment in request.unmask_commitments.items()
                },
                "verified": True,
            }
            if self._secure_agg_protocol == "dh":
                commitments = self._unmask_commitments_by_round.setdefault(key, {})
                commitments[request.worker_id] = {
                    peer_id: bytes(commitment)
                    for peer_id, commitment in request.unmask_commitments.items()
                }
            total_received = len(submissions)

        return worker_pb2.MaskedGradientResponse(
            accepted=True,
            total_received=total_received,
        )

    def SubmitGradientChunk(self, request, context):  # noqa: N802
        self._authorize(context)
        _validate_worker_id(request.worker_id, context)
        _validate_uint_range(request.task_id, "task_id", 0, MAX_TASK_ID, context)
        _validate_uint_range(request.epoch, "epoch", 0, MAX_EPOCH, context)
        _validate_uint_range(request.shard_index, "shard_index", 0, 2**16 - 1, context)
        _validate_uint_range(request.chunk_index, "chunk_index", 0, 2**32 - 1, context)
        _validate_uint_range(
            request.total_chunks,
            "total_chunks",
            1,
            self._max_chunks_per_worker,
            context,
        )
        _validate_uint_range(
            request.vector_length,
            "vector_length",
            1,
            MAX_VECTOR_LENGTH,
            context,
        )
        if int(request.chunk_index) >= int(request.total_chunks):
            context.abort(
                grpc.StatusCode.OUT_OF_RANGE,
                f"chunk_index {int(request.chunk_index)} must be below "
                f"total_chunks {int(request.total_chunks)}",
            )
        if int(request.protocol_version) != PAYLOAD_PROTOCOL_VERSION:
            context.abort(
                grpc.StatusCode.FAILED_PRECONDITION,
                f"payload protocol version {int(request.protocol_version)} is unsupported; "
                f"expected {PAYLOAD_PROTOCOL_VERSION}",
            )
        if not request.masked_chunk:
            context.abort(grpc.StatusCode.INVALID_ARGUMENT, "masked_chunk is required")
        if len(request.masked_chunk) > self._max_chunk_bytes:
            context.abort(
                grpc.StatusCode.RESOURCE_EXHAUSTED,
                f"masked_chunk exceeds the {self._max_chunk_bytes}-byte per-chunk limit",
            )
        if len(request.payload_hash) != 32:
            context.abort(grpc.StatusCode.INVALID_ARGUMENT, "payload_hash must be 32 bytes")
        actual_chunk_hash = hashlib.sha256(bytes(request.masked_chunk)).digest()
        if not hmac.compare_digest(actual_chunk_hash, bytes(request.payload_hash)):
            context.abort(
                grpc.StatusCode.INVALID_ARGUMENT,
                "payload_hash does not match masked_chunk bytes",
            )
        if len(request.commitment_ref) != 32:
            context.abort(
                grpc.StatusCode.INVALID_ARGUMENT,
                "commitment_ref must be the 32-byte on-chain update_root",
            )
        if len(request.payload_root) != 32 or not any(request.payload_root):
            context.abort(
                grpc.StatusCode.INVALID_ARGUMENT,
                "payload_root must be a non-zero 32-byte hash",
            )
        if len(request.payload_proof) > 32 or any(
            len(sibling) != 32 for sibling in request.payload_proof
        ):
            context.abort(
                grpc.StatusCode.INVALID_ARGUMENT,
                "payload_proof must contain only 32-byte siblings",
            )

        if not verify_payload_chunk(
            root=bytes(request.payload_root),
            chunk=bytes(request.masked_chunk),
            proof=[bytes(sibling) for sibling in request.payload_proof],
            protocol_version=int(request.protocol_version),
            task_id=int(request.task_id),
            epoch=int(request.epoch),
            shard_index=int(request.shard_index),
            vector_len=int(request.vector_length),
            total_chunks=int(request.total_chunks),
            chunk_index=int(request.chunk_index),
        ):
            context.abort(
                grpc.StatusCode.INVALID_ARGUMENT,
                "masked chunk failed payload Merkle proof verification",
            )

        key = (int(request.task_id), int(request.epoch))
        cohort_key = (
            int(request.task_id),
            int(request.epoch),
            int(request.shard_index),
        )
        binding_key = (
            int(request.task_id),
            int(request.epoch),
            int(request.shard_index),
            str(request.worker_id),
        )
        stream_hashes: dict[str, bytes] = {}
        with self._lock:
            self._prepare_epoch_locked(request.epoch, context)
            if key in self._v2_round_results:
                return worker_pb2.GradientChunkResponse(
                    accepted=True,
                    chunks_received=0,
                    payload_root=bytes(request.payload_root),
                    protocol_version=int(request.protocol_version),
                )
            workers = self._workers_by_epoch.get(request.epoch, {})
            worker_record = workers.get(request.worker_id)
            if worker_record is None:
                context.abort(grpc.StatusCode.FAILED_PRECONDITION, "worker is not registered for epoch")
            expected_shard = self._expected_shard_for(worker_record)
            if not self._shard_index_acceptable(request.shard_index, worker_record):
                context.abort(
                    grpc.StatusCode.INVALID_ARGUMENT,
                    f"chunk shard_index mismatch: expected {expected_shard}",
                )
            cohort = self._prepared_vector_cohorts.get(cohort_key)
            if cohort is None:
                context.abort(
                    grpc.StatusCode.FAILED_PRECONDITION,
                    "PrepareVectorUpload must freeze the masking cohort before upload",
                )
            if request.worker_id not in cohort["workers"]:
                context.abort(
                    grpc.StatusCode.PERMISSION_DENIED,
                    "worker is not in the frozen vector masking cohort",
                )
            if (
                int(cohort["protocol_version"]) != int(request.protocol_version)
                or int(cohort["vector_length"]) != int(request.vector_length)
                or int(cohort["total_chunks"]) != int(request.total_chunks)
            ):
                context.abort(
                    grpc.StatusCode.INVALID_ARGUMENT,
                    "chunk dimensions/protocol differ from the prepared cohort",
                )

            survivors = self._v2_survivors_by_round.get(key)
            if survivors is not None and request.worker_id not in survivors:
                context.abort(
                    grpc.StatusCode.FAILED_PRECONDITION,
                    "round survivor set is frozen; worker was dropped from this round",
                )

            if request.unmask_stream_hashes:
                if int(request.chunk_index) != 0:
                    context.abort(
                        grpc.StatusCode.INVALID_ARGUMENT,
                        "unmask_stream_hashes may only accompany chunk 0",
                    )
                if len(request.unmask_stream_hashes) > MAX_WORKERS_PER_EPOCH:
                    context.abort(grpc.StatusCode.RESOURCE_EXHAUSTED, "too many unmask stream hashes")
                for peer_id, digest in request.unmask_stream_hashes.items():
                    _validate_worker_id(peer_id, context)
                    if peer_id == request.worker_id:
                        context.abort(
                            grpc.StatusCode.INVALID_ARGUMENT,
                            "unmask stream hash cannot target the submitting worker",
                        )
                    if peer_id not in cohort["workers"]:
                        context.abort(
                            grpc.StatusCode.INVALID_ARGUMENT,
                            f"unmask stream hash targets a peer outside the frozen cohort: {peer_id}",
                        )
                    if len(digest) != 32:
                        context.abort(
                            grpc.StatusCode.INVALID_ARGUMENT,
                            "unmask stream hashes must be 32 bytes",
                        )
                    stream_hashes[peer_id] = bytes(digest)
            expected_stream_peers = set(cohort["workers"]) - {request.worker_id}
            if int(request.chunk_index) == 0 and set(stream_hashes) != expected_stream_peers:
                context.abort(
                    grpc.StatusCode.INVALID_ARGUMENT,
                    "chunk 0 unmask_stream_hashes must exactly match the frozen peers",
                )

            chain_identity = bytes(worker_record.chain_pubkey or b"")
            if not chain_identity:
                chain_identity = request.worker_id.encode("ascii")
            cached_record = self._verified_payload_bindings.get(binding_key)

        chain_record = cached_record
        if chain_record is None:
            chain_record = self._resolve_chain_payload_commitment(
                task_id=int(request.task_id),
                worker_identity=chain_identity,
                epoch=int(request.epoch),
                shard_index=int(request.shard_index),
                context=context,
            )
        expected_masked_payload_hash: bytes | None = None
        if chain_record is not None:
            expected_masked_payload_hash = self._validate_chain_payload_binding(
                request, chain_record, context
            )

        with self._lock:
            # Re-check the immutable preparation after the lock-free chain RPC.
            cohort = self._prepared_vector_cohorts.get(cohort_key)
            if cohort is None or request.worker_id not in cohort["workers"]:
                context.abort(
                    grpc.StatusCode.FAILED_PRECONDITION,
                    "prepared vector cohort expired during commitment lookup",
                )
            if chain_record is not None:
                previous_binding = self._verified_payload_bindings.setdefault(
                    binding_key, chain_record
                )
                # A finalized runtime record is immutable for this uniqueness
                # key. A changed resolver answer is equivocation/malformed RPC.
                if previous_binding != chain_record:
                    context.abort(
                        grpc.StatusCode.UNAVAILABLE,
                        "chain resolver returned inconsistent commitment data",
                    )

            total_chunks = int(request.total_chunks)
            vector_length = int(request.vector_length)
            worker_chunks = self._chunks_by_round.setdefault(key, {}).setdefault(request.worker_id, {})
            if worker_chunks:
                sample = next(iter(worker_chunks.values()))
                if (
                    total_chunks != sample["total_chunks"]
                    or vector_length != sample["vector_length"]
                    or bytes(request.payload_root) != sample["payload_root"]
                    or int(request.protocol_version) != sample["protocol_version"]
                    or bytes(request.commitment_ref) != sample["commitment_ref"]
                ):
                    context.abort(
                        grpc.StatusCode.INVALID_ARGUMENT,
                        "root/context must be consistent across all worker chunks",
                    )
            if (
                int(request.chunk_index) not in worker_chunks
                and len(worker_chunks) >= self._max_chunks_per_worker
            ):
                context.abort(
                    grpc.StatusCode.RESOURCE_EXHAUSTED,
                    f"worker exceeded the {self._max_chunks_per_worker}-chunk "
                    "per-round limit",
                )
            existing = worker_chunks.get(int(request.chunk_index))
            chunk_record = {
                "worker_id": request.worker_id,
                "task_id": int(request.task_id),
                "epoch": int(request.epoch),
                "shard_index": int(request.shard_index),
                "chunk_index": int(request.chunk_index),
                "masked_chunk": bytes(request.masked_chunk),
                "payload_hash": bytes(request.payload_hash),
                "commitment_ref": bytes(request.commitment_ref),
                "total_chunks": total_chunks,
                "vector_length": vector_length,
                "unmask_stream_hashes": stream_hashes,
                "payload_root": bytes(request.payload_root),
                "payload_proof": tuple(bytes(item) for item in request.payload_proof),
                "protocol_version": int(request.protocol_version),
                "expected_masked_payload_hash": expected_masked_payload_hash,
            }
            if existing is not None:
                if existing == chunk_record:
                    receipt = self._receipt_fields(
                        worker_record=worker_record,
                        task_id=int(request.task_id),
                        scope=0,  # receipts.SCOPE_CHUNK
                        index=int(request.chunk_index),
                        payload_hash=bytes(request.payload_hash),
                        payload_root=bytes(request.payload_root),
                        protocol_version=int(request.protocol_version),
                        receipt_shard_index=int(request.shard_index),
                    )
                    return worker_pb2.GradientChunkResponse(
                        accepted=True,
                        chunks_received=len(worker_chunks),
                        payload_root=bytes(request.payload_root),
                        protocol_version=int(request.protocol_version),
                        **receipt,
                    )
                context.abort(grpc.StatusCode.ALREADY_EXISTS, "chunk already submitted")

            candidate_chunks = dict(worker_chunks)
            candidate_chunks[int(request.chunk_index)] = chunk_record
            if self._worker_chunks_complete(candidate_chunks):
                if expected_masked_payload_hash is None and self._require_payload_commitment:
                    context.abort(
                        grpc.StatusCode.UNAVAILABLE,
                        "authoritative masked payload hash is unavailable",
                    )
                if expected_masked_payload_hash is not None:
                    full_payload_hash = hashlib.sha256(
                        b"".join(
                            bytes(candidate_chunks[index]["masked_chunk"])
                            for index in range(total_chunks)
                        )
                    ).digest()
                    if not hmac.compare_digest(
                        full_payload_hash, expected_masked_payload_hash
                    ):
                        context.abort(
                            grpc.StatusCode.FAILED_PRECONDITION,
                            "concatenated masked payload differs from the on-chain hash",
                        )
            # Sign only after every chunk-, manifest-, cohort-, chain-, and
            # complete-payload check has succeeded.  In particular, a final
            # chunk that exposes a whole-payload mismatch must never acquire
            # an omission-challenge receipt.
            receipt = self._receipt_fields(
                worker_record=worker_record,
                task_id=int(request.task_id),
                scope=0,  # receipts.SCOPE_CHUNK
                index=int(request.chunk_index),
                payload_hash=bytes(request.payload_hash),
                payload_root=bytes(request.payload_root),
                protocol_version=int(request.protocol_version),
                receipt_shard_index=int(request.shard_index),
            )
            worker_chunks[int(request.chunk_index)] = chunk_record
            chunk_throughput_bps = self._observe_chunk_bytes_locked(
                len(request.masked_chunk)
            )
            if stream_hashes:
                self._v2_stream_hashes_by_round.setdefault(key, {})[request.worker_id] = stream_hashes
            self._v2_first_chunk_at.setdefault(key, time.monotonic())
            chunks_received = len(worker_chunks)
            self._maybe_fix_round_seed_locked(key)

        if chunk_throughput_bps is not None:
            self._ops_report.set_gauge("chunk_throughput_bps", chunk_throughput_bps)
        return worker_pb2.GradientChunkResponse(
            accepted=True,
            chunks_received=chunks_received,
            payload_root=bytes(request.payload_root),
            protocol_version=int(request.protocol_version),
            **receipt,
        )

    def _observe_chunk_bytes_locked(self, byte_count: int) -> float | None:
        """Return a throttled throughput sample while the service lock is held."""
        now = time.monotonic()
        self._ops_window_chunk_bytes += max(0, int(byte_count))
        if (
            self._ops_last_chunk_report_at is not None
            and now - self._ops_last_chunk_report_at < self._ops_report_interval_seconds
        ):
            return None
        elapsed = max(now - self._ops_window_started_at, 0.001)
        throughput = self._ops_window_chunk_bytes / elapsed
        self._ops_last_chunk_report_at = now
        self._ops_window_started_at = now
        self._ops_window_chunk_bytes = 0
        return throughput

    def _worker_chunks_complete(self, worker_chunks: dict[int, dict[str, Any]]) -> bool:
        if not worker_chunks:
            return False
        total = next(iter(worker_chunks.values()))["total_chunks"]
        if not total:
            return False
        return len(worker_chunks) == total and set(worker_chunks) == set(range(total))

    def _prepared_round_cohorts_locked(
        self,
        key: tuple[int, int],
        *,
        active_workers: set[str] | None = None,
    ) -> dict[int, set[str]]:
        """Return the immutable Prepare cohorts for one task round.

        ``_workers_by_epoch`` is a process-wide registration cache, not a
        masking transcript. It may contain workers assigned to another shard
        (or another task) that never exchanged a DH key with this worker. Once
        ``PrepareVectorUpload`` succeeds, its ``(task, epoch, shard)`` entry is
        the only authoritative peer set for every later dropout decision.

        ``active_workers`` limits the result to cohorts that have actually
        entered this data-plane round. An idle sibling shard therefore cannot
        block the shard whose chunks are already flowing.
        """

        task_id, epoch = (int(key[0]), int(key[1]))
        cohorts: dict[int, set[str]] = {}
        for (entry_task, entry_epoch, shard), entry in sorted(
            self._prepared_vector_cohorts.items()
        ):
            if entry_task != task_id or entry_epoch != epoch:
                continue
            cohort = set(entry["workers"])
            if active_workers is not None and not cohort.intersection(active_workers):
                continue
            cohorts[int(shard)] = cohort
        return cohorts

    def _masking_groups_locked(
        self,
        key: tuple[int, int],
        participants: set[str],
        *,
        workers: dict[str, RegisteredWorker] | None = None,
    ) -> dict[int, set[str]]:
        """Resolve the exact masking groups for entered participants.

        V4 rounds always take this from Prepare. The final branch only keeps
        hand-built legacy/unit-test state usable; production chunk admission
        requires Prepare and therefore never falls back to an epoch peer set.
        """

        participants = set(participants)
        prepared = self._prepared_round_cohorts_locked(key)
        if prepared:
            return {
                shard: cohort
                for shard, cohort in prepared.items()
                if cohort.intersection(participants)
            }

        if not participants:
            return {}
        if self._shard_partitioned() and workers:
            groups: dict[int, set[str]] = {}
            for worker_id in participants:
                record = workers.get(worker_id)
                shard = self._expected_shard_for(record) if record is not None else 0
                groups.setdefault(int(shard), set()).add(worker_id)
            return groups
        return {0: participants}

    def _masking_group_for_worker_locked(
        self,
        key: tuple[int, int],
        worker_id: str,
    ) -> set[str] | None:
        """Return one worker's unique frozen Prepare cohort, if present."""

        matches = [
            cohort
            for cohort in self._prepared_round_cohorts_locked(key).values()
            if worker_id in cohort
        ]
        if len(matches) != 1:
            return None
        return set(matches[0])

    def _survivors_with_cohort_quorum_locked(
        self,
        key: tuple[int, int],
        survivors: set[str],
        participants: set[str],
        *,
        workers: dict[str, RegisteredWorker] | None = None,
    ) -> tuple[set[str], bool]:
        """Keep only masking cohorts that independently retain quorum.

        A two-worker survivor set is quorum for its frozen three-worker shard,
        even if unrelated workers registered in other shards. Conversely, a
        below-quorum shard cannot borrow workers from another shard to pass.
        The whole cohort is omitted when unrecoverable because its masks are
        independent of every healthy cohort's masks.
        """

        survivors = set(survivors)
        participants = set(participants)
        prepared = self._prepared_round_cohorts_locked(key)
        if not prepared:
            # Compatibility for hand-built pre-Prepare state in unit tests.
            total = len(workers or {})
            below = (
                survivors != participants
                and len(survivors) < _minimum_survivors(total)
            )
            return survivors, below

        groups = self._masking_groups_locked(key, participants, workers=workers)
        mapped = set().union(*groups.values()) if groups else set()
        if participants - mapped:
            # An admitted V4 participant without a unique Prepare cohort is an
            # internal/infrastructure inconsistency. Fail closed without
            # attributing worker failure.
            return set(), True

        eligible: set[str] = set()
        below = False
        for cohort in groups.values():
            cohort_survivors = survivors.intersection(cohort)
            if len(cohort_survivors) < _minimum_survivors(len(cohort)):
                below = True
                continue
            eligible.update(cohort_survivors)
        return eligible, below

    def _maybe_fix_round_seed_locked(self, key: tuple[int, int]) -> None:
        """Fix the delayed shared sketch seed and freeze the survivor set.

        The seed fixes when every worker in each active frozen Prepare cohort
        is fully uploaded, or — if a round deadline is configured — when the
        deadline (measured from the round's first chunk) passes with at least
        a two-thirds survivor quorum in each included cohort. Workers cannot
        learn the seed (and hence which coordinates will be opened) before
        their masked submission is complete, which is what makes the sketch
        audit non-adaptive."""
        if key in self._v2_round_results or key in self._round_seed_by_round:
            return
        _, epoch = key
        chunks = self._chunks_by_round.get(key, {})
        active_workers = set(chunks)
        cohorts = self._prepared_round_cohorts_locked(
            key, active_workers=active_workers
        )
        if not cohorts:
            return
        round_worker_ids = set().union(*cohorts.values())
        epoch_workers = self._workers_by_epoch.get(epoch, {})
        workers = {
            worker_id: epoch_workers[worker_id]
            for worker_id in round_worker_ids
            if worker_id in epoch_workers
        }
        if set(workers) != round_worker_ids:
            # Prepare membership without its registration record is unknown
            # infrastructure state, never a worker failure. Keep the round
            # pending rather than guessing a peer set.
            return
        complete = {
            worker_id
            for worker_id in round_worker_ids
            if self._worker_chunks_complete(chunks.get(worker_id, {}))
        }
        started = self._v2_first_chunk_at.get(key)
        timed_out = complete != round_worker_ids
        if timed_out:
            deadline = self._v2_round_deadline_seconds
            if started is None:
                return
            # LOW-17: with no explicit round deadline configured, fall back to
            # the hard abort cap so a single straggler can never wedge the
            # round indefinitely (previously deadline=None waited forever).
            # A non-positive abort cap opts back out (wait for everyone).
            if deadline is None:
                deadline = self._v2_round_abort_seconds
                if deadline <= 0:
                    return
            if time.monotonic() - started < deadline:
                return
        # S6b — enforced exclusion. Removing a worker from a MASKED aggregate
        # is not "skip a term in the sum": pairwise masks cancel only over the
        # exact survivor set, so an excluded worker must become a DROPPED one,
        # against which every survivor reveals its mask stream. That is the
        # existing dropout path, and this is the last moment it can be applied
        # — after the seed is fixed the survivor set is frozen and the reveal
        # obligations have already been advertised.
        task_id, _ = key
        excluded: set[str] = set()
        if self._enforce_exclusion:
            known, excluded = self._excluded_worker_ids_locked(task_id, epoch, workers)
            if not known:
                # The chain has not published a verdict for every participating
                # shard yet. Wait — but BOUNDED: an exclusion that never
                # arrives must degrade to S6a's observe-only behaviour rather
                # than wedge the round. Liveness beats enforcement here, and
                # the reward-side consequence (RoundExcluded feeding P4) is
                # on-chain and applies either way.
                if started is not None and (
                    time.monotonic() - started < self._exclusion_wait_seconds
                ):
                    return
                self._ops_report.increment("exclusion_verdict_missing")
                excluded = set()
        complete = complete - excluded
        candidate_survivors = self._demote_unrecoverable_survivors_locked(
            key, complete, round_worker_ids - complete, workers=workers
        )
        survivors, below_quorum = self._survivors_with_cohort_quorum_locked(
            key,
            candidate_survivors,
            round_worker_ids,
            workers=workers,
        )
        if below_quorum and not survivors:
            # Below the dropout threshold nothing can be recovered; keep
            # waiting for stragglers rather than fixing a doomed round.
            #
            # This ALSO covers mass exclusion: if the robust statistic flags
            # so many workers that the survivors fall under quorum, the round
            # stalls instead of folding a 2-worker "aggregate". A statistic
            # that flags most of the cohort is far likelier to be miscalibrated
            # than to have caught a majority attack.
            #
            # LOW-17: the wait is BOUNDED. An unrecoverable round that waits
            # forever wedges every worker parked in GetRoundSketchSeed and
            # leaks per-round state until epoch retention reaps it; past the
            # hard abort cap the round is abandoned and its state reclaimed.
            if (
                self._v2_round_abort_seconds > 0
                and started is not None
                and time.monotonic() - started >= self._v2_round_abort_seconds
            ):
                self._abandon_round_locked(key, epoch, workers)
                self._ops_report.increment("rounds_abandoned_below_quorum")
            return
        if excluded:
            self._ops_report.increment("workers_excluded", len(excluded))
        self._v2_survivors_by_round[key] = survivors
        self._v2_dropped_by_round[key] = round_worker_ids - survivors
        self._round_seed_by_round[key] = os.urandom(32)
        self._v2_seed_fixed_at[key] = time.monotonic()
        if timed_out:
            self._ops_report.increment("round_timeouts")
        if started is not None:
            self._ops_report.set_mapping_value(
                "round_phase_durations",
                "DataUpload",
                max(0.0, self._v2_seed_fixed_at[key] - started),
            )
        self._note_reveal_phase_locked(key)

    def _effective_round_deadline_seconds(self) -> float | None:
        """Configured opening/reveal deadline, falling back to the hard abort.

        Default deploys leave ``AGGREGATOR_V2_ROUND_DEADLINE_SECONDS`` unset,
        so without this fallback seed fixation would wait forever for an
        opening or unmask reveal (Codex P1).
        """
        if self._v2_round_deadline_seconds is not None:
            return self._v2_round_deadline_seconds
        if self._v2_round_abort_seconds > 0:
            return self._v2_round_abort_seconds
        return None

    def _note_reveal_phase_locked(
        self, key: tuple[int, int], *, reset: bool = False
    ) -> None:
        dropped = self._v2_dropped_by_round.get(key) or set()
        if not dropped:
            return
        if reset or key not in self._v2_reveal_phase_at:
            self._v2_reveal_phase_at[key] = time.monotonic()

    def _clear_abandoned_results_locked(self, task_id: int) -> None:
        """Drop abort tombstones and leftover state of abandoned attempts.

        A new on-chain attempt regenerates the shared seed, so retained
        openings/submissions from the abandoned attempt collide with the
        retry and ``SubmitSketchOpening`` returns ``ALREADY_EXISTS``.
        Only keys that still carry an abandoned result are cleared, so a
        sequential shard-context refresh cannot wipe a live sibling epoch
        (Codex P1).
        """
        task_id = int(task_id)
        abandoned_keys = [
            result_key
            for result_key, record in self._v2_round_results.items()
            if result_key[0] == task_id and record.get("abandoned")
        ]
        for key in abandoned_keys:
            self._v2_round_results.pop(key, None)
            for state in (
                self._chunks_by_round,
                self._submissions_by_round,
                self._sketch_openings_by_round,
                self._unmask_commitments_by_round,
                self._unmask_shares_by_round,
                self._round_seed_by_round,
                self._v2_first_chunk_at,
                self._v2_seed_fixed_at,
                self._v2_reveal_phase_at,
                self._v2_survivors_by_round,
                self._v2_dropped_by_round,
                self._v2_stream_hashes_by_round,
                self._v2_unmask_streams_by_round,
                self._pending_finalize,
            ):
                state.pop(key, None)

    def _abandon_round_locked(self, key: tuple[int, int], epoch: int, workers: dict) -> None:
        """Hard-abort a round that can never reach quorum (LOW-17).

        Writes a terminal tombstone into ``_v2_round_results`` so retries of
        the SAME on-chain attempt cannot recreate upload state and loop
        another abort window. ``set_receipt_context`` clears that tombstone
        when ``crank_round`` opens a new attempt (Codex P1).
        """
        ctx = self._receipt_context.get((int(key[0]), 0), (0, 0))
        self._v2_round_results[key] = {
            "abandoned": True,
            "task_id": int(key[0]),
            "epoch": int(epoch),
            "num_workers": 0,
            "registered_workers": len(workers),
            "round_id": int(ctx[0]),
            "attempt": int(ctx[1]),
        }
        for state in (
            self._chunks_by_round,
            self._submissions_by_round,
            self._sketch_openings_by_round,
            self._unmask_commitments_by_round,
            self._unmask_shares_by_round,
            self._round_seed_by_round,
            self._v2_first_chunk_at,
            self._v2_seed_fixed_at,
            self._v2_reveal_phase_at,
            self._v2_survivors_by_round,
            self._v2_dropped_by_round,
            self._v2_stream_hashes_by_round,
            self._v2_unmask_streams_by_round,
            self._pending_finalize,
        ):
            state.pop(key, None)
        print(
            json.dumps(
                {
                    "event": "aggregator_round_abandoned",
                    "task_id": int(key[0]),
                    "epoch": int(key[1]),
                    "round_id": int(ctx[0]),
                    "attempt": int(ctx[1]),
                    "registered_workers": len(workers),
                }
            ),
            flush=True,
        )

    def _demote_unrecoverable_survivors_locked(
        self,
        key: tuple[int, int],
        survivors: set[str],
        dropped: set[str],
        *,
        workers: dict[str, RegisteredWorker] | None = None,
    ) -> set[str]:
        """Drop survivors whose masks vs a dropped peer can never be revealed.

        A survivor that did not precommit an unmask stream hash for a dropped
        peer cannot prove its later reveal, so its own vector is unusable too;
        demoting it may in turn strand other survivors — iterate to fixpoint.

        Masking peers come from the immutable Prepare cohort, independent of
        the legacy ``FLCHAIN_SHARD_RANGES`` fold flag. A survivor is expected
        to hold hashes only for dropped peers in that exact cohort.
        """
        hashes = self._v2_stream_hashes_by_round.get(key, {})
        survivors = set(survivors)
        dropped = set(dropped)
        participants = survivors | dropped
        groups = self._masking_groups_locked(key, participants, workers=workers)
        group_by_worker = {
            worker_id: cohort
            for cohort in groups.values()
            for worker_id in cohort
        }
        if self._prepared_round_cohorts_locked(key) and any(
            worker_id not in group_by_worker for worker_id in participants
        ):
            return set()
        changed = True
        while changed:
            changed = False
            for worker_id in sorted(survivors):
                own = hashes.get(worker_id, {})
                cohort = group_by_worker.get(worker_id, participants)
                relevant = dropped.intersection(cohort)
                if any(peer_id not in own for peer_id in relevant):
                    survivors.discard(worker_id)
                    dropped.add(worker_id)
                    changed = True
        return survivors

    def _maybe_drop_non_openers_locked(self, key: tuple[int, int]) -> None:
        """Opening-phase dropout: past the deadline (measured from seed fix),
        survivors that never submitted their sketch opening are dropped and the
        remaining survivors must reveal their mask streams vs them too."""
        if key in self._v2_round_results:
            return
        deadline = self._effective_round_deadline_seconds()
        fixed_at = self._v2_seed_fixed_at.get(key)
        survivors = self._v2_survivors_by_round.get(key)
        if deadline is None or fixed_at is None or not survivors:
            return
        openings = self._sketch_openings_by_round.get(key, {})
        non_openers = {
            worker_id for worker_id in survivors if worker_id not in openings
        }
        if not non_openers or time.monotonic() - fixed_at < deadline:
            return
        previous_dropped = set(self._v2_dropped_by_round.get(key, set()))
        participants = set(survivors) | previous_dropped
        candidate_remaining = self._demote_unrecoverable_survivors_locked(
            key,
            survivors - non_openers,
            previous_dropped | non_openers,
            workers=self._workers_by_epoch.get(key[1], {}),
        )
        _, epoch = key
        epoch_workers = self._workers_by_epoch.get(epoch, {})
        workers = {
            worker_id: epoch_workers[worker_id]
            for worker_id in participants
            if worker_id in epoch_workers
        }
        remaining, below_quorum = self._survivors_with_cohort_quorum_locked(
            key,
            candidate_remaining,
            participants,
            workers=workers,
        )
        if below_quorum and not remaining:
            if (
                self._v2_round_abort_seconds > 0
                and time.monotonic() - fixed_at >= self._v2_round_abort_seconds
            ):
                self._abandon_round_locked(key, epoch, workers)
                self._ops_report.increment("rounds_abandoned_below_quorum")
            return
        self._v2_survivors_by_round[key] = remaining
        self._v2_dropped_by_round[key] = participants - remaining
        # New dropouts after survivors already opened: restart the reveal
        # window so they have time to submit the extra unmask streams
        # (Codex P1).
        self._note_reveal_phase_locked(
            key, reset=self._v2_dropped_by_round[key] != previous_dropped
        )

    def _tick_live_rounds_locked(self) -> list[tuple[int, int]]:
        """Apply seed-fix / opening / reveal timeouts without a caller key.

        Survivors stop making data-plane RPCs after they open, so a missing
        opener would never be dropped if we only ticked on their requests
        (Codex P1). Returns keys whose finalize snapshot is ready."""
        live = (
            set(self._chunks_by_round)
            | set(self._round_seed_by_round)
            | set(self._v2_seed_fixed_at)
        )
        live -= {key for key, record in self._v2_round_results.items()}
        pending: list[tuple[int, int]] = []
        for key in list(live):
            self._maybe_fix_round_seed_locked(key)
            self._maybe_drop_non_openers_locked(key)
            self._maybe_drop_non_revealers_locked(key)
            self._maybe_finalize_v2_round_locked(key, None)
            if key in self._pending_finalize:
                pending.append(key)
        return pending

    def _run_ticked_finalizes(self, pending: list[tuple[int, int]]) -> None:
        """Run finalize snapshots collected by a liveness tick (lock-free)."""
        context = _LivenessContext()
        for key in pending:
            try:
                self._run_pending_finalize(key, context)
            except Exception as exc:  # noqa: BLE001
                print(
                    json.dumps(
                        {
                            "event": "aggregator_liveness_finalize_error",
                            "task_id": int(key[0]),
                            "epoch": int(key[1]),
                            "error": str(exc)[:200],
                        }
                    ),
                    flush=True,
                )

    def start_liveness_poller(self, interval: float = 0.1) -> None:
        if self._liveness_thread is not None:
            return
        self._liveness_stop = threading.Event()
        interval = max(0.05, float(interval))

        def _run() -> None:
            assert self._liveness_stop is not None
            while not self._liveness_stop.wait(interval):
                try:
                    with self._lock:
                        pending = self._tick_live_rounds_locked()
                    self._run_ticked_finalizes(pending)
                except Exception as exc:  # noqa: BLE001
                    print(
                        json.dumps(
                            {
                                "event": "aggregator_liveness_poll_error",
                                "error": str(exc)[:200],
                            }
                        ),
                        flush=True,
                    )

        self._liveness_thread = threading.Thread(
            target=_run, name="aggregator-liveness", daemon=True
        )
        self._liveness_thread.start()

    def stop_liveness_poller(self) -> None:
        if self._liveness_stop is not None:
            self._liveness_stop.set()
        if self._liveness_thread is not None:
            self._liveness_thread.join(timeout=1.0)
            self._liveness_thread = None

    def _missing_unmask_revealers_locked(self, key: tuple[int, int]) -> set[str]:
        """Survivors that still owe a frozen-cohort unmask reveal."""
        _, epoch = key
        workers_by_epoch = self._workers_by_epoch.get(epoch, {})
        survivors = self._v2_survivors_by_round.get(key) or set()
        dropped = self._v2_dropped_by_round.get(key, set())
        reveals = self._v2_unmask_streams_by_round.get(key, {})
        if not survivors or not dropped:
            return set()
        participants = set(survivors) | set(dropped)
        groups = self._masking_groups_locked(
            key, participants, workers=workers_by_epoch
        )
        group_by_worker = {
            worker_id: cohort
            for cohort in groups.values()
            for worker_id in cohort
        }
        missing: set[str] = set()
        for survivor in survivors:
            cohort = group_by_worker.get(survivor)
            if cohort is None and self._prepared_round_cohorts_locked(key):
                missing.add(survivor)
                continue
            for dropped_id in dropped.intersection(cohort or participants):
                if (survivor, dropped_id) not in reveals:
                    missing.add(survivor)
                    break
        return missing

    def _maybe_drop_non_revealers_locked(self, key: tuple[int, int]) -> None:
        """Reveal-phase dropout: a survivor that withholds an unmask stream
        after the deadline cannot wedge the round (Codex P1)."""
        if key in self._v2_round_results:
            return
        deadline = self._effective_round_deadline_seconds()
        started = self._v2_reveal_phase_at.get(key)
        if deadline is None or started is None:
            return
        if time.monotonic() - started < deadline:
            return
        missing = self._missing_unmask_revealers_locked(key)
        if not missing:
            return
        survivors = self._v2_survivors_by_round.get(key) or set()
        dropped = self._v2_dropped_by_round.get(key, set())
        _, epoch = key
        participants = set(survivors) | set(dropped)
        epoch_workers = self._workers_by_epoch.get(epoch, {})
        workers = {
            worker_id: epoch_workers[worker_id]
            for worker_id in participants
            if worker_id in epoch_workers
        }
        candidate_remaining = self._demote_unrecoverable_survivors_locked(
            key, survivors - missing, dropped | missing, workers=workers
        )
        remaining, below_quorum = self._survivors_with_cohort_quorum_locked(
            key,
            candidate_remaining,
            participants,
            workers=workers,
        )
        if below_quorum and not remaining:
            self._abandon_round_locked(key, epoch, workers)
            self._ops_report.increment("rounds_abandoned_below_quorum")
            return
        previous_dropped = set(dropped)
        self._v2_survivors_by_round[key] = remaining
        self._v2_dropped_by_round[key] = previous_dropped | (survivors - remaining)
        # New dropouts create extra unmask obligations for remaining
        # survivors; restart the reveal window so the next tick does not
        # immediately cascade-drop them (Codex P1).
        self._note_reveal_phase_locked(
            key, reset=self._v2_dropped_by_round[key] != previous_dropped
        )

    def _maybe_finalize_v2_round_locked(self, key: tuple[int, int], context) -> None:
        """Collect the finalize snapshot once the seed is fixed, every
        survivor's opening is in, and every required survivor × dropped
        mask-stream reveal has been verified.

        Masking is scoped by the frozen Prepare cohort, so a survivor is only
        expected to hold reveals for dropped peers in that exact cohort. The
        gate and lock-free aggregation snapshot share the same group mapping.

        Only the lightweight gate + snapshot collection run under
        ``self._lock``; the heavy aggregation runs lock-free via
        :meth:`_run_pending_finalize` (see MED-5)."""
        if key in self._v2_round_results or key in self._pending_finalize:
            return
        round_seed = self._round_seed_by_round.get(key)
        if round_seed is None:
            return
        _, epoch = key
        workers_by_epoch = self._workers_by_epoch.get(epoch, {})
        survivors = self._v2_survivors_by_round.get(key)
        if survivors is None:
            return
        if not survivors:
            return
        openings = self._sketch_openings_by_round.get(key, {})
        if not survivors <= set(openings):
            return
        dropped = self._v2_dropped_by_round.get(key, set())
        reveals = self._v2_unmask_streams_by_round.get(key, {})
        participants = set(survivors) | set(dropped)
        groups = self._masking_groups_locked(
            key, participants, workers=workers_by_epoch
        )
        group_of = {
            worker_id: shard
            for shard, cohort in groups.items()
            for worker_id in cohort
        }
        if participants - set(group_of):
            return
        for survivor in survivors:
            own_group = group_of[survivor]
            for dropped_id in dropped:
                if group_of[dropped_id] != own_group:
                    continue  # never masked across frozen cohorts
                if (survivor, dropped_id) not in reveals:
                    return
        # Snapshot the round state for lock-free aggregation. The round is
        # complete at this point (all chunks in, all openings in, all reveals
        # in), so no further writes to these collections can occur.
        self._pending_finalize[key] = {
            "round_seed": round_seed,
            "survivors": survivors,
            "dropped": dropped,
            "reveals": reveals,
            "chunks_by_worker": self._chunks_by_round.get(key, {}),
            "openings": openings,
            "masking_group_by_worker": group_of,
        }

    def _run_pending_finalize(self, key: tuple[int, int], context) -> None:
        """Execute a collected finalize snapshot outside the service lock.

        Only one RPC thread wins the ``_finalize_lock``; the other finds an
        empty queue and returns. The heavy compute in
        ``_finalize_v2_round_from_snapshot`` therefore runs at most once per
        round and never while ``self._lock`` is held."""
        with self._finalize_lock:
            snapshot = self._pending_finalize.pop(key, None)
            if snapshot is None:
                return
        try:
            self._finalize_v2_round_from_snapshot(key, snapshot, context)
        except Exception as exc:
            if _is_transient_finalize_error(exc):
                # Persist/transport faults can succeed on retry (Codex P1).
                with self._finalize_lock:
                    if key not in self._pending_finalize and key not in self._v2_round_results:
                        self._pending_finalize[key] = snapshot
            else:
                # Sketch/vector mismatches are deterministic on this
                # snapshot; requeueing would spin the liveness poller.
                with self._lock:
                    if key not in self._v2_round_results:
                        self._v2_round_results[key] = {
                            "abandoned": True,
                            "finalize_failed": True,
                            "task_id": int(key[0]),
                            "epoch": int(key[1]),
                            "error": str(exc)[:200],
                        }
            raise

    def GetRoundSketchSeed(self, request, context):  # noqa: N802
        self._authorize(context)
        _validate_worker_id(request.worker_id, context)
        _validate_uint_range(request.task_id, "task_id", 0, MAX_TASK_ID, context)
        _validate_uint_range(request.epoch, "epoch", 0, MAX_EPOCH, context)
        key = (int(request.task_id), int(request.epoch))
        with self._lock:
            workers = self._workers_by_epoch.get(int(request.epoch), {})
            if request.worker_id not in workers:
                context.abort(grpc.StatusCode.FAILED_PRECONDITION, "worker is not registered for epoch")
            pending = self._tick_live_rounds_locked()
        self._run_ticked_finalizes(pending)
        with self._lock:
            seed = self._round_seed_by_round.get(key)
            result = None
            if seed is None:
                result = self._v2_round_results.get(key)
                if result is not None:
                    seed = result.get("round_seed")
            cohort = self._masking_group_for_worker_locked(key, request.worker_id)
            live_dropped = self._v2_dropped_by_round.get(key, set())
            live_survivors = self._v2_survivors_by_round.get(key, set())
            if not live_survivors and result is not None and not result.get("abandoned"):
                live_dropped = set(result.get("dropped", []))
                live_survivors = set(result.get("survivors", []))
            if cohort is None or request.worker_id not in live_survivors:
                seed = None
                dropped = []
            else:
                dropped = sorted(live_dropped.intersection(cohort))
        if seed is None:
            return worker_pb2.SketchSeedResponse(ready=False)
        return worker_pb2.SketchSeedResponse(
            ready=True, sketch_seed=seed, dropped_worker_ids=dropped
        )

    def RevealVectorUnmask(self, request, context):  # noqa: N802
        self._authorize(context)
        _validate_worker_id(request.worker_id, context)
        _validate_worker_id(request.dropped_worker_id, context)
        _validate_uint_range(request.task_id, "task_id", 0, MAX_TASK_ID, context)
        _validate_uint_range(request.epoch, "epoch", 0, MAX_EPOCH, context)
        if request.dropped_worker_id == request.worker_id:
            context.abort(grpc.StatusCode.INVALID_ARGUMENT, "worker cannot unmask itself")
        if not request.stream:
            context.abort(grpc.StatusCode.INVALID_ARGUMENT, "stream is required")
        if len(request.stream) > MAX_VECTOR_LENGTH * self._v2_int_bytes:
            context.abort(grpc.StatusCode.RESOURCE_EXHAUSTED, "stream is too long")

        key = (int(request.task_id), int(request.epoch))
        with self._lock:
            self._prepare_epoch_locked(request.epoch, context)
            self._maybe_fix_round_seed_locked(key)
            self._maybe_drop_non_openers_locked(key)
            self._maybe_drop_non_revealers_locked(key)
            survivors = self._v2_survivors_by_round.get(key)
            if survivors is None:
                context.abort(
                    grpc.StatusCode.FAILED_PRECONDITION,
                    "round survivor set is not frozen yet",
                )
            if request.worker_id not in survivors:
                context.abort(
                    grpc.StatusCode.FAILED_PRECONDITION,
                    "only survivors may reveal dropout mask streams",
                )
            cohort = self._masking_group_for_worker_locked(key, request.worker_id)
            if cohort is None:
                context.abort(
                    grpc.StatusCode.FAILED_PRECONDITION,
                    "worker has no unique frozen Prepare cohort for this round",
                )
            if request.dropped_worker_id not in cohort:
                context.abort(
                    grpc.StatusCode.INVALID_ARGUMENT,
                    "dropped peer is outside the worker's frozen Prepare cohort",
                )
            dropped = self._v2_dropped_by_round.get(key, set())
            if request.dropped_worker_id not in dropped:
                context.abort(
                    grpc.StatusCode.INVALID_ARGUMENT,
                    f"peer is not dropped from this round: {request.dropped_worker_id}",
                )
            expected_hash = (
                self._v2_stream_hashes_by_round.get(key, {})
                .get(request.worker_id, {})
                .get(request.dropped_worker_id)
            )
            if expected_hash is None:
                context.abort(
                    grpc.StatusCode.FAILED_PRECONDITION,
                    "missing precommitted unmask stream hash for this pair",
                )
            stream_bytes = bytes(request.stream)
            actual_hash = DHMaskingProtocol.unmask_stream_commitment(
                task_id=int(request.task_id),
                epoch=int(request.epoch),
                revealer_id=request.worker_id,
                dropped_peer_id=request.dropped_worker_id,
                stream_bytes=stream_bytes,
            )
            if not hmac.compare_digest(expected_hash, actual_hash):
                context.abort(
                    grpc.StatusCode.INVALID_ARGUMENT,
                    "unmask stream does not match the hash precommitted with chunk 0",
                )
            if len(stream_bytes) % self._v2_int_bytes != 0:
                context.abort(
                    grpc.StatusCode.INVALID_ARGUMENT,
                    "stream length is not a multiple of int_bytes",
                )
            reveals = self._v2_unmask_streams_by_round.setdefault(key, {})
            reveal_key = (request.worker_id, request.dropped_worker_id)
            existing = reveals.get(reveal_key)
            if existing is not None:
                if existing != stream_bytes:
                    context.abort(grpc.StatusCode.ALREADY_EXISTS, "unmask stream already revealed")
                return worker_pb2.VectorUnmaskResponse(accepted=True)
            reveals[reveal_key] = stream_bytes
            self._maybe_finalize_v2_round_locked(key, context)
        # MED-5: the heavy finalize compute (chunk reassembly, aggregation,
        # sketch audit, fold) runs lock-free off the snapshot collected above.
        self._run_pending_finalize(key, context)
        return worker_pb2.VectorUnmaskResponse(accepted=True)

    def GetGlobalModel(self, request, context):  # noqa: N802
        self._authorize(context)
        _validate_worker_id(request.worker_id, context)
        _validate_uint_range(request.task_id, "task_id", 0, MAX_TASK_ID, context)
        offset = _validate_uint_range(request.offset, "offset", 0, MAX_VECTOR_LENGTH, context)
        limit = _validate_uint_range(request.limit, "limit", 0, MAX_VECTOR_LENGTH, context)
        with self._lock:
            state = self._global_model
            if state is None:
                return worker_pb2.GlobalModelResponse(rounds_aggregated=0, vector_length=0)
            vector_length = int(state["vector_length"])
            if offset > vector_length:
                context.abort(
                    grpc.StatusCode.OUT_OF_RANGE,
                    f"offset {offset} is beyond vector length {vector_length}",
                )
            # MED-12: limit=0 historically returned the whole vector, which
            # exceeds the gRPC message limit for large models. Clamp it to a
            # bounded page so the server never sends an unbounded reply; the
            # client's fetch_global_model pages explicitly.
            requested = DEFAULT_GLOBAL_MODEL_PAGE_SIZE if limit == 0 else int(limit)
            page_size = min(requested, DEFAULT_GLOBAL_MODEL_PAGE_SIZE)
            end = min(vector_length, offset + page_size)
            return worker_pb2.GlobalModelResponse(
                rounds_aggregated=int(state["rounds"]),
                vector_length=vector_length,
                accumulated_delta=[float(x) for x in state["delta"][offset:end]],
                offset=offset,
            )

    def SubmitSketchOpening(self, request, context):  # noqa: N802
        self._authorize(context)
        _validate_worker_id(request.worker_id, context)
        _validate_uint_range(request.task_id, "task_id", 0, MAX_TASK_ID, context)
        _validate_uint_range(request.epoch, "epoch", 0, MAX_EPOCH, context)
        opening = request.opening
        if opening.worker_id != request.worker_id:
            context.abort(grpc.StatusCode.INVALID_ARGUMENT, "opening worker_id mismatch")
        if opening.task_id != request.task_id:
            context.abort(grpc.StatusCode.INVALID_ARGUMENT, "opening task_id mismatch")
        if opening.epoch != request.epoch:
            context.abort(grpc.StatusCode.INVALID_ARGUMENT, "opening epoch mismatch")
        if len(opening.update_root) != 32:
            context.abort(grpc.StatusCode.INVALID_ARGUMENT, "opening update_root must be 32 bytes")
        if len(opening.sketch_seed) != 32:
            context.abort(grpc.StatusCode.INVALID_ARGUMENT, "opening sketch_seed must be 32 bytes")
        if not opening.sketch_values:
            context.abort(grpc.StatusCode.INVALID_ARGUMENT, "opening sketch_values are required")
        if len(opening.openings) > MAX_SUBMISSIONS_PER_ROUND:
            context.abort(grpc.StatusCode.RESOURCE_EXHAUSTED, "too many coordinate openings")
        self._verify_sketch_opening_or_abort(opening, context)

        key = (int(request.task_id), int(request.epoch))
        with self._lock:
            self._prepare_epoch_locked(request.epoch, context)
            workers = self._workers_by_epoch.get(request.epoch, {})
            worker_record = workers.get(request.worker_id)
            if worker_record is None:
                context.abort(grpc.StatusCode.FAILED_PRECONDITION, "worker is not registered for epoch")
            expected_shard = self._expected_shard_for(worker_record)
            if not self._shard_index_acceptable(opening.shard_index, worker_record):
                context.abort(
                    grpc.StatusCode.INVALID_ARGUMENT,
                    f"opening shard_index mismatch: expected {expected_shard}",
                )

            # Delayed-seed rounds: once the shared seed is fixed, only openings
            # derived from it are acceptable (anything else lets a worker pick
            # its own audit coordinates).
            round_seed = self._round_seed_by_round.get(key)
            if round_seed is not None and bytes(opening.sketch_seed) != round_seed:
                context.abort(
                    grpc.StatusCode.FAILED_PRECONDITION,
                    "opening sketch_seed does not match the round's shared seed",
                )
            survivors = self._v2_survivors_by_round.get(key)
            if survivors is not None and request.worker_id not in survivors:
                context.abort(
                    grpc.StatusCode.FAILED_PRECONDITION,
                    "round survivor set is frozen; worker was dropped from this round",
                )

            opening_bytes = _proto_bytes(opening)
            receipt = self._receipt_fields(
                worker_record=worker_record,
                task_id=int(request.task_id),
                scope=1,  # receipts.SCOPE_OPENING
                index=0,
                payload_hash=hashlib.sha256(opening_bytes).digest(),
            )
            openings = self._sketch_openings_by_round.setdefault(key, {})
            existing = openings.get(request.worker_id)
            if existing is not None:
                if existing["opening_bytes"] == opening_bytes:
                    return worker_pb2.SketchOpeningResponse(accepted=True, **receipt)
                context.abort(grpc.StatusCode.ALREADY_EXISTS, "sketch opening already submitted")
            openings[request.worker_id] = {
                "worker_id": request.worker_id,
                "task_id": int(request.task_id),
                "epoch": int(request.epoch),
                "opening": opening,
                "opening_bytes": opening_bytes,
                "sketch_values": [int(value) for value in opening.sketch_values],
            }

            # Drive the round to completion: when the shared seed is fixed,
            # every survivor's opening is in, and every survivor × dropped
            # mask-stream reveal has been verified, unmask + verify + fold
            # the mean delta into the global model. The snapshot is collected
            # under the lock; the heavy aggregation runs lock-free below.
            self._maybe_drop_non_openers_locked(key)
            self._maybe_drop_non_revealers_locked(key)
            self._maybe_finalize_v2_round_locked(key, context)

        # MED-5: finalize compute runs outside the service lock.
        self._run_pending_finalize(key, context)

        return worker_pb2.SketchOpeningResponse(accepted=True, **receipt)

    def _finalize_v2_round_from_snapshot(
        self, key: tuple[int, int], snapshot: dict[str, Any], context
    ) -> None:
        """Unmask the vector aggregate, audit it against the openings, and
        fold the FedAvg mean delta into the global model.

        Runs once per round, lock-free, on a snapshot collected under
        ``self._lock`` (MED-5). The heavy compute — chunk reassembly, numpy
        aggregation, sketch audit — stays off the service lock; only the fold
        into ``self._global_model``, the result record, and the round-state
        teardown re-acquire ``self._lock``."""
        if key in self._v2_round_results:
            return
        task_id, epoch = key
        round_seed = snapshot["round_seed"]
        survivors = snapshot["survivors"]
        dropped = snapshot["dropped"]
        reveals = snapshot["reveals"]
        chunks_by_worker = snapshot["chunks_by_worker"]
        openings = snapshot["openings"]
        group_of = snapshot["masking_group_by_worker"]

        # LOW-16: the quantization bits and per-coordinate byte width are a
        # cross-end contract (worker quantizes with 1<<bits, aggregator
        # dequantizes with the same 1<<bits after decoding int_bytes-wide
        # residues). A bits value that cannot round-trip through the signed
        # int_bytes encoding is a deployment misconfiguration; fail loudly at
        # the first round instead of silently scaling the model.
        max_bits = 8 * self._v2_int_bytes - 1
        if self._v2_quantization_bits > max_bits:
            context.abort(
                grpc.StatusCode.FAILED_PRECONDITION,
                f"v2_quantization_bits {self._v2_quantization_bits} exceeds the "
                f"{max_bits} bits representable in {self._v2_int_bytes}-byte residues",
            )

        # 1. Reassemble each survivor's full masked vector from its chunks
        # (raw bytes — the aggregation helper works on encoded residues).
        masked_vectors: dict[str, bytes] = {}
        vector_length = 0
        for worker_id in sorted(survivors):
            worker_chunks = chunks_by_worker.get(worker_id, {})
            if not self._worker_chunks_complete(worker_chunks):
                context.abort(
                    grpc.StatusCode.FAILED_PRECONDITION,
                    f"worker {worker_id} chunks incomplete at finalize",
                )
            joined = b"".join(worker_chunks[i]["masked_chunk"] for i in sorted(worker_chunks))
            if len(joined) % self._v2_int_bytes != 0:
                context.abort(
                    grpc.StatusCode.INVALID_ARGUMENT,
                    f"worker {worker_id} vector is not a whole number of coordinates",
                )
            length = len(joined) // self._v2_int_bytes
            declared = worker_chunks[0]["vector_length"]
            if declared and length != declared:
                context.abort(
                    grpc.StatusCode.INVALID_ARGUMENT,
                    f"worker {worker_id} vector length mismatch",
                )
            if vector_length and length != vector_length:
                context.abort(
                    grpc.StatusCode.INVALID_ARGUMENT,
                    "workers submitted vectors of different lengths",
                )
            vector_length = length
            masked_vectors[worker_id] = joined

        # 2. Coordinate-wise sum over Z_{2^k}: pairwise masks between survivors
        # cancel. Masks a survivor applied vs a dropped peer do not — subtract
        # each survivor's revealed signed stream vs each dropped peer (bound to
        # the hash it precommitted with chunk 0) before reducing. The whole
        # step runs on uint64 residues (numpy when available) — this is the
        # streaming path that keeps ~10M-coordinate rounds practical.
        # Prepare is the masking transcript: masks cancel WITHIN each frozen
        # cohort and reveals are consumed only within that same cohort. This
        # remains true even when the legacy shard-range fold flag is disabled.
        groups: dict[int, list[str]] = {}
        for worker_id in sorted(survivors):
            groups.setdefault(group_of.get(worker_id, 0), []).append(worker_id)

        group_aggregates: dict[int, list[int]] = {}
        for shard, members in sorted(groups.items()):
            reveal_streams: list[bytes] = []
            for survivor in members:
                for dropped_id in sorted(dropped):
                    if group_of.get(dropped_id, 0) != shard:
                        continue  # never masked across groups: nothing to reveal
                    stream = reveals.get((survivor, dropped_id))
                    if stream is None:
                        context.abort(
                            grpc.StatusCode.FAILED_PRECONDITION,
                            f"missing unmask stream reveal: {survivor} vs {dropped_id}",
                        )
                    if len(stream) != vector_length * self._v2_int_bytes:
                        context.abort(
                            grpc.StatusCode.INVALID_ARGUMENT,
                            f"unmask stream length mismatch: {survivor} vs {dropped_id}",
                        )
                    reveal_streams.append(stream)
            group_aggregates[shard] = aggregate_masked_vectors(
                [masked_vectors[worker_id] for worker_id in members],
                reveal_streams,
                vector_length=vector_length,
                int_bytes=self._v2_int_bytes,
            )
        # The whole-round aggregate (for the sketch audit and the on-chain
        # anchor) is the elementwise sum of the group aggregates — each
        # group's masks cancelled internally, so each group aggregate is
        # that group's TRUE sum.
        aggregate = [
            sum(group_aggregates[shard][i] for shard in group_aggregates)
            for i in range(vector_length)
        ]

        # 3. Sketch audit: at the shared-seed coordinates, the sum of the
        # workers' Merkle-verified opened values must equal the unmasked
        # aggregate. A worker whose masked vector differs from its committed
        # vector is caught here (its opening verified against the on-chain
        # update_root, so it cannot lie in the opening instead).
        coords = derive_signed_coordinates(round_seed, vector_length, self._v2_sketch_dim)
        expected = [coord.sign * aggregate[coord.index] for coord in coords]
        summed = aggregate_sketches(
            openings[worker_id]["sketch_values"] for worker_id in sorted(survivors)
        )
        if summed != expected:
            self._ops_report.increment("sketch_mismatches")
            context.abort(
                grpc.StatusCode.FAILED_PRECONDITION,
                "aggregate sketch mismatch: masked submissions are inconsistent "
                "with the committed vectors",
            )

        # 4. FedAvg: dequantized mean delta(s), folded into the global model.
        n = len(masked_vectors)
        scale = float(n * (1 << self._v2_quantization_bits))
        mean_delta = [v / scale for v in aggregate]

        # M6 shard coordinate ranges (FLCHAIN_SHARD_RANGES=1). With
        # per-shard masking groups (phase 2 of docs/PER_SHARD_ROUNDS.md),
        # EACH group's aggregate is that shard window's true sum, so a round
        # may carry SEVERAL windows: each group's own FedAvg mean (over that
        # group's member count) scatters into its window of the full-length
        # global vector. The phase-1 mixed-window rejection is superseded —
        # cross-group mask pollution can no longer happen (groups never
        # masked against each other), and any residual inconsistency is
        # caught by the sketch audit above.
        num_shards = max(1, len(self.public_params.crt_primes))
        if self._shard_partitioned():
            declared_full = int(os.getenv("AGGREGATOR_FULL_VECTOR_LENGTH", "0"))
            tracked_length = declared_full or vector_length * num_shards
            folds = [
                (
                    shard * vector_length,
                    [
                        v / float(len(members) * (1 << self._v2_quantization_bits))
                        for v in group_aggregates[shard]
                    ],
                )
                for shard, members in sorted(groups.items())
            ]
        else:
            tracked_length = vector_length
            folds = [(0, mean_delta)]

        # MED-9: reject non-finite fold deltas before they poison the tracked
        # global model. A NaN/Inf here means the aggregate overflowed or the
        # quantized scale was degenerate — folding it in would corrupt every
        # later round.
        for fold_offset, fold_delta in folds:
            for offset, step in enumerate(fold_delta):
                index = fold_offset + offset
                if index >= tracked_length:
                    break
                if not math.isfinite(float(step)):
                    context.abort(
                        grpc.StatusCode.FAILED_PRECONDITION,
                        f"non-finite mean-delta at coordinate {index}",
                    )

        # Anchor material for the on-chain RoundRecord (Phase A of
        # docs/AGGREGATOR_DECENTRALIZATION.md) — computed before the round
        # state is consumed, so the record can be posted at any later time.
        participant_ids = sorted(survivors)
        participant_hash = _participant_set_hash(participant_ids)
        sketch_hasher = hashlib.sha256()
        sketch_hasher.update(b"flchain-v2-aggregate-sketch-v1")
        for value in expected:
            sketch_hasher.update(int(value).to_bytes(16, "big", signed=True))
        transcript_hash = _aggregation_transcript_hash(
            task_id=task_id,
            epoch=epoch,
            participant_ids=participant_ids,
            chunks={worker_id: dict(chunks_by_worker.get(worker_id, {})) for worker_id in participant_ids},
            openings=openings,
            aggregate_sketch=expected,
            checkpoint_cid=None,
        )

        # Commit under the service lock: fold into a COPY of the global
        # model, persist, then swap. Mutating in place before persist
        # would double-count the same round if persist/teardown fails and
        # the snapshot is retried (Codex P1).
        with self._lock:
            if key in self._v2_round_results:
                return
            if self._global_model is None:
                live = {
                    "rounds": 0,
                    "vector_length": tracked_length,
                    "delta": [0.0] * tracked_length,
                }
            else:
                live = self._global_model
            if live["vector_length"] != tracked_length:
                context.abort(
                    grpc.StatusCode.FAILED_PRECONDITION,
                    "vector length does not match the tracked global model",
                )
            working = {
                "rounds": int(live["rounds"]),
                "vector_length": int(live["vector_length"]),
                "delta": list(live["delta"]),
            }
            delta = working["delta"]
            for fold_offset, fold_delta in folds:
                for offset, step in enumerate(fold_delta):
                    index = fold_offset + offset
                    if index >= tracked_length:
                        break  # zero-padding of the last shard's window
                    delta[index] += step
            working["rounds"] += 1
            previous = self._global_model
            self._global_model = working
            try:
                self._persist_global_model_locked()
            except Exception:
                self._global_model = previous
                raise

            self._v2_round_results[key] = {
                "task_id": task_id,
                "epoch": epoch,
                "num_workers": n,
                "vector_length": vector_length,
                # Per-shard rounds (phase 5): lets shard leaders derive their
                # window (shard * vector_length, vector_length) for the DA
                # checkpoint's confinement declaration.
                "shard_ranges": self._shard_partitioned(),
                "aggregate_quantized": aggregate,
                "mean_delta": mean_delta,
                "round_seed": round_seed,
                "survivors": participant_ids,
                "dropped": sorted(dropped),
                "participant_set_hash": participant_hash,
                "transcript_hash": transcript_hash,
                "aggregate_sketch_hash": sketch_hasher.digest(),
            }
            fixed_at = self._v2_seed_fixed_at.get(key)
            if fixed_at is not None:
                self._ops_report.set_mapping_value(
                    "round_phase_durations",
                    "SketchOpening",
                    max(0.0, time.monotonic() - fixed_at),
                )
            # Round state is consumed; drop it so memory does not grow per round.
            self._chunks_by_round.pop(key, None)
            self._round_seed_by_round.pop(key, None)
            self._v2_first_chunk_at.pop(key, None)
            self._v2_seed_fixed_at.pop(key, None)
            self._v2_survivors_by_round.pop(key, None)
            self._v2_dropped_by_round.pop(key, None)
            self._v2_stream_hashes_by_round.pop(key, None)
            self._v2_unmask_streams_by_round.pop(key, None)

    def v2_round_result(self, task_id: int, epoch: int) -> dict[str, Any] | None:
        """Test/inspection hook: the SUCCESSFUL V2 round record, if any.

        Abandoned / finalize-failed tombstones are internal liveness state,
        not finalized rounds, so callers observe ``None`` for them.
        """
        with self._lock:
            record = self._v2_round_results.get((int(task_id), int(epoch)))
            if record is None or record.get("abandoned") or record.get("finalize_failed"):
                return None
            return dict(record)

    def GetRoundAnchor(self, request, context):  # noqa: N802
        self._authorize(context)
        _validate_worker_id(request.worker_id, context)
        _validate_uint_range(request.task_id, "task_id", 0, MAX_TASK_ID, context)
        _validate_uint_range(request.epoch, "epoch", 0, MAX_EPOCH, context)
        with self._lock:
            pending = self._tick_live_rounds_locked()
        self._run_ticked_finalizes(pending)
        with self._lock:
            record = self._v2_round_results.get((int(request.task_id), int(request.epoch)))
        if record is None or record.get("abandoned") or "participant_set_hash" not in record:
            return worker_pb2.RoundAnchorResponse(ready=False)
        return worker_pb2.RoundAnchorResponse(
            ready=True,
            participant_set_hash=record["participant_set_hash"],
            transcript_hash=record["transcript_hash"],
            aggregate_sketch_hash=record["aggregate_sketch_hash"],
            num_workers=int(record["num_workers"]),
            vector_length=int(record.get("vector_length", 0)),
            shard_ranges=bool(record.get("shard_ranges", False)),
        )

    def ShareKey(self, request, context):  # noqa: N802
        self._authorize(context)
        _validate_worker_id(request.worker_id, context)
        _validate_uint_range(request.epoch, "epoch", 0, MAX_EPOCH, context)
        if self._secure_agg_protocol != "dh":
            context.abort(grpc.StatusCode.FAILED_PRECONDITION, "DH key exchange is disabled")
        if not request.dh_public_key or len(request.dh_public_key) != 32:
            context.abort(grpc.StatusCode.INVALID_ARGUMENT, "dh_public_key must be exactly 32 bytes")

        with self._lock:
            self._prepare_epoch_locked(request.epoch, context)
            workers = self._workers_by_epoch.get(request.epoch, {})
            if request.worker_id not in workers:
                context.abort(grpc.StatusCode.FAILED_PRECONDITION, "worker is not registered for epoch")
            keys = self._public_keys_by_epoch.setdefault(request.epoch, {})
            if request.worker_id in keys and keys[request.worker_id] != request.dh_public_key:
                # A differing key means the worker restarted and lost its DH
                # private key. Re-keying is safe only while no masked payload
                # exists for this epoch: workers fetch peer keys at submission
                # time (share_key is re-called inside submit_masked_gradient),
                # so before the first submission no mask can reference the old
                # key. After that, replacing the key would silently break mask
                # cancellation for peers that already submitted.
                vector_key_frozen = any(
                    key[1] == int(request.epoch)
                    and request.worker_id in entry["workers"]
                    for key, entry in self._prepared_vector_cohorts.items()
                )
                if vector_key_frozen or self._epoch_has_masked_payloads_locked(
                    request.epoch
                ):
                    context.abort(grpc.StatusCode.ALREADY_EXISTS, "worker DH key share already registered")
                print(
                    json.dumps(
                        {
                            "event": "share_key_rekeyed",
                            "worker_id": request.worker_id,
                            "epoch": int(request.epoch),
                        }
                    ),
                    flush=True,
                )
            keys[request.worker_id] = request.dh_public_key
            # Per-shard masking groups (phase 2): a worker only ever sees —
            # and therefore only ever masks against — its own shard group's
            # keys, so each group's pairwise masks cancel independently.
            group = set(self._group_peers_locked(workers, request.worker_id))
            record = workers.get(request.worker_id)
            shard = self._expected_shard_for(record) if record is not None else 0
            frozen = self._frozen_mask_cohort.get((int(request.epoch), int(shard or 0)))
            if frozen is not None:
                group = {worker_id for worker_id in group if worker_id in frozen}
            peer_keys = {
                worker_id: public_key
                for worker_id, public_key in keys.items()
                if worker_id != request.worker_id and worker_id in group
            }

        return worker_pb2.KeyShareResponse(
            accepted=True,
            peer_public_keys=peer_keys,
        )

    def PrepareVectorUpload(self, request, context):  # noqa: N802
        """Freeze and return the exact DH cohort before chain commitment.

        A worker must build the Merkle root over the *masked* chunks, which in
        turn requires an immutable peer-key set.  This RPC is idempotent for
        the same context and returns ``ready=false`` while authoritative
        assignees have not registered/shared keys.  Once ready, neither the
        cohort nor any key/dimension can change for that task round.
        """

        self._authorize(context)
        _validate_worker_id(request.worker_id, context)
        _validate_uint_range(request.task_id, "task_id", 0, MAX_TASK_ID, context)
        _validate_uint_range(request.epoch, "epoch", 0, MAX_EPOCH, context)
        _validate_uint_range(request.shard_index, "shard_index", 0, 2**16 - 1, context)
        _validate_uint_range(request.vector_length, "vector_length", 1, MAX_VECTOR_LENGTH, context)
        _validate_uint_range(
            request.total_chunks,
            "total_chunks",
            1,
            self._max_chunks_per_worker,
            context,
        )
        if int(request.protocol_version) != PAYLOAD_PROTOCOL_VERSION:
            context.abort(
                grpc.StatusCode.FAILED_PRECONDITION,
                f"payload protocol version {int(request.protocol_version)} is unsupported; "
                f"expected {PAYLOAD_PROTOCOL_VERSION}",
            )
        if self._secure_agg_protocol != "dh":
            context.abort(
                grpc.StatusCode.FAILED_PRECONDITION,
                "vector secure aggregation requires DH key exchange",
            )
        if len(request.dh_public_key) != 32:
            context.abort(
                grpc.StatusCode.INVALID_ARGUMENT,
                "dh_public_key must be exactly 32 bytes",
            )

        # Scheduler storage is immutable after assignment. Query outside the
        # service lock so a slow/unavailable node cannot stall all data-plane
        # RPCs. ``None`` is allowed only for explicit local/in-memory tests.
        expected_accounts: set[bytes] | None = None
        reader = self._chain_reader
        if reader is not None:
            resolver = getattr(reader, "get_task_shard_workers", None)
            if not callable(resolver):
                if self._require_payload_commitment:
                    context.abort(
                        grpc.StatusCode.UNAVAILABLE,
                        "chain reader has no shard-assignment resolver",
                    )
            else:
                try:
                    resolved = resolver(
                        int(request.task_id), int(request.shard_index)
                    )
                    if resolved is not None:
                        expected_accounts = {
                            _account_key(account) for account in resolved
                        }
                except Exception as exc:  # noqa: BLE001 - infrastructure failure
                    context.abort(
                        grpc.StatusCode.UNAVAILABLE,
                        f"authoritative shard assignment lookup failed: {str(exc)[:160]}",
                    )
        elif self._require_payload_commitment:
            context.abort(
                grpc.StatusCode.UNAVAILABLE,
                "authoritative chain assignment resolver is unavailable",
            )

        with self._lock:
            self._prepare_epoch_locked(request.epoch, context)
            workers = self._workers_by_epoch.get(int(request.epoch), {})
            worker_record = workers.get(request.worker_id)
            if worker_record is None:
                context.abort(
                    grpc.StatusCode.FAILED_PRECONDITION,
                    "worker is not registered for epoch",
                )
            expected_shard = self._expected_shard_for(worker_record)
            if int(request.shard_index) != int(expected_shard):
                context.abort(
                    grpc.StatusCode.INVALID_ARGUMENT,
                    f"prepare shard_index mismatch: expected {expected_shard}",
                )

            keys = self._public_keys_by_epoch.setdefault(int(request.epoch), {})
            old_key = keys.get(request.worker_id)
            if old_key is not None and old_key != bytes(request.dh_public_key):
                if any(
                    request.worker_id in entry["workers"]
                    for key, entry in self._prepared_vector_cohorts.items()
                    if key[1] == int(request.epoch)
                ):
                    context.abort(
                        grpc.StatusCode.ALREADY_EXISTS,
                        "worker DH key is already frozen by a prepared vector cohort",
                    )
            keys[request.worker_id] = bytes(request.dh_public_key)

            group = {
                worker_id
                for worker_id, record in workers.items()
                if self._expected_shard_for(record) == int(request.shard_index)
            }
            if expected_accounts is not None:
                if not expected_accounts:
                    context.abort(
                        grpc.StatusCode.PERMISSION_DENIED,
                        "the chain has no worker assigned to this task shard",
                    )
                account_to_workers: dict[bytes, list[str]] = {}
                for worker_id in group:
                    identity = bytes(workers[worker_id].chain_pubkey or b"")
                    if identity:
                        account_to_workers.setdefault(_account_key(identity), []).append(
                            worker_id
                        )
                requester_identity = bytes(worker_record.chain_pubkey or b"")
                if not requester_identity or _account_key(requester_identity) not in expected_accounts:
                    context.abort(
                        grpc.StatusCode.PERMISSION_DENIED,
                        "worker registration is not an on-chain assignee for this shard",
                    )
                duplicate = [
                    account
                    for account, ids in account_to_workers.items()
                    if account in expected_accounts and len(ids) != 1
                ]
                if duplicate:
                    context.abort(
                        grpc.StatusCode.FAILED_PRECONDITION,
                        "multiple worker_ids registered the same assigned chain identity",
                    )
                missing_accounts = expected_accounts - set(account_to_workers)
                if missing_accounts:
                    return worker_pb2.VectorPrepareResponse(
                        ready=False,
                        message=(
                            f"waiting for {len(missing_accounts)} assigned worker(s) "
                            "to register"
                        ),
                    )
                cohort = {
                    account_to_workers[account][0] for account in expected_accounts
                }
            else:
                cohort = set(group)

            missing_keys = sorted(worker_id for worker_id in cohort if worker_id not in keys)
            if missing_keys:
                return worker_pb2.VectorPrepareResponse(
                    ready=False,
                    message=f"waiting for {len(missing_keys)} cohort DH key(s)",
                )

            cohort_hash = _cohort_commitment(
                protocol_version=int(request.protocol_version),
                task_id=int(request.task_id),
                epoch=int(request.epoch),
                shard_index=int(request.shard_index),
                vector_length=int(request.vector_length),
                total_chunks=int(request.total_chunks),
                workers=cohort,
                public_keys=keys,
            )
            cohort_key = (
                int(request.task_id),
                int(request.epoch),
                int(request.shard_index),
            )
            candidate = {
                "protocol_version": int(request.protocol_version),
                "vector_length": int(request.vector_length),
                "total_chunks": int(request.total_chunks),
                "workers": set(cohort),
                "public_keys": {
                    worker_id: bytes(keys[worker_id]) for worker_id in cohort
                },
                "cohort_hash": cohort_hash,
            }
            existing = self._prepared_vector_cohorts.get(cohort_key)
            if existing is not None and existing != candidate:
                context.abort(
                    grpc.StatusCode.ALREADY_EXISTS,
                    "vector cohort is already frozen with different context or keys",
                )
            legacy_key = (int(request.epoch), int(request.shard_index))
            legacy_frozen = self._frozen_mask_cohort.get(legacy_key)
            if legacy_frozen is not None and legacy_frozen != cohort:
                context.abort(
                    grpc.StatusCode.ALREADY_EXISTS,
                    "masking cohort is already frozen for this epoch/shard",
                )
            self._prepared_vector_cohorts[cohort_key] = candidate
            self._frozen_mask_cohort[legacy_key] = set(cohort)
            self._receipt_context_tasks.add(int(request.task_id))
            peer_keys = {
                worker_id: bytes(keys[worker_id])
                for worker_id in cohort
                if worker_id != request.worker_id
            }

        return worker_pb2.VectorPrepareResponse(
            ready=True,
            peer_public_keys=peer_keys,
            cohort_hash=cohort_hash,
            message="",
        )

    def RevealUnmaskShares(self, request, context):  # noqa: N802
        self._authorize(context)
        if self._secure_agg_protocol != "dh":
            context.abort(grpc.StatusCode.FAILED_PRECONDITION, "DH unmasking is disabled")
        _validate_worker_id(request.worker_id, context)
        _validate_uint_range(request.task_id, "task_id", 0, MAX_TASK_ID, context)
        _validate_uint_range(request.epoch, "epoch", 0, MAX_EPOCH, context)
        if len(request.unmask_seeds) > MAX_WORKERS_PER_EPOCH:
            context.abort(grpc.StatusCode.RESOURCE_EXHAUSTED, "too many unmask shares")
        round_key = (int(request.task_id), int(request.epoch))
        with self._lock:
            self._prepare_epoch_locked(request.epoch, context)
            workers = self._workers_by_epoch.get(request.epoch, {})
            if request.worker_id not in workers:
                context.abort(grpc.StatusCode.FAILED_PRECONDITION, "worker is not registered for epoch")
            keys = self._public_keys_by_epoch.get(request.epoch, {})
            if request.worker_id not in keys:
                context.abort(grpc.StatusCode.FAILED_PRECONDITION, "worker DH key share is missing")
            submissions = self._submissions_by_round.get(round_key, {})
            if request.worker_id not in submissions:
                context.abort(
                    grpc.StatusCode.FAILED_PRECONDITION,
                    "only submitted survivors can reveal dropout unmask shares",
                )
            parsed: dict[str, int] = {}
            for dropped_peer_id, raw in request.unmask_seeds.items():
                _validate_worker_id(dropped_peer_id, context)
                if dropped_peer_id == request.worker_id:
                    context.abort(grpc.StatusCode.INVALID_ARGUMENT, "worker cannot unmask itself")
                if dropped_peer_id not in workers:
                    context.abort(grpc.StatusCode.INVALID_ARGUMENT, f"unknown dropped peer: {dropped_peer_id}")
                if dropped_peer_id in submissions:
                    context.abort(
                        grpc.StatusCode.INVALID_ARGUMENT,
                        f"peer has already submitted and is not dropped: {dropped_peer_id}",
                    )
                if dropped_peer_id not in keys:
                    context.abort(
                        grpc.StatusCode.FAILED_PRECONDITION,
                        f"dropped peer DH key share is missing: {dropped_peer_id}",
                    )
                try:
                    parsed[dropped_peer_id] = self._verify_unmask_share_locked(
                        task_id=int(request.task_id),
                        epoch=int(request.epoch),
                        revealer_id=request.worker_id,
                        dropped_peer_id=dropped_peer_id,
                        raw=bytes(raw),
                        context=context,
                    )
                except ValueError as exc:
                    context.abort(grpc.StatusCode.INVALID_ARGUMENT, str(exc))
            round_shares = self._unmask_shares_by_round.setdefault(round_key, {})
            round_shares[request.worker_id] = parsed

        return worker_pb2.UnmaskResponse(accepted=True)

    def _verify_unmask_share_locked(
        self,
        *,
        task_id: int,
        epoch: int,
        revealer_id: str,
        dropped_peer_id: str,
        raw: bytes,
        context,
    ) -> int:
        if _allow_insecure_unmask() and len(raw) == 8:
            return _signed_i64_from_bytes(raw)

        contribution, nonce = DHMaskingProtocol.decode_unmask_share(raw)
        round_key = (task_id, epoch)
        commitments = self._unmask_commitments_by_round.get(round_key, {})
        worker_commitments = commitments.get(revealer_id, {})
        expected_commitment = worker_commitments.get(dropped_peer_id)
        if expected_commitment is None:
            context.abort(
                grpc.StatusCode.FAILED_PRECONDITION,
                f"missing precommitted DH unmask share for dropped peer: {dropped_peer_id}",
            )
        keys = self._public_keys_by_epoch.get(epoch, {})
        actual_commitment = DHMaskingProtocol.unmask_share_commitment(
            task_id=task_id,
            epoch=epoch,
            revealer_id=revealer_id,
            dropped_peer_id=dropped_peer_id,
            revealer_public_key=keys[revealer_id],
            dropped_peer_public_key=keys[dropped_peer_id],
            contribution=contribution,
            nonce=nonce,
        )
        if not hmac.compare_digest(expected_commitment, actual_commitment):
            context.abort(
                grpc.StatusCode.INVALID_ARGUMENT,
                "DH unmask share does not match the precommitted opening",
            )
        return contribution

    def submissions_for(self, task_id: int, epoch: int) -> list[dict[str, Any]]:
        with self._lock:
            return list(self._submissions_by_round.get((task_id, epoch), {}).values())

    def sketch_openings_for(self, task_id: int, epoch: int) -> list[dict[str, Any]]:
        with self._lock:
            return list(self._sketch_openings_by_round.get((task_id, epoch), {}).values())

    def aggregate_sketch_for(self, task_id: int, epoch: int) -> list[int]:
        openings = self.sketch_openings_for(task_id, epoch)
        return aggregate_sketches(record["sketch_values"] for record in openings)

    def verify_round_aggregate_sketch(
        self,
        task_id: int,
        epoch: int,
        aggregate_sketch: list[int],
    ) -> bool:
        return self.aggregate_sketch_for(task_id, epoch) == [int(value) for value in aggregate_sketch]

    def aggregate_round(
        self,
        task_id: int,
        epoch: int,
        *,
        model_state: dict[str, Any] | None = None,
        metadata: dict[str, Any] | None = None,
        persist_checkpoint: bool | None = None,
    ) -> AggregatedResult:
        _validate_uint_range(task_id, "task_id", 0, MAX_TASK_ID)
        _validate_uint_range(epoch, "epoch", 0, MAX_EPOCH)
        submissions = self.submissions_for(task_id, epoch)
        if self._secure_agg_protocol == "dh":
            with self._lock:
                registered = set(self._workers_by_epoch.get(epoch, {}))
                submitted = {str(submission["worker_id"]) for submission in submissions}
                unmask_shares = {
                    worker_id: dict(shares)
                    for worker_id, shares in self._unmask_shares_by_round.get((task_id, epoch), {}).items()
                }
            missing = sorted(registered - submitted)
            if registered and len(submitted) < _minimum_survivors(len(registered)):
                raise RuntimeError(
                    "cannot aggregate DH-masked round below dropout threshold: "
                    f"{len(submitted)}/{len(registered)} submitted"
                )
            if missing and submissions:
                recovery = _dropout_recovery_mask(
                    submitted=submitted,
                    missing=set(missing),
                    unmask_shares=unmask_shares,
                )
                submissions = [dict(submission) for submission in submissions]
                # Cancel the dropped workers' residual masks in the same modular
                # space and keep the value centered in the signed range.
                submissions[0]["masked_norm"] = reduce_centered(
                    int(submissions[0]["masked_norm"]) - recovery
                )
        result = self._secure_aggregator.aggregate(
            task_id=task_id,
            submissions=submissions,
            epoch=epoch,
            model_state=model_state,
            metadata=metadata,
            persist_checkpoint=persist_checkpoint,
        )
        with self._lock:
            chunks = {
                worker_id: dict(worker_chunks)
                for worker_id, worker_chunks in self._chunks_by_round.get((task_id, epoch), {}).items()
            }
            openings = dict(self._sketch_openings_by_round.get((task_id, epoch), {}))
            participant_ids = sorted(
                set(chunks)
                | set(openings)
                | {str(submission["worker_id"]) for submission in submissions}
            )
            if participant_ids or openings:
                result.aggregate_sketch = aggregate_sketches(
                    record["sketch_values"] for record in openings.values()
                )
                result.participant_set_hash = _participant_set_hash(participant_ids)
                result.aggregation_transcript_hash = _aggregation_transcript_hash(
                    task_id=task_id,
                    epoch=epoch,
                    participant_ids=participant_ids,
                    chunks=chunks,
                    openings=openings,
                    aggregate_sketch=result.aggregate_sketch,
                    checkpoint_cid=result.checkpoint_cid,
                )
            self._submissions_by_round.pop((task_id, epoch), None)
            self._unmask_commitments_by_round.pop((task_id, epoch), None)
            self._unmask_shares_by_round.pop((task_id, epoch), None)
            self._chunks_by_round.pop((task_id, epoch), None)
            self._sketch_openings_by_round.pop((task_id, epoch), None)
        return result

    def latest_checkpoint_cid(self, task_id: int) -> str | None:
        return self._secure_aggregator.latest_checkpoint_cid(task_id)

    def load_checkpoint(self, cid: str) -> dict[str, Any]:
        return self._secure_aggregator.load_checkpoint(cid)

    def state_summary(self) -> dict[str, Any]:
        with self._lock:
            return {
                "epochs": sorted(self._workers_by_epoch),
                "registered_workers": sum(len(workers) for workers in self._workers_by_epoch.values()),
                "submission_rounds": {
                    f"{task_id}:{epoch}": len(submissions)
                    for (task_id, epoch), submissions in self._submissions_by_round.items()
                },
            }

    def _authorize(self, context) -> None:
        if not self._auth_token:
            return
        metadata = {
            key.lower(): value
            for key, value in (context.invocation_metadata() or [])
        }
        supplied = metadata.get("authorization", "")
        expected = f"Bearer {self._auth_token}"
        if not hmac.compare_digest(supplied, expected):
            context.abort(grpc.StatusCode.UNAUTHENTICATED, "missing or invalid aggregator auth token")

    def _prepare_epoch_locked(self, epoch: int, context) -> None:
        self._max_seen_epoch = max(self._max_seen_epoch, int(epoch))
        self._cleanup_epoch_state_locked()
        cutoff = self._max_seen_epoch - self._session_retention_epochs
        if cutoff >= 0 and int(epoch) <= cutoff:
            context.abort(grpc.StatusCode.FAILED_PRECONDITION, "epoch is outside retained session window")

    def _cleanup_epoch_state_locked(self) -> None:
        cutoff = self._max_seen_epoch - self._session_retention_epochs
        if cutoff < 0:
            return

        for epoch in [epoch for epoch in self._workers_by_epoch if epoch <= cutoff]:
            self._workers_by_epoch.pop(epoch, None)
        for epoch in [epoch for epoch in self._public_keys_by_epoch if epoch <= cutoff]:
            self._public_keys_by_epoch.pop(epoch, None)
        for key in [cohort_key for cohort_key in self._frozen_mask_cohort if cohort_key[0] <= cutoff]:
            self._frozen_mask_cohort.pop(key, None)
        for key in [
            cohort_key
            for cohort_key in self._prepared_vector_cohorts
            if cohort_key[1] <= cutoff
        ]:
            self._prepared_vector_cohorts.pop(key, None)
        for key in [
            binding_key
            for binding_key in self._verified_payload_bindings
            if binding_key[1] <= cutoff
        ]:
            self._verified_payload_bindings.pop(key, None)
        for round_key in [key for key in self._unmask_shares_by_round if key[1] <= cutoff]:
            self._unmask_shares_by_round.pop(round_key, None)
        for round_key in [key for key in self._unmask_commitments_by_round if key[1] <= cutoff]:
            self._unmask_commitments_by_round.pop(round_key, None)
        for round_key in [key for key in self._submissions_by_round if key[1] <= cutoff]:
            self._submissions_by_round.pop(round_key, None)
        for round_key in [key for key in self._chunks_by_round if key[1] <= cutoff]:
            self._chunks_by_round.pop(round_key, None)
        for round_key in [key for key in self._sketch_openings_by_round if key[1] <= cutoff]:
            self._sketch_openings_by_round.pop(round_key, None)
        for state in (
            self._v2_first_chunk_at,
            self._v2_seed_fixed_at,
            self._v2_survivors_by_round,
            self._v2_dropped_by_round,
            self._v2_stream_hashes_by_round,
            self._v2_unmask_streams_by_round,
            # Finalized-round results grow one entry per round forever if not
            # pruned; the round seed is popped on finalize but a round that
            # fixes a seed and is then abandoned in the opening phase would
            # otherwise leak its 32-byte secret seed indefinitely.
            self._v2_round_results,
            self._round_seed_by_round,
        ):
            for round_key in [key for key in state if key[1] <= cutoff]:
                state.pop(round_key, None)

    def _shard_for_assignment(self, assignment_index: int) -> ModelShard | None:
        return shard_for_index(
            self._model_layers,
            len(self.public_params.crt_primes),
            assignment_index,
            model_cid=self._model_cid,
        )

    def _expected_shard_index(self, assignment_index: int) -> int:
        shard = self._shard_for_assignment(assignment_index)
        if shard is not None:
            return int(shard.shard_index)
        return assignment_index % max(1, len(self.public_params.crt_primes))

    def _expected_shard_for(self, worker_record) -> int:
        """The shard this worker's submissions must carry: its registration-
        declared on-chain assignment when present, otherwise the aggregator's
        legacy registration-order assignment."""
        declared = getattr(worker_record, "declared_shard", None)
        if declared is not None:
            return int(declared)
        return self._expected_shard_index(worker_record.assignment_index)

    def _shard_partitioned(self) -> bool:
        """Whether masking groups are partitioned by shard (per-shard rounds
        phase 2, docs/PER_SHARD_ROUNDS.md): shard-range mode with more than
        one shard. Masks then cancel WITHIN a shard group, which is exactly
        the per-window sum the scatter fold needs — and what makes rounds
        with several shard windows aggregatable at all."""
        return (
            os.getenv("FLCHAIN_SHARD_RANGES", "0") == "1"
            and len(self.public_params.crt_primes) > 1
        )

    def _group_peers_locked(self, workers: dict, worker_id: str) -> list[str]:
        """The worker ids this worker exchanges keys / masks with: everyone
        in the epoch (legacy), or only SAME-shard workers when partitioned."""
        record = workers.get(worker_id)
        if record is None or not self._shard_partitioned():
            return [w for w in workers if w != worker_id]
        own = self._expected_shard_for(record)
        return [
            w
            for w, r in workers.items()
            if w != worker_id and self._expected_shard_for(r) == own
        ]

    def _shard_index_acceptable(self, claimed: int, worker_record) -> bool:
        """Whether a worker-declared shard index passes coordination checks.

        The aggregator's own assignment is registration-order based, while the
        on-chain scheduler assigns by capability/reputation — on a multi-machine
        devnet the two orderings disagree. Workers therefore declare their
        chain-resolved shard at registration (WorkerRegisterRequest.
        chain_shard_index) and the aggregator expects THAT. With
        FLCHAIN_TRUST_WORKER_SHARD=1 the aggregator accepts any valid shard on
        every submission; either way the chain's verify_commitment remains the
        binding check for shard membership.
        """
        num_shards = max(1, len(self.public_params.crt_primes))
        if os.getenv("FLCHAIN_TRUST_WORKER_SHARD", "0") == "1":
            return 0 <= int(claimed) < num_shards
        return int(claimed) == self._expected_shard_for(worker_record)

    def _epoch_has_masked_payloads_locked(self, epoch: int) -> bool:
        """Whether any masked submission or chunk exists for this epoch (any task)."""
        epoch = int(epoch)
        return any(
            key[1] == epoch and payloads
            for state in (self._submissions_by_round, self._chunks_by_round)
            for key, payloads in state.items()
        )

    def _verify_sketch_opening_or_abort(self, opening, context) -> None:
        vector_length = int(opening.vector_length or self._v2_vector_length or 0)
        if vector_length <= 0:
            context.abort(grpc.StatusCode.INVALID_ARGUMENT, "opening vector_length is required")
        _validate_uint_range(vector_length, "vector_length", 1, MAX_VECTOR_LENGTH, context)
        if len(opening.openings) != len(opening.sketch_values):
            context.abort(
                grpc.StatusCode.INVALID_ARGUMENT,
                "opening count must match sketch_values length",
            )

        expected_count = min(self._v2_sketch_dim, vector_length)
        if len(opening.openings) != expected_count:
            context.abort(
                grpc.StatusCode.INVALID_ARGUMENT,
                f"expected {expected_count} coordinate openings",
            )

        expected_coords = derive_signed_coordinates(
            bytes(opening.sketch_seed),
            vector_length,
            expected_count,
        )
        for offset, (expected, coordinate_opening) in enumerate(
            zip(expected_coords, opening.openings, strict=True)
        ):
            coordinate_index = _validate_uint_range(
                coordinate_opening.coordinate_index,
                "coordinate_index",
                0,
                vector_length - 1,
                context,
            )
            if coordinate_index != expected.index:
                context.abort(
                    grpc.StatusCode.INVALID_ARGUMENT,
                    f"coordinate opening {offset} index mismatch",
                )
            quantized_value = _validate_int_range(
                coordinate_opening.quantized_value,
                "quantized_value",
                -(2**63),
                2**63 - 1,
                context,
            )
            if int(opening.sketch_values[offset]) != expected.sign * quantized_value:
                context.abort(
                    grpc.StatusCode.INVALID_ARGUMENT,
                    f"sketch value {offset} does not match opened coordinate",
                )
            if not coordinate_opening.chunk_salt:
                context.abort(grpc.StatusCode.INVALID_ARGUMENT, "coordinate salt is required")
            if any(len(item) != 32 for item in coordinate_opening.merkle_proof):
                context.abort(
                    grpc.StatusCode.INVALID_ARGUMENT,
                    "merkle proof entries must be 32 bytes",
                )
            if not verify_coordinate_opening(
                bytes(opening.update_root),
                coordinate_index,
                quantized_value,
                bytes(coordinate_opening.chunk_salt),
                [bytes(item) for item in coordinate_opening.merkle_proof],
                int_bytes=self._v2_int_bytes,
            ):
                context.abort(
                    grpc.StatusCode.INVALID_ARGUMENT,
                    f"coordinate opening {offset} failed merkle verification",
                )


class WorkerDataPlaneV2Service(
    worker_pb2_grpc.WorkerDataPlaneV2Servicer if worker_pb2_grpc else object
):
    """M6 streaming data plane (versioned NEW service).

    Wraps :class:`AggregatorWorkerService`: every ``ChunkFrame`` is fed to
    the SAME ``SubmitGradientChunk`` validation/receipt/round-state path as
    the unary transport, so streaming changes only the wire shape.

    * Sequencing: frame ``sequence`` must be exactly ``last_sequence + 1``
      of the (task, epoch, worker, idempotency_token) session (chunk 0
      starts at sequence 0). Out-of-order frames abort with OUT_OF_RANGE —
      the client resumes via ``QueryUpload``.
    * Idempotency: identical duplicate chunks are accepted (inner-path
      semantics); a changed payload for a stored chunk aborts
      ALREADY_EXISTS.
    * Backpressure: at most ``max_stream_frames`` frames per stream; the
      sync gRPC server pulls frames one at a time (bounded queue).
    """

    def __init__(
        self,
        worker_service: "AggregatorWorkerService",
        *,
        max_stream_frames: int = DEFAULT_MAX_STREAM_FRAMES,
        max_sessions: int = DEFAULT_MAX_UPLOAD_SESSIONS,
    ) -> None:
        self._worker_service = worker_service
        self._max_stream_frames = max(1, int(max_stream_frames))
        self._max_sessions = max(1, int(max_sessions))
        self._lock = Lock()
        # (task_id, epoch, worker_id, token) -> sequence/count plus the exact
        # V4 root/version. A token cannot be rebound to a different payload.
        self._sessions: dict[tuple[int, int, str, str], dict[str, Any]] = {}

    def _session(self, key: tuple[int, int, str, str]) -> dict[str, Any]:
        session = self._sessions.get(key)
        if session is None:
            while len(self._sessions) >= self._max_sessions:
                self._sessions.pop(next(iter(self._sessions)))
            session = {
                "last_seq": -1,
                "chunks": 0,
                "payload_root": b"",
                "protocol_version": 0,
            }
            self._sessions[key] = session
        return session

    @staticmethod
    def _validate_token(token: str, context) -> str:
        if not token or len(token) > 128:
            context.abort(
                grpc.StatusCode.INVALID_ARGUMENT,
                "idempotency_token is required (<= 128 chars)",
            )
        return token

    def StreamGradientChunks(self, request_iterator, context):  # noqa: N802
        self._worker_service._authorize(context)
        frames = 0
        key: tuple[int, int, str, str] | None = None
        last_seq = -1
        chunks_received = 0
        for frame in request_iterator:
            frames += 1
            if frames > self._max_stream_frames:
                context.abort(
                    grpc.StatusCode.RESOURCE_EXHAUSTED,
                    f"stream exceeded the {self._max_stream_frames}-frame budget; "
                    "resume with QueryUpload",
                )
            token = self._validate_token(frame.idempotency_token, context)
            chunk = frame.chunk
            frame_key = (int(chunk.task_id), int(chunk.epoch), str(chunk.worker_id), token)
            if key is None:
                key = frame_key
            elif frame_key != key:
                context.abort(
                    grpc.StatusCode.INVALID_ARGUMENT,
                    "all frames of one stream must share task/epoch/worker/token",
                )
            with self._lock:
                session = self._session(frame_key)
                session_root = bytes(session.get("payload_root", b""))
                if session_root and session_root != bytes(chunk.payload_root):
                    context.abort(
                        grpc.StatusCode.ALREADY_EXISTS,
                        "upload session token is already bound to another payload_root",
                    )
                session_version = int(session.get("protocol_version", 0))
                if session_version and session_version != int(chunk.protocol_version):
                    context.abort(
                        grpc.StatusCode.ALREADY_EXISTS,
                        "upload session token is already bound to another protocol version",
                    )
                expected = session["last_seq"] + 1
            if int(frame.sequence) != expected:
                context.abort(
                    grpc.StatusCode.OUT_OF_RANGE,
                    f"expected sequence {expected}, got {int(frame.sequence)}; "
                    "resume from QueryUpload().last_sequence + 1",
                )
            # Full unary validation path (registration, shard, bounds,
            # duplicate handling, receipts bookkeeping, seed fixing).
            response = self._worker_service.SubmitGradientChunk(chunk, context)
            with self._lock:
                session["last_seq"] = int(frame.sequence)
                session["chunks"] = int(response.chunks_received)
                session["payload_root"] = bytes(response.payload_root)
                session["protocol_version"] = int(response.protocol_version)
                last_seq = session["last_seq"]
                chunks_received = session["chunks"]
        if key is None:
            return worker_pb2.UploadAck(
                accepted=False, last_sequence=0, chunks_received=0, message="empty stream"
            )
        # M4 receipts for the full stored round vector (not just this
        # stream's frames): an aborted earlier stream never got its ack, so
        # its chunks' receipts are recovered here.
        receipts = self._worker_service.chunk_receipts_for(
            worker_id=key[2], task_id=key[0], epoch=key[1]
        )
        payload_root, protocol_version, bitmap = (
            self._worker_service.chunk_upload_progress(
                worker_id=key[2], task_id=key[0], epoch=key[1]
            )
        )
        return worker_pb2.UploadAck(
            accepted=True,
            last_sequence=max(0, last_seq),
            chunks_received=chunks_received,
            message="",
            receipts=[worker_pb2.ChunkReceipt(**fields) for fields in receipts],
            payload_root=payload_root,
            protocol_version=protocol_version,
            verified_chunks_bitmap=bitmap,
        )

    def QueryUpload(self, request, context):  # noqa: N802
        self._worker_service._authorize(context)
        _validate_worker_id(request.worker_id, context)
        _validate_uint_range(request.task_id, "task_id", 0, MAX_TASK_ID, context)
        _validate_uint_range(request.epoch, "epoch", 0, MAX_EPOCH, context)
        if len(request.payload_root) != 32 or not any(request.payload_root):
            context.abort(
                grpc.StatusCode.INVALID_ARGUMENT,
                "payload_root must be a non-zero 32-byte hash",
            )
        if int(request.protocol_version) != PAYLOAD_PROTOCOL_VERSION:
            context.abort(
                grpc.StatusCode.FAILED_PRECONDITION,
                f"unsupported payload protocol version {int(request.protocol_version)}",
            )
        token = self._validate_token(request.idempotency_token, context)
        key = (int(request.task_id), int(request.epoch), str(request.worker_id), token)
        with self._lock:
            session = self._sessions.get(key)
        if session is None or session["last_seq"] < 0:
            return worker_pb2.UploadStatus(known=False, last_sequence=0, chunks_received=0)
        if (
            bytes(session.get("payload_root", b"")) != bytes(request.payload_root)
            or int(session.get("protocol_version", 0))
            != int(request.protocol_version)
        ):
            context.abort(
                grpc.StatusCode.ALREADY_EXISTS,
                "upload session token is bound to another root or protocol version",
            )
        # Receipt recovery for a completed upload: a restarted worker whose
        # vector is already fully stored streams nothing, so QueryUpload is
        # its only chance to (re)collect the signed receipts.
        receipts = self._worker_service.chunk_receipts_for(
            worker_id=str(request.worker_id),
            task_id=int(request.task_id),
            epoch=int(request.epoch),
        )
        payload_root, protocol_version, bitmap = (
            self._worker_service.chunk_upload_progress(
                worker_id=str(request.worker_id),
                task_id=int(request.task_id),
                epoch=int(request.epoch),
            )
        )
        return worker_pb2.UploadStatus(
            known=True,
            last_sequence=session["last_seq"],
            chunks_received=session["chunks"],
            receipts=[worker_pb2.ChunkReceipt(**fields) for fields in receipts],
            payload_root=payload_root,
            protocol_version=protocol_version,
            verified_chunks_bitmap=bitmap,
        )


class AggregatorGrpcServer:
    def __init__(
        self,
        host: str = "127.0.0.1",
        port: int = 8080,
        *,
        public_params: PublicParams | None = None,
        min_steps: int = 50,
        max_workers: int = 8,
        tls_cert_path: str | None = None,
        tls_key_path: str | None = None,
        checkpoint_store: Any | None = None,
        checkpoint_retention: int = 5,
        session_retention_epochs: int = 2,
        model_layers: int = 0,
        model_cid: str = "",
        secure_agg_protocol: str = "dh",
        auth_token: str | None = None,
        max_message_bytes: int = DEFAULT_MAX_GRPC_MESSAGE_BYTES,
        v2_vector_length: int | None = None,
        v2_sketch_dim: int = 128,
        v2_int_bytes: int = 16,
        v2_quantization_bits: int = 24,
        v2_round_deadline_seconds: float | None = None,
        v2_round_abort_seconds: float | None = None,
        receipt_signer: Any | None = None,
        max_chunks_per_worker: int = DEFAULT_MAX_CHUNKS_PER_WORKER,
        max_chunk_bytes: int = DEFAULT_MAX_CHUNK_BYTES,
        object_store: Any | None = None,
        state_file: str | None = None,
        chain_reader: Any | None = None,
        require_payload_commitment: bool | None = None,
    ) -> None:
        if grpc is None:
            raise ImportError("grpcio is required to start the aggregator server")

        # M4 signed receipts: default to the bonded aggregator key from
        # CHAIN_SIGNER_URI when substrate-interface is available (the same
        # key the aggregator uses for chain extrinsics).
        if receipt_signer is None:
            receipt_signer = _receipt_signer_from_env()

        effective_auth_token = auth_token or os.getenv("AGGREGATOR_AUTH_TOKEN")
        if not _is_loopback_bind(host) and not effective_auth_token and not _allow_unauthenticated_grpc():
            raise ValueError(
                "non-loopback aggregator binds require AGGREGATOR_AUTH_TOKEN unless "
                "FLCHAIN_ALLOW_UNAUTHENTICATED_GRPC=1"
            )

        self._service = AggregatorWorkerService(
            public_params=public_params,
            min_steps=min_steps,
            secure_aggregator=SecureAggregator(
                checkpoint_store=checkpoint_store,
                checkpoint_retention=checkpoint_retention,
                secure_agg_protocol=secure_agg_protocol,
                object_store=object_store,
            ),
            session_retention_epochs=session_retention_epochs,
            model_layers=model_layers,
            model_cid=model_cid,
            secure_agg_protocol=secure_agg_protocol,
            auth_token=effective_auth_token,
            v2_vector_length=v2_vector_length,
            v2_sketch_dim=v2_sketch_dim,
            v2_int_bytes=v2_int_bytes,
            v2_quantization_bits=v2_quantization_bits,
            v2_round_deadline_seconds=v2_round_deadline_seconds,
            v2_round_abort_seconds=v2_round_abort_seconds,
            receipt_signer=receipt_signer,
            max_chunks_per_worker=max_chunks_per_worker,
            max_chunk_bytes=max_chunk_bytes,
            state_file=state_file,
            chain_reader=chain_reader,
            require_payload_commitment=require_payload_commitment,
        )
        max_message_bytes = max(1024, int(max_message_bytes))
        self._server = grpc.server(
            futures.ThreadPoolExecutor(max_workers=max_workers),
            options=[
                ("grpc.max_receive_message_length", max_message_bytes),
                ("grpc.max_send_message_length", max_message_bytes),
            ],
        )
        worker_pb2_grpc.add_WorkerServiceServicer_to_server(self._service, self._server)
        # M6 streaming data plane: versioned service alongside the unary one.
        self._dataplane_service = WorkerDataPlaneV2Service(self._service)
        worker_pb2_grpc.add_WorkerDataPlaneV2Servicer_to_server(
            self._dataplane_service, self._server
        )

        if tls_cert_path and tls_key_path:
            with open(tls_cert_path, "rb") as f:
                cert = f.read()
            with open(tls_key_path, "rb") as f:
                key = f.read()
            credentials = grpc.ssl_server_credentials([(key, cert)])
            self._bound_port = self._server.add_secure_port(f"{host}:{port}", credentials)
        else:
            if not _allow_insecure_grpc_bind(host):
                raise ValueError(
                    "plain gRPC may only bind to loopback unless FLCHAIN_ALLOW_INSECURE_GRPC=1"
                )
            self._bound_port = self._server.add_insecure_port(f"{host}:{port}")

    @property
    def port(self) -> int:
        return self._bound_port

    @property
    def service(self) -> AggregatorWorkerService:
        return self._service

    def start(self) -> int:
        self._service.start_liveness_poller()
        self._server.start()
        return self._bound_port

    def wait(self) -> None:
        self._server.wait_for_termination()

    def stop(self, grace: float = 0.0) -> None:
        self._service.stop_liveness_poller()
        self._server.stop(grace)


def _receipt_signer_from_env() -> Any | None:
    """Build the M4 receipt-signing keypair from ``CHAIN_SIGNER_URI``.

    Returns ``None`` when no signer URI is configured or the optional
    ``substrate-interface`` dependency is missing — receipts are then simply
    omitted from responses (proto3 fields stay empty)."""
    signer_uri = os.getenv("CHAIN_SIGNER_URI", "")
    if not signer_uri:
        return None
    try:
        from substrateinterface import Keypair  # type: ignore[import-untyped]

        return Keypair.create_from_uri(signer_uri)
    except Exception:  # pragma: no cover - optional dependency / bad URI
        return None


def _proto_bytes(message) -> bytes:
    try:
        return message.SerializeToString(deterministic=True)
    except TypeError:
        return message.SerializeToString()


def _participant_set_hash(participant_ids: list[str]) -> bytes:
    hasher = hashlib.sha256()
    hasher.update(b"flchain-v2-participant-set-v1")
    for worker_id in participant_ids:
        encoded = worker_id.encode()
        hasher.update(len(encoded).to_bytes(4, "big"))
        hasher.update(encoded)
    return hasher.digest()


def _aggregation_transcript_hash(
    *,
    task_id: int,
    epoch: int,
    participant_ids: list[str],
    chunks: dict[str, dict[int, dict[str, Any]]],
    openings: dict[str, dict[str, Any]],
    aggregate_sketch: list[int],
    checkpoint_cid: str | None,
) -> bytes:
    hasher = hashlib.sha256()
    hasher.update(b"FLCHAIN-AGGREGATION-TRANSCRIPT-V2")
    hasher.update(int(PAYLOAD_PROTOCOL_VERSION).to_bytes(4, "big"))
    hasher.update(int(task_id).to_bytes(8, "big"))
    hasher.update(int(epoch).to_bytes(4, "big"))
    for worker_id in participant_ids:
        encoded = worker_id.encode()
        hasher.update(len(encoded).to_bytes(4, "big"))
        hasher.update(encoded)
        worker_chunks = chunks.get(worker_id, {})
        if worker_chunks:
            sample = next(iter(worker_chunks.values()))
            hasher.update(bytes(sample["payload_root"]))
        for chunk_index, chunk in sorted(worker_chunks.items()):
            hasher.update(int(chunk_index).to_bytes(4, "big"))
            for field in ("payload_hash", "commitment_ref"):
                value = bytes(chunk[field])
                hasher.update(len(value).to_bytes(4, "big"))
                hasher.update(value)
        opening_record = openings.get(worker_id)
        if opening_record is not None:
            opening_bytes = bytes(opening_record["opening_bytes"])
            hasher.update(len(opening_bytes).to_bytes(4, "big"))
            hasher.update(opening_bytes)
    for value in aggregate_sketch:
        hasher.update(int(value).to_bytes(16, "big", signed=True))
    if checkpoint_cid:
        encoded = checkpoint_cid.encode()
        hasher.update(len(encoded).to_bytes(4, "big"))
        hasher.update(encoded)
    return hasher.digest()


def _same_submission(request, existing: dict[str, Any]) -> bool:
    existing_commitment = existing.get("commitment_bytes")
    if existing_commitment is None and existing.get("commitment") is not None:
        existing_commitment = _proto_bytes(existing["commitment"])
    return (
        existing.get("worker_id") == request.worker_id
        and existing.get("task_id") == request.task_id
        and existing.get("epoch") == request.epoch
        and existing.get("masked_norm") == request.masked_norm
        and existing.get("num_samples") == request.num_samples
        and existing_commitment == _proto_bytes(request.commitment)
        and existing.get("unmask_commitments", {}) == {
            peer_id: bytes(commitment)
            for peer_id, commitment in request.unmask_commitments.items()
        }
    )


def _validate_worker_id(worker_id: str, context) -> None:
    try:
        _validate_worker_id_value(worker_id)
    except ValueError as exc:
        context.abort(grpc.StatusCode.INVALID_ARGUMENT, str(exc))


def _validate_worker_id_value(worker_id: str) -> None:
    if not isinstance(worker_id, str) or not worker_id or len(worker_id) > MAX_WORKER_ID_LEN:
        raise ValueError("worker_id length is invalid")
    if any(ord(ch) < 33 or ord(ch) > 126 for ch in worker_id):
        raise ValueError("worker_id must be printable ASCII")


def _validate_uint_range(
    value: Any,
    name: str,
    minimum: int,
    maximum: int,
    context=None,
) -> int:
    return _validate_int_range(value, name, minimum, maximum, context)


def _validate_int_range(
    value: Any,
    name: str,
    minimum: int,
    maximum: int,
    context=None,
) -> int:
    try:
        parsed = int(value)
    except (TypeError, ValueError) as exc:
        if context is not None:
            context.abort(grpc.StatusCode.INVALID_ARGUMENT, f"{name} must be an integer")
        raise ValueError(f"{name} must be an integer") from exc
    if parsed < minimum or parsed > maximum:
        message = f"{name} out of range [{minimum}, {maximum}]"
        if context is not None:
            context.abort(grpc.StatusCode.INVALID_ARGUMENT, message)
        raise ValueError(message)
    return parsed


def _allow_legacy_vss() -> bool:
    return os.getenv("FLCHAIN_ALLOW_LEGACY_VSS", "0") == "1"


def _allow_insecure_unmask() -> bool:
    return os.getenv("FLCHAIN_ALLOW_INSECURE_UNMASK", "0") == "1"


def _allow_external_proof_worker() -> bool:
    return os.getenv("FLCHAIN_ALLOW_EXTERNAL_PROOF_WORKER", "0") == "1"


def _allow_unauthenticated_grpc() -> bool:
    return os.getenv("FLCHAIN_ALLOW_UNAUTHENTICATED_GRPC", "0") == "1"


def _allow_insecure_grpc_bind(host: str) -> bool:
    if _is_loopback_bind(host):
        return True
    return os.getenv("FLCHAIN_ALLOW_INSECURE_GRPC", "0") == "1"


def _is_loopback_bind(host: str) -> bool:
    normalized = host.strip().lower()
    if normalized in {"127.0.0.1", "localhost", "::1", "[::1]"}:
        return True
    return False


# Insecure local-dev opt-ins that must never be enabled in production. Mirrors
# the env rules enforced by scripts/validate_deployment_env.py, kept here so the
# aggregator container (which ships only ``fl/``) can self-validate at startup.
_PRODUCTION_FORBIDDEN_OPT_INS = (
    "FLCHAIN_ALLOW_INSECURE_GRPC",
    "FLCHAIN_ALLOW_INSECURE_UNMASK",
    "FLCHAIN_ALLOW_SIMPLE_AGG",
    "FLCHAIN_ALLOW_UNAUTHENTICATED_GRPC",
    "FLCHAIN_ALLOW_EXTERNAL_PROOF_WORKER",
    "FLCHAIN_ALLOW_LEGACY_VSS",
    "FLCHAIN_ALLOW_PYTHON_VSS_FALLBACK",
)


def evaluate_production_preflight(env: dict[str, str], *, host: str, has_tls: bool) -> list[str]:
    """Return a list of deployment-security findings for production mode.

    Empty list means the environment is safe to start in production.
    """
    findings: list[str] = []
    for key in _PRODUCTION_FORBIDDEN_OPT_INS:
        if env.get(key) == "1":
            findings.append(f"production mode rejects {key}=1")
    if not _is_loopback_bind(host) and not has_tls:
        findings.append(
            f"production mode rejects plaintext gRPC on a public bind ({host}); "
            "configure TLS_CERT_PATH/TLS_KEY_PATH or bind to loopback"
        )
    return findings


def _run_startup_preflight(*, host: str, has_tls: bool, env: dict[str, str] | None = None) -> None:
    """Fail fast at startup when running in production with insecure settings."""
    environ = env if env is not None else dict(os.environ)
    if environ.get("FLCHAIN_DEPLOYMENT_MODE", "local").strip().lower() != "production":
        return
    findings = evaluate_production_preflight(environ, host=host, has_tls=has_tls)
    if findings:
        details = "; ".join(findings)
        raise RuntimeError(f"aggregator deployment preflight failed: {details}")


def _expected_proof_worker_bytes(worker_id: str) -> bytes:
    normalized = worker_id[2:] if worker_id.startswith("0x") else ""
    if normalized and len(normalized) % 2 == 0:
        try:
            return bytes.fromhex(normalized)
        except ValueError:
            pass
    return worker_id.encode("ascii")


def _select_secure_agg_protocol(protocol: str) -> str:
    requested = protocol.strip().lower()
    if requested not in {"dh", "simple"}:
        raise ValueError(f"unsupported secure aggregation protocol: {requested}")
    if requested == "simple" and os.getenv("FLCHAIN_ALLOW_SIMPLE_AGG", "0") != "1":
        raise ValueError("simple secure aggregation is disabled unless FLCHAIN_ALLOW_SIMPLE_AGG=1")
    return requested


def _is_transient_finalize_error(exc: BaseException) -> bool:
    """Whether finalize should requeue the snapshot (persist/transport).

    Unknown errors fail closed: only persist/IO and a short list of
    transport statuses are retried. Sketch mismatches raised through
    ``_LivenessContext.abort`` keep their gRPC code so they are not
    requeued as a 100ms spin.
    """
    if isinstance(exc, OSError):
        return True
    if isinstance(exc, (TimeoutError, ConnectionError, InterruptedError)):
        return True
    code_fn = getattr(exc, "code", None)
    if callable(code_fn) and grpc is not None:
        try:
            status = code_fn()
        except Exception:  # noqa: BLE001
            status = None
        if status in (
            grpc.StatusCode.INVALID_ARGUMENT,
            grpc.StatusCode.FAILED_PRECONDITION,
            grpc.StatusCode.ALREADY_EXISTS,
            grpc.StatusCode.OUT_OF_RANGE,
        ):
            return False
        if status in (
            grpc.StatusCode.UNAVAILABLE,
            grpc.StatusCode.DEADLINE_EXCEEDED,
            grpc.StatusCode.RESOURCE_EXHAUSTED,
            grpc.StatusCode.ABORTED,
            grpc.StatusCode.CANCELLED,
        ):
            return True
        if status is not None:
            return False
    return "persist" in str(exc).lower()


def _minimum_survivors(total_workers: int) -> int:
    if total_workers <= 0:
        return 0
    return max(1, (2 * total_workers + 2) // 3)


def _dropout_recovery_mask(
    *,
    submitted: set[str],
    missing: set[str],
    unmask_shares: dict[str, dict[str, int]],
) -> int:
    missing_requirements: dict[str, list[str]] = {}
    for worker_id in sorted(submitted):
        shares = unmask_shares.get(worker_id, {})
        missing_peers = [peer_id for peer_id in sorted(missing) if peer_id not in shares]
        if missing_peers:
            missing_requirements[worker_id] = missing_peers

    if missing_requirements:
        details = "; ".join(
            f"{worker_id} missing {','.join(peer_ids)}"
            for worker_id, peer_ids in missing_requirements.items()
        )
        raise RuntimeError(
            "cannot aggregate DH-masked round until dropout unmask shares are revealed: "
            f"{details}"
        )

    return sum(
        int(unmask_shares[worker_id][peer_id])
        for worker_id in sorted(submitted)
        for peer_id in sorted(missing)
    )


def _biguint_bytes(value: int) -> bytes:
    return _int_to_bytes(value)


def _empty_proof_context_transcript_parts() -> tuple[bytes, ...]:
    # Mirrors Rust ProofContext::empty().transcript_bytes(): the domain tag
    # followed by zero-valued task_id (u64), epoch (u32), shard_index (u16),
    # an empty worker id, and a 32-byte zero model hash.
    return (
        b"flchain-proof-context-v1",
        (0).to_bytes(8, "big"),
        (0).to_bytes(4, "big"),
        (0).to_bytes(2, "big"),
        b"",
        bytes(32),
    )


def _hash_biguint_parts(
    domain: bytes,
    values: list[int],
    extra: list[bytes] | None = None,
    proof_context: ProofContext | None = None,
) -> int:
    # Must reproduce the Rust Fiat-Shamir transcript exactly
    # (challenge_from_biguints_with_context + hash_to_biguint): every part is
    # absorbed with an 8-byte big-endian length prefix, and the proof-context
    # transcript is always included (an absent context uses the empty-context
    # encoding, matching ProofContext::empty() on the Rust side).
    hasher = hashlib.sha256()

    def absorb(part: bytes) -> None:
        hasher.update(len(part).to_bytes(8, "big"))
        hasher.update(part)

    absorb(domain)
    context_parts = (
        proof_context.transcript_parts()
        if proof_context is not None
        else _empty_proof_context_transcript_parts()
    )
    for raw in context_parts:
        absorb(raw)
    for value in values:
        absorb(_biguint_bytes(value))
    for raw in extra or []:
        absorb(raw)
    return int.from_bytes(hasher.digest(), "big")



def _is_valid_group_element(value: int, modulus: int) -> bool:
    """Mirror privacy/src/commitment/rsa_group.rs::is_valid_group_element."""
    return 0 < value < modulus and math.gcd(value, modulus) == 1

def _verify_proto_commitment(commitment, params: PublicParams) -> tuple[bool, str]:
    if int(commitment.verification_profile) == int(
        flchain_pb2.VERIFICATION_PROFILE_V2_SKETCH
    ):
        if int(commitment.protocol_version) != PAYLOAD_PROTOCOL_VERSION:
            return (
                False,
                f"V2 commitment protocol_version must be {PAYLOAD_PROTOCOL_VERSION}",
            )
        if any(
            len(bytes(value)) != 32 or not any(bytes(value))
            for value in (
                commitment.update_root,
                commitment.masked_payload_hash,
                commitment.params_id,
                commitment.vector_meta.payload_root,
            )
        ):
            return False, "V2 commitment hash/root fields must be non-zero 32-byte values"
        if (
            int(commitment.vector_meta.vector_len) <= 0
            or int(commitment.vector_meta.chunk_count) <= 0
        ):
            return False, "V2 commitment vector metadata is incomplete"
    if not commitment.proof_worker:
        return False, "proof_worker is required for context-bound VSS verification"
    try:
        proof_context = ProofContext(
            task_id=int(commitment.task_id),
            epoch=int(commitment.epoch),
            shard_index=int(commitment.shard_index),
            worker=bytes(commitment.proof_worker),
            model_hash=_model_hash_bytes(commitment.model_hash),
        )
    except ValueError as exc:
        return False, str(exc)

    range_kind = commitment.range_proof.WhichOneof("proof")
    if range_kind == "legacy":
        if not _allow_legacy_vss():
            return False, "legacy VSS proofs are disabled"
        bundle = CommitmentBundle(
            quantized_norm=int(commitment.gradient_norm_quantized),
            commitment=_bytes_to_int(commitment.gradient_commitment.value),
            randomness=0,
            range_proof=RangeProof(
                claimed_value=int(commitment.range_proof.legacy.claimed_value),
                commitment_t=_bytes_to_int(commitment.range_proof.legacy.commitment_t),
                response_z=_bytes_to_int(commitment.range_proof.legacy.response_z),
            ),
            public_mod_proof=ModProof(
                claimed_value=int(commitment.public_mod_proof.claimed_value),
                shard_prime=int(commitment.public_mod_proof.shard_prime),
                shard_residue=int(commitment.public_mod_proof.shard_residue),
                commitment_t=_bytes_to_int(commitment.public_mod_proof.commitment_t),
                response_zk=_bytes_to_int(commitment.public_mod_proof.response_zk),
                response_zr=_bytes_to_int(commitment.public_mod_proof.response_zr),
            ),
            mod_proof=ModProof(
                claimed_value=int(commitment.mod_proof.claimed_value),
                shard_prime=int(commitment.mod_proof.shard_prime),
                shard_residue=int(commitment.mod_proof.shard_residue),
                commitment_t=_bytes_to_int(commitment.mod_proof.commitment_t),
                response_zk=_bytes_to_int(commitment.mod_proof.response_zk),
                response_zr=_bytes_to_int(commitment.mod_proof.response_zr),
            ),
            dp_noise_commitment=bytes(commitment.dp_noise_commitment).hex(),
            shard_index=int(commitment.shard_index),
            proof_context=proof_context,
        )
        return bundle.verify(params), "legacy VSS proof verification failed"

    if range_kind != "boudot":
        return False, "range proof payload is missing"

    claimed_value = int(commitment.gradient_norm_quantized)
    if int(commitment.range_proof.boudot.claimed_value) != claimed_value:
        return False, "range proof claimed_value mismatch"
    if int(commitment.public_mod_proof.claimed_value) != claimed_value:
        return False, "public mod proof claimed_value mismatch"
    if int(commitment.mod_proof.claimed_value) != claimed_value:
        return False, "mod proof claimed_value mismatch"

    commitment_value = _bytes_to_int(commitment.gradient_commitment.value)
    if not _verify_boudot_range_proof(
        params,
        commitment_value,
        commitment.range_proof.boudot,
        proof_context,
    ):
        return False, "Boudot range proof verification failed"
    if (
        int(commitment.public_mod_proof.shard_prime) != int(params.lift_prime)
        or int(commitment.public_mod_proof.shard_residue) != claimed_value
    ):
        return False, "public mod proof metadata mismatch"
    if not _verify_boudot_mod_proof(
        params,
        commitment_value,
        commitment.public_mod_proof,
        proof_context,
    ):
        return False, "public mod proof verification failed"
    if not _verify_boudot_mod_proof(
        params,
        commitment_value,
        commitment.mod_proof,
        proof_context,
    ):
        return False, "Boudot mod proof verification failed"
    return True, ""


def _verify_boudot_range_proof(
    params: PublicParams,
    commitment_value: int,
    proof,
    proof_context: ProofContext,
) -> bool:
    if len(proof.lower) != 4 or len(proof.upper) != 4:
        return False
    claimed_value = int(proof.claimed_value)
    modulus = params.rsa_modulus
    if claimed_value >= params.p_min:
        return False
    if not _is_valid_group_element(commitment_value, modulus):
        return False
    if not all(_verify_square_proof(params, aux, proof_context, claimed_value) for aux in proof.lower):
        return False
    if not all(_verify_square_proof(params, aux, proof_context, claimed_value) for aux in proof.upper):
        return False

    lower_product = 1
    for aux in proof.lower:
        if bool(aux.invert_blinding):
            return False
        lower_product = (lower_product * _bytes_to_int(aux.value)) % modulus
    if lower_product != commitment_value % modulus:
        return False

    upper_product = 1
    for aux in proof.upper:
        if not bool(aux.invert_blinding):
            return False
        upper_product = (upper_product * _bytes_to_int(aux.value)) % modulus

    try:
        commitment_inverse = pow(commitment_value, -1, modulus)
    except ValueError:
        return False
    upper_target = (
        pow(params.generator_g, params.p_min - 1, modulus) * commitment_inverse
    ) % modulus
    return upper_product == upper_target


def _verify_square_proof(
    params: PublicParams,
    auxiliary_commitment,
    proof_context: ProofContext,
    claimed_value: int,
) -> bool:
    square_proof = auxiliary_commitment.square_proof
    commitment_value = _bytes_to_int(auxiliary_commitment.value)
    root_commitment = _bytes_to_int(square_proof.root_commitment)
    t_root = _bytes_to_int(square_proof.t_root)
    t_consistency = _bytes_to_int(square_proof.t_consistency)
    z_w = _bytes_to_int(square_proof.z_w)
    z_r = _bytes_to_int(square_proof.z_r)
    modulus = params.rsa_modulus
    for value in (commitment_value, root_commitment, t_root, t_consistency):
        if not _is_valid_group_element(value, modulus):
            return False
    h_base = (
        pow(params.generator_h, -1, modulus)
        if bool(auxiliary_commitment.invert_blinding)
        else params.generator_h
    )

    challenge = _hash_biguint_parts(
        b"flchain-square-v1",
        [
            params.rsa_modulus,
            params.generator_g,
            params.generator_h,
            claimed_value,
            commitment_value,
            root_commitment,
            t_root,
            t_consistency,
        ],
        proof_context=proof_context,
    )

    lhs_root = pow(params.generator_g, z_w, modulus)
    rhs_root = (t_root * pow(root_commitment, challenge, modulus)) % modulus
    if lhs_root != rhs_root:
        return False

    lhs_consistency = (
        pow(root_commitment, z_w, modulus) * pow(h_base, z_r, modulus)
    ) % modulus
    rhs_consistency = (t_consistency * pow(commitment_value, challenge, modulus)) % modulus
    return lhs_consistency == rhs_consistency


def _verify_boudot_mod_proof(
    params: PublicParams,
    commitment_value: int,
    proof,
    proof_context: ProofContext,
) -> bool:
    shard_prime = int(proof.shard_prime)
    shard_residue = int(proof.shard_residue)
    claimed_value = int(proof.claimed_value)
    modulus = params.rsa_modulus

    # Mirror the structural checks the on-chain Rust verifier performs before
    # evaluating the proof equations. Without these, the aggregator can accept
    # a commitment that FlPow rejects, and a malicious worker can sink an
    # honest leader later.
    if shard_prime != int(params.lift_prime) and shard_prime not in tuple(
        int(prime) for prime in params.crt_primes
    ):
        return False
    if shard_residue >= shard_prime:
        return False
    if claimed_value >= int(params.lift_prime):
        return False
    if not _is_valid_group_element(commitment_value, modulus):
        return False
    commitment_t = _bytes_to_int(proof.commitment_t)
    if not _is_valid_group_element(commitment_t, modulus):
        return False

    try:
        inverse = pow(pow(params.generator_g, shard_residue, modulus), -1, modulus)
    except ValueError:
        return False

    adjusted_commitment = (commitment_value * inverse) % modulus
    response_zk = _bytes_to_int(proof.response_zk)
    response_zr = _bytes_to_int(proof.response_zr)
    g_tilde = pow(params.generator_g, shard_prime, params.rsa_modulus)
    challenge = _hash_biguint_parts(
        b"flchain-mod-v1",
        [
            params.rsa_modulus,
            params.generator_g,
            params.generator_h,
            commitment_value,
            claimed_value,
            commitment_t,
        ],
        extra=[
            shard_prime.to_bytes(8, "big"),
            shard_residue.to_bytes(8, "big"),
        ],
        proof_context=proof_context,
    )

    lhs = (
        pow(g_tilde, response_zk, params.rsa_modulus)
        * pow(params.generator_h, response_zr, params.rsa_modulus)
    ) % params.rsa_modulus
    rhs = (commitment_t * pow(adjusted_commitment, challenge, params.rsa_modulus)) % params.rsa_modulus
    return lhs == rhs


def _build_checkpoint_store() -> Any | None:
    backend = os.getenv("CHECKPOINT_BACKEND", "auto").strip().lower()
    if backend in {"", "none", "disabled"}:
        return None

    checkpoint_path = os.getenv("CHECKPOINT_PATH", "/tmp/flchain_checkpoints")
    ipfs_api_url = os.getenv("IPFS_API_URL", "/ip4/127.0.0.1/tcp/5001")

    if backend == "local":
        return LocalFileStorage(base_path=checkpoint_path)
    if backend in {"ipfs", "auto"}:
        return IPFSClient(api_url=ipfs_api_url, fallback_path=checkpoint_path)
    raise ValueError(f"unsupported checkpoint backend: {backend}")


def _storage_backend_name(store: Any) -> str:
    name = str(getattr(store, "backend_name", "")).strip().lower()
    if name:
        return name
    return store.__class__.__name__.removesuffix("ObjectStore").removesuffix("Storage").lower()


class ReceiptContextRefresher:
    """Keeps the server's per-(task, shard) receipt context in step with the
    chain's live aggregation rounds.

    A signed submission receipt is a worker's evidence for the on-chain
    ``SelectiveOmission`` challenge, and the chain recomputes that digest
    from the round's OWN (round_id, attempt). The aggregator process has no
    other reason to talk to the chain, so before this refresher existed the
    context table stayed empty in every shipped deployment and receipts were
    signed with (0, 0) — verifying against nothing.

    Polls ``Aggregation.Rounds(task, shard)`` for the tasks the server has
    seen registrations for. Best-effort: any RPC failure is logged and
    retried on the next tick, never breaking the data plane.
    """

    def __init__(
        self,
        server: Any,
        chain,
        *,
        shards: list[int],
        interval_seconds: float = 5.0,
    ) -> None:
        # Accept either the gRPC server wrapper or the servicer itself; the
        # receipt-context table lives on the servicer.
        self._server = getattr(server, "service", server)
        self._chain = chain
        self._shards = shards or [0]
        self._interval = max(0.5, float(interval_seconds))
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None

    def start(self) -> None:
        self._thread = threading.Thread(
            target=self._run, name="receipt-context-refresher", daemon=True
        )
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()

    def refresh_once(self) -> int:
        """One poll pass; returns the number of contexts updated."""
        updated = 0
        for task_id in sorted(self._server.receipt_context_tasks()):
            for shard in self._shards:
                try:
                    state = self._chain.get_round(task_id, shard_index=shard)
                except Exception as exc:  # noqa: BLE001 - never break the data plane
                    print(
                        json.dumps(
                            {
                                "event": "receipt_context_poll_error",
                                "task_id": int(task_id),
                                "shard_index": int(shard),
                                "error": str(exc),
                            }
                        ),
                        flush=True,
                    )
                    continue
                if not state:
                    continue
                self._server.set_receipt_context(
                    int(task_id),
                    int(state.get("round_id", 0) or 0),
                    int(state.get("attempt", 0) or 0),
                    shard_index=int(shard),
                )
                self._refresh_exclusion(int(task_id), int(shard), state)
                updated += 1
        return updated

    def _refresh_exclusion(self, task_id: int, shard: int, state: dict) -> None:
        """Publish this shard's S6a verdict to the data plane (S6b).

        The verdict only EXISTS from `OpeningsVerified` onward — that is the
        transition where `close_openings` runs the robust statistic. Reading
        it earlier would cache a stale previous-round exclusion and apply it
        to the wrong workers, so anything before that phase is published as
        `known=False` ("not decided yet"), which makes the aggregator wait
        rather than fold on stale data."""
        if not hasattr(self._server, "set_round_exclusion"):
            return  # pre-S6b servicer
        decided = str(state.get("phase", "")) in (
            "OpeningsVerified",
            "Attesting",
            "Finalized",
            "Settled",
        )
        if not decided:
            self._server.set_round_exclusion(
                task_id, [], shard_index=shard, known=False
            )
            return
        try:
            accounts = self._chain.get_round_excluded(task_id, shard_index=shard)
        except Exception as exc:  # noqa: BLE001 - never break the data plane
            print(
                json.dumps(
                    {
                        "event": "exclusion_poll_error",
                        "task_id": int(task_id),
                        "shard_index": int(shard),
                        "error": str(exc),
                    }
                ),
                flush=True,
            )
            return  # leave the previous entry; a missing poll is not a verdict
        self._server.set_round_exclusion(
            task_id, list(accounts), shard_index=shard, known=True
        )

    def _run(self) -> None:
        while not self._stop.is_set():
            self.refresh_once()
            self._stop.wait(self._interval)


def _build_aggregator_chain_reader():
    """Create the shared finalized-chain reader for production admission."""

    rpc_url = os.getenv("CHAIN_RPC_URL", "").strip()
    production = (
        os.getenv("FLCHAIN_DEPLOYMENT_MODE", "local").strip().lower()
        == "production"
    )
    if not rpc_url:
        if production:
            raise RuntimeError(
                "production aggregator requires CHAIN_RPC_URL for payload-root admission"
            )
        return None
    try:
        from .chain_client import SubstrateRPCClient

        return SubstrateRPCClient(
            rpc_url,
            signer_uri=os.getenv("CHAIN_SIGNER_URI", "").strip() or None,
        )
    except Exception as exc:  # noqa: BLE001
        if production:
            raise RuntimeError(
                "production aggregator could not initialize the authoritative "
                "chain reader for payload-root admission"
            ) from exc
        print(f"aggregator chain reader disabled ({exc})", flush=True)
        return None


def _build_receipt_context_refresher(
    server: "AggregatorGrpcServer", chain=None
):
    """Build the chain-backed refresher when the aggregator is configured
    with a chain endpoint; ``None`` (receipts stay unbound) otherwise."""
    rpc_url = os.getenv("CHAIN_RPC_URL", "").strip()
    if not rpc_url or os.getenv("AGGREGATOR_RECEIPT_CONTEXT", "1").strip() == "0":
        return None
    shards = [
        int(part)
        for part in os.getenv("AGGREGATOR_SHARDS", "0").split(",")
        if part.strip() != ""
    ]
    try:
        if chain is None:
            chain = _build_aggregator_chain_reader()
        if chain is None:
            return None
    except Exception as exc:  # noqa: BLE001 - optional dependency / unreachable node
        message = (
            f"receipt context refresher disabled ({exc}); submission receipts "
            "will not bind the live round and cannot back an on-chain "
            "selective-omission challenge"
        )
        if os.getenv("FLCHAIN_DEPLOYMENT_MODE", "local").strip().lower() == "production":
            raise RuntimeError(message) from exc
        print(message, flush=True)
        return None
    return ReceiptContextRefresher(server, chain, shards=shards)


def main() -> int:
    host = os.getenv("AGGREGATOR_HOST", "127.0.0.1")
    port = int(os.getenv("AGGREGATOR_PORT", "8080"))
    min_steps = int(os.getenv("MIN_TRAIN_STEPS", "50"))
    tls_cert = os.getenv("TLS_CERT_PATH")
    tls_key = os.getenv("TLS_KEY_PATH")
    checkpoint_retention = int(os.getenv("CHECKPOINT_RETENTION_EPOCHS", "5"))
    session_retention_epochs = int(os.getenv("SESSION_RETENTION_EPOCHS", "2"))
    model_layers = int(os.getenv("MODEL_LAYERS", "0"))
    model_cid = os.getenv("MODEL_CID", "")
    secure_agg_protocol = os.getenv("SECURE_AGG_PROTOCOL", "dh")
    auth_token = os.getenv("AGGREGATOR_AUTH_TOKEN")
    max_message_bytes = int(os.getenv("AGGREGATOR_MAX_GRPC_MESSAGE_BYTES", str(DEFAULT_MAX_GRPC_MESSAGE_BYTES)))
    round_deadline_raw = os.getenv("AGGREGATOR_V2_ROUND_DEADLINE_SECONDS", "").strip()
    v2_round_deadline_seconds = float(round_deadline_raw) if round_deadline_raw else None

    # Secure-by-default preflight: refuse to start a production aggregator with
    # insecure local-dev opt-ins or a plaintext public bind.
    _run_startup_preflight(host=host, has_tls=bool(tls_cert and tls_key))

    # Public parameters: load from FLCHAIN_PARAMS_FILE so the aggregator serves
    # the SAME group the chain task was deployed with (see scripts/gen_params.py
    # and scripts/deploy_task.py --params-file). Without a file we fall back to
    # the insecure demo group, which production mode rejects.
    params_file = os.getenv("FLCHAIN_PARAMS_FILE")
    deployment_mode = os.getenv("FLCHAIN_DEPLOYMENT_MODE", "local").strip().lower()
    public_params = None
    if params_file:
        from .vss_prover import load_public_params

        public_params = load_public_params(params_file)
        public_params.validate(allow_insecure_demo=public_params.is_demo())
    if deployment_mode == "production" and (public_params is None or public_params.is_demo()):
        raise RuntimeError(
            "production aggregator requires FLCHAIN_PARAMS_FILE with non-demo "
            "(>= 2048-bit) parameters; refusing to serve demo params"
        )

    checkpoint_store = _build_checkpoint_store()
    chain_reader = _build_aggregator_chain_reader()

    # Accumulated-global-model persistence across restarts. Defaults into
    # the checkpoint volume; AGGREGATOR_STATE_FILE="" disables.
    checkpoint_path = os.getenv("CHECKPOINT_PATH", "/tmp/flchain_checkpoints")
    state_file: str | None = os.getenv(
        "AGGREGATOR_STATE_FILE", os.path.join(checkpoint_path, "v2_global_model.json")
    ).strip() or None

    # M6 dual-layer DA: optional S3-compatible / local-dir mirror of every
    # persisted checkpoint (FLCHAIN_OBJECT_STORE=s3|local; credentials come
    # only from the environment — see flchain_fl.object_store).
    object_store = None
    try:
        from .object_store import build_object_store

        object_store = build_object_store()
    except Exception as exc:  # noqa: BLE001 - misconfigured DA must be loud but non-fatal in dev
        if os.getenv("FLCHAIN_DEPLOYMENT_MODE", "local").strip().lower() == "production":
            raise
        print(f"object store disabled: {exc}", flush=True)

    server = AggregatorGrpcServer(
        host=host,
        port=port,
        min_steps=min_steps,
        tls_cert_path=tls_cert,
        tls_key_path=tls_key,
        checkpoint_store=checkpoint_store,
        checkpoint_retention=checkpoint_retention,
        session_retention_epochs=session_retention_epochs,
        model_layers=model_layers,
        model_cid=model_cid,
        secure_agg_protocol=secure_agg_protocol,
        auth_token=auth_token,
        max_message_bytes=max_message_bytes,
        public_params=public_params,
        v2_round_deadline_seconds=v2_round_deadline_seconds,
        object_store=object_store,
        state_file=state_file,
        chain_reader=chain_reader,
    )
    bound_port = server.start()
    print(f"FLChain aggregator listening on {host}:{bound_port}", flush=True)
    refresher = _build_receipt_context_refresher(server, chain_reader)
    if refresher is not None:
        refresher.start()
    try:
        server.wait()
    except KeyboardInterrupt:
        server.stop(0)
    finally:
        if refresher is not None:
            refresher.stop()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
