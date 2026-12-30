from __future__ import annotations

import copy
import hashlib
import hmac
import json
import math
import os
import threading
import time
from concurrent import futures
from dataclasses import dataclass
from threading import Lock
from typing import Any

try:
    import flchain_privacy as _rust_privacy
except ImportError:  # pragma: no cover - normal Python job skips wheel-only paths
    _rust_privacy = None

from .config import normalize_deployment_mode
from .aggregator_round_state import (
    AggregatorRoundStateError,
    AggregatorRoundStateStore,
    DurableRound,
)
from ._encoding import (
    masked_gradient_submission_digest as _masked_gradient_submission_digest,
    model_hash_bytes as _model_hash_bytes,
    parse_masked_gradient_context as _parse_masked_gradient_context,
)
from ._encoding import (
    signed_i64_from_bytes as _signed_i64_from_bytes,
)
from ._encoding import (
    worker_registration_digest as _worker_registration_digest,
    vector_prepare_digest as _vector_prepare_digest,
)
from .ipfs_client import IPFSClient, LocalFileStorage
from .model_sharding import ModelShard, shard_for_index
from .ops_report import OpsReportWriter
from .payload_manifest import PAYLOAD_PROTOCOL_VERSION, verify_payload_chunk
from .secure_agg import DHMaskingProtocol, reduce_centered
from .sketch import (
    aggregate_sketches,
    derive_signed_coordinates,
    encode_int_vector,
    verify_coordinate_opening,
)
from .threshold_unmask import (
    SecretKind,
    UnmaskRoundContext,
    canonical_cohort_hash,
    canonical_context_hash,
    derive_self_mask,
    envelope_from_relay_bytes,
    iter_self_mask_stream_batches,
    minimum_release_survivors,
)
from .threshold_unmask_relay_state import (
    ThresholdUnmaskRelayStateError,
    ThresholdUnmaskRelayStateStore,
)
from .vector_agg import aggregate_masked_vectors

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


def _deployment_mode(environ: "dict[str, str] | None" = None) -> str:
    """The one place the aggregator reads `FLCHAIN_DEPLOYMENT_MODE`.

    A typo such as ``prod`` or ``prodution`` used to read as "not
    production" and silently drop every production gate below; it now
    raises instead (`normalize_deployment_mode`).
    """
    source = os.environ if environ is None else environ
    return normalize_deployment_mode(source.get("FLCHAIN_DEPLOYMENT_MODE", "local"))


def _is_production(environ: "dict[str, str] | None" = None) -> bool:
    return _deployment_mode(environ) == "production"


def _log_exception(event: str, exc: BaseException, **fields: Any) -> None:
    """One structured line for an exception the aggregator handles.

    Many handlers deliberately turn infrastructure faults into a retry, an
    abstention or a gRPC status for the caller. The operator still needs the
    original exception, or a real bug hides behind "lookup failed".
    """
    print(
        json.dumps(
            {
                "event": event,
                "error_type": type(exc).__name__,
                "error": str(exc)[:200],
                **fields,
            },
            default=str,
        ),
        flush=True,
    )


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
MAX_COMPLETION_RECEIPTS_PER_WORKER = 4096
MAX_TASK_ID = 2**64 - 1
MAX_EPOCH = 2**32 - 1
MAX_NUM_SAMPLES = 10_000_000
MAX_TRAIN_STEPS = 1_000_000
MAX_QUANTIZED_NORM = 2**128 - 1
MAX_MODEL_HASH_LEN = 256
MAX_MODEL_CID_LEN = 512
#: Shard count served when none is configured (`AGGREGATOR_NUM_SHARDS`).
DEFAULT_NUM_SHARDS = 4
#: Upper bound matching the u16 on-chain shard index.
MAX_NUM_SHARDS = 2**16 - 1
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

# FL protocol v6 threshold-unmask control plane. Shamir holder identifiers are
# non-zero u8 values in the Rust backend, so a frozen masking cohort is capped
# at 255 even though the legacy epoch registration table permits more workers.
THRESHOLD_UNMASK_PROTOCOL_VERSION = 8
MAX_THRESHOLD_COHORT_WORKERS = 255
_THRESHOLD_KEY_BINDING_DOMAIN = b"FLCHAIN-THRESHOLD-KEY-BINDING-V1\x00"
_THRESHOLD_COHORT_DOMAIN = b"FLCHAIN-THRESHOLD-UNMASK-COHORT-V1\x00"
_THRESHOLD_ENVELOPE_DOMAIN = b"FLCHAIN-THRESHOLD-SHARE-ENVELOPE-V1\x00"
_THRESHOLD_EXCHANGE_DOMAIN = b"FLCHAIN-THRESHOLD-EXCHANGE-V1\x00"
_THRESHOLD_PLAN_DOMAIN = b"FLCHAIN-THRESHOLD-UNMASK-PLAN-V1\x00"
_THRESHOLD_REVEAL_DOMAIN = b"FLCHAIN-THRESHOLD-SHARE-REVEAL-V1\x00"
_THRESHOLD_SELF_MASK_COMMITMENT_DOMAIN = (
    b"FLCHAIN-SELF-MASK-COMMITMENT-V1\x00"
)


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
    if isinstance(account, (bytes, bytearray, memoryview)):
        return bytes(account)
    text = str(account)
    if text.startswith("0x") and len(text) == 66:
        # A 0x-prefixed 64-hex string is unambiguously meant to be a raw
        # public key — never reinterpret a malformed one as a name.
        return bytes.fromhex(text[2:])
    try:
        from flchain_fl._substrate.utils.ss58 import ss58_decode

        return bytes.fromhex(ss58_decode(text))
    except ImportError:
        return text.encode()
    except Exception:  # noqa: BLE001 - decode failed
        if _looks_like_ss58(text):
            raise ValueError(f"malformed SS58 address: {text!r}")
        return text.encode()


_SS58_ALPHABET = frozenset("123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz")


def _looks_like_ss58(text: str) -> bool:
    """Could this string have been intended as an SS58 address? If so a
    decode failure must not silently reinterpret it as a name — that mints
    a different identity and makes exclusions look enforced while they are
    not."""
    return 44 <= len(text) <= 56 and all(c in _SS58_ALPHABET for c in text)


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


@dataclass(frozen=True, slots=True)
class _MaskedGradientAuthentication:
    authenticated: bool
    genesis_hash: bytes
    shard_index: int
    round_id: int
    attempt: int
    signature: bytes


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
        num_shards: int = DEFAULT_NUM_SHARDS,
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
        round_state_file: str | None = None,
        chain_reader: Any | None = None,
        require_payload_commitment: bool | None = None,
    ) -> None:
        from .training_admission import require_aggregation_mode

        # This server implements chain-bound secure rounds, not stale-model mixing.
        mode = os.getenv("FLCHAIN_AGGREGATION_MODE", "federated-sync")
        require_aggregation_mode(mode, production=True)
        #: Shard count of the served task. Until spec 44 this came from the
        #: CRT primes in the VSS parameter file (ADR 0055).
        self.num_shards = _validate_uint_range(num_shards, "num_shards", 1, MAX_NUM_SHARDS)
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
        # On-chain (round_id, attempt, task_epoch) the receipts are bound to, per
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
        self._receipt_context: dict[tuple[int, int], tuple[int, int, int | None]] = {}
        #: S6b: (task, shard) -> (known, {chain account key}). `known=False`
        #: means the chain has not published a verdict for this round yet.
        self._round_exclusion: dict[tuple[int, int], tuple[bool, set[bytes]]] = {}
        #: S6b: (task, shard) whose current verdict is "S6a did not run"
        #: (`RoundExcluded` absent: cohort below `MinRobustCohort`). Folded
        #: like an empty verdict, but counted, so the coverage gap is visible.
        self._round_exclusion_unscored: set[tuple[int, int]] = set()
        production = _is_production()
        # S6b enforcement is OPT-IN outside production: without a chain-backed
        # refresher feeding `set_round_exclusion`, every round would look like
        # "verdict missing" and stall for `_exclusion_wait_seconds` before
        # folding anyway.
        #
        # Production is FAIL-CLOSED instead. Enforcement is mandatory (an
        # explicit opt-out is a startup error, not a silent downgrade), and a
        # verdict that misses the bounded wait no longer folds the round
        # unexcluded: the round keeps waiting and is abandoned at the hard
        # abort cap. A value-bearing aggregate never absorbs a worker the
        # chain may have flagged.
        enforce_raw = os.getenv("AGGREGATOR_ENFORCE_EXCLUSION", "").strip()
        if production and enforce_raw not in ("", "1"):
            raise RuntimeError(
                "production aggregator requires S6b exclusion enforcement; "
                "unset AGGREGATOR_ENFORCE_EXCLUSION or set it to 1"
            )
        self._enforce_exclusion = production or enforce_raw == "1"
        self._exclusion_fail_closed = production
        self._exclusion_wait_seconds = float(
            os.getenv("AGGREGATOR_EXCLUSION_WAIT_SECONDS", "45") or 45
        )
        # Tasks seen in registrations — the refresher's poll set.
        self._receipt_context_tasks: set[int] = set()
        self._receipt_bootstrap_seen: dict[int, float] = {}
        self._max_chunks_per_worker = max(1, int(max_chunks_per_worker))
        self._max_chunk_bytes = max(1, int(max_chunk_bytes))
        self._chain_reader = chain_reader
        self._require_payload_commitment = production or bool(
            require_payload_commitment
        )
        configured_round_state_file = (
            str(round_state_file).strip()
            if round_state_file is not None
            else os.getenv("FLCHAIN_AGGREGATOR_ROUND_STATE_FILE", "").strip()
        )
        # Keep the relay journal as the first production gate: it holds the
        # immutable secret-release decision and was the original v6 startup
        # requirement. The active data-plane journal is checked immediately
        # afterward.
        if production and not os.getenv(
            "FLCHAIN_UNMASK_RELAY_STATE_FILE", ""
        ).strip():
            raise RuntimeError(
                "production threshold unmasking requires "
                "FLCHAIN_UNMASK_RELAY_STATE_FILE"
            )
        if production and not configured_round_state_file:
            raise RuntimeError(
                "production threshold unmasking requires "
                "FLCHAIN_AGGREGATOR_ROUND_STATE_FILE"
            )
        if production and not self._state_file:
            raise RuntimeError(
                "production threshold unmasking requires AGGREGATOR_STATE_FILE"
            )
        if configured_round_state_file and not self._state_file:
            raise RuntimeError(
                "durable active-round state requires AGGREGATOR_STATE_FILE "
                "for exactly-once model folds"
            )
        if self._require_payload_commitment:
            if self._receipt_signer is None:
                raise RuntimeError(
                    "authoritative payload admission requires a receipt signer"
                )
            try:
                signer_public_key = bytes(self._receipt_signer.public_key)
            except Exception as exc:  # noqa: BLE001 - fail startup closed
                raise RuntimeError("receipt signer public key is unavailable") from exc
            if len(signer_public_key) != 32:
                raise RuntimeError("receipt signer public key must be 32 bytes")
        self._round_state_store: AggregatorRoundStateStore | None = None
        self._round_state_fault: str | None = None
        if configured_round_state_file:
            try:
                self._round_state_store = AggregatorRoundStateStore(
                    configured_round_state_file
                )
            except AggregatorRoundStateError as exc:
                raise RuntimeError(
                    "aggregator active-round restart state is unavailable"
                ) from exc
        self._lock = Lock()
        self._max_seen_epoch = -1
        self._workers_by_epoch: dict[int, dict[str, RegisteredWorker]] = {}
        self._submissions_by_round: dict[tuple[int, int], dict[str, dict[str, Any]]] = {}
        self._chunks_by_round: dict[tuple[int, int], dict[str, dict[int, dict[str, Any]]]] = {}
        self._sketch_openings_by_round: dict[tuple[int, int], dict[str, dict[str, Any]]] = {}
        self._completion_bindings_by_round: dict[
            tuple[int, int], dict[str, dict[str, Any]]
        ] = {}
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
        # Protocol-v6 threshold unmasking is mandatory in production and may
        # be enabled explicitly in local/test deployments. Setup entries are
        # collected by full chain-round context and become an immutable
        # context only after the authoritative same-shard cohort has supplied
        # all three public keys. The relay stores ciphertext only.
        self._threshold_unmask_enabled = production or (
            os.getenv("FLCHAIN_THRESHOLD_UNMASK", "0").strip() == "1"
        )
        self._threshold_setup_by_round: dict[
            tuple[int, int, int, int, int], dict[str, dict[str, bytes]]
        ] = {}
        self._threshold_context_by_round: dict[
            tuple[int, int, int, int, int], dict[str, Any]
        ] = {}
        # A committed contribution has one masking context for its entire
        # lifetime. Chain aggregation attempts may advance, but the committed
        # payload root cannot be re-masked; therefore setup keys, secret
        # classes, and the release plan are indexed by (task, epoch, shard)
        # and reused across every later attempt.
        self._threshold_context_by_contribution: dict[
            tuple[int, int, int], dict[str, Any]
        ] = {}
        self._threshold_contexts: dict[int, dict[str, Any]] = {}
        self._threshold_plan_overrides: dict[
            int, tuple[set[str], set[str], bytes, int, int]
        ] = {}
        self._threshold_relay_state_store: ThresholdUnmaskRelayStateStore | None = None
        self._threshold_relay_state_fault: str | None = None
        relay_state_file = os.getenv("FLCHAIN_UNMASK_RELAY_STATE_FILE", "").strip()
        if production and not relay_state_file:
            raise RuntimeError(
                "production threshold unmasking requires "
                "FLCHAIN_UNMASK_RELAY_STATE_FILE"
            )
        if relay_state_file:
            try:
                relay_store = ThresholdUnmaskRelayStateStore(relay_state_file)
                restored = relay_store.load_or_initialize()
            except ThresholdUnmaskRelayStateError as exc:
                raise RuntimeError(
                    "threshold-unmask relay restart state is unavailable"
                ) from exc
            self._threshold_relay_state_store = relay_store
            self._threshold_contexts = restored.contexts
            self._threshold_context_by_round = {
                tuple(state["round_key"]): state
                for state in restored.contexts.values()
            }
            for state in restored.contexts.values():
                _task_id, restored_epoch, restored_shard, _round_id, _attempt = (
                    state["round_key"]
                )
                contribution_key = (
                    int(_task_id),
                    int(restored_epoch),
                    int(restored_shard),
                )
                previous_contribution = self._threshold_context_by_contribution.get(
                    contribution_key
                )
                if previous_contribution is not None:
                    raise RuntimeError(
                        "restored threshold state contains multiple contexts for "
                        "one committed contribution"
                    )
                self._threshold_context_by_contribution[contribution_key] = state
                for participant in state["participants"]:
                    chain_key = bytes(participant["chain_pubkey"])
                    if not chain_key:
                        continue
                    if worker_pb2 is None:
                        raise RuntimeError(
                            "cannot verify restored threshold key bindings without grpcio"
                        )
                    binding_request = worker_pb2.PrepareThresholdUnmaskRequest(
                        worker_id=str(participant["worker_id"]),
                        task_id=int(_task_id),
                        epoch=int(restored_epoch),
                        shard_index=int(restored_shard),
                        protocol_version=THRESHOLD_UNMASK_PROTOCOL_VERSION,
                        dh_public_key=bytes(participant["dh_public_key"]),
                        identity_public_key=bytes(
                            participant["identity_public_key"]
                        ),
                        relay_public_key=bytes(participant["relay_public_key"]),
                        self_mask_commitment=bytes(
                            participant["self_mask_commitment"]
                        ),
                        genesis_hash=bytes(state["genesis_hash"]),
                        chain_round_id=int(_round_id),
                        attempt=int(_attempt),
                    )
                    if not _verify_sr25519_binding(
                        chain_key,
                        _threshold_key_binding_digest(binding_request),
                        bytes(participant["key_binding_signature"]),
                    ):
                        raise RuntimeError(
                            "restored threshold participant key binding is invalid"
                        )
                self._max_seen_epoch = max(self._max_seen_epoch, int(restored_epoch))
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
        self._v2_seed_fixed_wall_at: dict[tuple[int, int], float] = {}
        # When the first dropout is recorded, reveal obligations start. The
        # opening/reveal hard cap is measured from this instant (or from seed
        # fixation when workers were already dropped at seed time).
        self._v2_reveal_phase_at: dict[tuple[int, int], float] = {}
        self._v2_reveal_phase_wall_at: dict[tuple[int, int], float] = {}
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
        self._in_flight_finalize: set[tuple[int, int]] = set()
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
        if self._exclusion_fail_closed and not (
            math.isfinite(self._v2_round_abort_seconds)
            and self._v2_round_abort_seconds > 0
        ):
            # Fail-closed exclusion holds a verdict-less round until this cap;
            # without one (or with `inf`), a verdict that never arrives wedges
            # it forever.
            raise RuntimeError(
                "production aggregator requires a positive, finite "
                "AGGREGATOR_ROUND_ABORT_SECONDS for fail-closed S6b exclusion"
            )
        # One aggregator instance serves one model architecture (model_cid is
        # fixed at construction), so the accumulated global state is a single
        # record even when on-chain tasks rotate per round. Restored from the
        # state file (if any) so restarts do not lose the federation's model.
        self._applied_v2_rounds: set[tuple[int, int]] = set()
        # Compact settlement tombstones remain after large round records and
        # relay secrets are retired. Without them, pruning an applied marker
        # would let an old (task, epoch) be admitted and folded again.
        self._settled_v2_rounds: set[tuple[int, int]] = set()
        self._settled_applied_v2_rounds: set[tuple[int, int]] = set()
        self._global_model: dict[str, Any] | None = self._load_global_model_state()
        self._restore_active_round_state()

    def _load_global_model_state(self) -> dict[str, Any] | None:
        """Reload the accumulated model and exactly-once fold markers.

        Legacy/local deployments without the active-round journal keep the
        historical best-effort behavior. Once that journal is configured, an
        existing unreadable model file is an ambiguous commit record and must
        fail startup.
        """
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
            encoded_applied = raw.get("applied_rounds", [])
            if not isinstance(encoded_applied, list):
                raise ValueError("applied_rounds must be a list")
            applied: set[tuple[int, int]] = set()
            for item in encoded_applied:
                if not isinstance(item, dict) or set(item) != {"task_id", "epoch"}:
                    raise ValueError("applied round marker is malformed")
                task_id = int(item["task_id"])
                epoch = int(item["epoch"])
                if (
                    isinstance(item["task_id"], bool)
                    or isinstance(item["epoch"], bool)
                    or not 0 <= task_id <= MAX_TASK_ID
                    or not 0 <= epoch <= MAX_EPOCH
                    or (task_id, epoch) in applied
                ):
                    raise ValueError("applied round marker is invalid")
                applied.add((task_id, epoch))
            if state["rounds"] < 0 or len(state["delta"]) != state["vector_length"]:
                raise ValueError("inconsistent global-model state")
            if not all(math.isfinite(value) for value in state["delta"]):
                raise ValueError("global-model state contains non-finite delta values")
            if len(applied) > state["rounds"]:
                raise ValueError("applied round markers exceed the fold count")
            self._applied_v2_rounds = applied
        except FileNotFoundError:
            return None
        except Exception as exc:  # noqa: BLE001 - classified below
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
            if self._round_state_store is not None:
                raise RuntimeError(
                    "durable global-model state is corrupt or unavailable"
                ) from exc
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
                        "applied_rounds": [
                            {"task_id": str(task_id), "epoch": int(epoch)}
                            for task_id, epoch in sorted(self._applied_v2_rounds)
                        ],
                    },
                    handle,
                )
                handle.flush()
                os.fsync(handle.fileno())
            os.replace(tmp_path, self._state_file)
            if os.name == "posix":
                directory_fd = os.open(parent, os.O_RDONLY)
                try:
                    os.fsync(directory_fd)
                finally:
                    os.close(directory_fd)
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

    def _ensure_round_state_healthy(self, context=None) -> None:
        fault = self._round_state_fault
        if fault is None:
            return
        message = "aggregator active-round state requires a clean restart"
        if context is not None:
            context.abort(grpc.StatusCode.UNAVAILABLE, message)
        raise RuntimeError(message) from RuntimeError(fault)

    def _ensure_round_not_settled_locked(
        self, task_id: int, epoch: int, context
    ) -> None:
        """Reject every mutation of a durably settled contribution."""

        if (int(task_id), int(epoch)) in self._settled_v2_rounds:
            context.abort(
                grpc.StatusCode.FAILED_PRECONDITION,
                "task epoch is already finalized and settled",
            )

    def _require_current_receipt_context_locked(
        self,
        task_id: int,
        shard_index: int,
        context,
        *,
        task_epoch: int | None = None,
    ) -> tuple[int, int, int | None] | None:
        """Revalidate finalized-attempt authority at the mutation boundary."""

        receipt_context = self._receipt_context.get(
            (int(task_id), int(shard_index))
        )
        if receipt_context is None and self._require_payload_commitment:
            context.abort(
                grpc.StatusCode.UNAVAILABLE,
                "current finalized chain round attempt is unavailable",
            )
        if receipt_context is not None and task_epoch is not None:
            authoritative_epoch = receipt_context[2]
            if authoritative_epoch is None:
                context.abort(
                    grpc.StatusCode.UNAVAILABLE,
                    "current finalized chain task epoch is unavailable",
                )
            if int(authoritative_epoch) != int(task_epoch):
                context.abort(
                    grpc.StatusCode.FAILED_PRECONDITION,
                    "request epoch is not the current finalized chain task epoch",
                )
        return receipt_context

    def _require_finalize_authority_locked(
        self, task_id: int, snapshot: dict[str, Any], context
    ) -> None:
        """Revalidate every shard represented by a lock-free snapshot."""

        for shard in sorted(set(snapshot["masking_group_by_worker"].values())):
            self._require_current_receipt_context_locked(
                task_id,
                int(shard),
                context,
                task_epoch=int(snapshot["epoch"]),
            )

    def _round_state_write(self, operation, context=None):
        """Run one durable mutation and poison this process on ambiguity."""

        self._ensure_round_state_healthy(context)
        store = self._round_state_store
        if store is None:
            return None
        try:
            return operation(store)
        except AggregatorRoundStateError as exc:
            self._round_state_fault = str(exc)
            message = "failed to persist aggregator active-round state"
            if context is not None:
                context.abort(grpc.StatusCode.UNAVAILABLE, message)
            raise RuntimeError(message) from exc

    @staticmethod
    def _restore_monotonic_timestamp(wall_timestamp: float | None) -> float | None:
        if wall_timestamp is None:
            return None
        elapsed = max(0.0, time.time() - float(wall_timestamp))
        return max(0.0, time.monotonic() - elapsed)

    def _restore_completion_bindings(
        self, durable: DurableRound, key: tuple[int, int]
    ) -> None:
        """Restore compact replay markers retained after vector finalization."""

        restored: dict[str, dict[str, Any]] = {}
        active_openings = set(durable.openings)
        for encoded in durable.completions:
            try:
                request, response, chain_pubkey = _decode_completion_record(encoded)
            except ValueError as exc:
                raise RuntimeError("durable completion receipt is corrupt") from exc
            if (int(request.task_id), int(request.epoch)) != key:
                raise RuntimeError("durable completion receipt key disagrees")
            request_bytes = _proto_bytes(request)
            if durable.status != "complete" and request_bytes not in active_openings:
                raise RuntimeError(
                    "active completion receipt has no atomic durable opening"
                )
            worker_binding = restored.setdefault(
                request.worker_id,
                {
                    "request_bytes": request_bytes,
                    "opening_bytes": _proto_bytes(request.opening),
                    "chain_pubkey": chain_pubkey,
                    "shard_index": int(response.receipt_shard_index),
                    "payload_root": bytes(response.payload_root),
                    "masked_payload_hash": bytes(response.masked_payload_hash),
                    "responses": {},
                },
            )
            immutable_fields = (
                worker_binding["request_bytes"],
                worker_binding["opening_bytes"],
                worker_binding["chain_pubkey"],
                worker_binding["shard_index"],
                worker_binding["payload_root"],
                worker_binding["masked_payload_hash"],
            )
            if immutable_fields != (
                request_bytes,
                _proto_bytes(request.opening),
                chain_pubkey,
                int(response.receipt_shard_index),
                bytes(response.payload_root),
                bytes(response.masked_payload_hash),
            ):
                raise RuntimeError(
                    "durable completion receipt bindings disagree"
                )
            authority = (
                int(response.receipt_round_id),
                int(response.receipt_attempt),
            )
            if authority in worker_binding["responses"]:
                raise RuntimeError(
                    "durable completion receipt authority is duplicated"
                )
            worker_binding["responses"][authority] = {
                "response_bytes": _proto_bytes(response),
                "response": response,
            }
        if restored:
            self._completion_bindings_by_round[key] = restored

    def _restore_active_round_state(self) -> None:
        """Restore validated inputs exclusively from the frozen v6 journal.

        Registration and Prepare state are reconstructed from the durable
        contribution context in the threshold relay journal, never from the
        current chain attempt.  A finalizing row is retried only when its
        applied marker is absent from the fsync-durable global-model file.
        """

        store = self._round_state_store
        if store is None:
            return
        try:
            settled_state = store.settled_state()
            settled_rounds = set(settled_state)
            durable_rounds = store.load()
        except AggregatorRoundStateError as exc:
            self._round_state_fault = str(exc)
            raise RuntimeError(
                "aggregator active-round restart state is unavailable"
            ) from exc

        durable_keys = {
            (int(durable.task_id), int(durable.epoch)) for durable in durable_rounds
        }
        if durable_keys & settled_rounds:
            raise RuntimeError(
                "active-round journal contains both live and settled state"
            )
        self._settled_v2_rounds = settled_rounds
        self._settled_applied_v2_rounds = {
            key for key, was_applied in settled_state.items() if was_applied
        }
        if self._settled_applied_v2_rounds and self._global_model is None:
            raise RuntimeError(
                "settled applied-round history is missing its global-model state"
            )
        if (
            self._global_model is not None
            and len(self._settled_applied_v2_rounds)
            > int(self._global_model["rounds"])
        ):
            raise RuntimeError(
                "settled applied-round history exceeds global-model fold count"
            )

        for durable in durable_rounds:
            key = (int(durable.task_id), int(durable.epoch))
            applied = key in self._applied_v2_rounds
            if durable.status == "active" and applied:
                raise RuntimeError(
                    "active-round journal disagrees with global-model applied markers"
                )
            if durable.status == "complete" and not applied:
                raise RuntimeError(
                    "completed active-round journal is missing its global-model marker"
                )
            if durable.status == "finalizing" and applied:
                try:
                    store.complete_finalize(*key)
                except AggregatorRoundStateError as exc:
                    self._round_state_fault = str(exc)
                    raise RuntimeError(
                        "could not finish recovered active-round finalization"
                    ) from exc
                durable = DurableRound(
                    task_id=durable.task_id,
                    epoch=durable.epoch,
                    status="complete",
                    round_seed=durable.round_seed,
                    survivors=durable.survivors,
                    dropped=durable.dropped,
                    first_chunk_at=durable.first_chunk_at,
                    seed_fixed_at=durable.seed_fixed_at,
                    reveal_phase_at=durable.reveal_phase_at,
                    result=durable.result,
                    submissions=(),
                    chunks=(),
                    openings=(),
                    completions=durable.completions,
                )
            self._restore_completion_bindings(durable, key)
            if durable.status == "complete":
                if durable.result is None:
                    raise RuntimeError("completed active round has no durable result")
                self._v2_round_results[key] = dict(durable.result)
                self._receipt_context_tasks.add(int(durable.task_id))
                continue

            contexts = [
                state
                for state in self._threshold_contexts.values()
                if (
                    int(state["round_key"][0]),
                    int(state["round_key"][1]),
                )
                == key
            ]
            if not contexts:
                raise RuntimeError(
                    "active round has no frozen threshold contribution context"
                )
            context_by_shard = {
                int(state["round_key"][2]): state for state in contexts
            }
            if len(context_by_shard) != len(contexts):
                raise RuntimeError(
                    "active round has duplicate threshold contexts for one shard"
                )
            workers = self._workers_by_epoch.setdefault(int(durable.epoch), {})
            for shard, state in sorted(context_by_shard.items()):
                for participant in state["participants"]:
                    worker_id = str(participant["worker_id"])
                    existing = workers.get(worker_id)
                    if existing is not None:
                        if (
                            bytes(existing.chain_pubkey)
                            != bytes(participant["chain_pubkey"])
                            or int(existing.declared_shard or 0) != int(shard)
                        ):
                            raise RuntimeError(
                                "restored threshold worker binding is inconsistent"
                            )
                        continue
                    workers[worker_id] = RegisteredWorker(
                        worker_id=worker_id,
                        epoch=int(durable.epoch),
                        capability={
                            "gpu_memory_gb": 0,
                            "bandwidth_mbps": 0,
                            "reliability_bps": 0,
                            "max_concurrent_shards": 1,
                            "active": True,
                        },
                        assignment_index=len(workers),
                        chain_pubkey=bytes(participant["chain_pubkey"]),
                        declared_shard=int(shard),
                    )

            for encoded in durable.submissions:
                try:
                    request_bytes, authentication = (
                        _decode_masked_gradient_submission_record(encoded)
                    )
                except ValueError as exc:
                    raise RuntimeError(
                        "durable scalar submission lacks authenticated provenance"
                    ) from exc
                request = worker_pb2.MaskedGradientRequest()
                try:
                    request.ParseFromString(request_bytes)
                except Exception as exc:  # noqa: BLE001 - corrupt journal
                    raise RuntimeError(
                        "durable scalar submission protobuf is corrupt"
                    ) from exc
                if (int(request.task_id), int(request.epoch)) != key:
                    raise RuntimeError("durable scalar submission key disagrees")
                if request.worker_id not in workers:
                    raise RuntimeError(
                        "durable scalar submission worker is outside the frozen context"
                    )
                worker_record = workers[request.worker_id]
                expected_shard = int(self._expected_shard_for(worker_record) or 0)
                if (
                    authentication.shard_index != expected_shard
                    or not self._shard_index_acceptable(
                        int(request.commitment.shard_index), worker_record
                    )
                ):
                    raise RuntimeError(
                        "durable scalar submission shard binding disagrees"
                    )
                if (
                    request.commitment.worker_id != request.worker_id
                    or int(request.commitment.task_id) != int(request.task_id)
                    or int(request.commitment.epoch) != int(request.epoch)
                    or int(request.commitment.num_samples)
                    != int(request.num_samples)
                ):
                    raise RuntimeError(
                        "durable scalar submission commitment binding disagrees"
                    )
                account = bytes(worker_record.chain_pubkey or b"")
                if len(account) == 32:
                    if not authentication.authenticated:
                        raise RuntimeError(
                            "durable scalar submission is missing its worker signature"
                        )
                    digest = _masked_gradient_submission_digest(
                        request,
                        authentication.genesis_hash,
                        shard_index=authentication.shard_index,
                        round_id=authentication.round_id,
                        attempt=authentication.attempt,
                    )
                    if not _verify_sr25519_binding(
                        account, digest, authentication.signature
                    ):
                        raise RuntimeError(
                            "durable scalar submission worker signature is invalid"
                        )
                elif authentication.authenticated or self._require_payload_commitment:
                    raise RuntimeError(
                        "durable scalar submission has no verifiable worker identity"
                    )
                submissions = self._submissions_by_round.setdefault(key, {})
                if request.worker_id in submissions:
                    raise RuntimeError("durable scalar submission is duplicated")
                submissions[request.worker_id] = {
                    "worker_id": request.worker_id,
                    "task_id": int(request.task_id),
                    "epoch": int(request.epoch),
                    "masked_norm": int(request.masked_norm),
                    "quantized_norm": int(
                        request.commitment.gradient_norm_quantized
                    ),
                    "num_samples": int(request.num_samples),
                    "commitment": request.commitment,
                    "commitment_bytes": _proto_bytes(request.commitment),
                    "unmask_commitments": {
                        peer_id: bytes(commitment)
                        for peer_id, commitment in request.unmask_commitments.items()
                    },
                    "verified": True,
                }

            vector_requests: list[Any] = []
            for encoded in durable.chunks:
                request = worker_pb2.GradientChunkRequest()
                try:
                    request.ParseFromString(encoded)
                except Exception as exc:  # noqa: BLE001 - corrupt journal
                    raise RuntimeError("durable vector chunk protobuf is corrupt") from exc
                if (int(request.task_id), int(request.epoch)) != key:
                    raise RuntimeError("durable vector chunk key disagrees")
                state = context_by_shard.get(int(request.shard_index))
                if (
                    state is None
                    or request.worker_id not in state["participants_by_id"]
                ):
                    raise RuntimeError(
                        "durable vector chunk is outside the frozen contribution context"
                    )
                stream_hashes = {
                    peer_id: bytes(digest)
                    for peer_id, digest in request.unmask_stream_hashes.items()
                }
                chunk_record = {
                    "worker_id": request.worker_id,
                    "task_id": int(request.task_id),
                    "epoch": int(request.epoch),
                    "shard_index": int(request.shard_index),
                    "chunk_index": int(request.chunk_index),
                    "masked_chunk": bytes(request.masked_chunk),
                    "payload_hash": bytes(request.payload_hash),
                    "commitment_ref": bytes(request.commitment_ref),
                    "total_chunks": int(request.total_chunks),
                    "vector_length": int(request.vector_length),
                    "unmask_stream_hashes": stream_hashes,
                    "payload_root": bytes(request.payload_root),
                    "payload_proof": tuple(
                        bytes(item) for item in request.payload_proof
                    ),
                    "protocol_version": int(request.protocol_version),
                    "expected_masked_payload_hash": None,
                }
                worker_chunks = self._chunks_by_round.setdefault(key, {}).setdefault(
                    request.worker_id, {}
                )
                if int(request.chunk_index) in worker_chunks:
                    raise RuntimeError("durable vector chunk is duplicated")
                worker_chunks[int(request.chunk_index)] = chunk_record
                if stream_hashes:
                    self._v2_stream_hashes_by_round.setdefault(key, {})[
                        request.worker_id
                    ] = stream_hashes
                vector_requests.append(request)

            by_shard: dict[int, list[Any]] = {}
            for request in vector_requests:
                by_shard.setdefault(int(request.shard_index), []).append(request)
            for shard, requests in by_shard.items():
                state = context_by_shard[shard]
                sample = requests[0]
                if any(
                    int(item.protocol_version) != int(sample.protocol_version)
                    or int(item.vector_length) != int(sample.vector_length)
                    or int(item.total_chunks) != int(sample.total_chunks)
                    for item in requests
                ):
                    raise RuntimeError(
                        "durable vector chunks disagree on their prepared dimensions"
                    )
                cohort = set(state["participants_by_id"])
                keys = {
                    worker_id: bytes(participant["dh_public_key"])
                    for worker_id, participant in state[
                        "participants_by_id"
                    ].items()
                }
                cohort_key = (int(durable.task_id), int(durable.epoch), int(shard))
                self._prepared_vector_cohorts[cohort_key] = {
                    "protocol_version": int(sample.protocol_version),
                    "vector_length": int(sample.vector_length),
                    "total_chunks": int(sample.total_chunks),
                    "workers": cohort,
                    "public_keys": keys,
                    "cohort_hash": _cohort_commitment(
                        protocol_version=int(sample.protocol_version),
                        task_id=int(durable.task_id),
                        epoch=int(durable.epoch),
                        shard_index=int(shard),
                        vector_length=int(sample.vector_length),
                        total_chunks=int(sample.total_chunks),
                        workers=cohort,
                        public_keys=keys,
                    ),
                }

            for encoded in durable.openings:
                request = worker_pb2.SketchOpeningRequest()
                try:
                    request.ParseFromString(encoded)
                except Exception as exc:  # noqa: BLE001 - corrupt journal
                    raise RuntimeError(
                        "durable sketch opening protobuf is corrupt"
                    ) from exc
                if (int(request.task_id), int(request.epoch)) != key:
                    raise RuntimeError("durable sketch opening key disagrees")
                if request.worker_id not in workers:
                    raise RuntimeError(
                        "durable sketch opening worker is outside the frozen context"
                    )
                opening = request.opening
                opening_bytes = _proto_bytes(opening)
                openings = self._sketch_openings_by_round.setdefault(key, {})
                if request.worker_id in openings:
                    raise RuntimeError("durable sketch opening is duplicated")
                openings[request.worker_id] = {
                    "worker_id": request.worker_id,
                    "task_id": int(request.task_id),
                    "epoch": int(request.epoch),
                    "opening": opening,
                    "opening_bytes": opening_bytes,
                    "sketch_values": [
                        int(value) for value in opening.sketch_values
                    ],
                }

            if durable.round_seed is not None:
                self._round_seed_by_round[key] = bytes(durable.round_seed)
            if durable.survivors or durable.dropped:
                participants = set(durable.survivors) | set(durable.dropped)
                frozen = set().union(
                    *(set(state["participants_by_id"]) for state in contexts)
                )
                if participants != frozen:
                    raise RuntimeError(
                        "durable survivor partition disagrees with frozen contexts"
                    )
                self._v2_survivors_by_round[key] = set(durable.survivors)
                self._v2_dropped_by_round[key] = set(durable.dropped)
            first_chunk_at = self._restore_monotonic_timestamp(
                durable.first_chunk_at
            )
            seed_fixed_at = self._restore_monotonic_timestamp(
                durable.seed_fixed_at
            )
            reveal_phase_at = self._restore_monotonic_timestamp(
                durable.reveal_phase_at
            )
            if first_chunk_at is not None:
                self._v2_first_chunk_at[key] = first_chunk_at
            if seed_fixed_at is not None:
                self._v2_seed_fixed_at[key] = seed_fixed_at
                assert durable.seed_fixed_at is not None
                self._v2_seed_fixed_wall_at[key] = float(durable.seed_fixed_at)
            if reveal_phase_at is not None:
                self._v2_reveal_phase_at[key] = reveal_phase_at
                assert durable.reveal_phase_at is not None
                self._v2_reveal_phase_wall_at[key] = float(
                    durable.reveal_phase_at
                )
            self._receipt_context_tasks.add(int(durable.task_id))
            self._max_seen_epoch = max(self._max_seen_epoch, int(durable.epoch))

        if durable_rounds:
            print(
                json.dumps(
                    {
                        "event": "aggregator_active_rounds_restored",
                        "rounds": len(durable_rounds),
                    }
                ),
                flush=True,
            )

    # === M4 signed receipts ================================================

    def set_receipt_context(
        self,
        task_id: int,
        round_id: int,
        attempt: int,
        *,
        shard_index: int = 0,
        task_epoch: int | None = None,
        require_tracked: bool = False,
    ) -> bool:
        """Bind future receipts for ``(task_id, shard_index)`` to the
        on-chain aggregation round attempt (called by the operator/
        experiment loop when the chain round opens; per-shard rounds bind
        each shard's context independently)."""
        values = {
            "task_id": (task_id, 2**64 - 1),
            "round_id": (round_id, 2**32 - 1),
            "attempt": (attempt, 2**32 - 1),
            "shard_index": (shard_index, 2**32 - 1),
        }
        for name, (value, maximum) in values.items():
            if type(value) is not int or not 0 <= value <= maximum:
                raise ValueError(f"{name} must be a canonical unsigned integer")
        if task_epoch is not None and (
            type(task_epoch) is not int or not 0 <= task_epoch <= MAX_EPOCH
        ):
            raise ValueError("task_epoch must be a canonical u32")
        with self._lock:
            if require_tracked:
                self._prune_receipt_bootstrap_locked()
                if int(task_id) not in self._receipt_context_tasks:
                    return False
            key = (task_id, shard_index)
            new_ctx = (round_id, attempt, task_epoch)
            previous = self._receipt_context.get(key)
            self._receipt_context[key] = new_ctx
            # A new on-chain attempt must drop the previous attempt's abort
            # tombstone so workers can upload again (Codex P1).
            if previous is not None and previous != new_ctx:
                self._clear_abandoned_results_locked(int(task_id))
            # S6b: a cached exclusion verdict belongs to the attempt it was
            # read for. Drop it atomically with the context switch, so a
            # concurrent fold can never read the previous attempt's
            # `known=True` verdict as this attempt's (Codex P1 on #96).
            if previous != new_ctx:
                self._round_exclusion[key] = (False, set())
                self._round_exclusion_unscored.discard(key)
            return True

    def _prune_receipt_bootstrap_locked(self) -> None:
        now = time.monotonic()
        protected = {int(key[0]) for key in self._prepared_vector_cohorts}
        protected.update(int(key[0]) for key in self._threshold_setup_by_round)
        protected.update(int(key[0]) for key in self._threshold_context_by_round)
        protected.update(int(key[0]) for key in self._threshold_context_by_contribution)
        for task_id, seen in list(self._receipt_bootstrap_seen.items()):
            if task_id in protected:
                self._receipt_bootstrap_seen.pop(task_id, None)
            elif now - seen >= 300:
                self._receipt_context_tasks.discard(task_id)
                self._receipt_bootstrap_seen.pop(task_id, None)
                # A task no longer polled cannot retain finalized authority.
                for key in [key for key in self._receipt_context if key[0] == task_id]:
                    self._receipt_context.pop(key, None)
                    self._round_exclusion.pop(key, None)
                    self._round_exclusion_unscored.discard(key)

    def receipt_context_tasks(self) -> set[int]:
        """Task ids this server has seen registrations for — the set the
        chain-backed receipt-context refresher polls."""
        with self._lock:
            self._prune_receipt_bootstrap_locked()
            return {int(task_id) for task_id in self._receipt_context_tasks}

    def invalidate_receipt_context(
        self, task_id: int, *, shard_index: int = 0
    ) -> None:
        """Make current-attempt authority unavailable after a failed poll.

        Retaining the last successful value would let production RPCs treat a
        stale aggregation attempt as current during a node outage. Removing it
        makes every security-sensitive caller fail closed until a later
        GRANDPA-finalized refresh succeeds.
        """

        with self._lock:
            self._receipt_context.pop((int(task_id), int(shard_index)), None)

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
            _log_exception("aggregator_chain_commitment_lookup_error", exc)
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
            except Exception as exc:  # noqa: BLE001
                _log_exception("aggregator_chain_commitment_malformed", exc)
                context.abort(
                    grpc.StatusCode.UNAVAILABLE,
                    "chain commitment resolver returned malformed storage data",
                )
        return record

    @staticmethod
    def _validate_chain_payload_binding(request, record: dict[str, Any], context) -> bytes:
        return AggregatorWorkerService._validate_chain_payload_binding_values(
            payload_root=bytes(request.payload_root),
            commitment_ref=bytes(request.commitment_ref),
            total_chunks=int(request.total_chunks),
            vector_length=int(request.vector_length),
            record=record,
            context=context,
        )

    @staticmethod
    def _validate_chain_payload_binding_values(
        *,
        payload_root: bytes,
        commitment_ref: bytes,
        total_chunks: int,
        vector_length: int,
        record: dict[str, Any],
        context,
    ) -> bytes:
        """Validate one finalized chain commitment against captured upload metadata."""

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
            if chain_root != bytes(payload_root):
                raise ValueError("payload_root differs from the on-chain commitment")
            if chain_update_root != bytes(commitment_ref):
                raise ValueError("commitment_ref differs from on-chain update_root")
            if int(vector_meta.get("chunk_count", 0)) != int(total_chunks):
                raise ValueError("total_chunks differs from the on-chain commitment")
            if int(vector_meta.get("vector_len", 0)) != int(vector_length):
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
        round_context: "tuple[int, int] | None" = None,
        scored: bool = True,
    ) -> None:
        """Publish S6a's on-chain exclusion set for ``(task, shard)``.

        Written by the chain-backed refresher OUTSIDE the service lock: the
        seed-fixing path reads this cache with a plain dict lookup, because
        an RPC under ``self._lock`` would serialise the entire data plane.

        ``known=False`` records "the chain has not decided yet", which is
        NOT the same as an empty exclusion set — the difference decides
        whether the aggregator waits or folds.

        ``round_context`` is the ``(round_id, attempt)`` the verdict was read
        for. When it no longer matches the live receipt context, the verdict
        is stale and is recorded as unknown instead."""
        with self._lock:
            key = (int(task_id), int(shard_index))
            if known and round_context is not None:
                current = self._receipt_context.get(key)
                if current is None or tuple(current[:2]) != tuple(round_context):
                    known = False
                    accounts = []
            self._round_exclusion[key] = (
                bool(known),
                {_account_key(account) for account in accounts} if known else set(),
            )
            if known and not scored:
                self._round_exclusion_unscored.add(key)
            else:
                self._round_exclusion_unscored.discard(key)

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
        receipt_epoch: int | None = None,
        completion_receipt: bool = False,
        context=None,
    ) -> dict[str, Any]:
        """Receipt response fields for one accepted submission (empty when
        no signing key is configured or the worker registered no chain
        pubkey — receipts bind chain identities, not gRPC worker_ids)."""
        signer = self._receipt_signer
        pubkey = bytes(worker_record.chain_pubkey or b"")
        if signer is None or len(pubkey) != 32:
            if (
                self._require_payload_commitment or completion_receipt
            ) and context is not None:
                context.abort(
                    grpc.StatusCode.UNAVAILABLE,
                    "receipt signing identity is unavailable",
                )
            return {}
        from .receipts import (
            COMPLETION_RECEIPT_INDEX,
            COMPLETION_RECEIPT_PROTOCOL_VERSION,
            SCOPE_CHUNK,
            completion_receipt_digest,
            receipt_digest,
            receipt_digest_v3,
        )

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
        receipt_context = self._receipt_context.get(
            (int(task_id), int(shard_index))
        )
        # Never sign the historical 0/0 placeholder. Required deployments
        # reject the mutation before reaching this helper; local deployments
        # without attempt authority simply omit the receipt.
        if receipt_context is None:
            if (
                self._require_payload_commitment or completion_receipt
            ) and context is not None:
                context.abort(
                    grpc.StatusCode.UNAVAILABLE,
                    "current finalized chain round attempt is unavailable",
                )
            return {}
        round_id, attempt, authoritative_epoch = receipt_context
        if receipt_epoch is not None:
            if authoritative_epoch is None:
                if (
                    self._require_payload_commitment or completion_receipt
                ) and context is not None:
                    context.abort(
                        grpc.StatusCode.UNAVAILABLE,
                        "current finalized chain task epoch is unavailable",
                    )
                return {}
            if int(authoritative_epoch) != int(receipt_epoch):
                if context is not None:
                    context.abort(
                        grpc.StatusCode.FAILED_PRECONDITION,
                        "request epoch is not the current finalized chain task epoch",
                    )
                return {}
        if completion_receipt:
            if (
                payload_root is None
                or protocol_version != COMPLETION_RECEIPT_PROTOCOL_VERSION
                or scope != SCOPE_CHUNK
                or index != COMPLETION_RECEIPT_INDEX
            ):
                if context is not None:
                    context.abort(
                        grpc.StatusCode.INTERNAL,
                        "completion receipt context is malformed",
                    )
                return {}
            digest = completion_receipt_digest(
                pubkey,
                int(task_id),
                int(shard_index),
                round_id,
                attempt,
                bytes(payload_root),
                bytes(payload_hash),
            )
        elif payload_root is not None or protocol_version is not None:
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
            if len(signature) != 64 or len(signer_pub) != 32:
                raise ValueError("receipt signer returned malformed key material")
        except Exception as exc:  # noqa: BLE001 - signer/HSM is infrastructure
            _log_exception("aggregator_receipt_signing_error", exc)
            if (
                self._require_payload_commitment or completion_receipt
            ) and context is not None:
                context.abort(
                    grpc.StatusCode.UNAVAILABLE,
                    f"receipt signing failed: {str(exc)[:160]}",
                )
            return {}
        fields = {
            "receipt_signature": signature,
            "receipt_signer": signer_pub,
            "receipt_round_id": round_id,
            "receipt_attempt": attempt,
            "receipt_shard_index": int(shard_index),
        }
        if completion_receipt:
            fields.update(
                {
                    "completion_receipt": True,
                    "receipt_protocol_version": (
                        COMPLETION_RECEIPT_PROTOCOL_VERSION
                    ),
                    "payload_root": bytes(payload_root),
                    "masked_payload_hash": bytes(payload_hash),
                }
            )
        return fields

    def chunk_receipts_for(
        self, *, worker_id: str, task_id: int, epoch: int, context=None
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
                    receipt_epoch=int(epoch),
                    context=context,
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

        # spec 45: in production every registration must carry the worker's
        # chain identity up front. An empty-pubkey row is pure worker_id
        # squat surface — it can never submit (proof_worker is checked
        # against it downstream) yet it pins the id away from its owner.
        if _is_production() and not bytes(request.chain_pubkey):
            context.abort(
                grpc.StatusCode.INVALID_ARGUMENT,
                "production registrations must declare chain_pubkey",
            )

        declared_shard: int | None = None
        if request.HasField("chain_shard_index"):
            declared_shard = int(request.chain_shard_index)
            if declared_shard >= self.num_shards:
                context.abort(
                    grpc.StatusCode.INVALID_ARGUMENT,
                    "chain_shard_index is out of range for the task shard count",
                )

        claimed_pubkey = bytes(request.chain_pubkey)
        derived_identity = _expected_proof_worker_bytes(request.worker_id)
        if len(claimed_pubkey) == 32:
            # A chain account key must be proven: the shared bearer token
            # does not tie the caller to any worker identity.
            if not _verify_sr25519_binding(
                claimed_pubkey,
                _worker_registration_digest(request),
                bytes(request.registration_signature),
            ):
                context.abort(
                    grpc.StatusCode.PERMISSION_DENIED,
                    "registration_signature does not prove ownership of chain_pubkey",
                )
        elif claimed_pubkey and claimed_pubkey != derived_identity:
            context.abort(
                grpc.StatusCode.INVALID_ARGUMENT,
                "chain_pubkey must be empty, the worker_id bytes, or a 32-byte account key",
            )
        elif self._require_payload_commitment:
            context.abort(
                grpc.StatusCode.FAILED_PRECONDITION,
                "registration requires a signed 32-byte chain_pubkey when payload "
                "commitments are required",
            )
        effective_identity = claimed_pubkey or derived_identity

        with self._lock:
            self._prepare_epoch_locked(request.epoch, context)
            # A worker_id stays bound to the chain identity it registered with
            # in every retained epoch, so it cannot be re-claimed per epoch.
            for bound_epoch, bound_workers in self._workers_by_epoch.items():
                bound = bound_workers.get(request.worker_id)
                if bound is None:
                    continue
                bound_identity = bytes(bound.chain_pubkey) or derived_identity
                if bound_identity != effective_identity:
                    context.abort(
                        grpc.StatusCode.PERMISSION_DENIED,
                        "worker_id is already registered to a different chain identity"
                        if bound_epoch != request.epoch
                        else "chain_pubkey changed for an already-registered worker_id",
                    )
            workers = self._workers_by_epoch.setdefault(request.epoch, {})
            existing = workers.get(request.worker_id)
            if existing is not None:
                assignment_index = existing.assignment_index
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
        return worker_pb2.WorkerRegisterResponse(
            accepted=True,
            assignment=flchain_pb2.ShardAssignment(
                shard_index=shard.shard_index if shard is not None else (
                    declared_shard
                    if declared_shard is not None
                    else assignment_index % self.num_shards
                ),
                worker_id=request.worker_id,
                start_layer=shard.start_layer if shard is not None else 0,
                end_layer=shard.end_layer if shard is not None else 0,
                model_cid=shard.model_cid if shard is not None else self._model_cid,
                min_steps=self.min_steps,
            ),
            peer_worker_ids=peer_ids,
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

    def _masked_gradient_authentication_metadata(
        self, context
    ) -> _MaskedGradientAuthentication | None:
        metadata = dict(context.invocation_metadata() or [])
        values = (
            metadata.get("flchain-masked-gradient-genesis-bin"),
            metadata.get("flchain-masked-gradient-context-bin"),
            metadata.get("flchain-masked-gradient-signature-bin"),
        )
        if all(value is None for value in values):
            return None
        if any(value is None for value in values):
            context.abort(
                grpc.StatusCode.PERMISSION_DENIED,
                "complete signed masked-gradient metadata is required",
            )
        try:
            genesis = bytes(values[0])
            encoded_context = bytes(values[1])
            signature = bytes(values[2])
            shard_index, round_id, attempt = _parse_masked_gradient_context(
                encoded_context
            )
        except (TypeError, ValueError):
            context.abort(
                grpc.StatusCode.PERMISSION_DENIED,
                "signed masked-gradient metadata is malformed",
            )
        if len(genesis) != 32 or len(signature) != 64:
            context.abort(
                grpc.StatusCode.PERMISSION_DENIED,
                "signed masked-gradient metadata is malformed",
            )

        genesis_reader = getattr(self._chain_reader, "get_genesis_hash", None)
        if callable(genesis_reader):
            try:
                expected_genesis = bytes(genesis_reader())
            except Exception as exc:  # noqa: BLE001 - finalized chain read
                _log_exception("aggregator_scalar_genesis_lookup_error", exc)
                context.abort(
                    grpc.StatusCode.UNAVAILABLE,
                    "masked-gradient genesis lookup failed",
                )
            if len(expected_genesis) != 32:
                context.abort(
                    grpc.StatusCode.UNAVAILABLE,
                    "masked-gradient genesis resolver returned malformed data",
                )
            if not hmac.compare_digest(genesis, expected_genesis):
                context.abort(
                    grpc.StatusCode.PERMISSION_DENIED,
                    "masked-gradient signature belongs to another chain",
                )
        elif self._require_payload_commitment:
            context.abort(
                grpc.StatusCode.UNAVAILABLE,
                "masked-gradient genesis resolver is unavailable",
            )
        return _MaskedGradientAuthentication(
            authenticated=True,
            genesis_hash=genesis,
            shard_index=shard_index,
            round_id=round_id,
            attempt=attempt,
            signature=signature,
        )

    def _authenticate_masked_gradient_locked(
        self,
        request,
        context,
        worker_record: RegisteredWorker,
        shard_index: int,
        authentication: _MaskedGradientAuthentication | None,
    ) -> _MaskedGradientAuthentication:
        receipt_context = (
            self._require_current_receipt_context_locked(
                request.task_id,
                shard_index,
                context,
                task_epoch=int(request.epoch),
            )
            if self._threshold_unmask_enabled or self._require_payload_commitment
            else self._receipt_context.get((int(request.task_id), int(shard_index)))
        )
        if receipt_context is None:
            expected_round_id = 0
            expected_attempt = 0
        else:
            expected_round_id = int(receipt_context[0])
            expected_attempt = int(receipt_context[1])
            authoritative_epoch = receipt_context[2]
            if (
                authoritative_epoch is not None
                and int(authoritative_epoch) != int(request.epoch)
            ):
                context.abort(
                    grpc.StatusCode.FAILED_PRECONDITION,
                    "request epoch is not the current finalized chain task epoch",
                )

        account = bytes(getattr(worker_record, "chain_pubkey", b"") or b"")
        if len(account) == 32:
            if authentication is None or not authentication.authenticated:
                context.abort(
                    grpc.StatusCode.PERMISSION_DENIED,
                    "registered worker signature is required for masked-gradient submission",
                )
            if authentication.shard_index != int(shard_index):
                context.abort(
                    grpc.StatusCode.PERMISSION_DENIED,
                    "masked-gradient signature shard does not match registration",
                )
            if (
                authentication.round_id,
                authentication.attempt,
            ) != (expected_round_id, expected_attempt):
                context.abort(
                    grpc.StatusCode.FAILED_PRECONDITION,
                    "masked-gradient signature does not match the current finalized round attempt",
                )
            digest = _masked_gradient_submission_digest(
                request,
                authentication.genesis_hash,
                shard_index=int(shard_index),
                round_id=expected_round_id,
                attempt=expected_attempt,
            )
            if not _verify_sr25519_binding(
                account, digest, authentication.signature
            ):
                context.abort(
                    grpc.StatusCode.PERMISSION_DENIED,
                    "masked-gradient signature does not prove the registered worker identity",
                )
            return authentication

        if authentication is not None and authentication.authenticated:
            context.abort(
                grpc.StatusCode.PERMISSION_DENIED,
                "signed masked-gradient submission requires a 32-byte registered identity",
            )
        if self._require_payload_commitment:
            context.abort(
                grpc.StatusCode.PERMISSION_DENIED,
                "registered chain identity required for masked-gradient submission",
            )
        return _MaskedGradientAuthentication(
            authenticated=False,
            genesis_hash=bytes(32),
            shard_index=int(shard_index),
            round_id=expected_round_id,
            attempt=expected_attempt,
            signature=b"",
        )

    def SubmitMaskedGradient(self, request, context):  # noqa: N802
        self._authorize(context)
        if self._threshold_unmask_enabled:
            self._ensure_round_state_healthy(context)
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
        supplied_authentication = self._masked_gradient_authentication_metadata(
            context
        )
        validated_cohort: set[str] | None = None
        threshold_state: dict[str, Any] | None = None
        validated_shard = 0
        submission_authentication: _MaskedGradientAuthentication
        with self._lock:
            self._ensure_round_not_settled_locked(
                request.task_id, request.epoch, context
            )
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
            validated_shard = int(expected_shard or 0)
            if not self._shard_index_acceptable(request.commitment.shard_index, worker_record):
                context.abort(
                    grpc.StatusCode.INVALID_ARGUMENT,
                    f"commitment shard_index mismatch: expected {expected_shard}",
                )
            submission_authentication = self._authenticate_masked_gradient_locked(
                request,
                context,
                worker_record,
                validated_shard,
                supplied_authentication,
            )
            self._prepare_epoch_locked(request.epoch, context)
            workers = self._workers_by_epoch.get(request.epoch, {})
            prepared_worker_record = workers.get(request.worker_id)
            if (
                prepared_worker_record is None
                or bytes(prepared_worker_record.chain_pubkey or b"")
                != bytes(worker_record.chain_pubkey or b"")
                or int(self._expected_shard_for(prepared_worker_record) or 0)
                != validated_shard
            ):
                context.abort(
                    grpc.StatusCode.FAILED_PRECONDITION,
                    "worker registration changed during authenticated admission",
                )
            worker_record = prepared_worker_record
            if self._secure_agg_protocol == "dh" and self._threshold_unmask_enabled:
                threshold_shard = validated_shard
                self._require_current_receipt_context_locked(
                    request.task_id,
                    threshold_shard,
                    context,
                    task_epoch=int(request.epoch),
                )
                threshold_state = self._threshold_context_for_contribution_locked(
                    int(request.task_id),
                    int(request.epoch),
                    threshold_shard,
                )
                if threshold_state is None:
                    context.abort(
                        grpc.StatusCode.FAILED_PRECONDITION,
                        "masked input requires the current frozen threshold context",
                    )
                threshold_workers = set(threshold_state["participants_by_id"])
                if request.worker_id not in threshold_workers:
                    context.abort(
                        grpc.StatusCode.FAILED_PRECONDITION,
                        "worker is outside the frozen threshold context",
                    )
                all_envelopes = threshold_state["envelopes"]
                barrier_ready = all(
                    threshold_state["persisted"][worker_id]
                    == {
                        bytes(entry["envelope_hash"])
                        for (_dealer, holder, _kind), entry in all_envelopes.items()
                        if holder == worker_id
                    }
                    and len(threshold_state["persisted"][worker_id])
                    == 2 * (len(threshold_workers) - 1)
                    for worker_id in threshold_workers
                )
                if not barrier_ready:
                    context.abort(
                        grpc.StatusCode.FAILED_PRECONDITION,
                        "threshold share durable-ACK barrier is incomplete",
                    )
                keys = {
                    worker_id: bytes(participant["dh_public_key"])
                    for worker_id, participant in threshold_state[
                        "participants_by_id"
                    ].items()
                }
                validated_cohort = set(threshold_workers)
                if request.unmask_commitments:
                    context.abort(
                        grpc.StatusCode.INVALID_ARGUMENT,
                        "legacy DH unmask commitments are forbidden in a "
                        "threshold-unmask contribution",
                    )
            elif self._secure_agg_protocol == "dh":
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

        verified, reason = _validate_proto_commitment(request.commitment)
        if not verified:
            context.abort(grpc.StatusCode.INVALID_ARGUMENT, reason)

        with self._lock:
            self._ensure_round_not_settled_locked(
                request.task_id, request.epoch, context
            )
            live_workers = self._workers_by_epoch.get(request.epoch, {})
            live_worker_record = live_workers.get(request.worker_id)
            if live_worker_record is None:
                context.abort(
                    grpc.StatusCode.FAILED_PRECONDITION,
                    "worker registration expired during proof verification",
                )
            live_shard = int(self._expected_shard_for(live_worker_record) or 0)
            if live_shard != validated_shard:
                context.abort(
                    grpc.StatusCode.FAILED_PRECONDITION,
                    "worker shard changed during proof verification",
                )
            submission_authentication = self._authenticate_masked_gradient_locked(
                request,
                context,
                live_worker_record,
                live_shard,
                submission_authentication,
            )
            self._prepare_epoch_locked(request.epoch, context)
            live_workers = self._workers_by_epoch.get(request.epoch, {})
            prepared_live_worker = live_workers.get(request.worker_id)
            if (
                prepared_live_worker is None
                or bytes(prepared_live_worker.chain_pubkey or b"")
                != bytes(live_worker_record.chain_pubkey or b"")
                or int(self._expected_shard_for(prepared_live_worker) or 0)
                != live_shard
            ):
                context.abort(
                    grpc.StatusCode.FAILED_PRECONDITION,
                    "worker registration changed during proof verification",
                )
            live_worker_record = prepared_live_worker
            if self._threshold_unmask_enabled:
                self._require_current_receipt_context_locked(
                    request.task_id,
                    live_shard,
                    context,
                    task_epoch=int(request.epoch),
                )
                live_threshold = self._threshold_context_for_contribution_locked(
                    int(request.task_id),
                    int(request.epoch),
                    live_shard,
                )
                if (
                    live_threshold is None
                    or threshold_state is None
                    or int(live_threshold["context_id"])
                    != int(threshold_state["context_id"])
                ):
                    context.abort(
                        grpc.StatusCode.FAILED_PRECONDITION,
                        "threshold context changed during proof verification",
                    )
                live_threshold_workers = set(live_threshold["participants_by_id"])
                live_envelopes = live_threshold["envelopes"]
                if not all(
                    live_threshold["persisted"][worker_id]
                    == {
                        bytes(entry["envelope_hash"])
                        for (_dealer, holder, _kind), entry in live_envelopes.items()
                        if holder == worker_id
                    }
                    and len(live_threshold["persisted"][worker_id])
                    == 2 * (len(live_threshold_workers) - 1)
                    for worker_id in live_threshold_workers
                ):
                    context.abort(
                        grpc.StatusCode.FAILED_PRECONDITION,
                        "threshold share durable-ACK barrier changed during verification",
                    )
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
            if (
                self._secure_agg_protocol == "dh"
                and not self._threshold_unmask_enabled
                and validated_cohort is not None
            ):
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
            if self._threshold_unmask_enabled:
                self._round_state_write(
                    lambda store: store.put_submission(
                        int(request.task_id),
                        int(request.epoch),
                        str(request.worker_id),
                        _encode_masked_gradient_submission_record(
                            request, submission_authentication
                        ),
                    ),
                    context,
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
            if self._secure_agg_protocol == "dh" and not self._threshold_unmask_enabled:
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
        if self._threshold_unmask_enabled:
            self._ensure_round_state_healthy(context)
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
            self._ensure_round_not_settled_locked(
                request.task_id, request.epoch, context
            )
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
            self._ensure_round_not_settled_locked(
                request.task_id, request.epoch, context
            )
            live_worker_record = self._workers_by_epoch.get(
                int(request.epoch), {}
            ).get(request.worker_id)
            if live_worker_record is None or not self._shard_index_acceptable(
                request.shard_index, live_worker_record
            ):
                context.abort(
                    grpc.StatusCode.FAILED_PRECONDITION,
                    "worker registration changed during commitment lookup",
                )
            worker_record = live_worker_record
            self._require_current_receipt_context_locked(
                request.task_id,
                request.shard_index,
                context,
                task_epoch=int(request.epoch),
            )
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
                if _same_chunk_record(existing, chunk_record):
                    receipt = self._receipt_fields(
                        worker_record=worker_record,
                        task_id=int(request.task_id),
                        scope=0,  # receipts.SCOPE_CHUNK
                        index=int(request.chunk_index),
                        payload_hash=bytes(request.payload_hash),
                        payload_root=bytes(request.payload_root),
                        protocol_version=int(request.protocol_version),
                        receipt_shard_index=int(request.shard_index),
                        receipt_epoch=int(request.epoch),
                        context=context,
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
                receipt_epoch=int(request.epoch),
                context=context,
            )
            first_chunk_wall_time = time.time()
            if self._threshold_unmask_enabled:
                self._round_state_write(
                    lambda store: store.put_chunk(
                        int(request.task_id),
                        int(request.epoch),
                        str(request.worker_id),
                        int(request.chunk_index),
                        _proto_bytes(request),
                        first_chunk_at=first_chunk_wall_time,
                    ),
                    context,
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

    def _completion_payload_snapshot_locked(
        self, key: tuple[int, int], worker_id: str
    ) -> tuple[dict[str, Any], tuple[bytes, ...]] | None:
        """Capture one complete immutable upload without joining it under the lock."""

        worker_chunks = self._chunks_by_round.get(key, {}).get(worker_id, {})
        if not self._worker_chunks_complete(worker_chunks):
            return None
        total_chunks = int(worker_chunks[0]["total_chunks"])
        ordered = tuple(worker_chunks[index] for index in range(total_chunks))
        sample = ordered[0]
        metadata = {
            "shard_index": int(sample["shard_index"]),
            "payload_root": bytes(sample["payload_root"]),
            "commitment_ref": bytes(sample["commitment_ref"]),
            "total_chunks": total_chunks,
            "vector_length": int(sample["vector_length"]),
            "protocol_version": int(sample["protocol_version"]),
            # A second lock acquisition compares only the verified 32-byte
            # chunk identities. The immutable bytes are hashed lock-free so
            # a multi-million-parameter vector does not stall all ingress.
            "payload_hashes": tuple(bytes(item["payload_hash"]) for item in ordered),
        }
        return metadata, tuple(bytes(item["masked_chunk"]) for item in ordered)

    @staticmethod
    def _copy_completion_binding(binding: dict[str, Any]) -> dict[str, Any]:
        snapshot = dict(binding)
        snapshot["responses"] = dict(binding["responses"])
        return snapshot

    @staticmethod
    def _copy_completion_response(entry: dict[str, Any]):
        response = worker_pb2.SketchOpeningResponse()
        response.ParseFromString(bytes(entry["response_bytes"]))
        return response

    def _archived_completion_response(
        self,
        *,
        task_id: int,
        epoch: int,
        binding: dict[str, Any],
        context,
    ):
        """Select an old response only with a finalized outcome epoch proof."""

        reader = self._chain_reader
        resolver = getattr(reader, "get_finalized_round_outcome", None)
        if not callable(resolver):
            context.abort(
                grpc.StatusCode.UNAVAILABLE,
                "archived completion receipt authority is unavailable",
            )
        for (round_id, attempt), entry in sorted(
            binding["responses"].items(), reverse=True
        ):
            try:
                outcome = resolver(
                    int(task_id),
                    int(round_id),
                    shard_index=int(binding["shard_index"]),
                )
            except Exception as exc:  # noqa: BLE001 - chain read is inconclusive
                _log_exception("aggregator_completion_authority_lookup_error", exc)
                context.abort(
                    grpc.StatusCode.UNAVAILABLE,
                    f"archived completion authority lookup failed: {str(exc)[:160]}",
                )
            if not isinstance(outcome, dict):
                continue
            outcome_round = outcome.get("round_id")
            outcome_attempt = outcome.get("attempt")
            outcome_epoch = outcome.get("task_epoch")
            outcome_shard = outcome.get("shard_index")
            if any(
                type(value) is not int or not 0 <= value <= MAX_EPOCH
                for value in (
                    outcome_round,
                    outcome_attempt,
                    outcome_epoch,
                    outcome_shard,
                )
            ):
                context.abort(
                    grpc.StatusCode.UNAVAILABLE,
                    "archived completion authority is malformed",
                )
            if (
                outcome_round == int(round_id)
                and outcome_attempt == int(attempt)
                and outcome_epoch == int(epoch)
                and outcome_shard == int(binding["shard_index"])
                and outcome.get("phase") in {"Finalized", "Settled"}
            ):
                return self._copy_completion_response(entry)
        context.abort(
            grpc.StatusCode.FAILED_PRECONDITION,
            "completion receipt has no finalized outcome for this task epoch",
        )

    def _replay_or_roll_completion(
        self,
        *,
        request,
        binding: dict[str, Any],
        current_context: tuple[int, int, int | None] | None,
        context,
    ):
        """Replay exact authority bytes, or append a receipt for a new attempt."""

        key = (int(request.task_id), int(request.epoch))
        request_bytes = _proto_bytes(request)
        if current_context is None or current_context[2] != int(request.epoch):
            archived = self._archived_completion_response(
                task_id=int(request.task_id),
                epoch=int(request.epoch),
                binding=binding,
                context=context,
            )
            with self._lock:
                live = self._completion_bindings_by_round.get(key, {}).get(
                    request.worker_id
                )
                if live is None or live["request_bytes"] != request_bytes:
                    context.abort(
                        grpc.StatusCode.UNAVAILABLE,
                        "completion binding changed during archived replay",
                    )
                self._maybe_finalize_v2_round_locked(key, context)
            self._run_pending_finalize(key, context)
            return archived

        authority = (int(current_context[0]), int(current_context[1]))
        existing_response = binding["responses"].get(authority)
        with self._lock:
            self._ensure_round_not_settled_locked(
                request.task_id, request.epoch, context
            )
            live = self._completion_bindings_by_round.get(key, {}).get(
                request.worker_id
            )
            if live is None or live["request_bytes"] != request_bytes:
                context.abort(
                    grpc.StatusCode.UNAVAILABLE,
                    "completion binding changed during replay",
                )
            live_context = self._require_current_receipt_context_locked(
                int(request.task_id),
                int(live["shard_index"]),
                context,
                task_epoch=int(request.epoch),
            )
            if live_context is None or live_context[:2] != authority:
                context.abort(
                    grpc.StatusCode.UNAVAILABLE,
                    "completion receipt authority changed during replay",
                )
            live_response = live["responses"].get(authority)
            if live_response is not None:
                if existing_response is not None and (
                    bytes(live_response["response_bytes"])
                    != bytes(existing_response["response_bytes"])
                ):
                    context.abort(
                        grpc.StatusCode.UNAVAILABLE,
                        "completion receipt changed during replay",
                    )
                response = self._copy_completion_response(live_response)
            else:
                if existing_response is not None:
                    context.abort(
                        grpc.StatusCode.UNAVAILABLE,
                        "completion receipt disappeared during replay",
                    )
                if len(live["responses"]) >= MAX_COMPLETION_RECEIPTS_PER_WORKER:
                    context.abort(
                        grpc.StatusCode.RESOURCE_EXHAUSTED,
                        "completion receipt attempt history is exhausted",
                    )
                workers = self._workers_by_epoch.get(int(request.epoch), {})
                worker_record = workers.get(request.worker_id)
                if worker_record is None:
                    context.abort(
                        grpc.StatusCode.FAILED_PRECONDITION,
                        "worker is not registered for completion replay",
                    )
                if not hmac.compare_digest(
                    bytes(worker_record.chain_pubkey or b""),
                    bytes(live["chain_pubkey"]),
                ):
                    context.abort(
                        grpc.StatusCode.PERMISSION_DENIED,
                        "completion worker chain identity changed",
                    )
                from .receipts import (
                    COMPLETION_RECEIPT_INDEX,
                    COMPLETION_RECEIPT_PROTOCOL_VERSION,
                    SCOPE_CHUNK,
                )

                receipt = self._receipt_fields(
                    worker_record=worker_record,
                    task_id=int(request.task_id),
                    scope=SCOPE_CHUNK,
                    index=COMPLETION_RECEIPT_INDEX,
                    payload_hash=bytes(live["masked_payload_hash"]),
                    payload_root=bytes(live["payload_root"]),
                    protocol_version=COMPLETION_RECEIPT_PROTOCOL_VERSION,
                    receipt_shard_index=int(live["shard_index"]),
                    receipt_epoch=int(request.epoch),
                    completion_receipt=True,
                    context=context,
                )
                response = worker_pb2.SketchOpeningResponse(
                    accepted=True, **receipt
                )
                encoded = _encode_completion_record(
                    request, response, bytes(live["chain_pubkey"])
                )
                self._round_state_write(
                    lambda store: store.put_opening_completion(
                        int(request.task_id),
                        int(request.epoch),
                        str(request.worker_id),
                        int(authority[0]),
                        int(authority[1]),
                        request_bytes,
                        encoded,
                    ),
                    context,
                )
                live["responses"][authority] = {
                    "response_bytes": _proto_bytes(response),
                    "response": response,
                }
            self._maybe_finalize_v2_round_locked(key, context)
        self._run_pending_finalize(key, context)
        return response

    def _threshold_cohort_survivors_locked(
        self, round_key: tuple[int, int], cohort: set[str]
    ) -> set[str] | None:
        """Project the data-plane survivor union onto one threshold cohort.

        A V2 data-plane round is keyed by ``(task, epoch)`` and may combine
        several independently masked shard cohorts into one atomic model
        fold.  Threshold release plans are shard-local, so comparing either
        plan with the unprojected cross-shard survivor union rejects every
        healthy multi-shard round.
        """

        round_survivors = self._v2_survivors_by_round.get(round_key)
        if round_survivors is None:
            return None
        return set(round_survivors).intersection(cohort)

    def _threshold_plan_data_readiness_locked(
        self,
        round_key: tuple[int, int],
        survivors: set[str],
        cohort: set[str],
    ) -> str | None:
        """Explain why releasing secrets for this contribution is not yet safe."""

        chunks = self._chunks_by_round.get(round_key, {})
        submissions = self._submissions_by_round.get(round_key, {})
        if not chunks and submissions:
            cohort_submissions = set(submissions).intersection(cohort)
            missing_or_extra = cohort_submissions ^ set(survivors)
            if missing_or_extra:
                return "scalar survivor set is not fully submitted"
            return None
        local_survivors = self._v2_survivors_by_round.get(round_key)
        if local_survivors is None:
            return "vector survivor set is not frozen"
        incomplete = {
            worker_id
            for worker_id in survivors
            if not self._worker_chunks_complete(chunks.get(worker_id, {}))
        }
        if incomplete:
            return (
                "waiting for complete vector uploads from "
                f"{len(incomplete)} planned survivor(s)"
            )
        missing_openings = survivors - set(
            self._completion_bindings_by_round.get(round_key, {})
        )
        if missing_openings:
            return (
                "waiting for durable sketch openings and replayable completion "
                "receipts from "
                f"{len(missing_openings)} planned survivor(s)"
            )
        return None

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
        for shard, cohort in groups.items():
            cohort_survivors = survivors.intersection(cohort)
            required = _minimum_survivors(len(cohort))
            if self._threshold_unmask_enabled:
                threshold_state = self._threshold_context_for_contribution_locked(
                    int(key[0]),
                    int(key[1]),
                    int(shard),
                    cohort=set(cohort),
                )
                if threshold_state is None:
                    below = True
                    continue
                required = minimum_release_survivors(
                    len(cohort), int(threshold_state["threshold"])
                )
            if len(cohort_survivors) < required:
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
        if (
            key in self._settled_v2_rounds
            or key in self._v2_round_results
            or key in self._round_seed_by_round
        ):
            return
        _, epoch = key
        chunks = self._chunks_by_round.get(key, {})
        active_workers = set(chunks)
        cohorts = self._prepared_round_cohorts_locked(key)
        if self._shard_partitioned():
            # A shard-range data-plane round is one atomic model fold spanning
            # every shard in the parameter group.  Do not freeze the shared
            # survivor set merely because the first (usually fastest) shard
            # has started uploading: later shards would then be permanently
            # classified as dropped for the same (task, epoch), and their
            # chain rounds could never cross the all-shards epoch barrier.
            #
            # PrepareVectorUpload is the immutable cohort boundary.  Waiting
            # until every configured shard has such a boundary also prevents
            # a temporarily idle sibling from being silently omitted from an
            # otherwise irreversible aggregate.
            expected_shards = set(range(self.num_shards))
            if set(cohorts) != expected_shards:
                return
        else:
            # Legacy whole-vector mode keeps its historical behavior: only
            # cohorts that actually entered the round participate, so an
            # unrelated registered/idle shard cannot block progress.
            cohorts = {
                shard: cohort
                for shard, cohort in cohorts.items()
                if cohort.intersection(active_workers)
            }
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
        # Evidence gate: the finalized chain phase authorizes aggregation of
        # the unchanged cohort. Legacy statistical labels are a hold/abort
        # signal only; they must never become individual dropout permissions.
        task_id, _ = key
        excluded: set[str] = set()
        if self._enforce_exclusion:
            known, excluded = self._excluded_worker_ids_locked(task_id, epoch, workers)
            if not known:
                # The chain has not published a verdict for every participating
                # shard yet. Wait — but BOUNDED: outside production an
                # exclusion that never arrives degrades to S6a's observe-only
                # behaviour rather than wedge the round. Liveness beats
                # enforcement there, and the reward-side consequence
                # (RoundExcluded feeding P4) is on-chain and applies either way.
                if self._exclusion_fail_closed:
                    # Production: never fold an unvetted aggregate. Keep
                    # waiting for the verdict; past the hard abort cap the
                    # round is abandoned exactly like a below-quorum one.
                    if (
                        started is not None
                        and time.monotonic() - started
                        >= self._v2_round_abort_seconds
                    ):
                        self._abandon_round_locked(key, epoch, workers)
                        self._ops_report.increment(
                            "rounds_abandoned_exclusion_verdict_missing"
                        )
                    return
                if started is not None and (
                    time.monotonic() - started < self._exclusion_wait_seconds
                ):
                    return
                self._ops_report.increment("exclusion_verdict_missing")
                excluded = set()
        if excluded:
            # Compatibility/stale-reader guard: statistical labels never
            # authorize individual mask recovery. Wait for evidence or abort.
            if (started is not None and self._v2_round_abort_seconds > 0
                    and time.monotonic() - started >= self._v2_round_abort_seconds):
                self._abandon_round_locked(key, epoch, workers)
                self._ops_report.increment("rounds_abandoned_statistical_anomaly")
            return
        candidate_survivors = self._demote_unrecoverable_survivors_locked(
            key, complete, round_worker_ids - complete, workers=workers
        )
        survivors, below_quorum = self._survivors_with_cohort_quorum_locked(
            key,
            candidate_survivors,
            round_worker_ids,
            workers=workers,
        )
        if below_quorum and (not survivors or self._shard_partitioned()):
            # Below the dropout threshold nothing can be recovered; keep
            # waiting for stragglers rather than fixing a doomed round.  In
            # shard-range mode every configured cohort is part of the atomic
            # fold, so a healthy shard cannot make a sibling shard disappear;
            # the whole round waits (and is eventually abandoned by the hard
            # cap) until every shard independently retains quorum.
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
        if self._enforce_exclusion and any(
            (int(task_id), int(self._expected_shard_for(record)))
            in self._round_exclusion_unscored
            for record in workers.values()
        ):
            # S6a could not score this cohort (too small or ragged), so the
            # fold carries no outlier check at all. Policy, not a fault: the
            # chain's own `MinWorkersPerShard` is below `MinRobustCohort`.
            self._ops_report.increment("rounds_folded_unscored_cohort")
        dropped = round_worker_ids - survivors
        round_seed = os.urandom(32)
        fixed_wall_at = time.time()
        reveal_wall_at = fixed_wall_at if dropped else None
        if self._threshold_unmask_enabled:
            self._round_state_write(
                lambda store: store.save_phase(
                    int(key[0]),
                    int(key[1]),
                    round_seed=round_seed,
                    survivors=set(survivors),
                    dropped=set(dropped),
                    seed_fixed_at=fixed_wall_at,
                    reveal_phase_at=reveal_wall_at,
                )
            )
        self._v2_survivors_by_round[key] = survivors
        self._v2_dropped_by_round[key] = dropped
        self._round_seed_by_round[key] = round_seed
        self._v2_seed_fixed_at[key] = time.monotonic()
        self._v2_seed_fixed_wall_at[key] = fixed_wall_at
        if reveal_wall_at is not None:
            self._v2_reveal_phase_at[key] = self._v2_seed_fixed_at[key]
            self._v2_reveal_phase_wall_at[key] = reveal_wall_at
        if timed_out:
            self._ops_report.increment("round_timeouts")
        if started is not None:
            self._ops_report.set_mapping_value(
                "round_phase_durations",
                "DataUpload",
                max(0.0, self._v2_seed_fixed_at[key] - started),
            )
        if not self._threshold_unmask_enabled:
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
        ctx = self._receipt_context.get((int(key[0]), 0), (0, 0, None))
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
        if self._threshold_unmask_enabled:
            # V6 reconstructs a dropped dealer's pairwise key from its
            # pre-distributed threshold shares. It never depends on a
            # survivor having precommitted a plaintext mask stream.
            return set(survivors)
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
        if self._threshold_unmask_enabled and any(
            round_key[0] == int(key[0])
            and round_key[1] == int(key[1])
            and state.get("plan") is not None
            for round_key, state in self._threshold_context_by_round.items()
        ):
            # A finalized plan fixes the secret class per dealer. Reclassifying
            # a non-opener afterward could expose both classes across retries.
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
        next_dropped = participants - remaining
        changed = next_dropped != previous_dropped
        reveal_wall_at = (
            time.time()
            if changed
            else self._v2_reveal_phase_wall_at.get(key)
        )
        if self._threshold_unmask_enabled:
            self._round_state_write(
                lambda store: store.save_phase(
                    int(key[0]),
                    int(key[1]),
                    round_seed=self._round_seed_by_round.get(key),
                    survivors=set(remaining),
                    dropped=set(next_dropped),
                    seed_fixed_at=self._v2_seed_fixed_wall_at.get(key),
                    reveal_phase_at=reveal_wall_at,
                )
            )
        self._v2_survivors_by_round[key] = remaining
        self._v2_dropped_by_round[key] = next_dropped
        # New dropouts after survivors already opened: restart the reveal
        # window so they have time to submit the extra unmask streams
        # (Codex P1).
        if self._threshold_unmask_enabled:
            if changed:
                self._v2_reveal_phase_at[key] = time.monotonic()
                assert reveal_wall_at is not None
                self._v2_reveal_phase_wall_at[key] = reveal_wall_at
        else:
            self._note_reveal_phase_locked(key, reset=changed)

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
        live -= self._in_flight_finalize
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

    def close(self) -> None:
        """Release durable journal handles after the serving loop stops."""

        self.stop_liveness_poller()
        store = self._round_state_store
        if store is not None:
            store.close()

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
        if self._threshold_unmask_enabled:
            # The v6 plan is immutable and share recovery is threshold-based;
            # changing survivor/dropped classification after authorization
            # would permit both secret classes to be released for one dealer.
            return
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
        if key in self._settled_v2_rounds:
            if context is not None:
                self._ensure_round_not_settled_locked(key[0], key[1], context)
            return
        if (
            key in self._v2_round_results
            or key in self._pending_finalize
            or key in self._in_flight_finalize
        ):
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
        threshold_states: dict[int, dict[str, Any]] = {}
        if self._threshold_unmask_enabled:
            task_id, round_epoch = key
            for shard, cohort in groups.items():
                threshold_state = self._threshold_context_for_contribution_locked(
                    int(task_id),
                    int(round_epoch),
                    int(shard),
                    cohort=set(cohort),
                )
                if threshold_state is None:
                    return
                plan = threshold_state.get("plan")
                if plan is None or not threshold_state.get("recovery_complete", False):
                    return
                if set(plan["survivors"]) != set(survivors).intersection(cohort):
                    return
                if set(plan["dropped"]) != set(dropped).intersection(cohort):
                    return
                threshold_states[int(shard)] = threshold_state
        else:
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
            "epoch": int(epoch),
            "round_seed": round_seed,
            "survivors": survivors,
            "dropped": dropped,
            "reveals": reveals,
            "chunks_by_worker": self._chunks_by_round.get(key, {}),
            "openings": openings,
            "masking_group_by_worker": group_of,
            "threshold_states": threshold_states,
        }

    def _run_pending_finalize(self, key: tuple[int, int], context) -> None:
        """Execute a collected finalize snapshot outside the service lock.

        Only one RPC thread wins the ``_finalize_lock``; the other finds an
        empty queue and returns. The heavy compute in
        ``_finalize_v2_round_from_snapshot`` therefore runs at most once per
        round and never while ``self._lock`` is held."""
        # Reserve the key while holding the same lock used by the eligibility
        # gate. Popping the snapshot without this reservation leaves a window
        # where another RPC can recreate it and finalize the round twice.
        with self._lock:
            if key in self._in_flight_finalize:
                return
            snapshot = self._pending_finalize.pop(key, None)
            if snapshot is None:
                return
            self._in_flight_finalize.add(key)
        try:
            # Global model folds and their persistence stay serialized even
            # when different round keys become ready at the same time.
            with self._finalize_lock:
                self._finalize_v2_round_from_snapshot(key, snapshot, context)
        except Exception as exc:
            if _is_transient_finalize_error(exc):
                # Persist/transport faults can succeed on retry (Codex P1).
                with self._lock:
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
        finally:
            with self._lock:
                self._in_flight_finalize.discard(key)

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
        if self._threshold_unmask_enabled:
            context.abort(
                grpc.StatusCode.FAILED_PRECONDITION,
                "plaintext vector-mask reveals are retired by FL protocol 6",
            )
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
            self._ensure_round_not_settled_locked(
                request.task_id, request.epoch, context
            )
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
        if self._threshold_unmask_enabled:
            self._ensure_round_state_healthy(context)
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
        opening_bytes = _proto_bytes(opening)
        completion_snapshot: tuple[dict[str, Any], tuple[bytes, ...]] | None = None
        binding_key: tuple[int, int, int, str] | None = None
        cached_chain_record: dict[str, Any] | None = None
        chain_identity = b""
        stored_completion: dict[str, Any] | None = None
        stored_completion_context: tuple[int, int, int | None] | None = None
        with self._lock:
            self._ensure_round_not_settled_locked(
                request.task_id, request.epoch, context
            )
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
            if self._threshold_unmask_enabled:
                if self._round_state_store is None:
                    context.abort(
                        grpc.StatusCode.UNAVAILABLE,
                        "threshold opening requires the durable active-round journal",
                    )
                live_completion = self._completion_bindings_by_round.get(
                    key, {}
                ).get(request.worker_id)
                if live_completion is not None:
                    if live_completion["request_bytes"] != _proto_bytes(request):
                        context.abort(
                            grpc.StatusCode.ALREADY_EXISTS,
                            "completion opening already submitted with different bytes",
                        )
                    if not hmac.compare_digest(
                        bytes(worker_record.chain_pubkey or b""),
                        bytes(live_completion["chain_pubkey"]),
                    ):
                        context.abort(
                            grpc.StatusCode.PERMISSION_DENIED,
                            "completion worker chain identity changed",
                        )
                    stored_completion = self._copy_completion_binding(
                        live_completion
                    )
                    stored_completion_context = self._receipt_context.get(
                        (int(request.task_id), int(opening.shard_index))
                    )

            if stored_completion is None:
                self._require_current_receipt_context_locked(
                    request.task_id,
                    opening.shard_index,
                    context,
                    task_epoch=(
                        int(request.epoch)
                        if self._threshold_unmask_enabled
                        or self._require_payload_commitment
                        else None
                    ),
                )
                # Delayed-seed rounds: once the shared seed is fixed, only
                # openings derived from it are acceptable.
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
                existing = self._sketch_openings_by_round.get(key, {}).get(
                    request.worker_id
                )
                if existing is not None and existing["opening_bytes"] != opening_bytes:
                    context.abort(
                        grpc.StatusCode.ALREADY_EXISTS,
                        "sketch opening already submitted",
                    )
                if self._threshold_unmask_enabled:
                    completion_snapshot = self._completion_payload_snapshot_locked(
                        key, request.worker_id
                    )
                    if completion_snapshot is None:
                        context.abort(
                            grpc.StatusCode.FAILED_PRECONDITION,
                            "threshold opening requires a complete durable vector upload",
                        )
                    metadata, _chunks = completion_snapshot
                    if int(metadata["shard_index"]) != int(opening.shard_index):
                        context.abort(
                            grpc.StatusCode.FAILED_PRECONDITION,
                            "complete upload shard disagrees with sketch opening",
                        )
                    if not hmac.compare_digest(
                        bytes(metadata["commitment_ref"]),
                        bytes(opening.update_root),
                    ):
                        context.abort(
                            grpc.StatusCode.FAILED_PRECONDITION,
                            "complete upload commitment differs from sketch opening",
                        )
                    binding_key = (
                        int(request.task_id),
                        int(request.epoch),
                        int(opening.shard_index),
                        str(request.worker_id),
                    )
                    cached_chain_record = self._verified_payload_bindings.get(
                        binding_key
                    )
                    chain_identity = bytes(worker_record.chain_pubkey or b"")
                    if not chain_identity:
                        chain_identity = request.worker_id.encode("ascii")

        if stored_completion is not None:
            return self._replay_or_roll_completion(
                request=request,
                binding=stored_completion,
                current_context=stored_completion_context,
                context=context,
            )

        # Hash the complete vector and, after restart, repopulate its exact
        # finalized chain binding without holding the global ingress lock.
        completion_payload_hash: bytes | None = None
        completion_chain_record = cached_chain_record
        if completion_snapshot is not None:
            metadata, masked_chunks = completion_snapshot
            hasher = hashlib.sha256()
            for masked_chunk in masked_chunks:
                hasher.update(masked_chunk)
            full_payload_hash = hasher.digest()
            if completion_chain_record is None:
                completion_chain_record = self._resolve_chain_payload_commitment(
                    task_id=int(request.task_id),
                    worker_identity=chain_identity,
                    epoch=int(request.epoch),
                    shard_index=int(opening.shard_index),
                    context=context,
                )
            if completion_chain_record is None:
                context.abort(
                    grpc.StatusCode.UNAVAILABLE,
                    "threshold completion receipt requires a finalized chain commitment",
                )
            if completion_chain_record is not None:
                expected_masked_payload_hash = (
                    self._validate_chain_payload_binding_values(
                        payload_root=bytes(metadata["payload_root"]),
                        commitment_ref=bytes(metadata["commitment_ref"]),
                        total_chunks=int(metadata["total_chunks"]),
                        vector_length=int(metadata["vector_length"]),
                        record=completion_chain_record,
                        context=context,
                    )
                )
                if not hmac.compare_digest(
                    full_payload_hash, expected_masked_payload_hash
                ):
                    context.abort(
                        grpc.StatusCode.FAILED_PRECONDITION,
                        "concatenated masked payload differs from the on-chain hash",
                    )
                completion_payload_hash = full_payload_hash

        concurrent_completion_response: dict[str, Any] | None = None
        with self._lock:
            # Chain lookups, full-vector hashing, and opening proof checks run
            # lock-free. Revalidate every authority and immutable input at the
            # actual sign/persist mutation boundary.
            self._ensure_round_not_settled_locked(
                request.task_id, request.epoch, context
            )
            workers = self._workers_by_epoch.get(request.epoch, {})
            worker_record = workers.get(request.worker_id)
            if worker_record is None:
                context.abort(
                    grpc.StatusCode.FAILED_PRECONDITION,
                    "worker registration changed during opening validation",
                )
            expected_shard = self._expected_shard_for(worker_record)
            if not self._shard_index_acceptable(opening.shard_index, worker_record):
                context.abort(
                    grpc.StatusCode.FAILED_PRECONDITION,
                    f"opening shard_index changed: expected {expected_shard}",
                )
            live_receipt_context = self._require_current_receipt_context_locked(
                request.task_id,
                opening.shard_index,
                context,
                task_epoch=(
                    int(request.epoch)
                    if self._threshold_unmask_enabled
                    or self._require_payload_commitment
                    else None
                ),
            )
            if self._threshold_unmask_enabled:
                concurrent_binding = self._completion_bindings_by_round.get(
                    key, {}
                ).get(request.worker_id)
                if concurrent_binding is not None:
                    if concurrent_binding["request_bytes"] != _proto_bytes(request):
                        context.abort(
                            grpc.StatusCode.ALREADY_EXISTS,
                            "completion opening already submitted with different bytes",
                        )
                    if not hmac.compare_digest(
                        bytes(worker_record.chain_pubkey or b""),
                        bytes(concurrent_binding["chain_pubkey"]),
                    ):
                        context.abort(
                            grpc.StatusCode.PERMISSION_DENIED,
                            "completion worker chain identity changed",
                        )
                    assert live_receipt_context is not None
                    concurrent_response = concurrent_binding["responses"].get(
                        tuple(live_receipt_context[:2])
                    )
                    if concurrent_response is None:
                        # The authority changed while this request was doing
                        # its lock-free hash/chain checks. A clean retry enters
                        # the rollover path and appends that authority exactly
                        # once; never sign from this stale initial snapshot.
                        context.abort(
                            grpc.StatusCode.UNAVAILABLE,
                            "completion authority advanced during validation; retry",
                        )
                    concurrent_completion_response = concurrent_response
            round_seed = self._round_seed_by_round.get(key)
            if round_seed is not None and bytes(opening.sketch_seed) != round_seed:
                context.abort(
                    grpc.StatusCode.FAILED_PRECONDITION,
                    "opening sketch_seed no longer matches the round's shared seed",
                )
            survivors = self._v2_survivors_by_round.get(key)
            if survivors is not None and request.worker_id not in survivors:
                context.abort(
                    grpc.StatusCode.FAILED_PRECONDITION,
                    "round survivor set changed while validating the opening",
                )
            existing = self._sketch_openings_by_round.get(key, {}).get(
                request.worker_id
            )
            if existing is not None and existing["opening_bytes"] != opening_bytes:
                context.abort(
                    grpc.StatusCode.ALREADY_EXISTS,
                    "sketch opening already submitted",
                )

            if completion_payload_hash is not None:
                assert completion_snapshot is not None
                metadata, _masked_chunks = completion_snapshot
                current_snapshot = self._completion_payload_snapshot_locked(
                    key, request.worker_id
                )
                if (
                    current_snapshot is None
                    or current_snapshot[0] != metadata
                ):
                    context.abort(
                        grpc.StatusCode.FAILED_PRECONDITION,
                        "complete upload changed during opening validation",
                    )
                assert binding_key is not None
                assert completion_chain_record is not None
                previous_binding = self._verified_payload_bindings.get(binding_key)
                if (
                    previous_binding is not None
                    and previous_binding != completion_chain_record
                ):
                    context.abort(
                        grpc.StatusCode.UNAVAILABLE,
                        "chain resolver returned inconsistent commitment data",
                    )
            if concurrent_completion_response is not None:
                response = self._copy_completion_response(
                    concurrent_completion_response
                )
            elif completion_payload_hash is not None:
                from .receipts import (
                    COMPLETION_RECEIPT_INDEX,
                    COMPLETION_RECEIPT_PROTOCOL_VERSION,
                    SCOPE_CHUNK,
                )

                receipt = self._receipt_fields(
                    worker_record=worker_record,
                    task_id=int(request.task_id),
                    scope=SCOPE_CHUNK,
                    index=COMPLETION_RECEIPT_INDEX,
                    payload_hash=completion_payload_hash,
                    payload_root=bytes(metadata["payload_root"]),
                    protocol_version=COMPLETION_RECEIPT_PROTOCOL_VERSION,
                    receipt_shard_index=int(opening.shard_index),
                    receipt_epoch=int(request.epoch),
                    completion_receipt=True,
                    context=context,
                )
                response = worker_pb2.SketchOpeningResponse(
                    accepted=True, **receipt
                )
            else:
                receipt = self._receipt_fields(
                    worker_record=worker_record,
                    task_id=int(request.task_id),
                    scope=1,  # receipts.SCOPE_OPENING
                    index=0,
                    payload_hash=hashlib.sha256(opening_bytes).digest(),
                    receipt_shard_index=int(opening.shard_index),
                    receipt_epoch=(
                        int(request.epoch)
                        if self._require_payload_commitment
                        else None
                    ),
                    context=context,
                )
                response = worker_pb2.SketchOpeningResponse(
                    accepted=True, **receipt
                )

            # Signing precedes both the durable write and memory visibility.
            # A failed HSM call therefore cannot leave accepted-but-unprovable
            # completion evidence. The response is returned only after the
            # opening transaction has committed with synchronous=FULL.
            if (
                self._threshold_unmask_enabled
                and concurrent_completion_response is None
            ):
                assert completion_payload_hash is not None
                chain_pubkey = bytes(worker_record.chain_pubkey or b"")
                completion_record = _encode_completion_record(
                    request, response, chain_pubkey
                )
                self._round_state_write(
                    lambda store: store.put_opening_completion(
                        int(request.task_id),
                        int(request.epoch),
                        str(request.worker_id),
                        int(response.receipt_round_id),
                        int(response.receipt_attempt),
                        _proto_bytes(request),
                        completion_record,
                    ),
                    context,
                )
            if existing is None:
                openings = self._sketch_openings_by_round.setdefault(key, {})
                openings[request.worker_id] = {
                    "worker_id": request.worker_id,
                    "task_id": int(request.task_id),
                    "epoch": int(request.epoch),
                    "opening": opening,
                    "opening_bytes": opening_bytes,
                    "sketch_values": [
                        int(value) for value in opening.sketch_values
                    ],
                }
            if (
                completion_payload_hash is not None
                and concurrent_completion_response is None
            ):
                assert binding_key is not None
                assert completion_chain_record is not None
                self._verified_payload_bindings.setdefault(
                    binding_key, completion_chain_record
                )
                authority = (
                    int(response.receipt_round_id),
                    int(response.receipt_attempt),
                )
                self._completion_bindings_by_round.setdefault(key, {})[
                    request.worker_id
                ] = {
                    "request_bytes": _proto_bytes(request),
                    "opening_bytes": opening_bytes,
                    "chain_pubkey": bytes(worker_record.chain_pubkey),
                    "shard_index": int(opening.shard_index),
                    "payload_root": bytes(metadata["payload_root"]),
                    "masked_payload_hash": bytes(completion_payload_hash),
                    "responses": {
                        authority: {
                            "response_bytes": _proto_bytes(response),
                            "response": response,
                        }
                    },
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

        return response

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
        threshold_states = snapshot.get("threshold_states", {})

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
            threshold_state = threshold_states.get(int(shard))
            if threshold_state is not None:
                transport_context = _threshold_transport_context(threshold_state)
                context_id = int(threshold_state["context_id"])
                participant_keys = threshold_state["participants_by_id"]
                # Included workers release only their independent self-mask
                # seed. Subtract one PRG stream per included worker.
                for survivor in members:
                    seed = threshold_state["recovered_self"].get(survivor)
                    if seed is None:
                        context.abort(
                            grpc.StatusCode.FAILED_PRECONDITION,
                            f"missing recovered self-mask seed for {survivor}",
                        )
                    reveal_streams.append(
                        b"".join(
                            encode_int_vector(
                                batch, int_bytes=self._v2_int_bytes
                            )
                            for batch in iter_self_mask_stream_batches(
                                seed,
                                context=transport_context,
                                worker_id=survivor,
                                start_index=0,
                                count=vector_length,
                            )
                        )
                    )
                # Excluded workers release only their pairwise masking key.
                # Re-derive the signed contribution still present in each
                # survivor's vector; the aggregator never receives a
                # survivor's pairwise private key or plaintext stream.
                for dropped_id in sorted(dropped):
                    if group_of.get(dropped_id, 0) != shard:
                        continue
                    dropped_private = threshold_state["recovered_pairwise"].get(
                        dropped_id
                    )
                    if dropped_private is None:
                        context.abort(
                            grpc.StatusCode.FAILED_PRECONDITION,
                            f"missing recovered pairwise key for {dropped_id}",
                        )
                    dropped_public = bytes(
                        participant_keys[dropped_id]["dh_public_key"]
                    )
                    for survivor in members:
                        survivor_public = bytes(
                            participant_keys[survivor]["dh_public_key"]
                        )
                        stream = DHMaskingProtocol.derive_mask_stream(
                            dropped_private,
                            dropped_id,
                            dropped_public,
                            survivor,
                            survivor_public,
                            context_id,
                            0,
                            vector_length,
                        )
                        signed = (
                            stream
                            if survivor < dropped_id
                            else [-int(mask) for mask in stream]
                        )
                        reveal_streams.append(
                            encode_int_vector(
                                signed, int_bytes=self._v2_int_bytes
                            )
                        )
            else:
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
        num_shards = self.num_shards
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

        durable_result = {
            "task_id": int(task_id),
            "epoch": int(epoch),
            "num_workers": int(n),
            "vector_length": int(vector_length),
            "shard_ranges": bool(self._shard_partitioned()),
            "round_seed": bytes(round_seed),
            "survivors": sorted(survivors),
            "dropped": sorted(dropped),
            "participant_set_hash": bytes(participant_hash),
            "transcript_hash": bytes(transcript_hash),
            "aggregate_sketch_hash": bytes(sketch_hasher.digest()),
        }
        # Commit under the service lock: fold into a COPY of the global
        # model, persist, then swap. Mutating in place before persist
        # would double-count the same round if persist/teardown fails and
        # the snapshot is retried (Codex P1).
        with self._lock:
            self._ensure_round_not_settled_locked(task_id, epoch, context)
            self._require_finalize_authority_locked(task_id, snapshot, context)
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
            previous_applied = set(self._applied_v2_rounds)
            if self._threshold_unmask_enabled and key in previous_applied:
                context.abort(
                    grpc.StatusCode.FAILED_PRECONDITION,
                    "round was already durably folded into the global model",
                )
            # Every deterministic vector/sketch/global-shape check has passed.
            # Only now transition the durable journal to ``finalizing``;
            # otherwise a rejected vector length would permanently lock an
            # otherwise retryable contribution.
            if self._threshold_unmask_enabled:
                self._round_state_write(
                    lambda store: store.begin_finalize(
                        task_id, epoch, durable_result
                    ),
                    context,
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
            if self._threshold_unmask_enabled:
                self._applied_v2_rounds.add(key)
            self._global_model = working
            try:
                self._persist_global_model_locked()
            except Exception:
                self._global_model = previous
                self._applied_v2_rounds = previous_applied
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
                # Inspection/legacy verification helper. The durable anchor
                # stores only its hash; no post-restart consumer requires the
                # full sketch vector.
                "aggregate_sketch": list(expected),
            }
            if self._threshold_unmask_enabled:
                self._round_state_write(
                    lambda store: store.complete_finalize(task_id, epoch),
                    context,
                )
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
            self._v2_seed_fixed_wall_at.pop(key, None)
            self._v2_reveal_phase_at.pop(key, None)
            self._v2_reveal_phase_wall_at.pop(key, None)
            self._v2_survivors_by_round.pop(key, None)
            self._v2_dropped_by_round.pop(key, None)
            self._v2_stream_hashes_by_round.pop(key, None)
            self._v2_unmask_streams_by_round.pop(key, None)
            self._sketch_openings_by_round.pop(key, None)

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

        with self._lock:
            self._ensure_round_not_settled_locked(request.task_id, request.epoch, context)
            record = self._workers_by_epoch.get(int(request.epoch), {}).get(request.worker_id)
            if record is None:
                context.abort(grpc.StatusCode.PERMISSION_DENIED, "worker is not registered")
            account = bytes(record.chain_pubkey or b"")
        if len(account) == 32:
            metadata = dict(context.invocation_metadata())
            genesis = bytes(metadata.get("flchain-vector-prepare-genesis-bin", b""))
            signature = bytes(metadata.get("flchain-vector-prepare-signature-bin", b""))
            if len(genesis) != 32 or len(signature) != 64:
                context.abort(grpc.StatusCode.PERMISSION_DENIED, "signed vector preparation is required")
            reader = getattr(self._chain_reader, "get_genesis_hash", None)
            if callable(reader):
                try:
                    expected_genesis = bytes(reader())
                except Exception:
                    context.abort(grpc.StatusCode.UNAVAILABLE, "genesis lookup failed")
                if not hmac.compare_digest(genesis, expected_genesis):
                    context.abort(grpc.StatusCode.PERMISSION_DENIED, "vector preparation chain mismatch")
            elif self._require_payload_commitment:
                context.abort(grpc.StatusCode.UNAVAILABLE, "genesis resolver unavailable")
            if not _verify_sr25519_binding(account, _vector_prepare_digest(request, genesis), signature):
                context.abort(grpc.StatusCode.PERMISSION_DENIED, "vector preparation signature invalid")
        elif account or self._require_payload_commitment:
            context.abort(grpc.StatusCode.PERMISSION_DENIED, "registered chain identity required")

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
                    _log_exception("aggregator_shard_assignment_lookup_error", exc)
                    context.abort(
                        grpc.StatusCode.UNAVAILABLE,
                        f"authoritative shard assignment lookup failed: {str(exc)[:160]}",
                    )
        elif self._require_payload_commitment:
            context.abort(
                grpc.StatusCode.UNAVAILABLE,
                "authoritative chain assignment resolver is unavailable",
            )

        if self._require_payload_commitment and expected_accounts is None:
            context.abort(
                grpc.StatusCode.UNAVAILABLE,
                "authoritative shard assignment is unknown",
            )

        with self._lock:
            self._ensure_round_not_settled_locked(
                request.task_id, request.epoch, context
            )
            self._prepare_epoch_locked(request.epoch, context)
            workers = self._workers_by_epoch.get(int(request.epoch), {})
            worker_record = workers.get(request.worker_id)
            if worker_record is None:
                context.abort(
                    grpc.StatusCode.FAILED_PRECONDITION,
                    "worker is not registered for epoch",
                )
            if bytes(worker_record.chain_pubkey or b"") != account:
                context.abort(grpc.StatusCode.PERMISSION_DENIED, "worker identity changed during preparation")
            expected_shard = self._expected_shard_for(worker_record)
            if int(request.shard_index) != int(expected_shard):
                context.abort(
                    grpc.StatusCode.INVALID_ARGUMENT,
                    f"prepare shard_index mismatch: expected {expected_shard}",
                )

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

            if self._threshold_unmask_enabled:
                self._require_current_receipt_context_locked(
                    request.task_id,
                    request.shard_index,
                    context,
                    task_epoch=int(request.epoch),
                )
                threshold_state = self._threshold_context_for_contribution_locked(
                    int(request.task_id),
                    int(request.epoch),
                    int(request.shard_index),
                    cohort=set(cohort),
                )
                if threshold_state is None:
                    return worker_pb2.VectorPrepareResponse(
                        ready=False,
                        message=(
                            "waiting for the frozen contribution threshold context"
                        ),
                    )
                own_threshold_key = bytes(
                    threshold_state["participants_by_id"][request.worker_id][
                        "dh_public_key"
                    ]
                )
                if not hmac.compare_digest(
                    own_threshold_key, bytes(request.dh_public_key)
                ):
                    context.abort(
                        grpc.StatusCode.ALREADY_EXISTS,
                        "vector upload key disagrees with the frozen contribution key",
                    )
                keys = {
                    worker_id: bytes(participant["dh_public_key"])
                    for worker_id, participant in threshold_state[
                        "participants_by_id"
                    ].items()
                }
                required_per_holder = 2 * (len(cohort) - 1)
                if any(
                    len(threshold_state["persisted"][worker_id])
                    != required_per_holder
                    for worker_id in cohort
                ):
                    return worker_pb2.VectorPrepareResponse(
                        ready=False,
                        message="waiting for the threshold-share durable ACK barrier",
                    )
            else:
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
                missing_keys = sorted(
                    worker_id for worker_id in cohort if worker_id not in keys
                )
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
            self._prepared_vector_cohorts[cohort_key] = candidate
            if not self._threshold_unmask_enabled:
                legacy_key = (int(request.epoch), int(request.shard_index))
                legacy_frozen = self._frozen_mask_cohort.get(legacy_key)
                if legacy_frozen is not None and legacy_frozen != cohort:
                    context.abort(
                        grpc.StatusCode.ALREADY_EXISTS,
                        "masking cohort is already frozen for this epoch/shard",
                    )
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

    def _ensure_threshold_relay_state_healthy(self, context=None) -> None:
        self._ensure_round_state_healthy(context)
        fault = self._threshold_relay_state_fault
        if fault is None:
            return
        message = "threshold-unmask relay state requires a clean restart"
        if context is not None:
            context.abort(grpc.StatusCode.UNAVAILABLE, message)
        raise RuntimeError(message) from RuntimeError(fault)

    def _threshold_context_for_contribution_locked(
        self,
        task_id: int,
        epoch: int,
        shard_index: int,
        *,
        cohort: set[str] | None = None,
    ) -> dict[str, Any] | None:
        """Return the one frozen context for a committed contribution.

        The current finalized receipt remains an authorization precondition at
        each ingress RPC, but it must not select a different masking context:
        the on-chain commitment is unique by ``(worker, task, epoch, shard)``
        and its payload root cannot change across aggregation attempts. The
        caller holds ``self._lock``.
        """

        task_id = int(task_id)
        epoch = int(epoch)
        shard_index = int(shard_index)
        state = self._threshold_context_by_contribution.get(
            (task_id, epoch, shard_index)
        )
        if state is None:
            return None
        if cohort is not None and set(state["participants_by_id"]) != set(cohort):
            return None
        return state

    def prune_settled_threshold_contexts(self, chain_reader: Any | None = None) -> int:
        """Durably erase relay secrets only after finalized task settlement.

        Chain reads happen outside the service lock. Unknown, failed, or false
        settlement observations retain the context; deletion becomes visible
        in memory only after the complete replacement journal is fsync-durable.
        """

        self._ensure_threshold_relay_state_healthy()
        reader = chain_reader or self._chain_reader
        resolver = getattr(reader, "is_task_epoch_settled", None)
        if not callable(resolver):
            return 0
        with self._lock:
            task_epochs = {
                (int(state["round_key"][0]), int(state["round_key"][1]))
                for state in self._threshold_contexts.values()
            }
            task_epochs.update(
                (int(round_key[0]), int(round_key[1]))
                for round_key in self._threshold_setup_by_round
            )
            task_epochs.update(
                (int(round_key[0]), int(round_key[1]))
                for round_key in self._prepared_vector_cohorts
            )
            task_epochs.update(
                (int(binding_key[0]), int(binding_key[1]))
                for binding_key in self._verified_payload_bindings
            )
            task_epochs.update(self._applied_v2_rounds)
            for table in (
                self._submissions_by_round,
                self._chunks_by_round,
                self._sketch_openings_by_round,
                self._completion_bindings_by_round,
                self._v2_round_results,
                self._round_seed_by_round,
            ):
                task_epochs.update(
                    (int(round_key[0]), int(round_key[1]))
                    for round_key in table
                )

        settled: set[tuple[int, int]] = set()
        for task_id, epoch in sorted(task_epochs):
            try:
                if resolver(task_id, epoch) is True:
                    settled.add((task_id, epoch))
            except Exception as exc:  # noqa: BLE001 - unknown is retain, never delete
                _log_exception(
                    "aggregator_settlement_resolver_error",
                    exc,
                    task_id=task_id,
                    epoch=epoch,
                )
                continue
        if not settled:
            return 0

        with self._lock:
            removable = {
                int(context_id): state
                for context_id, state in self._threshold_contexts.items()
                if (
                    int(state["round_key"][0]),
                    int(state["round_key"][1]),
                )
                in settled
            }
            retained = {
                int(context_id): state
                for context_id, state in self._threshold_contexts.items()
                if int(context_id) not in removable
            }
            partial_setup_keys = [
                key
                for key in self._threshold_setup_by_round
                if (int(key[0]), int(key[1])) in settled
            ]
            round_store = self._round_state_store
            retired_round_rows = 0
            if round_store is not None:
                try:
                    retired_round_rows = round_store.delete_settled(
                        settled,
                        applied_rounds=self._applied_v2_rounds.intersection(
                            settled
                        ),
                    )
                except AggregatorRoundStateError as exc:
                    self._round_state_fault = str(exc)
                    raise RuntimeError(
                        "failed to persist active-round retirement"
                    ) from exc
            # The compact tombstone becomes the in-process admission barrier
            # immediately after its durable transaction. If a later relay or
            # global-model write fails, retries stay blocked while pruning
            # converges across the independent stores.
            self._settled_v2_rounds.update(settled)
            self._settled_applied_v2_rounds.update(
                self._applied_v2_rounds.intersection(settled)
            )
            store = self._threshold_relay_state_store
            if store is not None:
                try:
                    store.save(retained)
                except ThresholdUnmaskRelayStateError as exc:
                    self._threshold_relay_state_fault = str(exc)
                    raise RuntimeError(
                        "failed to persist threshold-context retirement"
                    ) from exc

            previous_applied = set(self._applied_v2_rounds)
            self._applied_v2_rounds.difference_update(settled)
            retired_applied_markers = len(
                previous_applied - self._applied_v2_rounds
            )
            if self._applied_v2_rounds != previous_applied:
                try:
                    self._persist_global_model_locked()
                except Exception:
                    self._applied_v2_rounds = previous_applied
                    raise

            removed_legacy_keys: set[tuple[int, int]] = set()
            for context_id, state in removable.items():
                round_key = tuple(state["round_key"])
                self._threshold_contexts.pop(context_id, None)
                self._threshold_context_by_round.pop(round_key, None)
                self._threshold_context_by_contribution.pop(
                    (int(round_key[0]), int(round_key[1]), int(round_key[2])),
                    None,
                )
                self._threshold_setup_by_round.pop(round_key, None)
                self._threshold_plan_overrides.pop(context_id, None)
                removed_legacy_keys.add((int(round_key[1]), int(round_key[2])))
                self._prepared_vector_cohorts.pop(
                    (int(round_key[0]), int(round_key[1]), int(round_key[2])),
                    None,
                )
            for round_key in partial_setup_keys:
                self._threshold_setup_by_round.pop(round_key, None)
            for cohort_key in [
                key
                for key in self._prepared_vector_cohorts
                if (int(key[0]), int(key[1])) in settled
            ]:
                self._prepared_vector_cohorts.pop(cohort_key, None)
            for binding_key in [
                key
                for key in self._verified_payload_bindings
                if (int(key[0]), int(key[1])) in settled
            ]:
                self._verified_payload_bindings.pop(binding_key, None)
            for table in (
                self._submissions_by_round,
                self._chunks_by_round,
                self._sketch_openings_by_round,
                self._completion_bindings_by_round,
                self._unmask_commitments_by_round,
                self._unmask_shares_by_round,
                self._round_seed_by_round,
                self._v2_first_chunk_at,
                self._v2_seed_fixed_at,
                self._v2_seed_fixed_wall_at,
                self._v2_reveal_phase_at,
                self._v2_reveal_phase_wall_at,
                self._v2_survivors_by_round,
                self._v2_dropped_by_round,
                self._v2_stream_hashes_by_round,
                self._v2_unmask_streams_by_round,
                self._v2_round_results,
                self._pending_finalize,
            ):
                for round_key in [
                    key
                    for key in table
                    if (int(key[0]), int(key[1])) in settled
                ]:
                    table.pop(round_key, None)
            for legacy_key in removed_legacy_keys:
                if not any(
                    (int(state["round_key"][1]), int(state["round_key"][2]))
                    == legacy_key
                    for state in self._threshold_contexts.values()
                ):
                    self._frozen_mask_cohort.pop(legacy_key, None)
            live_epochs = {
                int(state["round_key"][1])
                for state in self._threshold_contexts.values()
            }
            live_epochs.update(int(key[1]) for key in self._threshold_setup_by_round)
            live_epochs.update(int(key[1]) for key in self._prepared_vector_cohorts)
            for table in (
                self._submissions_by_round,
                self._chunks_by_round,
                self._sketch_openings_by_round,
                self._completion_bindings_by_round,
                self._v2_round_results,
            ):
                live_epochs.update(int(key[1]) for key in table)
            settled_epochs = {int(epoch) for _task_id, epoch in settled}
            for epoch in settled_epochs - live_epochs:
                self._workers_by_epoch.pop(epoch, None)
                self._public_keys_by_epoch.pop(epoch, None)
                for legacy_key in [
                    key for key in self._frozen_mask_cohort if int(key[0]) == epoch
                ]:
                    self._frozen_mask_cohort.pop(legacy_key, None)

            live_tasks = {
                int(state["round_key"][0])
                for state in self._threshold_contexts.values()
            }
            live_tasks.update(int(key[0]) for key in self._threshold_setup_by_round)
            live_tasks.update(int(key[0]) for key in self._prepared_vector_cohorts)
            for task_id, _epoch in settled:
                if task_id not in live_tasks:
                    self._receipt_context_tasks.discard(int(task_id))
            return (
                len(removable)
                + len(partial_setup_keys)
                + retired_round_rows
                + retired_applied_markers
            )

    def _commit_threshold_context_locked(
        self,
        context_id: int,
        candidate: dict[str, Any],
        context,
    ) -> None:
        """Persist one complete candidate before making it visible in memory.

        A filesystem failure after ``os.replace`` is deliberately terminal for
        this process: the disk may contain the candidate while memory still
        contains the predecessor. A clean restart resolves that ambiguity by
        validating and loading the durable generation.
        """

        self._ensure_threshold_relay_state_healthy(context)
        context_id = int(context_id)
        candidate_contexts = dict(self._threshold_contexts)
        candidate_contexts[context_id] = candidate
        contribution_key = tuple(int(value) for value in candidate["round_key"][:3])
        self._ensure_round_not_settled_locked(
            contribution_key[0], contribution_key[1], context
        )
        contribution_previous = self._threshold_context_by_contribution.get(
            contribution_key
        )
        if (
            contribution_previous is not None
            and int(contribution_previous["context_id"]) != context_id
        ):
            context.abort(
                grpc.StatusCode.ALREADY_EXISTS,
                "committed contribution already has a different threshold context",
            )
        store = self._threshold_relay_state_store
        if store is not None:
            try:
                store.save(candidate_contexts)
            except ThresholdUnmaskRelayStateError as exc:
                self._threshold_relay_state_fault = str(exc)
                context.abort(
                    grpc.StatusCode.UNAVAILABLE,
                    "threshold-unmask relay state could not be persisted",
                )
        previous = self._threshold_contexts.get(context_id)
        if previous is not None:
            self._threshold_context_by_round.pop(tuple(previous["round_key"]), None)
        self._threshold_contexts[context_id] = candidate
        self._threshold_context_by_round[tuple(candidate["round_key"])] = candidate
        self._threshold_context_by_contribution[contribution_key] = candidate
        # Once a complete contribution context is fsync-durable, every
        # attempt-scoped setup accumulator for that contribution is redundant.
        # Later attempts authenticate against the frozen context directly.
        for setup_key in [
            key
            for key in self._threshold_setup_by_round
            if tuple(int(value) for value in key[:3]) == contribution_key
        ]:
            self._threshold_setup_by_round.pop(setup_key, None)

    def PrepareThresholdUnmask(self, request, context):  # noqa: N802
        """Freeze the protocol-v6 key roster before any masked input lands.

        The server never receives a plaintext Shamir share here. It verifies
        each masking/identity/relay key bundle against the worker's registered
        chain key and exposes the canonical roster only after every
        authoritative same-shard assignee has joined.
        """

        self._authorize(context)
        self._ensure_threshold_relay_state_healthy(context)
        if not self._threshold_unmask_enabled:
            context.abort(
                grpc.StatusCode.FAILED_PRECONDITION,
                "protocol-v6 threshold unmasking is not enabled",
            )
        _validate_worker_id(request.worker_id, context)
        _validate_uint_range(request.task_id, "task_id", 0, MAX_TASK_ID, context)
        _validate_uint_range(request.epoch, "epoch", 0, MAX_EPOCH, context)
        _validate_uint_range(request.shard_index, "shard_index", 0, 2**16 - 1, context)
        if int(request.protocol_version) != THRESHOLD_UNMASK_PROTOCOL_VERSION:
            context.abort(
                grpc.StatusCode.FAILED_PRECONDITION,
                f"threshold unmask protocol {int(request.protocol_version)} is unsupported; "
                f"expected {THRESHOLD_UNMASK_PROTOCOL_VERSION}",
            )
        for name in (
            "dh_public_key",
            "identity_public_key",
            "relay_public_key",
            "self_mask_commitment",
            "genesis_hash",
        ):
            if len(bytes(getattr(request, name))) != 32:
                context.abort(
                    grpc.StatusCode.INVALID_ARGUMENT,
                    f"{name} must be exactly 32 bytes",
                )
        # Query the assignment and genesis namespace outside the service lock.
        expected_accounts: set[bytes] | None = None
        expected_genesis: bytes | None = None
        reader = self._chain_reader
        if reader is not None:
            resolver = getattr(reader, "get_task_shard_workers", None)
            if callable(resolver):
                try:
                    resolved = resolver(int(request.task_id), int(request.shard_index))
                    if resolved is not None:
                        expected_accounts = {
                            _account_key(account) for account in resolved
                        }
                except Exception as exc:  # noqa: BLE001 - infrastructure failure
                    _log_exception("aggregator_shard_assignment_lookup_error", exc)
                    context.abort(
                        grpc.StatusCode.UNAVAILABLE,
                        "authoritative shard assignment lookup failed: "
                        f"{str(exc)[:160]}",
                    )
            genesis_reader = getattr(reader, "get_genesis_hash", None)
            if callable(genesis_reader):
                try:
                    expected_genesis = bytes(genesis_reader())
                except Exception as exc:  # noqa: BLE001
                    _log_exception("aggregator_genesis_hash_lookup_error", exc)
                    context.abort(
                        grpc.StatusCode.UNAVAILABLE,
                        f"genesis hash lookup failed: {str(exc)[:160]}",
                    )
        if self._require_payload_commitment and expected_accounts is None:
            context.abort(
                grpc.StatusCode.UNAVAILABLE,
                "authoritative shard assignment resolver is unavailable",
            )
        if self._require_payload_commitment and expected_genesis is None:
            context.abort(
                grpc.StatusCode.UNAVAILABLE,
                "authoritative genesis hash resolver is unavailable",
            )
        if expected_genesis is not None and not hmac.compare_digest(
            expected_genesis, bytes(request.genesis_hash)
        ):
            context.abort(
                grpc.StatusCode.INVALID_ARGUMENT,
                "threshold setup genesis_hash does not match the chain",
            )

        round_key = (
            int(request.task_id),
            int(request.epoch),
            int(request.shard_index),
            int(request.chain_round_id),
            int(request.attempt),
        )
        with self._lock:
            self._ensure_round_not_settled_locked(
                request.task_id, request.epoch, context
            )
            workers = self._workers_by_epoch.get(int(request.epoch), {})
            record = workers.get(request.worker_id)
            if record is None:
                context.abort(
                    grpc.StatusCode.FAILED_PRECONDITION,
                    "worker is not registered for epoch",
                )
            expected_shard = self._expected_shard_for(record)
            if int(request.shard_index) != int(expected_shard):
                context.abort(
                    grpc.StatusCode.INVALID_ARGUMENT,
                    f"threshold setup shard_index mismatch: expected {expected_shard}",
                )
            chain_pubkey = bytes(record.chain_pubkey or b"")
            if expected_accounts is not None and (
                not chain_pubkey or _account_key(chain_pubkey) not in expected_accounts
            ):
                context.abort(grpc.StatusCode.PERMISSION_DENIED, "worker is not assigned to task shard")
            if len(chain_pubkey) == 32:
                if not _verify_sr25519_binding(
                    chain_pubkey, _threshold_key_binding_digest(request), bytes(request.key_binding_signature)
                ):
                    context.abort(grpc.StatusCode.PERMISSION_DENIED, "threshold key bundle signature is invalid")
            elif chain_pubkey or self._require_payload_commitment:
                context.abort(grpc.StatusCode.PERMISSION_DENIED, "registered chain identity required")
            self._prepare_epoch_locked(request.epoch, context)
            # Only authenticated assignees may bootstrap finalized-context polling.
            self._prune_receipt_bootstrap_locked()
            if int(request.task_id) not in self._receipt_context_tasks and len(self._receipt_context_tasks) >= 1024:
                context.abort(grpc.StatusCode.RESOURCE_EXHAUSTED, "receipt context task limit reached")
            self._receipt_bootstrap_seen[int(request.task_id)] = time.monotonic()
            self._receipt_context_tasks.add(int(request.task_id))
            receipt_context = self._require_current_receipt_context_locked(
                request.task_id,
                request.shard_index,
                context,
                task_epoch=int(request.epoch),
            )
            if receipt_context is not None and receipt_context[:2] != (
                int(request.chain_round_id),
                int(request.attempt),
            ):
                context.abort(
                    grpc.StatusCode.FAILED_PRECONDITION,
                    "threshold setup does not match the current chain round attempt",
                )

            group = {
                worker_id
                for worker_id, worker_record in workers.items()
                if self._expected_shard_for(worker_record) == int(request.shard_index)
            }
            if expected_accounts is not None:
                if not expected_accounts:
                    context.abort(
                        grpc.StatusCode.PERMISSION_DENIED,
                        "the chain has no worker assigned to this task shard",
                    )
                account_to_workers: dict[bytes, list[str]] = {}
                for worker_id in group:
                    chain_key = bytes(workers[worker_id].chain_pubkey or b"")
                    if chain_key:
                        account_to_workers.setdefault(
                            _account_key(chain_key), []
                        ).append(worker_id)
                requester_key = bytes(record.chain_pubkey or b"")
                if (
                    not requester_key
                    or _account_key(requester_key) not in expected_accounts
                ):
                    context.abort(
                        grpc.StatusCode.PERMISSION_DENIED,
                        "worker is not an on-chain assignee for this shard",
                    )
                if any(
                    len(ids) != 1
                    for account, ids in account_to_workers.items()
                    if account in expected_accounts
                ):
                    context.abort(
                        grpc.StatusCode.FAILED_PRECONDITION,
                        "multiple worker_ids registered the same chain identity",
                    )
                missing_accounts = expected_accounts - set(account_to_workers)
                if missing_accounts:
                    return worker_pb2.PrepareThresholdUnmaskResponse(
                        ready=False,
                        message=(
                            f"waiting for {len(missing_accounts)} assigned worker(s) "
                            "to register"
                        ),
                        protocol_version=THRESHOLD_UNMASK_PROTOCOL_VERSION,
                    )
                cohort = {
                    account_to_workers[account][0] for account in expected_accounts
                }
            else:
                cohort = set(group)
            if len(cohort) > MAX_THRESHOLD_COHORT_WORKERS:
                context.abort(
                    grpc.StatusCode.RESOURCE_EXHAUSTED,
                    "threshold cohort exceeds the 255-holder Shamir limit",
                )
            if len(cohort) < 3:
                context.abort(
                    grpc.StatusCode.FAILED_PRECONDITION,
                    "threshold unmasking requires at least three cohort workers",
                )
            if request.worker_id not in cohort:
                context.abort(
                    grpc.StatusCode.PERMISSION_DENIED,
                    "worker is outside the threshold cohort",
                )

            chain_pubkey = bytes(record.chain_pubkey or b"")
            if len(chain_pubkey) == 32:
                if not _verify_sr25519_binding(
                    chain_pubkey,
                    _threshold_key_binding_digest(request),
                    bytes(request.key_binding_signature),
                ):
                    context.abort(
                        grpc.StatusCode.PERMISSION_DENIED,
                        "threshold key bundle signature is invalid",
                    )
            elif chain_pubkey or self._require_payload_commitment:
                context.abort(
                    grpc.StatusCode.FAILED_PRECONDITION,
                    "registered chain identity must be empty in local mode or "
                    "a 32-byte account key",
                )

            candidate = {
                "dh_public_key": bytes(request.dh_public_key),
                "identity_public_key": bytes(request.identity_public_key),
                "relay_public_key": bytes(request.relay_public_key),
                "self_mask_commitment": bytes(request.self_mask_commitment),
                "chain_pubkey": chain_pubkey,
                "key_binding_signature": bytes(request.key_binding_signature),
                "genesis_hash": bytes(request.genesis_hash),
            }
            contribution_key = (
                int(request.task_id),
                int(request.epoch),
                int(request.shard_index),
            )
            contribution_context = self._threshold_context_by_contribution.get(
                contribution_key
            )
            if contribution_context is not None:
                frozen_cohort = set(contribution_context["participants_by_id"])
                if set(cohort) != frozen_cohort:
                    context.abort(
                        grpc.StatusCode.FAILED_PRECONDITION,
                        "current shard assignment disagrees with the committed "
                        "contribution threshold cohort",
                    )
                own_frozen = contribution_context["participants_by_id"].get(
                    request.worker_id
                )
                if own_frozen is None:
                    context.abort(
                        grpc.StatusCode.PERMISSION_DENIED,
                        "worker is outside the committed contribution context",
                    )
                expected_semantics = {
                    "dh_public_key": bytes(own_frozen["dh_public_key"]),
                    "identity_public_key": bytes(own_frozen["identity_public_key"]),
                    "relay_public_key": bytes(own_frozen["relay_public_key"]),
                    "self_mask_commitment": bytes(
                        own_frozen["self_mask_commitment"]
                    ),
                    "chain_pubkey": bytes(own_frozen["chain_pubkey"]),
                    "genesis_hash": bytes(contribution_context["genesis_hash"]),
                }
                if any(
                    candidate[field] != expected
                    for field, expected in expected_semantics.items()
                ):
                    context.abort(
                        grpc.StatusCode.ALREADY_EXISTS,
                        "threshold key bundle is immutable for the committed "
                        "contribution",
                    )
                frozen_round_key = tuple(contribution_context["round_key"])
                return worker_pb2.PrepareThresholdUnmaskResponse(
                    ready=True,
                    participants=[
                        worker_pb2.ParticipantKeyBundle(**item)
                        for item in contribution_context["participants"]
                    ],
                    threshold=int(contribution_context["threshold"]),
                    cohort_hash=bytes(contribution_context["cohort_hash"]),
                    context_id=int(contribution_context["context_id"]),
                    message="",
                    protocol_version=THRESHOLD_UNMASK_PROTOCOL_VERSION,
                    setup_chain_round_id=int(frozen_round_key[3]),
                    setup_attempt=int(frozen_round_key[4]),
                )
            setup = self._threshold_setup_by_round.setdefault(round_key, {})
            existing = setup.get(request.worker_id)
            if existing is not None:
                # sr25519 signatures need not be byte-deterministic. The
                # authenticated bundle is immutable, while a second valid
                # signature over those exact bytes is an idempotent retry.
                semantic_fields = set(candidate) - {"key_binding_signature"}
                if any(existing[field] != candidate[field] for field in semantic_fields):
                    context.abort(
                        grpc.StatusCode.ALREADY_EXISTS,
                        "threshold key bundle is immutable for this round attempt",
                    )
                candidate = existing
            else:
                setup[request.worker_id] = candidate
            missing = sorted(cohort - set(setup))
            if missing:
                return worker_pb2.PrepareThresholdUnmaskResponse(
                    ready=False,
                    message=f"waiting for {len(missing)} threshold key bundle(s)",
                    protocol_version=THRESHOLD_UNMASK_PROTOCOL_VERSION,
                )

            genesis_values = {entry["genesis_hash"] for entry in setup.values()}
            if len(genesis_values) != 1:
                context.abort(
                    grpc.StatusCode.FAILED_PRECONDITION,
                    "threshold cohort supplied inconsistent genesis hashes",
                )
            ordered_ids = sorted(cohort)
            # Every dealer distributes to n-1 other holders. Require a
            # two-thirds quorum of those holders (and never fewer than two).
            threshold = max(2, _minimum_survivors(len(cohort) - 1))
            participants = [
                {
                    "worker_id": worker_id,
                    "holder_id": index + 1,
                    "dh_public_key": setup[worker_id]["dh_public_key"],
                    "identity_public_key": setup[worker_id]["identity_public_key"],
                    "relay_public_key": setup[worker_id]["relay_public_key"],
                    "self_mask_commitment": setup[worker_id][
                        "self_mask_commitment"
                    ],
                    "chain_pubkey": setup[worker_id]["chain_pubkey"],
                    "key_binding_signature": setup[worker_id][
                        "key_binding_signature"
                    ],
                }
                for index, worker_id in enumerate(ordered_ids)
            ]
            cohort_hash = _threshold_cohort_hash(
                round_key=round_key,
                genesis_hash=next(iter(genesis_values)),
                participants=participants,
                threshold=threshold,
            )
            context_id = _threshold_context_id(cohort_hash)
            frozen = {
                "round_key": round_key,
                "context_id": context_id,
                "genesis_hash": next(iter(genesis_values)),
                "participants": participants,
                "participants_by_id": {
                    item["worker_id"]: item for item in participants
                },
                "threshold": threshold,
                "cohort_hash": cohort_hash,
                "envelopes": {},
                "persisted": {worker_id: set() for worker_id in cohort},
                "plan": None,
                "reveals": {},
                "direct_self_seeds": {},
            }
            existing_context = self._threshold_context_by_round.get(round_key)
            if existing_context is not None:
                # The cohort hash binds every semantic roster field but
                # deliberately excludes the replaceable sr25519 signature.
                if existing_context["cohort_hash"] != cohort_hash:
                    context.abort(
                        grpc.StatusCode.ALREADY_EXISTS,
                        "threshold cohort is already frozen with different keys",
                    )
                frozen = existing_context
                context_id = int(frozen["context_id"])
            else:
                collision = self._threshold_contexts.get(context_id)
                if collision is not None and collision["cohort_hash"] != cohort_hash:
                    context.abort(
                        grpc.StatusCode.ALREADY_EXISTS,
                        "threshold context-id collision",
                    )
                # The frozen roster becomes externally visible only after its
                # complete security context is durable.
                self._commit_threshold_context_locked(context_id, frozen, context)

            proto_participants = [
                worker_pb2.ParticipantKeyBundle(**item)
                for item in frozen["participants"]
            ]

        return worker_pb2.PrepareThresholdUnmaskResponse(
            ready=True,
            participants=proto_participants,
            threshold=int(frozen["threshold"]),
            cohort_hash=bytes(frozen["cohort_hash"]),
            context_id=int(context_id),
            message="",
            protocol_version=THRESHOLD_UNMASK_PROTOCOL_VERSION,
            setup_chain_round_id=int(frozen["round_key"][3]),
            setup_attempt=int(frozen["round_key"][4]),
        )

    def ExchangeThresholdShares(self, request, context):  # noqa: N802
        """Relay opaque dealer envelopes and enforce the durable ACK barrier."""

        self._authorize(context)
        self._ensure_threshold_relay_state_healthy(context)
        _validate_worker_id(request.worker_id, context)
        _validate_uint_range(request.task_id, "task_id", 0, MAX_TASK_ID, context)
        _validate_uint_range(request.epoch, "epoch", 0, MAX_EPOCH, context)
        _validate_uint_range(request.shard_index, "shard_index", 0, 2**16 - 1, context)
        if int(request.protocol_version) != THRESHOLD_UNMASK_PROTOCOL_VERSION:
            context.abort(
                grpc.StatusCode.FAILED_PRECONDITION,
                "threshold share exchange requires FL protocol 6",
            )
        max_holder_inbox = 2 * (MAX_THRESHOLD_COHORT_WORKERS - 1)
        if len(request.uploads) > max_holder_inbox:
            context.abort(
                grpc.StatusCode.RESOURCE_EXHAUSTED,
                "threshold exchange upload batch exceeds the cohort limit",
            )
        if len(request.persisted_envelope_hashes) > max_holder_inbox:
            context.abort(
                grpc.StatusCode.RESOURCE_EXHAUSTED,
                "threshold exchange ACK batch exceeds the cohort limit",
            )
        for envelope in request.uploads:
            _validate_worker_id(envelope.dealer_worker_id, context)
            _validate_worker_id(envelope.holder_worker_id, context)
            _validate_uint_range(
                envelope.holder_id, "holder_id", 1, 255, context
            )
            if int(envelope.secret_kind) not in (
                int(worker_pb2.PAIRWISE_DH_SK),
                int(worker_pb2.SELF_MASK_SEED),
            ):
                context.abort(
                    grpc.StatusCode.INVALID_ARGUMENT,
                    "threshold exchange secret_kind is invalid",
                )
            if len(bytes(envelope.nonce)) != 12:
                context.abort(
                    grpc.StatusCode.INVALID_ARGUMENT,
                    "encrypted share nonce must be 12 bytes",
                )
            if not bytes(envelope.ciphertext) or len(bytes(envelope.ciphertext)) > 8192:
                context.abort(
                    grpc.StatusCode.INVALID_ARGUMENT,
                    "encrypted share ciphertext length is invalid",
                )
            if len(bytes(envelope.envelope_hash)) != 32:
                context.abort(
                    grpc.StatusCode.INVALID_ARGUMENT,
                    "encrypted share envelope_hash must be 32 bytes",
                )
        if any(
            len(bytes(envelope_hash)) != 32
            for envelope_hash in request.persisted_envelope_hashes
        ):
            context.abort(
                grpc.StatusCode.INVALID_ARGUMENT,
                "persisted envelope hashes must be 32 bytes",
            )
        with self._lock:
            state = self._threshold_contexts.get(int(request.context_id))
            if state is None:
                context.abort(
                    grpc.StatusCode.FAILED_PRECONDITION,
                    "unknown threshold context",
                )
            task_id, epoch, shard, _, _ = state["round_key"]
            self._ensure_round_not_settled_locked(task_id, epoch, context)
            if (int(request.task_id), int(request.epoch), int(request.shard_index)) != (
                task_id,
                epoch,
                shard,
            ):
                context.abort(
                    grpc.StatusCode.INVALID_ARGUMENT,
                    "threshold exchange context mismatch",
                )
            participants = state["participants_by_id"]
            own = participants.get(request.worker_id)
            if own is None:
                context.abort(
                    grpc.StatusCode.PERMISSION_DENIED,
                    "worker is outside the frozen threshold cohort",
                )
            chain_key = bytes(own["chain_pubkey"])
            if len(chain_key) == 32:
                if not _verify_sr25519_binding(
                    chain_key,
                    _threshold_exchange_digest(request, state["cohort_hash"]),
                    bytes(request.request_signature),
                ):
                    context.abort(
                        grpc.StatusCode.PERMISSION_DENIED,
                        "threshold exchange request signature is invalid",
                    )
            elif chain_key or self._require_payload_commitment:
                context.abort(
                    grpc.StatusCode.FAILED_PRECONDITION,
                    "frozen chain identity must be empty in local mode or "
                    "a 32-byte account key",
                )
            current_state = state
            state = copy.deepcopy(current_state)
            participants = state["participants_by_id"]
            transport_context = _threshold_transport_context(state)
            expected_context_hash = canonical_context_hash(transport_context)
            expected_transport_cohort_hash = canonical_cohort_hash(transport_context)

            expected_upload_keys = {
                (request.worker_id, holder_id, kind)
                for holder_id in participants
                if holder_id != request.worker_id
                for kind in (
                    int(worker_pb2.PAIRWISE_DH_SK),
                    int(worker_pb2.SELF_MASK_SEED),
                )
            }
            candidate_records: dict[tuple[str, str, int], dict[str, Any]] = {}
            for envelope in request.uploads:
                _validate_worker_id(envelope.dealer_worker_id, context)
                _validate_worker_id(envelope.holder_worker_id, context)
                key = (
                    str(envelope.dealer_worker_id),
                    str(envelope.holder_worker_id),
                    int(envelope.secret_kind),
                )
                if key not in expected_upload_keys:
                    context.abort(
                        grpc.StatusCode.INVALID_ARGUMENT,
                        "encrypted share is outside the dealer's required batch",
                    )
                holder = participants[envelope.holder_worker_id]
                if int(envelope.holder_id) != int(holder["holder_id"]):
                    context.abort(
                        grpc.StatusCode.INVALID_ARGUMENT,
                        "encrypted share holder_id does not match the frozen roster",
                    )
                if len(bytes(envelope.nonce)) != 12:
                    context.abort(
                        grpc.StatusCode.INVALID_ARGUMENT,
                        "encrypted share nonce must be 12 bytes",
                    )
                if not bytes(envelope.ciphertext) or len(bytes(envelope.ciphertext)) > 8192:
                    context.abort(
                        grpc.StatusCode.INVALID_ARGUMENT,
                        "encrypted share ciphertext length is invalid",
                    )
                expected_hash = _threshold_envelope_hash(state, envelope)
                if not hmac.compare_digest(expected_hash, bytes(envelope.envelope_hash)):
                    context.abort(
                        grpc.StatusCode.INVALID_ARGUMENT,
                        "encrypted share envelope_hash is invalid",
                    )
                try:
                    parsed_envelope = envelope_from_relay_bytes(
                        bytes(envelope.ciphertext),
                        expected_hash=bytes(envelope.envelope_hash),
                        expected_nonce=bytes(envelope.nonce),
                    )
                except Exception as exc:  # noqa: BLE001 - malformed untrusted input
                    context.abort(
                        grpc.StatusCode.INVALID_ARGUMENT,
                        f"encrypted share envelope is malformed: {str(exc)[:160]}",
                    )
                expected_transport_kind = (
                    SecretKind.PAIRWISE_MASK_KEY
                    if int(envelope.secret_kind) == int(worker_pb2.PAIRWISE_DH_SK)
                    else SecretKind.SELF_MASK_SEED
                )
                dealer = participants[str(envelope.dealer_worker_id)]
                if (
                    parsed_envelope.dealer_id != str(envelope.dealer_worker_id)
                    or parsed_envelope.holder_id != str(envelope.holder_worker_id)
                    or parsed_envelope.holder_share_id != int(envelope.holder_id)
                    or parsed_envelope.secret_kind is not expected_transport_kind
                    or parsed_envelope.threshold != int(state["threshold"])
                    or not hmac.compare_digest(
                        parsed_envelope.context_hash, expected_context_hash
                    )
                    or not hmac.compare_digest(
                        parsed_envelope.cohort_hash,
                        expected_transport_cohort_hash,
                    )
                    or not hmac.compare_digest(
                        parsed_envelope.plan_hash, bytes(state["cohort_hash"])
                    )
                    or not hmac.compare_digest(
                        parsed_envelope.dealer_relay_public_key,
                        bytes(dealer["relay_public_key"]),
                    )
                    or not hmac.compare_digest(
                        parsed_envelope.holder_relay_public_key,
                        bytes(holder["relay_public_key"]),
                    )
                ):
                    context.abort(
                        grpc.StatusCode.INVALID_ARGUMENT,
                        "encrypted share envelope disagrees with the frozen context",
                    )
                if key in candidate_records:
                    context.abort(
                        grpc.StatusCode.INVALID_ARGUMENT,
                        "duplicate encrypted share in dealer batch",
                    )
                candidate_records[key] = {
                    "dealer_worker_id": str(envelope.dealer_worker_id),
                    "holder_worker_id": str(envelope.holder_worker_id),
                    "holder_id": int(envelope.holder_id),
                    "secret_kind": int(envelope.secret_kind),
                    "nonce": bytes(envelope.nonce),
                    "ciphertext": bytes(envelope.ciphertext),
                    "envelope_hash": bytes(envelope.envelope_hash),
                }
            if candidate_records and set(candidate_records) != expected_upload_keys:
                context.abort(
                    grpc.StatusCode.INVALID_ARGUMENT,
                    "dealer must upload one encrypted share of each secret kind "
                    "for every other holder atomically",
                )

            envelopes = state["envelopes"]
            for key, candidate in candidate_records.items():
                existing = envelopes.get(key)
                if existing is not None and existing != candidate:
                    context.abort(
                        grpc.StatusCode.ALREADY_EXISTS,
                        "encrypted share is immutable for this threshold context",
                    )
            envelopes.update(candidate_records)

            all_required = {
                (dealer_id, holder_id, kind)
                for dealer_id in participants
                for holder_id in participants
                if dealer_id != holder_id
                for kind in (
                    int(worker_pb2.PAIRWISE_DH_SK),
                    int(worker_pb2.SELF_MASK_SEED),
                )
            }
            all_uploaded = set(envelopes) == all_required
            inbox = [
                entry
                for (_dealer, holder, _kind), entry in envelopes.items()
                if holder == request.worker_id
            ]
            inbox_by_hash = {
                bytes(entry["envelope_hash"]): entry for entry in inbox
            }
            acknowledged = state["persisted"][request.worker_id]
            if request.persisted_envelope_hashes and not all_uploaded:
                context.abort(
                    grpc.StatusCode.FAILED_PRECONDITION,
                    "cannot acknowledge shares before every dealer batch is present",
                )
            for raw_hash in request.persisted_envelope_hashes:
                envelope_hash = bytes(raw_hash)
                if envelope_hash not in inbox_by_hash:
                    context.abort(
                        grpc.StatusCode.INVALID_ARGUMENT,
                        "persisted envelope hash is not addressed to this holder",
                    )
                acknowledged.add(envelope_hash)

            barrier_ready = all_uploaded and all(
                state["persisted"][worker_id]
                == {
                    bytes(entry["envelope_hash"])
                    for (_dealer, holder, _kind), entry in envelopes.items()
                    if holder == worker_id
                }
                for worker_id in participants
            )
            shares_for_holder = []
            if bool(request.fetch_pending) and all_uploaded:
                for entry in sorted(
                    inbox,
                    key=lambda item: (
                        item["dealer_worker_id"], item["secret_kind"]
                    ),
                ):
                    shares_for_holder.append(
                        worker_pb2.EncryptedThresholdShare(**entry)
                    )
            # Envelopes and holder ACKs are an atomic relay transition. Never
            # acknowledge either until the exact candidate is fsync-durable.
            self._commit_threshold_context_locked(
                int(request.context_id), state, context
            )

        return worker_pb2.ExchangeThresholdSharesResponse(
            accepted=True,
            shares_for_holder=shares_for_holder,
            accepted_envelope_hashes=[
                record["envelope_hash"] for record in candidate_records.values()
            ],
            acknowledged_persisted_envelope_hashes=sorted(acknowledged),
            barrier_ready=barrier_ready,
            message="" if barrier_ready else "threshold share barrier is not complete",
            protocol_version=THRESHOLD_UNMASK_PROTOCOL_VERSION,
        )

    def set_threshold_unmask_plan(
        self,
        context_id: int,
        *,
        survivors: set[str],
        dropped: set[str],
        finality_reference: bytes,
        release_chain_round_id: int | None = None,
        release_attempt: int | None = None,
    ) -> None:
        """Install a finalized-plan test/embedded-driver override.

        Production never calls this hook; it supplies a chain reader exposing
        ``get_finalized_threshold_unmask_plan`` instead.
        """

        self._ensure_threshold_relay_state_healthy()
        with self._lock:
            state = self._threshold_contexts.get(int(context_id))
            if state is None:
                raise KeyError(f"unknown threshold context {context_id}")
            if (
                int(state["round_key"][0]),
                int(state["round_key"][1]),
            ) in self._settled_v2_rounds:
                raise ValueError("threshold plan cannot mutate a settled task epoch")
            cohort = set(state["participants_by_id"])
            survivors = {str(worker_id) for worker_id in survivors}
            dropped = {str(worker_id) for worker_id in dropped}
            if survivors & dropped or survivors | dropped != cohort:
                raise ValueError("survivors and dropped must partition the frozen cohort")
            if not survivors:
                raise ValueError("threshold plan requires at least one survivor")
            if len(bytes(finality_reference)) != 32:
                raise ValueError("threshold plan finality_reference must be 32 bytes")
            setup_round_id = int(state["round_key"][3])
            setup_attempt = int(state["round_key"][4])
            receipt = self._receipt_context.get(
                (int(state["round_key"][0]), int(state["round_key"][2]))
            )
            if receipt is not None and (
                receipt[2] is None
                or int(receipt[2]) != int(state["round_key"][1])
            ):
                raise ValueError(
                    "threshold plan receipt authority has the wrong task epoch"
                )
            default_round_id, default_attempt = (
                receipt[:2]
                if receipt is not None
                else (setup_round_id, setup_attempt)
            )
            candidate = (
                survivors,
                dropped,
                bytes(finality_reference),
                default_round_id
                if release_chain_round_id is None
                else int(release_chain_round_id),
                default_attempt if release_attempt is None else int(release_attempt),
            )
            existing = self._threshold_plan_overrides.get(int(context_id))
            if existing is not None and existing != candidate:
                raise ValueError("threshold plan override is immutable")
            required_survivors = minimum_release_survivors(
                len(cohort), int(state["threshold"])
            )
            if len(survivors) < required_survivors:
                raise ValueError(
                    "threshold plan cannot tolerate one post-plan survivor outage: "
                    f"requires at least {required_survivors} survivors"
                )
            self._threshold_plan_overrides[int(context_id)] = candidate

    def GetThresholdUnmaskPlan(self, request, context):  # noqa: N802
        """Return the immutable chain-authorized release plan."""

        self._authorize(context)
        self._ensure_threshold_relay_state_healthy(context)
        _validate_worker_id(request.worker_id, context)
        if int(request.protocol_version) != THRESHOLD_UNMASK_PROTOCOL_VERSION:
            context.abort(
                grpc.StatusCode.FAILED_PRECONDITION,
                "threshold unmask plan requires FL protocol 6",
            )
        with self._lock:
            state = self._threshold_contexts.get(int(request.context_id))
            if state is None:
                context.abort(grpc.StatusCode.FAILED_PRECONDITION, "unknown threshold context")
            task_id, epoch, shard, chain_round_id, attempt = state["round_key"]
            self._ensure_round_not_settled_locked(task_id, epoch, context)
            if (
                int(request.task_id),
                int(request.epoch),
                int(request.shard_index),
            ) != (task_id, epoch, shard):
                context.abort(grpc.StatusCode.INVALID_ARGUMENT, "threshold plan context mismatch")
            if request.worker_id not in state["participants_by_id"]:
                context.abort(grpc.StatusCode.PERMISSION_DENIED, "worker is outside threshold cohort")
            expected_inbox = {
                bytes(entry["envelope_hash"])
                for (_dealer, holder, _kind), entry in state["envelopes"].items()
                if holder == request.worker_id
            }
            if state["persisted"].get(request.worker_id, set()) != expected_inbox:
                return worker_pb2.GetThresholdUnmaskPlanResponse(
                    ready=False,
                    immutable=False,
                    message="holder has not acknowledged its complete durable inbox",
                    protocol_version=THRESHOLD_UNMASK_PROTOCOL_VERSION,
                )
            all_required = {
                (dealer_id, holder_id, kind)
                for dealer_id in state["participants_by_id"]
                for holder_id in state["participants_by_id"]
                if dealer_id != holder_id
                for kind in (
                    int(worker_pb2.PAIRWISE_DH_SK),
                    int(worker_pb2.SELF_MASK_SEED),
                )
            }
            barrier_ready = set(state["envelopes"]) == all_required and all(
                state["persisted"].get(holder_id, set())
                == {
                    bytes(entry["envelope_hash"])
                    for (_dealer, holder, _kind), entry in state[
                        "envelopes"
                    ].items()
                    if holder == holder_id
                }
                for holder_id in state["participants_by_id"]
            )
            if not barrier_ready:
                return worker_pb2.GetThresholdUnmaskPlanResponse(
                    ready=False,
                    immutable=False,
                    message="global threshold-share durable ACK barrier is incomplete",
                    protocol_version=THRESHOLD_UNMASK_PROTOCOL_VERSION,
                )
            if state["plan"] is not None:
                plan = state["plan"]
                round_key = (int(task_id), int(epoch))
                # Once the fold/result is durable, cleanup intentionally
                # removes large vector inputs. The already-frozen plan remains
                # retryable so later holders can observe completion; readiness
                # gates apply only before the first release/finalization.
                if round_key not in self._v2_round_results:
                    cohort = set(state["participants_by_id"])
                    local_survivors = self._threshold_cohort_survivors_locked(
                        round_key, cohort
                    )
                    if (
                        local_survivors is not None
                        and local_survivors != set(plan["survivors"])
                    ):
                        context.abort(
                            grpc.StatusCode.FAILED_PRECONDITION,
                            "durable vector survivors disagree with the immutable plan",
                        )
                    not_ready = self._threshold_plan_data_readiness_locked(
                        round_key, set(plan["survivors"]), cohort
                    )
                    if not_ready is not None:
                        return worker_pb2.GetThresholdUnmaskPlanResponse(
                            ready=False,
                            immutable=True,
                            message=not_ready,
                            protocol_version=THRESHOLD_UNMASK_PROTOCOL_VERSION,
                        )
                return worker_pb2.GetThresholdUnmaskPlanResponse(
                    ready=True,
                    survivor_worker_ids=sorted(plan["survivors"]),
                    dropped_worker_ids=sorted(plan["dropped"]),
                    plan_hash=plan["plan_hash"],
                    finality_reference=plan["finality_reference"],
                    immutable=True,
                    message="",
                    protocol_version=THRESHOLD_UNMASK_PROTOCOL_VERSION,
                    release_chain_round_id=int(
                        plan["release_chain_round_id"]
                    ),
                    release_attempt=int(plan["release_attempt"]),
                )
            override = self._threshold_plan_overrides.get(int(request.context_id))
            reader = self._chain_reader
            current_receipt = self._receipt_context.get((int(task_id), int(shard)))
            if current_receipt is None and self._require_payload_commitment:
                context.abort(
                    grpc.StatusCode.UNAVAILABLE,
                    "current finalized chain round attempt is unavailable",
                )
            if current_receipt is not None:
                if current_receipt[2] is None:
                    if self._require_payload_commitment:
                        context.abort(
                            grpc.StatusCode.UNAVAILABLE,
                            "current finalized chain task epoch is unavailable",
                        )
                elif int(current_receipt[2]) != int(epoch):
                    context.abort(
                        grpc.StatusCode.FAILED_PRECONDITION,
                        "threshold plan epoch is not current on the finalized chain",
                    )
            release_chain_round_id, release_attempt = (
                current_receipt[:2]
                if current_receipt is not None
                else (int(chain_round_id), int(attempt))
            )

        resolved: tuple[set[str], set[str], bytes, int, int] | None = override
        if resolved is None and reader is not None:
            resolver = getattr(reader, "get_finalized_threshold_unmask_plan", None)
            if callable(resolver):
                try:
                    raw = resolver(
                        int(task_id),
                        shard_index=int(shard),
                        round_id=int(release_chain_round_id),
                        attempt=int(release_attempt),
                    )
                except Exception as exc:  # noqa: BLE001 - chain unavailable is inconclusive
                    _log_exception("aggregator_threshold_plan_lookup_error", exc)
                    context.abort(
                        grpc.StatusCode.UNAVAILABLE,
                        f"finalized threshold plan lookup failed: {str(exc)[:160]}",
                    )
                if raw is not None:
                    raw_release_round_id = int(
                        raw.get("round_id", release_chain_round_id)
                    )
                    raw_release_attempt = int(raw.get("attempt", release_attempt))
                    if (raw_release_round_id, raw_release_attempt) != (
                        int(release_chain_round_id),
                        int(release_attempt),
                    ):
                        context.abort(
                            grpc.StatusCode.FAILED_PRECONDITION,
                            "finalized threshold plan returned a different release attempt",
                        )
                    raw_survivors = raw.get("survivors")
                    if not isinstance(raw_survivors, (list, tuple, set)):
                        context.abort(
                            grpc.StatusCode.FAILED_PRECONDITION,
                            "finalized threshold participant set is malformed",
                        )
                    account_survivor_list = [
                        _account_key(account) for account in raw_survivors
                    ]
                    if (
                        not account_survivor_list
                        or len(account_survivor_list)
                        != len(set(account_survivor_list))
                    ):
                        context.abort(
                            grpc.StatusCode.FAILED_PRECONDITION,
                            "finalized threshold participant set is empty or duplicated",
                        )
                    account_survivors = set(account_survivor_list)
                    with self._lock:
                        self._ensure_round_not_settled_locked(
                            task_id, epoch, context
                        )
                        state = self._threshold_contexts.get(
                            int(request.context_id)
                        )
                        if state is None:
                            context.abort(
                                grpc.StatusCode.FAILED_PRECONDITION,
                                "threshold context retired during plan lookup",
                            )
                        frozen_accounts = [
                            _account_key(participant["chain_pubkey"])
                            for participant in state[
                                "participants_by_id"
                            ].values()
                        ]
                        if len(frozen_accounts) != len(set(frozen_accounts)):
                            context.abort(
                                grpc.StatusCode.FAILED_PRECONDITION,
                                "frozen threshold cohort has duplicate chain identities",
                            )
                        unknown_accounts = account_survivors - set(frozen_accounts)
                        if unknown_accounts:
                            context.abort(
                                grpc.StatusCode.FAILED_PRECONDITION,
                                "finalized threshold plan contains an account outside "
                                "the frozen contribution cohort",
                            )
                        survivor_ids = {
                            worker_id
                            for worker_id, participant in state["participants_by_id"].items()
                            if _account_key(participant["chain_pubkey"])
                            in account_survivors
                        }
                        cohort = set(state["participants_by_id"])
                    resolved = (
                        survivor_ids,
                        cohort - survivor_ids,
                        bytes(raw.get("finality_reference", b"")),
                        raw_release_round_id,
                        raw_release_attempt,
                    )
        if resolved is None:
            return worker_pb2.GetThresholdUnmaskPlanResponse(
                ready=False,
                immutable=False,
                message="finalized dropout plan is not available",
                protocol_version=THRESHOLD_UNMASK_PROTOCOL_VERSION,
            )

        (
            survivors,
            dropped,
            finality_reference,
            release_chain_round_id,
            release_attempt,
        ) = resolved
        with self._lock:
            self._ensure_round_not_settled_locked(task_id, epoch, context)
            state = self._threshold_contexts.get(int(request.context_id))
            if state is None:
                context.abort(
                    grpc.StatusCode.FAILED_PRECONDITION,
                    "threshold context retired during plan lookup",
                )
            cohort = set(state["participants_by_id"])
            if len(bytes(finality_reference)) != 32:
                context.abort(
                    grpc.StatusCode.FAILED_PRECONDITION,
                    "finalized threshold plan has a malformed finality reference",
                )
            if (
                int(release_chain_round_id) < 0
                or int(release_chain_round_id) >= 2**32
                or int(release_attempt) < 0
                or int(release_attempt) >= 2**32
            ):
                context.abort(
                    grpc.StatusCode.FAILED_PRECONDITION,
                    "finalized threshold plan has a malformed release attempt",
                )
            round_key = (int(task_id), int(epoch))
            local_survivors = self._threshold_cohort_survivors_locked(
                round_key, cohort
            )
            if local_survivors is not None and local_survivors != set(survivors):
                context.abort(
                    grpc.StatusCode.FAILED_PRECONDITION,
                    "finalized chain participants disagree with the completed payload cohort",
                )
            # A vector plan makes the secret class immutable, so it may only
            # become visible after every planned survivor's opening is itself
            # durable. Otherwise a survivor can disappear between share
            # release and SubmitSketchOpening; post-plan reclassification is
            # forbidden and the round wedges permanently.
            not_ready = self._threshold_plan_data_readiness_locked(
                round_key, set(survivors), cohort
            )
            if not_ready is not None:
                return worker_pb2.GetThresholdUnmaskPlanResponse(
                    ready=False,
                    immutable=False,
                    message=not_ready,
                    protocol_version=THRESHOLD_UNMASK_PROTOCOL_VERSION,
                )
            if survivors & dropped or survivors | dropped != cohort or not survivors:
                context.abort(
                    grpc.StatusCode.FAILED_PRECONDITION,
                    "finalized plan does not partition the frozen cohort",
                )
            required_survivors = minimum_release_survivors(
                len(cohort), int(state["threshold"])
            )
            if len(survivors) < required_survivors:
                context.abort(
                    grpc.StatusCode.FAILED_PRECONDITION,
                    "finalized plan cannot tolerate one post-plan survivor outage; "
                    f"requires at least {required_survivors} survivors",
                )
            candidate_state = copy.deepcopy(state)
            plan_hash = _threshold_plan_hash(
                candidate_state,
                survivors,
                dropped,
                finality_reference,
                int(release_chain_round_id),
                int(release_attempt),
            )
            candidate = {
                "survivors": set(survivors),
                "dropped": set(dropped),
                "finality_reference": bytes(finality_reference),
                "plan_hash": plan_hash,
                "release_chain_round_id": int(release_chain_round_id),
                "release_attempt": int(release_attempt),
            }
            existing = candidate_state["plan"]
            if existing is not None and existing != candidate:
                context.abort(
                    grpc.StatusCode.ALREADY_EXISTS,
                    "threshold unmask plan is immutable",
                )
            candidate_state["plan"] = candidate
            self._commit_threshold_context_locked(
                int(request.context_id), candidate_state, context
            )

        return worker_pb2.GetThresholdUnmaskPlanResponse(
            ready=True,
            survivor_worker_ids=sorted(survivors),
            dropped_worker_ids=sorted(dropped),
            plan_hash=plan_hash,
            finality_reference=bytes(finality_reference),
            immutable=True,
            message="",
            protocol_version=THRESHOLD_UNMASK_PROTOCOL_VERSION,
            release_chain_round_id=int(release_chain_round_id),
            release_attempt=int(release_attempt),
        )

    def RevealThresholdShares(self, request, context):  # noqa: N802
        """Accept only plan-authorized V2 shares and reconstruct atomically.

        A dealer in ``dropped`` may release only PAIRWISE_DH_SK shares. A
        dealer in ``survivors`` may release only SELF_MASK_SEED (directly or
        through holders). The same dealer can therefore never have both
        secrets opened in one immutable plan.
        """

        self._authorize(context)
        self._ensure_threshold_relay_state_healthy(context)
        _validate_worker_id(request.worker_id, context)
        if int(request.protocol_version) != THRESHOLD_UNMASK_PROTOCOL_VERSION:
            context.abort(
                grpc.StatusCode.FAILED_PRECONDITION,
                "threshold reveal requires FL protocol 6",
            )
        if len(request.reveals) > 2 * MAX_THRESHOLD_COHORT_WORKERS:
            context.abort(grpc.StatusCode.RESOURCE_EXHAUSTED, "too many threshold reveals")
        if _rust_privacy is None or not all(
            hasattr(_rust_privacy, name)
            for name in (
                "verify_key_share_v2",
                "reconstruct_threshold_secret_v2",
                "x25519_public_key_from_private",
            )
        ):
            context.abort(
                grpc.StatusCode.FAILED_PRECONDITION,
                "threshold reveal requires the protocol-v6 Rust privacy backend",
            )

        with self._lock:
            state = self._threshold_contexts.get(int(request.context_id))
            if state is None:
                context.abort(grpc.StatusCode.FAILED_PRECONDITION, "unknown threshold context")
            task_id, epoch, shard, _, _ = state["round_key"]
            self._ensure_round_not_settled_locked(task_id, epoch, context)
            if (
                int(request.task_id),
                int(request.epoch),
                int(request.shard_index),
            ) != (task_id, epoch, shard):
                context.abort(grpc.StatusCode.INVALID_ARGUMENT, "threshold reveal context mismatch")
            plan = state.get("plan")
            if plan is None:
                context.abort(
                    grpc.StatusCode.FAILED_PRECONDITION,
                    "threshold reveal plan is not frozen",
                )
            if not hmac.compare_digest(bytes(request.plan_hash), bytes(plan["plan_hash"])):
                context.abort(grpc.StatusCode.INVALID_ARGUMENT, "threshold reveal plan_hash mismatch")
            participants = state["participants_by_id"]
            requester = participants.get(request.worker_id)
            if requester is None or request.worker_id not in plan["survivors"]:
                context.abort(
                    grpc.StatusCode.PERMISSION_DENIED,
                    "only finalized survivors may reveal threshold material",
                )

            candidate_shares: dict[tuple[str, int, int], dict[str, Any]] = {}
            candidate_direct: dict[str, bytes] = {}
            for reveal in request.reveals:
                _validate_worker_id(reveal.dealer_worker_id, context)
                _validate_worker_id(reveal.holder_worker_id, context)
                dealer_id = str(reveal.dealer_worker_id)
                holder_id = str(reveal.holder_worker_id)
                if dealer_id not in participants or holder_id not in participants:
                    context.abort(
                        grpc.StatusCode.INVALID_ARGUMENT,
                        "threshold reveal references a worker outside the cohort",
                    )
                if holder_id != request.worker_id:
                    context.abort(
                        grpc.StatusCode.PERMISSION_DENIED,
                        "holder_worker_id must match the authenticated request worker",
                    )
                expected_holder = participants[holder_id]
                if int(reveal.holder_id) != int(expected_holder["holder_id"]):
                    context.abort(
                        grpc.StatusCode.INVALID_ARGUMENT,
                        "threshold reveal holder_id does not match the roster",
                    )
                kind = int(reveal.secret_kind)
                expected_kind = (
                    int(worker_pb2.PAIRWISE_DH_SK)
                    if dealer_id in plan["dropped"]
                    else int(worker_pb2.SELF_MASK_SEED)
                )
                if kind != expected_kind:
                    context.abort(
                        grpc.StatusCode.PERMISSION_DENIED,
                        "secret kind is not authorized for this dealer by the immutable plan",
                    )

                chain_key = bytes(expected_holder["chain_pubkey"])
                digest = _threshold_reveal_digest(
                    context_id=int(request.context_id),
                    plan_hash=bytes(plan["plan_hash"]),
                    reveal=reveal,
                )
                if len(chain_key) == 32:
                    if not _verify_sr25519_binding(
                        chain_key, digest, bytes(reveal.holder_signature)
                    ):
                        context.abort(
                            grpc.StatusCode.PERMISSION_DENIED,
                            "threshold holder reveal signature is invalid",
                        )
                elif self._require_payload_commitment:
                    context.abort(
                        grpc.StatusCode.FAILED_PRECONDITION,
                        "holder chain identity is not a 32-byte account key",
                    )

                direct = bytes(reveal.direct_self_seed)
                if direct:
                    if (
                        kind != int(worker_pb2.SELF_MASK_SEED)
                        or dealer_id != holder_id
                        or len(direct) != 32
                        or bytes(reveal.share)
                        or bytes(reveal.dealer_signature)
                    ):
                        context.abort(
                            grpc.StatusCode.INVALID_ARGUMENT,
                            "direct self-seed reveal is malformed",
                        )
                    if not hmac.compare_digest(
                        _threshold_self_mask_commitment(direct),
                        bytes(participants[dealer_id]["self_mask_commitment"]),
                    ):
                        context.abort(
                            grpc.StatusCode.INVALID_ARGUMENT,
                            "direct self-seed reveal does not match its frozen commitment",
                        )
                    old_direct = candidate_direct.get(dealer_id)
                    if old_direct is not None and old_direct != direct:
                        context.abort(
                            grpc.StatusCode.INVALID_ARGUMENT,
                            "conflicting direct self-seed reveals in one batch",
                        )
                    candidate_direct[dealer_id] = direct
                    continue

                share = bytes(reveal.share)
                signature = bytes(reveal.dealer_signature)
                if len(share) != 32 or len(signature) != 64:
                    context.abort(
                        grpc.StatusCode.INVALID_ARGUMENT,
                        "threshold share/signature must be 32/64 bytes",
                    )
                envelope_key = (dealer_id, holder_id, kind)
                stored_envelope = state["envelopes"].get(envelope_key)
                if stored_envelope is None or not hmac.compare_digest(
                    bytes(stored_envelope["envelope_hash"]),
                    bytes(reveal.envelope_hash),
                ):
                    context.abort(
                        grpc.StatusCode.INVALID_ARGUMENT,
                        "threshold reveal is not bound to the holder's acknowledged envelope",
                    )
                if bytes(reveal.envelope_hash) not in state["persisted"][holder_id]:
                    context.abort(
                        grpc.StatusCode.FAILED_PRECONDITION,
                        "threshold reveal envelope was not durably acknowledged",
                    )
                share_context = _threshold_share_context(state, dealer_id, kind)
                share_payload = _threshold_share_payload(state, holder_id, share)
                try:
                    verified = bool(
                        _rust_privacy.verify_key_share_v2(
                            share_context, share_payload, signature
                        )
                    )
                except (TypeError, ValueError) as exc:
                    context.abort(grpc.StatusCode.INVALID_ARGUMENT, str(exc))
                if not verified:
                    context.abort(
                        grpc.StatusCode.INVALID_ARGUMENT,
                        "dealer signature on threshold share is invalid",
                    )
                share_key = (dealer_id, kind, int(reveal.holder_id))
                candidate = {
                    "holder": dict(share_payload["holder"]),
                    "share": share,
                    "signature": signature,
                    "envelope_hash": bytes(reveal.envelope_hash),
                }
                prior = candidate_shares.get(share_key)
                if prior is not None and prior != candidate:
                    context.abort(
                        grpc.StatusCode.INVALID_ARGUMENT,
                        "conflicting threshold shares in one batch",
                    )
                candidate_shares[share_key] = candidate

            # Verify the whole request against the current immutable state,
            # then reconstruct on an isolated candidate. Invalid shares or a
            # failed durable commit cannot partially mutate the live context.
            state = copy.deepcopy(state)
            plan = state["plan"]
            participants = state["participants_by_id"]
            stored_shares = state["reveals"]
            for share_key, candidate in candidate_shares.items():
                existing = stored_shares.get(share_key)
                if existing is not None and existing != candidate:
                    context.abort(
                        grpc.StatusCode.ALREADY_EXISTS,
                        "threshold share is immutable for this holder",
                    )
            for dealer_id, seed in candidate_direct.items():
                existing = state["direct_self_seeds"].get(dealer_id)
                if existing is not None and existing != seed:
                    context.abort(
                        grpc.StatusCode.ALREADY_EXISTS,
                        "direct self-mask seed is immutable",
                    )
            stored_shares.update(candidate_shares)
            state["direct_self_seeds"].update(candidate_direct)

            recovered_pairwise: dict[str, bytes] = dict(
                state.get("recovered_pairwise", {})
            )
            recovered_self: dict[str, bytes] = dict(state.get("recovered_self", {}))
            recovered_self.update(state["direct_self_seeds"])
            threshold = int(state["threshold"])
            for dealer_id in sorted(plan["dropped"]):
                if dealer_id in recovered_pairwise:
                    continue
                records = [
                    record
                    for (stored_dealer, stored_kind, _holder), record in stored_shares.items()
                    if stored_dealer == dealer_id
                    and stored_kind == int(worker_pb2.PAIRWISE_DH_SK)
                ]
                if len(records) < threshold:
                    continue
                share_context = _threshold_share_context(
                    state, dealer_id, int(worker_pb2.PAIRWISE_DH_SK)
                )
                try:
                    secret = bytes(
                        _rust_privacy.reconstruct_threshold_secret_v2(
                            share_context,
                            [
                                {
                                    "holder": record["holder"],
                                    "share": record["share"],
                                    "signature": record["signature"],
                                }
                                for record in records
                            ],
                        )
                    )
                except (TypeError, ValueError) as exc:
                    context.abort(grpc.StatusCode.INVALID_ARGUMENT, str(exc))
                expected_public = bytes(
                    participants[dealer_id]["dh_public_key"]
                )
                actual_public = bytes(
                    _rust_privacy.x25519_public_key_from_private(secret)
                )
                if not hmac.compare_digest(expected_public, actual_public):
                    context.abort(
                        grpc.StatusCode.INVALID_ARGUMENT,
                        "reconstructed pairwise key does not match the frozen public key",
                    )
                recovered_pairwise[dealer_id] = secret
            for dealer_id in sorted(plan["survivors"]):
                if dealer_id in recovered_self:
                    continue
                records = [
                    record
                    for (stored_dealer, stored_kind, _holder), record in stored_shares.items()
                    if stored_dealer == dealer_id
                    and stored_kind == int(worker_pb2.SELF_MASK_SEED)
                ]
                if len(records) < threshold:
                    continue
                share_context = _threshold_share_context(
                    state, dealer_id, int(worker_pb2.SELF_MASK_SEED)
                )
                try:
                    secret = bytes(
                        _rust_privacy.reconstruct_threshold_secret_v2(
                            share_context,
                            [
                                {
                                    "holder": record["holder"],
                                    "share": record["share"],
                                    "signature": record["signature"],
                                }
                                for record in records
                            ],
                        )
                    )
                except (TypeError, ValueError) as exc:
                    context.abort(grpc.StatusCode.INVALID_ARGUMENT, str(exc))
                if not hmac.compare_digest(
                    _threshold_self_mask_commitment(secret),
                    bytes(participants[dealer_id]["self_mask_commitment"]),
                ):
                    context.abort(
                        grpc.StatusCode.INVALID_ARGUMENT,
                        "reconstructed self-mask seed does not match its frozen commitment",
                    )
                recovered_self[dealer_id] = secret
            state["recovered_pairwise"] = recovered_pairwise
            state["recovered_self"] = recovered_self
            complete = (
                set(recovered_pairwise) == set(plan["dropped"])
                and set(recovered_self) == set(plan["survivors"])
            )
            state["recovery_complete"] = complete

            self._commit_threshold_context_locked(
                int(request.context_id), state, context
            )

            # Let the vector liveness gate observe threshold progress without
            # accepting the retired per-survivor stream reveal in production.
            key = (int(task_id), int(epoch))
            if complete:
                self._maybe_finalize_v2_round_locked(key, context)

        self._run_pending_finalize((int(task_id), int(epoch)), context)
        return worker_pb2.RevealThresholdSharesResponse(
            accepted=True,
            reveals_accepted=len(request.reveals),
            complete=bool(complete),
            message="" if complete else "additional authorized shares are required",
            protocol_version=THRESHOLD_UNMASK_PROTOCOL_VERSION,
        )

    def RevealUnmaskShares(self, request, context):  # noqa: N802
        self._authorize(context)
        if self._threshold_unmask_enabled:
            context.abort(
                grpc.StatusCode.FAILED_PRECONDITION,
                "value-based unmask reveals are retired by FL protocol 6",
            )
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
        # DEV/TEST ONLY: the 8-byte raw share path has NO adversarial
        # security — it trusts the revealer's plaintext contribution with no
        # DH commitment binding, so a malicious revealer can blind-inject
        # arbitrary coordinate values into the unmask. It exists only for
        # legacy local fixtures; production enforces the threshold/committed
        # path below and `evaluate_production_preflight` plus
        # scripts/validate_deployment_env.py refuse
        # FLCHAIN_ALLOW_INSECURE_UNMASK=1 outright.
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
        with self._lock:
            result = self._v2_round_results.get((int(task_id), int(epoch)))
            if result is not None and "aggregate_sketch" in result:
                return [int(value) for value in result["aggregate_sketch"]]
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
            if self._threshold_unmask_enabled:
                with self._lock:
                    submission_shards = {
                        int(submission["commitment"].shard_index)
                        for submission in submissions
                    }
                    threshold_states = []
                    for shard in sorted(submission_shards):
                        state = self._threshold_context_for_contribution_locked(
                            int(task_id), int(epoch), int(shard)
                        )
                        if state is None:
                            raise RuntimeError(
                                "cannot aggregate protocol-v6 round without the "
                                "current threshold context"
                            )
                        threshold_states.append(state)
                if not threshold_states and submissions:
                    raise RuntimeError(
                        "cannot aggregate protocol-v6 round without a threshold context"
                    )
                recovered_submissions: list[dict[str, Any]] = []
                consumed_workers: set[str] = set()
                for threshold_state in threshold_states:
                    plan = threshold_state.get("plan")
                    if plan is None or not threshold_state.get(
                        "recovery_complete", False
                    ):
                        raise RuntimeError(
                            "cannot aggregate until the immutable threshold plan is recovered"
                        )
                    shard = int(threshold_state["round_key"][2])
                    cohort = set(threshold_state["participants_by_id"])
                    group_submissions = [
                        dict(submission)
                        for submission in submissions
                        if str(submission["worker_id"]) in cohort
                        and int(submission["commitment"].shard_index) == shard
                    ]
                    by_worker = {
                        str(submission["worker_id"]): submission
                        for submission in group_submissions
                    }
                    if set(by_worker) != set(plan["survivors"]):
                        raise RuntimeError(
                            "scalar submissions disagree with the immutable threshold plan"
                        )
                    if not group_submissions:
                        continue
                    transport_context = _threshold_transport_context(threshold_state)
                    total = reduce_centered(
                        sum(int(item["masked_norm"]) for item in group_submissions)
                    )
                    for survivor in sorted(plan["survivors"]):
                        seed = threshold_state["recovered_self"].get(survivor)
                        if seed is None:
                            raise RuntimeError(
                                f"missing self-mask seed for survivor {survivor}"
                            )
                        total = reduce_centered(
                            total
                            - derive_self_mask(
                                seed,
                                context=transport_context,
                                worker_id=survivor,
                            )
                        )
                    participants = threshold_state["participants_by_id"]
                    context_id = int(threshold_state["context_id"])
                    for dropped_id in sorted(plan["dropped"]):
                        private = threshold_state["recovered_pairwise"].get(
                            dropped_id
                        )
                        if private is None:
                            raise RuntimeError(
                                f"missing pairwise key for dropped dealer {dropped_id}"
                            )
                        for survivor in sorted(plan["survivors"]):
                            # Adding the DROPPED dealer's signed contribution
                            # cancels the opposite contribution still present
                            # in the survivor sum.
                            total = reduce_centered(
                                total
                                + DHMaskingProtocol.mask_contribution(
                                    dropped_id,
                                    private,
                                    survivor,
                                    participants[survivor]["dh_public_key"],
                                    context_id,
                                )
                            )
                    group_submissions[0]["masked_norm"] = total
                    for item in group_submissions[1:]:
                        item["masked_norm"] = 0
                    recovered_submissions.extend(group_submissions)
                    consumed_workers.update(by_worker)
                unexpected = {
                    str(submission["worker_id"]) for submission in submissions
                } - consumed_workers
                if unexpected:
                    raise RuntimeError(
                        "submissions exist outside every frozen threshold cohort: "
                        + ", ".join(sorted(unexpected))
                    )
                submissions = recovered_submissions
            else:
                with self._lock:
                    registered = set(self._workers_by_epoch.get(epoch, {}))
                    submitted = {
                        str(submission["worker_id"]) for submission in submissions
                    }
                    unmask_shares = {
                        worker_id: dict(shares)
                        for worker_id, shares in self._unmask_shares_by_round.get(
                            (task_id, epoch), {}
                        ).items()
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
        if self._threshold_unmask_enabled:
            # Training epochs are task-local on chain. A process-global epoch
            # high-water mark must never erase or reject another task's live
            # committed contribution. Protocol-v6 state is retired from the
            # finalized task/epoch settlement frontier instead.
            self._cleanup_unreferenced_threshold_epochs_locked()
            return
        self._cleanup_epoch_state_locked()
        cutoff = self._max_seen_epoch - self._session_retention_epochs
        if cutoff >= 0 and int(epoch) <= cutoff:
            context.abort(grpc.StatusCode.FAILED_PRECONDITION, "epoch is outside retained session window")

    def _cleanup_unreferenced_threshold_epochs_locked(self) -> None:
        """Bound task-agnostic caches without touching live contributions.

        A global epoch high-water mark is unsafe for task-scoped protocol
        state, but registration/DH-key rows that are not referenced by any
        complete context, partial setup, prepared cohort, or active round are
        only caches. They may be re-created by registration after restart and
        can be removed once outside the configured window.
        """

        cutoff = self._max_seen_epoch - self._session_retention_epochs
        if cutoff < 0:
            return
        protected = {
            int(state["round_key"][1])
            for state in self._threshold_contexts.values()
        }
        protected.update(int(key[1]) for key in self._threshold_setup_by_round)
        protected.update(int(key[1]) for key in self._prepared_vector_cohorts)
        for table in (
            self._submissions_by_round,
            self._chunks_by_round,
            self._sketch_openings_by_round,
            self._completion_bindings_by_round,
            self._round_seed_by_round,
            self._v2_round_results,
            self._pending_finalize,
        ):
            protected.update(int(key[1]) for key in table)
        protected.update(int(key[1]) for key in self._in_flight_finalize)
        for old_epoch in [
            value
            for value in self._workers_by_epoch
            if int(value) <= cutoff and int(value) not in protected
        ]:
            self._workers_by_epoch.pop(old_epoch, None)
            self._public_keys_by_epoch.pop(old_epoch, None)
            for legacy_key in [
                key
                for key in self._frozen_mask_cohort
                if int(key[0]) == int(old_epoch)
            ]:
                self._frozen_mask_cohort.pop(legacy_key, None)

    def _cleanup_epoch_state_locked(self) -> None:
        if self._threshold_unmask_enabled:
            return
        cutoff = self._max_seen_epoch - self._session_retention_epochs
        if cutoff < 0:
            return

        protected_epochs = {key[1] for key in self._in_flight_finalize}

        def expired_round(key: tuple[int, int]) -> bool:
            return key[1] <= cutoff and key not in self._in_flight_finalize

        for epoch in [
            epoch
            for epoch in self._workers_by_epoch
            if epoch <= cutoff and epoch not in protected_epochs
        ]:
            self._workers_by_epoch.pop(epoch, None)
        for epoch in [
            epoch
            for epoch in self._public_keys_by_epoch
            if epoch <= cutoff and epoch not in protected_epochs
        ]:
            self._public_keys_by_epoch.pop(epoch, None)
        for key in [
            cohort_key
            for cohort_key in self._frozen_mask_cohort
            if cohort_key[0] <= cutoff and cohort_key[0] not in protected_epochs
        ]:
            self._frozen_mask_cohort.pop(key, None)
        for key in [
            cohort_key
            for cohort_key in self._prepared_vector_cohorts
            if cohort_key[1] <= cutoff and cohort_key[1] not in protected_epochs
        ]:
            self._prepared_vector_cohorts.pop(key, None)
        for key in [
            binding_key
            for binding_key in self._verified_payload_bindings
            if binding_key[1] <= cutoff and binding_key[1] not in protected_epochs
        ]:
            self._verified_payload_bindings.pop(key, None)
        for round_key in [key for key in self._unmask_shares_by_round if expired_round(key)]:
            self._unmask_shares_by_round.pop(round_key, None)
        for round_key in [
            key for key in self._unmask_commitments_by_round if expired_round(key)
        ]:
            self._unmask_commitments_by_round.pop(round_key, None)
        for round_key in [key for key in self._submissions_by_round if expired_round(key)]:
            self._submissions_by_round.pop(round_key, None)
        for round_key in [key for key in self._chunks_by_round if expired_round(key)]:
            self._chunks_by_round.pop(round_key, None)
        for round_key in [key for key in self._sketch_openings_by_round if expired_round(key)]:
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
            for round_key in [key for key in state if expired_round(key)]:
                state.pop(round_key, None)

    def _shard_for_assignment(self, assignment_index: int) -> ModelShard | None:
        return shard_for_index(
            self._model_layers,
            self.num_shards,
            assignment_index,
            model_cid=self._model_cid,
        )

    def _expected_shard_index(self, assignment_index: int) -> int:
        shard = self._shard_for_assignment(assignment_index)
        if shard is not None:
            return int(shard.shard_index)
        return assignment_index % self.num_shards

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
            and self.num_shards > 1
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
        num_shards = self.num_shards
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
                vector_len=vector_length,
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
            worker_id=key[2], task_id=key[0], epoch=key[1], context=context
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
            context=context,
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
        num_shards: int = DEFAULT_NUM_SHARDS,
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
        round_state_file: str | None = None,
        chain_reader: Any | None = None,
        require_payload_commitment: bool | None = None,
    ) -> None:
        if grpc is None:
            raise ImportError("grpcio is required to start the aggregator server")

        # M4 signed receipts: default to the bonded aggregator key from
        # CHAIN_SIGNER_URI when substrate-interface is available (the same
        # key the aggregator uses for chain extrinsics).
        if receipt_signer is None:
            signer_required = _is_production() or bool(require_payload_commitment)
            receipt_signer = _receipt_signer_from_env(required=signer_required)

        effective_auth_token = auth_token or os.getenv("AGGREGATOR_AUTH_TOKEN")
        if not _is_loopback_bind(host) and not effective_auth_token and not _allow_unauthenticated_grpc():
            raise ValueError(
                "non-loopback aggregator binds require AGGREGATOR_AUTH_TOKEN unless "
                "FLCHAIN_ALLOW_UNAUTHENTICATED_GRPC=1"
            )

        self._service = AggregatorWorkerService(
            num_shards=num_shards,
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
            round_state_file=round_state_file,
            chain_reader=chain_reader,
            require_payload_commitment=require_payload_commitment,
        )
        max_message_bytes = max(1024, int(max_message_bytes))
        self._server = grpc.server(
            futures.ThreadPoolExecutor(max_workers=max_workers),
            options=[
                ("grpc.max_receive_message_length", max_message_bytes),
                ("grpc.max_send_message_length", max_message_bytes),
                # A replacement daemon must fail to start instead of sharing
                # an existing aggregator's port through SO_REUSEPORT.
                ("grpc.so_reuseport", 0),
            ],
        )
        worker_pb2_grpc.add_WorkerServiceServicer_to_server(self._service, self._server)
        # M6 streaming data plane: versioned service alongside the unary one.
        self._dataplane_service = WorkerDataPlaneV2Service(self._service)
        worker_pb2_grpc.add_WorkerDataPlaneV2Servicer_to_server(
            self._dataplane_service, self._server
        )

        address = f"{host}:{port}"
        try:
            if tls_cert_path and tls_key_path:
                with open(tls_cert_path, "rb") as f:
                    cert = f.read()
                with open(tls_key_path, "rb") as f:
                    key = f.read()
                credentials = grpc.ssl_server_credentials([(key, cert)])
                self._bound_port = self._server.add_secure_port(address, credentials)
            else:
                if not _allow_insecure_grpc_bind(host):
                    raise ValueError(
                        "plain gRPC may only bind to loopback unless "
                        "FLCHAIN_ALLOW_INSECURE_GRPC=1"
                    )
                self._bound_port = self._server.add_insecure_port(address)
        except RuntimeError as exc:
            # grpcio historically returned 0 on bind failure, but newer
            # releases raise RuntimeError. Keep the public failure stable.
            raise RuntimeError(f"aggregator could not bind {address}") from exc
        if self._bound_port == 0:
            raise RuntimeError(f"aggregator could not bind {address}")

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
        self._service.close()
        self._server.stop(grace)


def _receipt_signer_from_env(*, required: bool = False) -> Any | None:
    """Build the M4 receipt-signing keypair from ``CHAIN_SIGNER_URI``.

    Local deployments may omit it. Authoritative admission fails startup when
    the URI, dependency, or key is unavailable; silently accepting an upload
    would destroy the omission-challenge evidence the receipt provides."""
    signer_uri = os.getenv("CHAIN_SIGNER_URI", "")
    if not signer_uri:
        if required:
            raise RuntimeError(
                "authoritative payload admission requires CHAIN_SIGNER_URI"
            )
        return None
    try:
        from flchain_fl._substrate import Keypair  # type: ignore[import-untyped]

        return Keypair.create_from_uri(signer_uri)
    except Exception as exc:  # pragma: no cover - optional dependency / bad URI
        _log_exception("aggregator_receipt_signer_unavailable", exc)
        if required:
            raise RuntimeError("receipt signer could not be constructed") from exc
        return None


def _proto_bytes(message) -> bytes:
    try:
        return message.SerializeToString(deterministic=True)
    except TypeError:
        return message.SerializeToString()


_MASKED_GRADIENT_RECORD_MAGIC = b"MGS1"


def _encode_masked_gradient_submission_record(
    request, authentication: _MaskedGradientAuthentication
) -> bytes:
    request_bytes = _proto_bytes(request)
    signature = bytes(authentication.signature)
    genesis = bytes(authentication.genesis_hash)
    if (
        not request_bytes
        or len(request_bytes) >= 2**32
        or len(genesis) != 32
        or (authentication.authenticated and len(signature) != 64)
        or (not authentication.authenticated and signature)
    ):
        raise ValueError("masked-gradient durable authentication is malformed")
    padded_signature = signature if authentication.authenticated else bytes(64)
    return b"".join(
        (
            _MASKED_GRADIENT_RECORD_MAGIC,
            bytes([int(authentication.authenticated)]),
            genesis,
            int(authentication.shard_index).to_bytes(4, "big"),
            int(authentication.round_id).to_bytes(4, "big"),
            int(authentication.attempt).to_bytes(4, "big"),
            padded_signature,
            len(request_bytes).to_bytes(4, "big"),
            request_bytes,
        )
    )


def _decode_masked_gradient_submission_record(
    encoded: bytes,
) -> tuple[bytes, _MaskedGradientAuthentication]:
    raw = bytes(encoded)
    header_size = 4 + 1 + 32 + 4 + 4 + 4 + 64 + 4
    if len(raw) <= header_size or raw[:4] != _MASKED_GRADIENT_RECORD_MAGIC:
        raise ValueError("durable masked-gradient authentication is missing")
    authenticated = raw[4]
    if authenticated not in (0, 1):
        raise ValueError("durable masked-gradient authentication flag is invalid")
    offset = 5
    genesis = raw[offset : offset + 32]
    offset += 32
    shard_index = int.from_bytes(raw[offset : offset + 4], "big")
    offset += 4
    round_id = int.from_bytes(raw[offset : offset + 4], "big")
    offset += 4
    attempt = int.from_bytes(raw[offset : offset + 4], "big")
    offset += 4
    stored_signature = raw[offset : offset + 64]
    offset += 64
    request_length = int.from_bytes(raw[offset : offset + 4], "big")
    offset += 4
    if request_length == 0 or len(raw) - offset != request_length:
        raise ValueError("durable masked-gradient request length is invalid")
    if not authenticated and any(stored_signature):
        raise ValueError("unsigned durable masked-gradient record carries a signature")
    authentication = _MaskedGradientAuthentication(
        authenticated=bool(authenticated),
        genesis_hash=genesis,
        shard_index=shard_index,
        round_id=round_id,
        attempt=attempt,
        signature=stored_signature if authenticated else b"",
    )
    return raw[offset:], authentication


def _encode_completion_record(request, response, chain_pubkey: bytes) -> bytes:
    """Frame the exact opening request plus its first completion response."""

    request_bytes = _proto_bytes(request)
    response_bytes = _proto_bytes(response)
    worker_key = bytes(chain_pubkey)
    if (
        not request_bytes
        or not response_bytes
        or len(request_bytes) >= 2**32
        or len(worker_key) != 32
    ):
        raise ValueError("completion receipt record is malformed")
    return (
        len(request_bytes).to_bytes(4, "big")
        + request_bytes
        + worker_key
        + response_bytes
    )


def _decode_completion_record(payload: bytes):
    raw = bytes(payload)
    if len(raw) < 6:
        raise ValueError("completion receipt record is truncated")
    request_size = int.from_bytes(raw[:4], "big")
    response_offset = 4 + request_size + 32
    if request_size <= 0 or response_offset >= len(raw):
        raise ValueError("completion receipt record framing is malformed")
    request = worker_pb2.SketchOpeningRequest()
    response = worker_pb2.SketchOpeningResponse()
    try:
        request.ParseFromString(raw[4 : 4 + request_size])
        response.ParseFromString(raw[response_offset:])
    except Exception as exc:  # noqa: BLE001 - durable protobuf corruption
        raise ValueError("completion receipt record protobuf is corrupt") from exc
    if (
        not request.worker_id
        or request.opening.worker_id != request.worker_id
        or int(request.opening.task_id) != int(request.task_id)
        or int(request.opening.epoch) != int(request.epoch)
        or not response.accepted
        or not response.completion_receipt
        or int(response.receipt_protocol_version)
        != THRESHOLD_UNMASK_PROTOCOL_VERSION
        or len(response.payload_root) != 32
        or len(response.masked_payload_hash) != 32
        or len(response.receipt_signature) != 64
        or len(response.receipt_signer) != 32
        or int(response.receipt_shard_index) != int(request.opening.shard_index)
    ):
        raise ValueError("completion receipt record fields are malformed")
    return request, response, raw[4 + request_size : response_offset]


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


def _same_chunk_record(left: dict[str, Any], right: dict[str, Any]) -> bool:
    """Compare client-controlled chunk identity fields.

    ``expected_masked_payload_hash`` is an authoritative chain lookup cache,
    not part of the submitted record.  A restarted service intentionally
    restores validated chunks without trusting a stale resolver cache, so an
    exact worker replay must remain idempotent when that cache is repopulated.
    """

    ignored = {"expected_masked_payload_hash"}
    return {
        key: value for key, value in left.items() if key not in ignored
    } == {key: value for key, value in right.items() if key not in ignored}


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
    "FLCHAIN_TRUST_WORKER_SHARD",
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
    if not _is_production(environ):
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


def _threshold_put_part(out: bytearray, value: bytes) -> None:
    value = bytes(value)
    out.extend(len(value).to_bytes(8, "big"))
    out.extend(value)


def _threshold_key_binding_digest(request) -> bytes:
    """Digest signed by the worker's registered chain identity at setup."""
    out = bytearray(_THRESHOLD_KEY_BINDING_DOMAIN)
    out.extend(int(request.protocol_version).to_bytes(4, "big"))
    _threshold_put_part(out, bytes(request.genesis_hash))
    out.extend(int(request.task_id).to_bytes(8, "big"))
    out.extend(int(request.epoch).to_bytes(4, "big"))
    out.extend(int(request.shard_index).to_bytes(2, "big"))
    out.extend(int(request.chain_round_id).to_bytes(4, "big"))
    out.extend(int(request.attempt).to_bytes(4, "big"))
    _threshold_put_part(out, request.worker_id.encode("utf-8"))
    _threshold_put_part(out, bytes(request.dh_public_key))
    _threshold_put_part(out, bytes(request.identity_public_key))
    _threshold_put_part(out, bytes(request.relay_public_key))
    _threshold_put_part(out, bytes(request.self_mask_commitment))
    return hashlib.sha256(out).digest()


def _threshold_self_mask_commitment(seed: bytes) -> bytes:
    seed = bytes(seed)
    if len(seed) != 32:
        raise ValueError("self-mask seed must be exactly 32 bytes")
    return hashlib.sha256(_THRESHOLD_SELF_MASK_COMMITMENT_DOMAIN + seed).digest()


def _threshold_exchange_digest(request, cohort_hash: bytes) -> bytes:
    out = bytearray(_THRESHOLD_EXCHANGE_DOMAIN)
    out.extend(int(request.protocol_version).to_bytes(4, "big"))
    out.extend(int(request.context_id).to_bytes(8, "big"))
    _threshold_put_part(out, bytes(cohort_hash))
    out.extend(int(request.task_id).to_bytes(8, "big"))
    out.extend(int(request.epoch).to_bytes(4, "big"))
    out.extend(int(request.shard_index).to_bytes(2, "big"))
    _threshold_put_part(out, request.worker_id.encode("utf-8"))
    out.extend(b"\x01" if request.fetch_pending else b"\x00")
    out.extend(len(request.uploads).to_bytes(2, "big"))
    for envelope in request.uploads:
        _threshold_put_part(out, envelope.dealer_worker_id.encode("utf-8"))
        _threshold_put_part(out, envelope.holder_worker_id.encode("utf-8"))
        out.extend(int(envelope.holder_id).to_bytes(1, "big"))
        out.extend(int(envelope.secret_kind).to_bytes(1, "big"))
        _threshold_put_part(out, bytes(envelope.nonce))
        _threshold_put_part(out, bytes(envelope.ciphertext))
        _threshold_put_part(out, bytes(envelope.envelope_hash))
    out.extend(len(request.persisted_envelope_hashes).to_bytes(2, "big"))
    for envelope_hash in request.persisted_envelope_hashes:
        _threshold_put_part(out, bytes(envelope_hash))
    return hashlib.sha256(out).digest()


def _threshold_cohort_hash(
    *,
    round_key: tuple[int, int, int, int, int],
    genesis_hash: bytes,
    participants: list[dict[str, Any]],
    threshold: int,
) -> bytes:
    task_id, epoch, shard_index, chain_round_id, attempt = round_key
    out = bytearray(_THRESHOLD_COHORT_DOMAIN)
    out.extend(THRESHOLD_UNMASK_PROTOCOL_VERSION.to_bytes(4, "big"))
    _threshold_put_part(out, bytes(genesis_hash))
    out.extend(int(task_id).to_bytes(8, "big"))
    out.extend(int(epoch).to_bytes(4, "big"))
    out.extend(int(shard_index).to_bytes(2, "big"))
    out.extend(int(chain_round_id).to_bytes(4, "big"))
    out.extend(int(attempt).to_bytes(4, "big"))
    out.extend(int(threshold).to_bytes(1, "big"))
    out.extend(len(participants).to_bytes(2, "big"))
    for participant in participants:
        _threshold_put_part(out, str(participant["worker_id"]).encode("utf-8"))
        out.extend(int(participant["holder_id"]).to_bytes(1, "big"))
        for field in (
            "dh_public_key",
            "identity_public_key",
            "relay_public_key",
            "chain_pubkey",
            "self_mask_commitment",
        ):
            _threshold_put_part(out, bytes(participant[field]))
    return hashlib.sha256(out).digest()


def _threshold_context_id(cohort_hash: bytes) -> int:
    context_id = int.from_bytes(bytes(cohort_hash)[:8], "big")
    return context_id or int.from_bytes(bytes(cohort_hash)[8:16], "big") or 1


def _threshold_envelope_hash(context: dict[str, Any], envelope) -> bytes:
    del context
    # `ciphertext` carries the canonical EncryptedShareEnvelope bytes. Its
    # content address is stable across gRPC retries and can be acknowledged by
    # the holder without exposing the plaintext to the relay.
    return hashlib.sha256(bytes(envelope.ciphertext)).digest()


def _threshold_plan_hash(
    context: dict[str, Any],
    survivors: set[str],
    dropped: set[str],
    finality_reference: bytes,
    release_chain_round_id: int,
    release_attempt: int,
) -> bytes:
    out = bytearray(_THRESHOLD_PLAN_DOMAIN)
    out.extend(THRESHOLD_UNMASK_PROTOCOL_VERSION.to_bytes(4, "big"))
    out.extend(int(context["context_id"]).to_bytes(8, "big"))
    _threshold_put_part(out, bytes(context["cohort_hash"]))
    for label, members in ((b"survivors", survivors), (b"dropped", dropped)):
        _threshold_put_part(out, label)
        out.extend(len(members).to_bytes(2, "big"))
        for worker_id in sorted(members):
            _threshold_put_part(out, worker_id.encode("utf-8"))
    out.extend(int(release_chain_round_id).to_bytes(4, "big"))
    out.extend(int(release_attempt).to_bytes(4, "big"))
    _threshold_put_part(out, bytes(finality_reference))
    return hashlib.sha256(out).digest()


def _threshold_account32(value: bytes) -> bytes:
    raw = bytes(value)
    if len(raw) == 32:
        return raw
    return hashlib.sha256(b"FLCHAIN-LOCAL-ACCOUNT32\x00" + raw).digest()


def _threshold_secret_kind_name(kind: int) -> str:
    if int(kind) == 1:
        return "pairwise_dh_sk"
    if int(kind) == 2:
        return "self_mask_seed"
    raise ValueError("unsupported threshold secret kind")


def _threshold_share_context(
    state: dict[str, Any], dealer_worker_id: str, secret_kind: int
) -> dict[str, Any]:
    task_id, epoch, shard, chain_round_id, attempt = state["round_key"]
    dealer = state["participants_by_id"][dealer_worker_id]
    return {
        "protocol_version": THRESHOLD_UNMASK_PROTOCOL_VERSION,
        "genesis_hash": bytes(state["genesis_hash"]),
        "task_id": int(task_id),
        "epoch": int(epoch),
        "shard_index": int(shard),
        "chain_round_id": int(chain_round_id),
        "attempt": int(attempt),
        "cohort_hash": bytes(state["cohort_hash"]),
        "threshold": int(state["threshold"]),
        "secret_kind": _threshold_secret_kind_name(int(secret_kind)),
        "dealer": {
            "worker_id": dealer_worker_id,
            "account": _threshold_account32(dealer["chain_pubkey"]),
            "mask_public_key": bytes(dealer["dh_public_key"]),
            "identity_public_key": bytes(dealer["identity_public_key"]),
        },
    }


def _threshold_share_payload(
    state: dict[str, Any], holder_worker_id: str, share: bytes
) -> dict[str, Any]:
    holder = state["participants_by_id"][holder_worker_id]
    return {
        "holder": {
            "worker_id": holder_worker_id,
            "account": _threshold_account32(holder["chain_pubkey"]),
            "holder_id": int(holder["holder_id"]),
        },
        "share": bytes(share),
    }


def _threshold_transport_context(state: dict[str, Any]) -> UnmaskRoundContext:
    task_id, epoch, shard, chain_round_id, attempt = state["round_key"]
    return UnmaskRoundContext(
        protocol_version=THRESHOLD_UNMASK_PROTOCOL_VERSION,
        genesis_hash=bytes(state["genesis_hash"]),
        task_id=int(task_id),
        epoch=int(epoch),
        shard_id=int(shard),
        chain_round=int(chain_round_id),
        attempt=int(attempt),
        cohort=tuple(sorted(state["participants_by_id"])),
    )


def _threshold_reveal_digest(
    *, context_id: int, plan_hash: bytes, reveal
) -> bytes:
    out = bytearray(_THRESHOLD_REVEAL_DOMAIN)
    out.extend(THRESHOLD_UNMASK_PROTOCOL_VERSION.to_bytes(4, "big"))
    out.extend(int(context_id).to_bytes(8, "big"))
    _threshold_put_part(out, bytes(plan_hash))
    _threshold_put_part(out, str(reveal.dealer_worker_id).encode("utf-8"))
    _threshold_put_part(out, str(reveal.holder_worker_id).encode("utf-8"))
    out.extend(int(reveal.holder_id).to_bytes(1, "big"))
    out.extend(int(reveal.secret_kind).to_bytes(1, "big"))
    _threshold_put_part(out, bytes(reveal.share))
    _threshold_put_part(out, bytes(reveal.dealer_signature))
    _threshold_put_part(out, bytes(reveal.envelope_hash))
    _threshold_put_part(out, bytes(reveal.direct_self_seed))
    return hashlib.sha256(out).digest()


def _verify_sr25519_binding(public_key: bytes, digest: bytes, signature: bytes) -> bool:
    if len(public_key) != 32 or len(signature) != 64:
        return False
    try:
        from flchain_fl._substrate import (  # type: ignore[import-untyped]
            Keypair,
            KeypairType,
        )

        return bool(
            Keypair(
                public_key=bytes(public_key),
                crypto_type=KeypairType.SR25519,
                ss58_format=42,
            ).verify(bytes(digest), bytes(signature))
        )
    except (ImportError, TypeError, ValueError):
        return False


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


def _validate_proto_commitment(commitment) -> tuple[bool, str]:
    """Structural checks on a worker's gRPC commitment.

    Since spec 44 (ADR 0055) the commitment carries no VSS proofs, so there is
    nothing cryptographic to verify here; the chain's ``verify_commitment``
    stays the binding check.
    """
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
        return False, "proof_worker is required"
    try:
        _model_hash_bytes(commitment.model_hash)
    except ValueError as exc:
        return False, str(exc)
    return True, ""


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
    seen registrations for. A failed or unknown finalized read invalidates
    the cached authority so production data-plane calls fail closed until the
    next successful poll.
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
        self._authority_reader = getattr(
            chain, "get_finalized_receipt_authority", None
        )
        required = bool(
            getattr(self._server, "_require_payload_commitment", False)
            or getattr(self._server, "_threshold_unmask_enabled", False)
        )
        self._round_reader = None
        self._task_epoch_reader = None
        if not callable(self._authority_reader):
            if required:
                raise RuntimeError(
                    "production receipt context requires a same-head finalized "
                    "round/task-epoch authority reader"
                )
            self._round_reader = getattr(chain, "get_finalized_round", None)
            self._task_epoch_reader = getattr(
                chain, "get_finalized_task_epoch", None
            )
            if not callable(self._round_reader):
                self._round_reader = getattr(chain, "get_round", None)
            if not callable(self._task_epoch_reader):
                self._task_epoch_reader = getattr(chain, "get_task_epoch", None)
            if not callable(self._round_reader) or not callable(
                self._task_epoch_reader
            ):
                raise RuntimeError(
                    "chain reader cannot resolve round and task-epoch authority"
                )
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
                    if callable(self._authority_reader):
                        state = self._authority_reader(
                            task_id, shard_index=shard
                        )
                    else:
                        assert callable(self._round_reader)
                        assert callable(self._task_epoch_reader)
                        state = self._round_reader(
                            task_id, shard_index=shard
                        )
                        if state is not None:
                            state = {
                                **dict(state),
                                "task_epoch": self._task_epoch_reader(task_id),
                            }
                except Exception as exc:  # noqa: BLE001 - stale authority is unsafe
                    self._server.invalidate_receipt_context(
                        int(task_id), shard_index=int(shard)
                    )
                    if hasattr(self._server, "set_round_exclusion"):
                        self._server.set_round_exclusion(
                            int(task_id), [], shard_index=int(shard), known=False
                        )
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
                    self._server.invalidate_receipt_context(
                        int(task_id), shard_index=int(shard)
                    )
                    if hasattr(self._server, "set_round_exclusion"):
                        self._server.set_round_exclusion(
                            int(task_id), [], shard_index=int(shard), known=False
                        )
                    continue
                try:
                    round_id = state["round_id"]
                    attempt = state["attempt"]
                    task_epoch = state["task_epoch"]
                    if (
                        isinstance(round_id, bool)
                        or not isinstance(round_id, int)
                        or not 0 <= round_id <= MAX_EPOCH
                        or isinstance(attempt, bool)
                        or not isinstance(attempt, int)
                        or not 0 <= attempt <= MAX_EPOCH
                        or isinstance(task_epoch, bool)
                        or not isinstance(task_epoch, int)
                        or not 0 <= task_epoch <= MAX_EPOCH
                    ):
                        raise ValueError(
                            "round_id/attempt/task_epoch must be canonical u32"
                        )
                except (KeyError, TypeError, ValueError) as exc:
                    self._server.invalidate_receipt_context(
                        int(task_id), shard_index=int(shard)
                    )
                    if hasattr(self._server, "set_round_exclusion"):
                        self._server.set_round_exclusion(
                            int(task_id), [], shard_index=int(shard), known=False
                        )
                    print(
                        json.dumps(
                            {
                                "event": "receipt_context_malformed",
                                "task_id": int(task_id),
                                "shard_index": int(shard),
                                "error": str(exc),
                            }
                        ),
                        flush=True,
                    )
                    continue
                if not self._server.set_receipt_context(
                    int(task_id),
                    round_id,
                    attempt,
                    shard_index=int(shard),
                    task_epoch=task_epoch,
                    require_tracked=True,
                ):
                    continue
                self._refresh_exclusion(int(task_id), int(shard), state)
                updated += 1
        try:
            self._server.prune_settled_threshold_contexts(self._chain)
        except Exception as exc:  # noqa: BLE001 - retain/fail closed, retry next tick
            print(
                json.dumps(
                    {
                        "event": "threshold_context_retention_error",
                        "error": str(exc)[:200],
                    }
                ),
                flush=True,
            )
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
        # Read the verdict at the SAME finalized head the round/attempt came
        # from. A best-head read can observe an unfinalized retry that has
        # already removed `RoundExcluded`, and cache the finalized attempt as
        # clean (Codex P1 on #93).
        finalized_head = state.get("finalized_head")
        verdict_reader = getattr(self._chain, "get_round_exclusion_verdict", None)
        fail_closed = bool(getattr(self._server, "_exclusion_fail_closed", False))
        if fail_closed and (finalized_head is None or not callable(verdict_reader)):
            self._server.set_round_exclusion(
                task_id, [], shard_index=shard, known=False
            )
            return
        try:
            if callable(verdict_reader):
                scored, accounts = verdict_reader(
                    task_id, shard_index=shard, block_hash=finalized_head
                )
            else:
                scored = True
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
            self._server.set_round_exclusion(
                task_id, [], shard_index=shard, known=False
            )
            return
        if not scored:
            print(
                json.dumps(
                    {
                        "event": "exclusion_cohort_unscored",
                        "task_id": int(task_id),
                        "shard_index": int(shard),
                    }
                ),
                flush=True,
            )
        self._server.set_round_exclusion(
            task_id,
            list(accounts),
            shard_index=shard,
            known=True,
            round_context=(int(state["round_id"]), int(state["attempt"])),
            scored=bool(scored),
        )

    def _run(self) -> None:
        while not self._stop.is_set():
            self.refresh_once()
            self._stop.wait(self._interval)


def _build_aggregator_chain_reader():
    """Create the shared finalized-chain reader for production admission."""

    rpc_url = os.getenv("CHAIN_RPC_URL", "").strip()
    production = _is_production()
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
    if os.getenv("AGGREGATOR_RECEIPT_CONTEXT", "1").strip() == "0":
        if _is_production():
            # The refresher is the only writer of the S6b verdict cache;
            # without it fail-closed exclusion abandons every round.
            raise RuntimeError(
                "production aggregator requires the chain-backed receipt "
                "context refresher (AGGREGATOR_RECEIPT_CONTEXT=1) for S6b "
                "exclusion verdicts"
            )
        return None
    if not rpc_url:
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
        if _is_production():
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

    num_shards = int(os.getenv("AGGREGATOR_NUM_SHARDS", str(DEFAULT_NUM_SHARDS)))

    checkpoint_store = _build_checkpoint_store()
    chain_reader = _build_aggregator_chain_reader()

    # Accumulated-global-model persistence across restarts. Defaults into
    # the checkpoint volume; AGGREGATOR_STATE_FILE="" disables.
    checkpoint_path = os.getenv("CHECKPOINT_PATH", "/tmp/flchain_checkpoints")
    state_file: str | None = os.getenv(
        "AGGREGATOR_STATE_FILE", os.path.join(checkpoint_path, "v2_global_model.json")
    ).strip() or None
    round_state_file: str | None = os.getenv(
        "FLCHAIN_AGGREGATOR_ROUND_STATE_FILE", ""
    ).strip() or None

    # M6 dual-layer DA: optional S3-compatible / local-dir mirror of every
    # persisted checkpoint (FLCHAIN_OBJECT_STORE=s3|local; credentials come
    # only from the environment — see flchain_fl.object_store).
    object_store = None
    try:
        from .object_store import build_object_store

        object_store = build_object_store()
    except Exception as exc:  # noqa: BLE001 - misconfigured DA must be loud but non-fatal in dev
        if _is_production():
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
        num_shards=num_shards,
        v2_round_deadline_seconds=v2_round_deadline_seconds,
        object_store=object_store,
        state_file=state_file,
        round_state_file=round_state_file,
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
