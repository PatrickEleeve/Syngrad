from __future__ import annotations

import hashlib
import hmac
import ipaddress
import json
import math
import os
import secrets
import time
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any
from urllib.parse import urlparse

try:
    import sr25519  # py-sr25519-bindings
except ImportError:  # pragma: no cover - optional for in-memory backend
    sr25519 = None

try:
    import flchain_privacy as _rust_privacy
except ImportError:  # pragma: no cover - exercised when the wheel is not installed
    _rust_privacy = None

from ._encoding import worker_registration_digest, vector_prepare_digest
from .audit_reveal_state import (
    DISCLOSURE_BASE_AUDITS_FIELD,
    DISCLOSURE_BASE_RECORDS_FIELD,
    DISCLOSURE_CHARGED_FIELD,
    DISCLOSURE_JOURNAL_FIELDS,
    DISCLOSURE_RECORDS_FIELD,
    MAX_PENDING_AUDIT_REVEALS,
    OPENING_PUBLISHED_FIELD,
    PREPARED_ENVELOPE_DIGEST_FIELD,
    SUBMISSION_CONFIRMED,
    SUBMISSION_PREPARED,
    SUBMISSION_STATE_FIELD,
    SUBMISSION_STATES,
    SUBMISSION_SUBMITTING,
    PendingAuditRevealState,
    PreparedAuditRevealEnvelopeStore,
)
from .chain_client import (
    InMemoryChainClient,
    SubstrateRPCClient,
    _account_identity_bytes,
    default_task_params_id,
)
from .config import FLConfig, normalize_deployment_mode
from .data_loader import TorchDataLoader
from .dp import DifferentialPrivacy, DpPolicy, RDPAccountant, derive_dp_noise_seed
from .gradient_quantizer import GradientQuantizer, quantize_vector
from .model_vector import flatten_state
from .payload_manifest import PAYLOAD_PROTOCOL_VERSION, build_payload_manifest
from .prepared_payload import (
    PreparedPayloadRecoveryError,
    PreparedPayloadStore,
)
from .round_watchdog import RoundWatchdog
from .secure_agg import (
    DHMaskingProtocol,
    PairwiseMaskingProtocol,
    assert_weighted_norm_fits,
    reduce_centered,
)
from .sketch import (
    DEFAULT_VECTOR_INT_BYTES,
    chunk_vector,
    coordinate_merkle_proof,
    coordinate_merkle_root,
    derive_signed_coordinates,
    encode_int_vector,
)
from .threshold_unmask import (
    RelayKeyPair,
    SecretKind,
    ThresholdUnmaskStateError,
    ThresholdUnmaskStateStore,
    UnmaskRoundContext,
    apply_self_mask_scalar,
    decrypt_share,
    encrypt_share,
    envelope_from_relay_bytes,
    envelope_hash_bytes,
    iter_self_mask_stream_batches,
    minimum_release_survivors,
)
from .round_commitment import CommitmentBundle, build_commitment_bundle
from .trainer import LocalTrainer, TrainerConfig

try:
    import grpc
except ImportError:  # pragma: no cover - exercised only without grpcio
    grpc = None

if grpc is not None:
    from .proto import flchain_pb2, worker_pb2, worker_pb2_grpc
else:  # pragma: no cover - import guard for environments without grpcio
    flchain_pb2 = None
    worker_pb2 = None
    worker_pb2_grpc = None


# MED-12: ``get_global_model`` historically served the WHOLE vector for
# ``limit=0``, which exceeds the gRPC message limit for large models. Clients
# clamp ``limit=0`` to this bounded page size and page explicitly.
DEFAULT_GLOBAL_MODEL_PAGE_SIZE = int(
    os.getenv("AGGREGATOR_GLOBAL_MODEL_PAGE_SIZE", "65536")
)
THRESHOLD_UNMASK_PROTOCOL_VERSION = 8
_THRESHOLD_KEY_BINDING_DOMAIN = b"FLCHAIN-THRESHOLD-KEY-BINDING-V1\x00"
_THRESHOLD_EXCHANGE_DOMAIN = b"FLCHAIN-THRESHOLD-EXCHANGE-V1\x00"
_THRESHOLD_PLAN_DOMAIN = b"FLCHAIN-THRESHOLD-UNMASK-PLAN-V1\x00"
_THRESHOLD_REVEAL_DOMAIN = b"FLCHAIN-THRESHOLD-SHARE-REVEAL-V1\x00"
_THRESHOLD_SELF_MASK_COMMITMENT_DOMAIN = b"FLCHAIN-SELF-MASK-COMMITMENT-V1\x00"


def _require_uint(value: int, *, bits: int, name: str, positive: bool = False) -> int:
    """Validate an integer before it reaches protobuf/SCALE or durable state."""
    lower = 1 if positive else 0
    upper = (1 << bits) - 1
    if (
        isinstance(value, bool)
        or not isinstance(value, int)
        or not lower <= value <= upper
    ):
        qualifier = "positive " if positive else ""
        raise ValueError(f"{name} must be a {qualifier}uint{bits}")
    return value


def _require_finite_number(
    value: float, *, name: str, non_negative: bool = False
) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ValueError(f"{name} must be finite")
    try:
        normalized = float(value)
    except (OverflowError, TypeError, ValueError) as exc:
        raise ValueError(f"{name} must be finite") from exc
    if not math.isfinite(normalized):
        raise ValueError(f"{name} must be finite")
    if non_negative and normalized < 0.0:
        raise ValueError(f"{name} must be non-negative")
    return normalized


def _require_finite_vector(values: list[float], *, name: str) -> None:
    try:
        for value in values:
            _require_finite_number(value, name=name)
    except ValueError as exc:
        raise FloatingPointError(f"{name} must contain only finite values") from exc


def _configured_compression_mode() -> str:
    raw = os.getenv("FLCHAIN_COMPRESSION", "none").strip().lower()
    aliases = {
        "none": "none",
        "topk_ef": "topk_ef",
        "topk-ef": "topk_ef",
        "topk": "topk_ef",
    }
    try:
        return aliases[raw]
    except KeyError as exc:
        raise ValueError("FLCHAIN_COMPRESSION must be one of: none, topk_ef") from exc


def _normalize_v2_salts(
    salts: list[bytes] | None, *, vector_length: int
) -> list[bytes] | None:
    if salts is None:
        return None
    if not isinstance(salts, (list, tuple)) or len(salts) != vector_length:
        raise ValueError("salts and quantized_values must have the same length")
    normalized: list[bytes] = []
    for salt in salts:
        if not isinstance(salt, (bytes, bytearray)) or len(salt) != 16:
            raise ValueError("each coordinate salt must be exactly 16 bytes")
        normalized.append(bytes(salt))
    return normalized


def _normalize_sketch_seed(sketch_seed: bytes | None) -> bytes | None:
    if sketch_seed is None:
        return None
    if not isinstance(sketch_seed, (bytes, bytearray)) or len(sketch_seed) != 32:
        raise ValueError("sketch_seed must be exactly 32 bytes")
    return bytes(sketch_seed)


def _normalize_local_transform(
    local_transform: Mapping[str, Any] | None,
) -> dict[str, Any] | None:
    if local_transform is None:
        return None
    if not isinstance(local_transform, Mapping) or any(
        not isinstance(key, str) for key in local_transform
    ):
        raise ValueError("local_transform must be a mapping with string keys")
    return dict(local_transform)


def _normalize_transcript_meta(
    transcript_meta: Mapping[str, Any] | None, *, num_steps: int
) -> dict[str, Any] | None:
    """Mirror the runtime's PoTT metadata checks before any durable side effect."""
    if transcript_meta is None:
        return None
    if not isinstance(transcript_meta, Mapping):
        raise ValueError("transcript_meta must be a mapping")
    try:
        training_commitment = transcript_meta["training_commitment"]
        transcript_root = transcript_meta["transcript_root"]
        num_leaves = transcript_meta["num_leaves"]
        scale_log2 = transcript_meta["scale_log2"]
    except KeyError as exc:
        raise ValueError(f"transcript_meta is missing {exc.args[0]}") from exc
    for name, value in (
        ("training_commitment", training_commitment),
        ("transcript_root", transcript_root),
    ):
        if (
            not isinstance(value, (bytes, bytearray))
            or len(value) != 32
            or not any(value)
        ):
            raise ValueError(f"transcript_meta {name} must be a non-zero 32-byte hash")
    num_leaves = _require_uint(
        num_leaves, bits=32, name="transcript_meta num_leaves", positive=True
    )
    if num_leaves != num_steps:
        raise ValueError("transcript_meta num_leaves must equal num_steps")
    if (
        isinstance(scale_log2, bool)
        or not isinstance(scale_log2, int)
        or not 8 <= scale_log2 <= 40
    ):
        raise ValueError("transcript_meta scale_log2 must be an integer in [8, 40]")
    return {
        "training_commitment": bytes(training_commitment),
        "transcript_root": bytes(transcript_root),
        "num_leaves": num_leaves,
        "scale_log2": scale_log2,
    }


def _validate_v2_update_structure(
    v2_update: Any, *, params_id: bytes
) -> dict[str, Any]:
    """Reject malformed V2 replay material before persistence or DP charge."""
    if not isinstance(v2_update, dict):
        raise ValueError("v2_update must be a mapping")
    metadata = v2_update.get("commitment_metadata")
    vector_meta = metadata.get("vector_meta") if isinstance(metadata, dict) else None
    prepared = v2_update.get("prepared_payload")
    values = v2_update.get("quantized_values")
    salts = v2_update.get("salts")
    if (
        not isinstance(metadata, dict)
        or metadata.get("verification_profile") != "V2Sketch"
    ):
        raise ValueError("v2_update must contain V2Sketch commitment metadata")
    if not isinstance(vector_meta, dict):
        raise ValueError("v2_update must contain vector commitment metadata")
    if not isinstance(prepared, dict):
        raise ValueError("v2_update must contain a prepared payload")
    if not isinstance(values, (list, tuple)) or not values:
        raise ValueError("v2_update quantized_values must not be empty")
    coordinate_min = -(1 << (8 * DEFAULT_VECTOR_INT_BYTES - 1))
    coordinate_max = (1 << (8 * DEFAULT_VECTOR_INT_BYTES - 1)) - 1
    if any(
        isinstance(value, bool)
        or not isinstance(value, int)
        or not coordinate_min <= value <= coordinate_max
        for value in values
    ):
        raise ValueError("v2_update coordinates must be signed 128-bit integers")
    if (
        not isinstance(salts, (list, tuple))
        or len(salts) != len(values)
        or any(
            not isinstance(salt, (bytes, bytearray)) or len(salt) != 16
            for salt in salts
        )
    ):
        raise ValueError("v2_update must contain one 16-byte salt per coordinate")

    def exact_bytes(value: Any, *, length: int, name: str) -> bytes:
        if not isinstance(value, (bytes, bytearray)) or len(value) != length:
            raise ValueError(f"v2_update {name} must be exactly {length} bytes")
        return bytes(value)

    update_root = exact_bytes(
        v2_update.get("update_root"), length=32, name="update_root"
    )
    masked_hash = exact_bytes(
        v2_update.get("masked_payload_hash"),
        length=32,
        name="masked_payload_hash",
    )
    exact_bytes(v2_update.get("sketch_seed"), length=32, name="sketch_seed")
    if (
        exact_bytes(metadata.get("update_root"), length=32, name="metadata update_root")
        != update_root
    ):
        raise ValueError("v2_update update_root metadata does not match")
    if (
        exact_bytes(
            metadata.get("masked_payload_hash"),
            length=32,
            name="metadata masked_payload_hash",
        )
        != masked_hash
    ):
        raise ValueError("v2_update masked_payload_hash metadata does not match")
    if exact_bytes(metadata.get("params_id"), length=32, name="params_id") != bytes(
        params_id
    ):
        raise ValueError("v2_update params_id does not match the worker parameters")
    if _require_uint(
        vector_meta.get("vector_len"), bits=64, name="vector_len", positive=True
    ) != len(values):
        raise ValueError("v2_update vector_len does not match its coordinates")
    if (
        _require_uint(
            vector_meta.get("quantization_version"),
            bits=32,
            name="quantization_version",
            positive=True,
        )
        != 1
    ):
        raise ValueError("v2_update uses an unsupported quantization_version")
    chunks = prepared.get("chunks")
    if (
        not isinstance(chunks, (list, tuple))
        or not chunks
        or any(not isinstance(chunk, (bytes, bytearray)) for chunk in chunks)
    ):
        raise ValueError("v2_update prepared payload must contain byte chunks")
    if _require_uint(
        vector_meta.get("chunk_count"), bits=32, name="chunk_count", positive=True
    ) != len(chunks):
        raise ValueError("v2_update chunk_count does not match its prepared payload")
    if (
        _require_uint(
            prepared.get("protocol_version"),
            bits=32,
            name="prepared protocol_version",
            positive=True,
        )
        != PAYLOAD_PROTOCOL_VERSION
    ):
        raise ValueError("v2_update prepared payload protocol version is unsupported")
    if _require_uint(
        prepared.get("vector_length"),
        bits=64,
        name="prepared vector_length",
        positive=True,
    ) != len(values):
        raise ValueError("v2_update prepared vector length does not match")
    if _require_uint(
        prepared.get("total_chunks"),
        bits=32,
        name="prepared total_chunks",
        positive=True,
    ) != len(chunks):
        raise ValueError("v2_update prepared chunk count does not match")
    payload_root = exact_bytes(
        vector_meta.get("payload_root"), length=32, name="payload_root"
    )
    if (
        exact_bytes(
            prepared.get("payload_root"), length=32, name="prepared payload_root"
        )
        != payload_root
    ):
        raise ValueError("v2_update payload_root metadata does not match")
    if (
        exact_bytes(
            prepared.get("masked_payload_hash"),
            length=32,
            name="prepared masked_payload_hash",
        )
        != masked_hash
    ):
        raise ValueError("v2_update prepared masked_payload_hash does not match")
    _normalize_local_transform(v2_update.get("local_transform"))
    return v2_update


@dataclass(slots=True)
class WorkerResult:
    submission_index: int | str
    bundle: CommitmentBundle
    quantized_norm: int
    epoch: int
    num_samples: int
    num_steps: int = 0
    loss: float = 0.0
    v2_update: dict[str, Any] | None = None


class PendingCommitmentRecoveryError(RuntimeError):
    """A retained opening makes re-training this exact round unsafe.

    ``status`` distinguishes a durable pre-submission guard (``prepared``), an
    exact on-chain match (``confirmed``), an unreadable/non-boolean chain
    answer (``unknown``), and a prior submission attempt whose current absence
    cannot exclude mempool/inclusion ambiguity (``ambiguous``).
    """

    def __init__(self, status: str, submission_state: str, message: str) -> None:
        super().__init__(message)
        self.status = str(status)
        self.submission_state = str(submission_state)


# A replay can outlast the ordinary sketch timeout by many blocks. Bound
# the whole wait from the first accepted upload, including stalled chains.
_MAX_REPLAY_SEED_WAIT = 5_400.0


@dataclass(frozen=True)
class _SeedRelease:
    height: int
    deadline: int


def _live_seed_context(chain, task_id, shard_index, epoch, *, check_gate=False):
    """Read the live identity and, when requested, its finalized release."""
    reader = getattr(chain, "get_finalized_receipt_authority", None)
    if shard_index is None or not callable(reader):
        return None
    try:
        state = reader(task_id, shard_index=shard_index)
        if not isinstance(state, dict) or state.get("authority_source") != "live":
            return None
        head = state.get("finalized_head")
        leader = state.get("leader")
        round_id = state.get("round_id")
        attempt = state.get("attempt")
        if (
            type(state.get("task_epoch")) is not int
            or state["task_epoch"] != epoch
            or type(state.get("shard_index")) is not int
            or state["shard_index"] != shard_index
            or type(round_id) is not int
            or not 0 <= round_id < 2**32
            or type(attempt) is not int
            or not 1 <= attempt < 2**32
            or not isinstance(leader, str)
            or not leader
            or not isinstance(head, str)
            or not head
        ):
            return None
        phase = state.get("phase")
        if check_gate:
            if phase not in {"SeedFinalized", "OpeningsVerified"}:
                return None
            pending = chain.get_round_audit_pending(
                task_id, shard_index=shard_index, block_hash=head
            )
            # Both transitions are atomic in the pallet. A missing value,
            # an integer or a contradictory phase cannot extend a wait.
            expected_pending = phase == "SeedFinalized"
            if pending is not expected_pending:
                return None
        elif phase not in {"Open", "CommitClosed", "SeedFinalized"}:
            return None
        release = None
        if check_gate and phase == "OpeningsVerified":
            # Bind the phase deadline and the audit bit to exactly the same
            # finalized header. Never use the best height or a fresh head.
            deadline = state.get("phase_deadline")
            height = chain.get_block_number_at(head)
            if (
                type(height) is not int
                or type(deadline) is not int
                or not 0 < height < deadline < 2**64
            ):
                return None
            release = _SeedRelease(height, deadline)
        return (round_id, attempt, leader), release
    except Exception:  # noqa: BLE001 - unknown state retains the ordinary timeout
        return None


class AggregatorClient:
    _RETRYABLE_GRPC_CODES = (
        frozenset(
            {
                grpc.StatusCode.UNAVAILABLE,
                grpc.StatusCode.DEADLINE_EXCEEDED,
                grpc.StatusCode.RESOURCE_EXHAUSTED,
            }
        )
        if grpc is not None
        else frozenset()
    )

    def __init__(
        self,
        target: str,
        *,
        tls_ca_cert_path: str | None = None,
        secure_agg_protocol: str | None = None,
        rpc_timeout_seconds: float = 10.0,
        max_retries: int = 3,
        initial_backoff_seconds: float = 0.25,
        backoff_multiplier: float = 2.0,
        max_backoff_seconds: float = 2.0,
        session_retention_epochs: int = 2,
        auth_token: str | None = None,
        max_message_bytes: int | None = None,
        threshold_state_dir: str | None = None,
        chain_client: Any | None = None,
        worker_protocol_state: bool = True,
    ) -> None:
        if grpc is None:
            raise ImportError("grpcio is required to use AggregatorClient")
        if type(worker_protocol_state) is not bool:
            raise TypeError("worker_protocol_state must be a boolean")

        self.target = _normalize_grpc_target(target)
        self._secure_agg_protocol = _select_secure_agg_protocol(secure_agg_protocol)
        self._rpc_timeout_seconds = rpc_timeout_seconds
        self._max_retries = max(0, max_retries)
        self._initial_backoff_seconds = max(0.0, initial_backoff_seconds)
        self._backoff_multiplier = max(1.0, backoff_multiplier)
        self._max_backoff_seconds = max(0.0, max_backoff_seconds)
        self._session_retention_epochs = max(1, session_retention_epochs)
        self._sleep = time.sleep
        self._chain_client = chain_client
        self._registration_signers: dict[str, Any] = {}
        production = (
            normalize_deployment_mode(os.getenv("FLCHAIN_DEPLOYMENT_MODE", "local"))
            == "production"
        )
        self._production_mode = production
        self._worker_protocol_state = worker_protocol_state
        production_worker = production and worker_protocol_state
        self._threshold_unmask_enabled = worker_protocol_state and (
            production or os.getenv("FLCHAIN_THRESHOLD_UNMASK", "0").strip() == "1"
        )
        configured_threshold_root = (
            str(threshold_state_dir)
            if threshold_state_dir
            else (os.getenv("FLCHAIN_THRESHOLD_UNMASK_STATE_DIR", "").strip() or None)
        )
        self._threshold_state_root = (
            configured_threshold_root if worker_protocol_state else None
        )
        if production_worker and not self._threshold_state_root:
            raise RuntimeError(
                "FLCHAIN_THRESHOLD_UNMASK_STATE_DIR is required in production"
            )
        if (
            production_worker
            and self._threshold_state_root
            and not os.path.isabs(self._threshold_state_root)
        ):
            raise RuntimeError(
                "FLCHAIN_THRESHOLD_UNMASK_STATE_DIR must be absolute in production"
            )
        receipt_dir = os.getenv("FLCHAIN_RECEIPT_DIR", "").strip()
        if production_worker and not receipt_dir:
            raise RuntimeError("FLCHAIN_RECEIPT_DIR is required in production")
        if production_worker and not os.path.isabs(receipt_dir):
            raise RuntimeError("FLCHAIN_RECEIPT_DIR must be absolute in production")
        if (
            production_worker
            and self._threshold_state_root
            and os.path.realpath(os.path.abspath(receipt_dir))
            == os.path.realpath(os.path.abspath(self._threshold_state_root))
        ):
            raise RuntimeError(
                "FLCHAIN_RECEIPT_DIR and FLCHAIN_THRESHOLD_UNMASK_STATE_DIR "
                "must be distinct private directories"
            )
        if production_worker:
            for reader_name, description in (
                (
                    "get_finalized_threshold_unmask_plan",
                    "GRANDPA-finalized plan reader",
                ),
                ("get_task_shard_workers", "finalized shard-assignment reader"),
                ("get_finalized_round", "GRANDPA-finalized round reader"),
                (
                    "get_finalized_receipt_authority",
                    "atomic GRANDPA-finalized completion authority reader",
                ),
                ("proof_worker_bytes", "worker account identity reader"),
                ("account_pubkey", "aggregator account identity reader"),
                (
                    "is_task_epoch_settled",
                    "GRANDPA-finalized task settlement reader",
                ),
            ):
                if not callable(getattr(chain_client, reader_name, None)):
                    raise RuntimeError(
                        "production threshold unmasking requires an independent "
                        + description
                    )
        self._threshold_stores: dict[str, ThresholdUnmaskStateStore] = {}
        self._threshold_identity_keys: dict[str, tuple[bytes, bytes]] = {}
        self._threshold_mask_keys: dict[
            tuple[str, int, int, int], tuple[object, bytes]
        ] = {}
        self._threshold_relay_keys: dict[tuple[str, int, int, int], RelayKeyPair] = {}
        self._threshold_rounds: dict[tuple[str, int, int, int], dict[str, Any]] = {}
        self._dh_keypairs_by_epoch: dict[tuple[str, int], tuple[object, bytes]] = {}
        self._peer_public_keys_by_epoch: dict[tuple[str, int], dict[str, bytes]] = {}
        self._unmask_openings_by_round: dict[tuple[int, int], dict[str, bytes]] = {}
        # Signed receipts: ordinary protocol-5 chunk ACKs occupy a bounded
        # transport FIFO; protocol-6 full-payload completion evidence is
        # settlement-gated and never evicted by that FIFO bound.
        self._receipt_store = None
        if receipt_dir and worker_protocol_state:
            from .receipts import ReceiptStore

            self._receipt_store = ReceiptStore(
                receipt_dir,
                max_records=int(os.getenv("FLCHAIN_RECEIPT_MAX_RECORDS", "10000")),
            )
        effective_auth_token = auth_token or os.getenv("AGGREGATOR_AUTH_TOKEN")
        self._auth_metadata = (
            (("authorization", f"Bearer {effective_auth_token}"),)
            if effective_auth_token
            else None
        )
        max_message_bytes = max_message_bytes or int(
            os.getenv("AGGREGATOR_MAX_GRPC_MESSAGE_BYTES", str(4 * 1024 * 1024))
        )
        channel_options = [
            ("grpc.max_receive_message_length", max_message_bytes),
            ("grpc.max_send_message_length", max_message_bytes),
        ]
        if tls_ca_cert_path:
            with open(tls_ca_cert_path, "rb") as f:
                ca_cert = f.read()
            credentials = grpc.ssl_channel_credentials(root_certificates=ca_cert)
            self._channel = grpc.secure_channel(
                self.target, credentials, options=channel_options
            )
        else:
            if not _allow_insecure_grpc_target(self.target):
                raise RuntimeError(
                    "plain gRPC may only connect to loopback unless "
                    "FLCHAIN_ALLOW_INSECURE_GRPC=1 or AGGREGATOR_CA_CERT_PATH is set"
                )
            self._channel = grpc.insecure_channel(self.target, options=channel_options)
        self._stub = worker_pb2_grpc.WorkerServiceStub(self._channel)
        # M6 streaming data plane (FLCHAIN_STREAMING=1): versioned service,
        # unary SubmitGradientChunk stays the default transport.
        self._dataplane_stub = worker_pb2_grpc.WorkerDataPlaneV2Stub(self._channel)

    def register_worker(
        self,
        worker_id: str,
        epoch: int,
        *,
        chain_pubkey: bytes = b"",
        chain_shard_index: int | None = None,
        registration_signer: Any | None = None,
        gpu_memory_gb: int = 16,
        bandwidth_mbps: int = 1_000,
        reliability_bps: int = 9_500,
        max_concurrent_shards: int = 1,
    ):
        self._cleanup_session_state(epoch)
        request = worker_pb2.WorkerRegisterRequest(
            worker_id=worker_id,
            epoch=epoch,
            chain_pubkey=bytes(chain_pubkey),
            capability=flchain_pb2.WorkerCapability(
                worker_id=worker_id,
                gpu_memory_gb=gpu_memory_gb,
                bandwidth_mbps=bandwidth_mbps,
                reliability_bps=reliability_bps,
                max_concurrent_shards=max_concurrent_shards,
                active=True,
            ),
        )
        if chain_shard_index is not None:
            # Declare the shard the worker will ACTUALLY use (on-chain
            # scheduler's assignment), so the aggregator's coordination
            # checks expect it instead of its own registration-order guess.
            request.chain_shard_index = int(chain_shard_index)
        if len(request.chain_pubkey) == 32:
            signer = registration_signer or getattr(
                self._chain_client, "sign_audit_reveal", None
            )
            if callable(signer):
                request.registration_signature = bytes(
                    signer(worker_registration_digest(request))
                )
        response = self._call_with_retry(
            "register_worker",
            lambda: self._stub.Register(
                request,
                **self._rpc_call_kwargs(),
            ),
        )
        if registration_signer is not None:
            self._registration_signers[worker_id] = registration_signer
        if self._secure_agg_protocol == "dh" and not self._threshold_unmask_enabled:
            self.share_key(worker_id, epoch)
        return response

    def wait_until_ready(self, timeout: float = 30.0):
        deadline = time.monotonic() + timeout
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise TimeoutError(f"Timed out waiting for aggregator at {self.target}")
            try:
                grpc.channel_ready_future(self._channel).result(
                    timeout=min(remaining, self._rpc_timeout_seconds),
                )
                return True
            except grpc.FutureTimeoutError:
                continue

    @property
    def secure_agg_protocol(self) -> str:
        return self._secure_agg_protocol

    @property
    def threshold_unmask_enabled(self) -> bool:
        return self._threshold_unmask_enabled

    def _threshold_store(self, worker_id: str) -> ThresholdUnmaskStateStore | None:
        if not self._threshold_state_root:
            return None
        store = self._threshold_stores.get(worker_id)
        if store is not None:
            return store
        safe_id = hashlib.sha256(worker_id.encode("utf-8")).hexdigest()[:32]
        store = ThresholdUnmaskStateStore(
            os.path.join(self._threshold_state_root, safe_id)
        )
        try:
            store.load()
        except ThresholdUnmaskStateError as exc:
            if "missing" not in str(exc).lower():
                raise
            store.initialize()
        self._threshold_stores[worker_id] = store
        return store

    def _threshold_identity_keypair(self, worker_id: str) -> tuple[bytes, bytes]:
        cached = self._threshold_identity_keys.get(worker_id)
        if cached is not None:
            return cached
        if _rust_privacy is None or not hasattr(
            _rust_privacy, "generate_identity_keypair"
        ):
            raise RuntimeError(
                "threshold unmasking requires the flchain_privacy identity backend"
            )
        store = self._threshold_store(worker_id)
        if store is not None:
            keys = store.load().keys
            signing = keys.get("identity-signing-key")
            public = keys.get("identity-public-key")
            if signing is not None or public is not None:
                if signing is None or public is None:
                    raise ThresholdUnmaskStateError(
                        "threshold identity keypair is incomplete"
                    )
                if bytes(_rust_privacy.identity_public_key(signing)) != public:
                    raise ThresholdUnmaskStateError(
                        "threshold identity keypair does not match"
                    )
                cached = (bytes(signing), bytes(public))
                self._threshold_identity_keys[worker_id] = cached
                return cached
        signing, public = _rust_privacy.generate_identity_keypair()
        cached = (bytes(signing), bytes(public))
        if store is not None:
            store.put_keys(
                {
                    "identity-signing-key": cached[0],
                    "identity-public-key": cached[1],
                }
            )
        self._threshold_identity_keys[worker_id] = cached
        return cached

    def _ensure_dh_keypair(
        self, epoch: int, worker_id: str | None = None
    ) -> tuple[object, bytes]:
        worker_key = str(worker_id or "")
        if self._threshold_unmask_enabled and not worker_key:
            raise ValueError("worker_id is required for threshold DH state")
        cache_key = (worker_key, int(epoch))
        keypair = self._dh_keypairs_by_epoch.get(cache_key)
        if keypair is None:
            store = self._threshold_store(worker_key) if worker_key else None
            private_name = f"mask-private-{int(epoch)}"
            public_name = f"mask-public-{int(epoch)}"
            if self._threshold_unmask_enabled and store is not None:
                keys = store.load().keys
                private_raw = keys.get(private_name)
                public_raw = keys.get(public_name)
                if private_raw is not None or public_raw is not None:
                    if private_raw is None or public_raw is None:
                        raise ThresholdUnmaskStateError(
                            "persisted threshold mask keypair is incomplete"
                        )
                    from cryptography.hazmat.primitives.asymmetric.x25519 import (
                        X25519PrivateKey,
                    )

                    private = X25519PrivateKey.from_private_bytes(private_raw)
                    if DHMaskingProtocol.public_key_bytes(private) != public_raw:
                        raise ThresholdUnmaskStateError(
                            "persisted threshold mask keypair does not match"
                        )
                    keypair = (private, bytes(public_raw))
            if keypair is None:
                keypair = DHMaskingProtocol.generate_keypair()
                if self._threshold_unmask_enabled and store is not None:
                    store.put_keys(
                        {
                            private_name: DHMaskingProtocol.raw_private_bytes(
                                keypair[0]
                            ),
                            public_name: bytes(keypair[1]),
                        }
                    )
            self._dh_keypairs_by_epoch[cache_key] = keypair
        return keypair

    def _threshold_mask_keypair(
        self,
        worker_id: str,
        task_id: int,
        epoch: int,
        shard_index: int,
    ) -> tuple[object, bytes]:
        """Return the masking key isolated to one committed contribution."""

        cache_key = (
            str(worker_id),
            int(task_id),
            int(epoch),
            int(shard_index),
        )
        cached = self._threshold_mask_keys.get(cache_key)
        if cached is not None:
            return cached
        store = self._threshold_store(worker_id)
        suffix = f"{int(task_id)}-{int(epoch)}-{int(shard_index)}"
        private_name = f"mask-private-context-{suffix}"
        public_name = f"mask-public-context-{suffix}"
        keypair = None
        if store is not None:
            keys = store.load().keys
            private_raw = keys.get(private_name)
            public_raw = keys.get(public_name)
            if private_raw is not None or public_raw is not None:
                if private_raw is None or public_raw is None:
                    raise ThresholdUnmaskStateError(
                        "persisted contribution masking keypair is incomplete"
                    )
                from cryptography.hazmat.primitives.asymmetric.x25519 import (
                    X25519PrivateKey,
                )

                private = X25519PrivateKey.from_private_bytes(private_raw)
                if DHMaskingProtocol.public_key_bytes(private) != public_raw:
                    raise ThresholdUnmaskStateError(
                        "persisted contribution masking keypair does not match"
                    )
                keypair = (private, bytes(public_raw))
        if keypair is None:
            keypair = DHMaskingProtocol.generate_keypair()
            if store is not None:
                store.put_keys(
                    {
                        private_name: DHMaskingProtocol.raw_private_bytes(keypair[0]),
                        public_name: bytes(keypair[1]),
                    }
                )
        self._threshold_mask_keys[cache_key] = keypair
        return keypair

    def share_key(self, worker_id: str, epoch: int) -> dict[str, bytes]:
        if self._secure_agg_protocol != "dh":
            return {}

        self._cleanup_session_state(epoch)
        _, public_key = self._ensure_dh_keypair(epoch, worker_id)
        request = worker_pb2.KeyShareRequest(
            worker_id=worker_id,
            epoch=epoch,
            dh_public_key=public_key,
        )
        response = self._call_with_retry(
            "share_key",
            lambda: self._stub.ShareKey(
                request,
                **self._rpc_call_kwargs(),
            ),
        )
        peer_keys = dict(response.peer_public_keys)
        self._peer_public_keys_by_epoch[(worker_id, int(epoch))] = peer_keys
        return peer_keys

    def _threshold_relay_keypair(
        self,
        worker_id: str,
        task_id: int,
        epoch: int,
        shard_index: int,
        mask_private_key: object,
    ) -> RelayKeyPair:
        cache_key = (
            worker_id,
            int(task_id),
            int(epoch),
            int(shard_index),
        )
        cached = self._threshold_relay_keys.get(cache_key)
        if cached is not None:
            return cached
        mask_raw = DHMaskingProtocol.raw_private_bytes(mask_private_key)
        store = self._threshold_store(worker_id)
        suffix = f"{int(task_id)}-{int(epoch)}-{int(shard_index)}"
        private_name = f"relay-private-context-{suffix}"
        public_name = f"relay-public-context-{suffix}"
        if store is not None:
            keys = store.load().keys
            private_raw = keys.get(private_name)
            public_raw = keys.get(public_name)
            if private_raw is not None or public_raw is not None:
                if private_raw is None or public_raw is None:
                    raise ThresholdUnmaskStateError(
                        "persisted threshold relay keypair is incomplete"
                    )
                relay = RelayKeyPair.from_private(
                    private_raw, mask_private_key=mask_raw
                )
                if relay.public_key != public_raw:
                    raise ThresholdUnmaskStateError(
                        "persisted threshold relay keypair does not match"
                    )
                self._threshold_relay_keys[cache_key] = relay
                return relay
        relay = RelayKeyPair.generate(mask_private_key=mask_raw)
        if store is not None:
            store.put_keys(
                {
                    private_name: relay.private_key,
                    public_name: relay.public_key,
                }
            )
        self._threshold_relay_keys[cache_key] = relay
        return relay

    def _threshold_chain_fields(
        self, task_id: int, shard_index: int
    ) -> tuple[bytes, int, int]:
        chain = self._chain_client
        if chain is None:
            return (
                hashlib.sha256(b"FLCHAIN-LOCAL-GENESIS\x00").digest(),
                0,
                0,
            )
        genesis_reader = getattr(chain, "get_genesis_hash", None)
        if not callable(genesis_reader):
            raise RuntimeError("chain client cannot resolve the genesis hash")
        genesis_hash = bytes(genesis_reader())
        if len(genesis_hash) != 32:
            raise RuntimeError("chain client returned a malformed genesis hash")
        round_reader = getattr(chain, "get_finalized_round", None)
        if not callable(round_reader) and not self._production_mode:
            round_reader = getattr(chain, "get_round", None)
        if not callable(round_reader):
            raise RuntimeError(
                "chain client cannot resolve a GRANDPA-finalized aggregation round"
            )
        try:
            round_state = round_reader(int(task_id), shard_index=int(shard_index))
        except TypeError:
            round_state = round_reader(int(task_id))
        if not round_state:
            raise RuntimeError("chain has not opened the aggregation round")
        return (
            genesis_hash,
            int(round_state.get("round_id", 0)),
            int(round_state.get("attempt", 0)),
        )

    def _threshold_plan_matches_finalized_chain(
        self, round_state: dict[str, Any], plan: Any
    ) -> bool:
        """Independently authorize a release plan from finalized chain state.

        The aggregator is only an opaque share relay and must not be the trust
        root for deciding which of a dealer's two secrets holders disclose.
        ``False`` means the worker's finalized view has not reached the plan
        yet; malformed or contradictory finalized state fails closed.
        """

        resolver = getattr(
            self._chain_client, "get_finalized_threshold_unmask_plan", None
        )
        if not callable(resolver):
            if self._production_mode:
                raise RuntimeError(
                    "production worker has no finalized threshold-plan reader"
                )
            return True

        context = round_state["context"]
        release_chain_round_id = int(plan.release_chain_round_id)
        release_attempt = int(plan.release_attempt)
        if not (0 <= release_chain_round_id < 2**32) or not (
            0 <= release_attempt < 2**32
        ):
            raise RuntimeError("aggregator threshold plan release attempt is malformed")
        aggregator_finality_reference = bytes(plan.finality_reference)
        if len(aggregator_finality_reference) != 32:
            raise RuntimeError(
                "aggregator threshold plan has a malformed finality reference"
            )
        raw = resolver(
            int(context.task_id),
            shard_index=int(context.shard_id),
            round_id=release_chain_round_id,
            attempt=release_attempt,
            finality_reference=aggregator_finality_reference,
        )
        if raw is None:
            return False
        if not isinstance(raw, dict):
            raise RuntimeError("finalized threshold plan has an invalid shape")
        finality_reference = bytes(raw.get("finality_reference", b""))
        if len(finality_reference) != 32:
            raise RuntimeError(
                "finalized threshold plan has a malformed finality reference"
            )
        if (
            int(raw.get("round_id", release_chain_round_id)),
            int(raw.get("attempt", release_attempt)),
        ) != (release_chain_round_id, release_attempt):
            raise RuntimeError(
                "finalized threshold plan resolved a different release attempt"
            )

        participants = round_state["participants_by_id"]
        account_to_worker: dict[bytes, str] = {}
        for worker_id, participant in participants.items():
            chain_key = bytes(participant["chain_pubkey"])
            if len(chain_key) != 32:
                raise RuntimeError(
                    "frozen threshold participant has no AccountId32 binding"
                )
            if chain_key in account_to_worker:
                raise RuntimeError(
                    "frozen threshold cohort contains a duplicate chain identity"
                )
            account_to_worker[chain_key] = str(worker_id)

        raw_survivors = raw.get("survivors")
        if not isinstance(raw_survivors, (list, tuple, set)):
            raise RuntimeError("finalized threshold participant set is malformed")
        try:
            finalized_account_list = [
                _account_identity_bytes(account) for account in raw_survivors
            ]
        except (TypeError, ValueError) as exc:
            raise RuntimeError(
                "finalized threshold participant set is malformed"
            ) from exc
        if not finalized_account_list or len(finalized_account_list) != len(
            set(finalized_account_list)
        ):
            raise RuntimeError(
                "finalized threshold participant set is empty or duplicated"
            )
        finalized_accounts = set(finalized_account_list)
        unknown = finalized_accounts - set(account_to_worker)
        if unknown:
            raise RuntimeError(
                "finalized threshold plan contains an account outside the frozen cohort"
            )
        expected_survivors = {
            account_to_worker[account] for account in finalized_accounts
        }
        cohort = set(participants)
        expected_dropped = cohort - expected_survivors
        min_survivors = minimum_release_survivors(
            len(cohort), int(round_state["threshold"])
        )
        if len(expected_survivors) < min_survivors:
            raise RuntimeError("finalized threshold plan is below the survivor quorum")

        returned_survivor_list = [str(value) for value in plan.survivor_worker_ids]
        returned_dropped_list = [str(value) for value in plan.dropped_worker_ids]
        if len(returned_survivor_list) != len(set(returned_survivor_list)) or len(
            returned_dropped_list
        ) != len(set(returned_dropped_list)):
            raise RuntimeError("aggregator threshold plan contains duplicate workers")
        returned_survivors = set(returned_survivor_list)
        returned_dropped = set(returned_dropped_list)
        if (
            returned_survivors != expected_survivors
            or returned_dropped != expected_dropped
        ):
            raise RuntimeError(
                "aggregator threshold plan contradicts the finalized participant set"
            )
        if not hmac.compare_digest(bytes(plan.finality_reference), finality_reference):
            raise RuntimeError(
                "aggregator threshold plan uses a different finality reference"
            )
        expected_hash = _threshold_plan_hash(
            round_state,
            expected_survivors,
            expected_dropped,
            finality_reference,
            release_chain_round_id,
            release_attempt,
        )
        if not hmac.compare_digest(bytes(plan.plan_hash), expected_hash):
            raise RuntimeError("aggregator threshold plan hash is invalid")
        return True

    def prepare_threshold_unmask(
        self,
        *,
        worker_id: str,
        task_id: int,
        epoch: int,
        shard_index: int,
        timeout: float = 60.0,
        poll_interval: float = 0.2,
    ) -> dict[str, Any]:
        """Complete the v6 key/share ACK barrier for one frozen cohort."""

        if not self._threshold_unmask_enabled:
            raise RuntimeError("threshold unmasking is not enabled")
        if _rust_privacy is None or not all(
            hasattr(_rust_privacy, name)
            for name in (
                "shamir_split_key",
                "sign_key_share_v2",
                "verify_key_share_v2",
            )
        ):
            raise RuntimeError(
                "threshold unmasking requires the protocol-v6 Rust privacy backend"
            )
        self._cleanup_session_state(epoch)
        genesis_hash, chain_round_id, attempt = self._threshold_chain_fields(
            task_id, shard_index
        )
        mask_private, mask_public = self._threshold_mask_keypair(
            worker_id, task_id, epoch, shard_index
        )
        mask_private_raw = DHMaskingProtocol.raw_private_bytes(mask_private)
        identity_signing, identity_public = self._threshold_identity_keypair(worker_id)
        relay = self._threshold_relay_keypair(
            worker_id, task_id, epoch, shard_index, mask_private
        )
        cache_key = (
            worker_id,
            int(task_id),
            int(epoch),
            int(shard_index),
        )

        store = self._threshold_store(worker_id)
        setup_seed_name = (
            f"self-mask-seed-setup-{int(epoch)}-{int(task_id)}-{int(shard_index)}"
        )
        self_seed = (
            store.load().keys.get(setup_seed_name) if store is not None else None
        )
        if self_seed is None:
            self_seed = secrets.token_bytes(32)
            if store is not None:
                store.put_key(setup_seed_name, self_seed)
        if len(self_seed) != 32:
            raise ThresholdUnmaskStateError("persisted self-mask seed is malformed")
        self_seed = bytes(self_seed)
        self_mask_commitment = _threshold_self_mask_commitment(self_seed)
        deadline = time.monotonic() + max(0.0, float(timeout))
        response = None
        while True:
            request = worker_pb2.PrepareThresholdUnmaskRequest(
                worker_id=worker_id,
                task_id=int(task_id),
                epoch=int(epoch),
                shard_index=int(shard_index),
                protocol_version=THRESHOLD_UNMASK_PROTOCOL_VERSION,
                dh_public_key=bytes(mask_public),
                identity_public_key=bytes(identity_public),
                relay_public_key=bytes(relay.public_key),
                genesis_hash=bytes(genesis_hash),
                chain_round_id=int(chain_round_id),
                attempt=int(attempt),
                self_mask_commitment=self_mask_commitment,
            )
            signer = getattr(self._chain_client, "sign_audit_reveal", None)
            if callable(signer):
                request.key_binding_signature = bytes(
                    signer(_threshold_key_binding_digest(request))
                )
            try:
                response = self._call_with_retry(
                    "prepare_threshold_unmask",
                    lambda request=request: self._stub.PrepareThresholdUnmask(
                        request, **self._rpc_call_kwargs()
                    ),
                )
            except grpc.RpcError as exc:
                # The aggregator re-polls its finalized authority on an
                # interval, so right after a round opens its view and ours
                # can differ by one refresh. Nothing was recorded for this
                # rejected request: re-read our finalized view and retry
                # within the setup deadline rather than discarding the
                # already-trained round.
                if (
                    not _is_finalized_authority_skew(exc)
                    or time.monotonic() >= deadline
                ):
                    raise
                self._sleep(max(0.01, float(poll_interval)))
                genesis_hash, chain_round_id, attempt = self._threshold_chain_fields(
                    task_id, shard_index
                )
                continue
            if response.ready:
                break
            if time.monotonic() >= deadline:
                raise TimeoutError(
                    f"timed out waiting for threshold key roster: {response.message}"
                )
            self._sleep(max(0.01, float(poll_interval)))

        if int(response.protocol_version) != THRESHOLD_UNMASK_PROTOCOL_VERSION:
            raise RuntimeError("aggregator returned an unsupported threshold protocol")
        setup_chain_round_id = int(response.setup_chain_round_id)
        setup_attempt = int(response.setup_attempt)
        participants = [
            {
                "worker_id": str(entry.worker_id),
                "holder_id": int(entry.holder_id),
                "dh_public_key": bytes(entry.dh_public_key),
                "identity_public_key": bytes(entry.identity_public_key),
                "relay_public_key": bytes(entry.relay_public_key),
                "chain_pubkey": bytes(entry.chain_pubkey),
                "key_binding_signature": bytes(entry.key_binding_signature),
                "self_mask_commitment": bytes(entry.self_mask_commitment),
            }
            for entry in response.participants
        ]
        if len(participants) < 3 or len(participants) > 255:
            raise RuntimeError("aggregator returned an invalid threshold cohort size")
        if [item["worker_id"] for item in participants] != sorted(
            item["worker_id"] for item in participants
        ):
            raise RuntimeError("threshold participant roster is not canonical")
        if [item["holder_id"] for item in participants] != list(
            range(1, len(participants) + 1)
        ):
            raise RuntimeError("threshold holder identifiers are not canonical")
        for participant in participants:
            for field in (
                "dh_public_key",
                "identity_public_key",
                "relay_public_key",
                "self_mask_commitment",
            ):
                if len(participant[field]) != 32:
                    raise RuntimeError(f"threshold participant {field} is malformed")
            chain_pubkey = bytes(participant["chain_pubkey"])
            signature = bytes(participant["key_binding_signature"])
            if len(chain_pubkey) == 32:
                if len(signature) != 64:
                    raise RuntimeError(
                        "threshold participant key-binding signature is malformed"
                    )
                signed_setup = worker_pb2.PrepareThresholdUnmaskRequest(
                    worker_id=participant["worker_id"],
                    task_id=int(task_id),
                    epoch=int(epoch),
                    shard_index=int(shard_index),
                    protocol_version=THRESHOLD_UNMASK_PROTOCOL_VERSION,
                    dh_public_key=participant["dh_public_key"],
                    identity_public_key=participant["identity_public_key"],
                    relay_public_key=participant["relay_public_key"],
                    genesis_hash=bytes(genesis_hash),
                    chain_round_id=setup_chain_round_id,
                    attempt=setup_attempt,
                    self_mask_commitment=participant["self_mask_commitment"],
                )
                if not _verify_threshold_chain_signature(
                    chain_pubkey,
                    _threshold_key_binding_digest(signed_setup),
                    signature,
                ):
                    raise RuntimeError(
                        "threshold participant key bundle has an invalid chain signature"
                    )
            elif self._production_mode:
                raise RuntimeError(
                    "threshold participant has no AccountId32 key binding"
                )

        if self._production_mode:
            assignment_reader = getattr(
                self._chain_client, "get_task_shard_workers", None
            )
            assigned = assignment_reader(int(task_id), int(shard_index))
            if assigned is None:
                raise RuntimeError(
                    "finalized shard assignment is unavailable for threshold setup"
                )
            expected_accounts = {
                _account_identity_bytes(account) for account in assigned
            }
            roster_accounts = {
                bytes(participant["chain_pubkey"]) for participant in participants
            }
            if roster_accounts != expected_accounts:
                raise RuntimeError(
                    "aggregator threshold roster contradicts the finalized shard assignment"
                )
        participants_by_id = {item["worker_id"]: item for item in participants}
        own = participants_by_id.get(worker_id)
        if own is None:
            raise RuntimeError("worker is missing from the frozen threshold roster")
        if (
            own["dh_public_key"] != bytes(mask_public)
            or own["identity_public_key"] != bytes(identity_public)
            or own["relay_public_key"] != bytes(relay.public_key)
            or own["self_mask_commitment"] != self_mask_commitment
        ):
            raise RuntimeError(
                "aggregator changed the worker's signed threshold key/seed commitment"
            )
        threshold = int(response.threshold)
        if threshold < 2 or threshold > len(participants) - 1:
            raise RuntimeError("aggregator returned an invalid threshold")
        expected_cohort_hash = _threshold_cohort_hash(
            task_id=int(task_id),
            epoch=int(epoch),
            shard_index=int(shard_index),
            chain_round_id=setup_chain_round_id,
            attempt=setup_attempt,
            genesis_hash=genesis_hash,
            participants=participants,
            threshold=threshold,
        )
        if not hmac.compare_digest(expected_cohort_hash, bytes(response.cohort_hash)):
            raise RuntimeError("aggregator returned a forged threshold cohort hash")
        expected_context_id = (
            int.from_bytes(expected_cohort_hash[:8], "big")
            or int.from_bytes(expected_cohort_hash[8:16], "big")
            or 1
        )
        if int(response.context_id) != expected_context_id:
            raise RuntimeError("aggregator returned a malformed threshold context id")
        transport_context = UnmaskRoundContext(
            protocol_version=THRESHOLD_UNMASK_PROTOCOL_VERSION,
            genesis_hash=genesis_hash,
            task_id=int(task_id),
            epoch=int(epoch),
            shard_id=int(shard_index),
            chain_round=setup_chain_round_id,
            attempt=setup_attempt,
            cohort=tuple(item["worker_id"] for item in participants),
        )
        existing_round = self._threshold_rounds.get(cache_key)
        if existing_round is not None and (
            int(existing_round["context_id"]) != int(response.context_id)
            or not hmac.compare_digest(
                bytes(existing_round["cohort_hash"]), expected_cohort_hash
            )
            or int(existing_round["context"].chain_round) != setup_chain_round_id
            or int(existing_round["context"].attempt) != setup_attempt
        ):
            raise ThresholdUnmaskStateError(
                "threshold contribution is already bound to another unmask context"
            )
        if store is not None:
            # This uniqueness guard is durable before any Shamir split or
            # envelope persistence. A later leader/attempt cannot authorize an
            # opposite secret class under a second context for this same
            # committed contribution.
            store.bind_contribution(
                task_id=int(task_id),
                epoch=int(epoch),
                shard_id=int(shard_index),
                context_id=int(response.context_id),
                cohort_hash=expected_cohort_hash,
                setup_chain_round_id=setup_chain_round_id,
                setup_attempt=setup_attempt,
            )
        round_state: dict[str, Any] = {
            "context": transport_context,
            "context_id": int(response.context_id),
            "cohort_hash": expected_cohort_hash,
            "threshold": threshold,
            "participants": participants,
            "participants_by_id": participants_by_id,
            "mask_private": mask_private_raw,
            "mask_public": bytes(mask_public),
            "identity_signing": bytes(identity_signing),
            "identity_public": bytes(identity_public),
            "relay": relay,
            "self_seed": self_seed,
            "received": {},
            "barrier_ready": False,
        }
        self._threshold_rounds[cache_key] = round_state

        if store is not None:
            store.put_keys(
                {
                    f"round-epoch-{int(response.context_id)}": int(epoch).to_bytes(
                        4, "big"
                    ),
                    f"round-contribution-{int(response.context_id)}": int(
                        task_id
                    ).to_bytes(8, "big")
                    + int(epoch).to_bytes(4, "big")
                    + int(shard_index).to_bytes(4, "big"),
                    f"self-mask-seed-{int(response.context_id)}": self_seed,
                }
            )

        holder_ids = [
            item["holder_id"] for item in participants if item["worker_id"] != worker_id
        ]
        secret_material = (
            (
                int(worker_pb2.PAIRWISE_DH_SK),
                SecretKind.PAIRWISE_MASK_KEY,
                mask_private_raw,
            ),
            (
                int(worker_pb2.SELF_MASK_SEED),
                SecretKind.SELF_MASK_SEED,
                bytes(self_seed),
            ),
        )
        stored_envelopes = store.load().envelopes if store is not None else {}
        expected_envelope_ids = {
            f"out-{int(response.context_id)}-{holder_worker_id}-{proto_kind}"
            for proto_kind, _transport_kind, _secret in secret_material
            for holder_worker_id in participants_by_id
            if holder_worker_id != worker_id
        }
        retained_batch = {
            entry_id: stored_envelopes[entry_id]
            for entry_id in expected_envelope_ids
            if entry_id in stored_envelopes
        }
        if retained_batch and set(retained_batch) != expected_envelope_ids:
            # Pre-fix journals could contain a prefix from one random Shamir
            # polynomial. Generating the missing suffix after restart would
            # mix polynomials and make threshold reconstruction impossible.
            raise ThresholdUnmaskStateError(
                "persisted outgoing threshold envelope batch is incomplete"
            )
        if not retained_batch:
            generated_batch: dict[str, Any] = {}
            for proto_kind, transport_kind, secret in secret_material:
                unsigned = _rust_privacy.shamir_split_key(secret, threshold, holder_ids)
                by_holder = {int(entry["holder_id"]): entry for entry in unsigned}
                share_context = _threshold_share_context(
                    round_state, worker_id, proto_kind
                )
                for holder_worker_id, holder in participants_by_id.items():
                    if holder_worker_id == worker_id:
                        continue
                    share = bytes(by_holder[int(holder["holder_id"])]["share"])
                    share_payload = _threshold_share_payload(
                        round_state, holder_worker_id, share
                    )
                    signature = bytes(
                        _rust_privacy.sign_key_share_v2(
                            identity_signing, share_context, share_payload
                        )
                    )
                    plaintext = share + signature
                    envelope_entry_id = (
                        f"out-{int(response.context_id)}-"
                        f"{holder_worker_id}-{proto_kind}"
                    )
                    generated_batch[envelope_entry_id] = encrypt_share(
                        plaintext,
                        context=transport_context,
                        plan_hash=expected_cohort_hash,
                        dealer_id=worker_id,
                        holder_id=holder_worker_id,
                        holder_share_id=int(holder["holder_id"]),
                        secret_kind=transport_kind,
                        threshold=threshold,
                        dealer_relay_private_key=relay.private_key,
                        holder_relay_public_key=holder["relay_public_key"],
                    )
            if set(generated_batch) != expected_envelope_ids:
                raise RuntimeError("generated threshold envelope batch is incomplete")
            if store is not None:
                # Both secret classes and every holder become durable in one
                # state-file replacement before the first relay RPC.
                store.put_envelopes(generated_batch)
            retained_batch = generated_batch

        uploads = []
        for proto_kind, _transport_kind, _secret in secret_material:
            for holder_worker_id, holder in participants_by_id.items():
                if holder_worker_id == worker_id:
                    continue
                envelope_entry_id = (
                    f"out-{int(response.context_id)}-{holder_worker_id}-{proto_kind}"
                )
                envelope = retained_batch[envelope_entry_id]
                uploads.append(
                    worker_pb2.EncryptedThresholdShare(
                        dealer_worker_id=worker_id,
                        holder_worker_id=holder_worker_id,
                        holder_id=int(holder["holder_id"]),
                        secret_kind=proto_kind,
                        nonce=envelope.nonce,
                        ciphertext=envelope.to_bytes(),
                        envelope_hash=envelope_hash_bytes(envelope),
                    )
                )
        round_state["uploads"] = uploads

        acknowledged: set[bytes] = set()
        sent_uploads = False
        while True:
            exchange_request = worker_pb2.ExchangeThresholdSharesRequest(
                worker_id=worker_id,
                task_id=int(task_id),
                epoch=int(epoch),
                shard_index=int(shard_index),
                protocol_version=THRESHOLD_UNMASK_PROTOCOL_VERSION,
                context_id=int(response.context_id),
                uploads=[] if sent_uploads else uploads,
                fetch_pending=True,
                persisted_envelope_hashes=sorted(acknowledged),
            )
            if callable(signer):
                exchange_request.request_signature = bytes(
                    signer(
                        _threshold_exchange_digest(
                            exchange_request, expected_cohort_hash
                        )
                    )
                )
            elif self._production_mode:
                raise RuntimeError(
                    "production threshold exchange requires a chain identity signer"
                )
            exchange = self._call_with_retry(
                "exchange_threshold_shares",
                lambda exchange_request=exchange_request: (
                    self._stub.ExchangeThresholdShares(
                        exchange_request, **self._rpc_call_kwargs()
                    )
                ),
            )
            sent_uploads = True
            for relayed in exchange.shares_for_holder:
                envelope = envelope_from_relay_bytes(
                    bytes(relayed.ciphertext),
                    expected_hash=bytes(relayed.envelope_hash),
                    expected_nonce=bytes(relayed.nonce),
                )
                dealer_id = str(relayed.dealer_worker_id)
                proto_kind = int(relayed.secret_kind)
                transport_kind = (
                    SecretKind.PAIRWISE_MASK_KEY
                    if proto_kind == int(worker_pb2.PAIRWISE_DH_SK)
                    else SecretKind.SELF_MASK_SEED
                )
                dealer = participants_by_id.get(dealer_id)
                if dealer is None:
                    raise RuntimeError("relay returned a dealer outside the cohort")
                plaintext = decrypt_share(
                    envelope,
                    context=transport_context,
                    plan_hash=expected_cohort_hash,
                    expected_dealer_id=dealer_id,
                    expected_holder_id=worker_id,
                    expected_holder_share_id=int(own["holder_id"]),
                    expected_secret_kind=transport_kind,
                    expected_threshold=threshold,
                    holder_relay_private_key=relay.private_key,
                    dealer_relay_public_key=dealer["relay_public_key"],
                )
                if len(plaintext) != 96:
                    raise RuntimeError("decrypted threshold share package is malformed")
                share, signature = plaintext[:32], plaintext[32:]
                share_context = _threshold_share_context(
                    round_state, dealer_id, proto_kind
                )
                share_payload = _threshold_share_payload(round_state, worker_id, share)
                if not _rust_privacy.verify_key_share_v2(
                    share_context, share_payload, signature
                ):
                    raise RuntimeError("dealer signature on relayed share is invalid")
                entry_id = f"in-{int(response.context_id)}-{dealer_id}-{proto_kind}"
                if store is not None:
                    store.put_envelope(entry_id, envelope)
                    store.put_received_share(entry_id, plaintext)
                    store.record_ack(entry_id, bytes(relayed.envelope_hash))
                round_state["received"][(dealer_id, proto_kind)] = {
                    "share": share,
                    "signature": signature,
                    "envelope_hash": bytes(relayed.envelope_hash),
                }
                acknowledged.add(bytes(relayed.envelope_hash))
            if exchange.barrier_ready:
                expected_received = 2 * (len(participants) - 1)
                if len(round_state["received"]) != expected_received:
                    raise RuntimeError(
                        "threshold barrier completed before this holder persisted its inbox"
                    )
                round_state["barrier_ready"] = True
                return round_state
            if time.monotonic() >= deadline:
                raise TimeoutError("timed out waiting for threshold share ACK barrier")
            self._sleep(max(0.01, float(poll_interval)))

    def prepare_v2_payload(
        self,
        *,
        worker_id: str,
        task_id: int,
        epoch: int,
        shard_index: int,
        quantized_values: list[int],
        chunk_size: int = 1024,
        timeout: float = 30.0,
        poll_interval: float = 0.2,
    ) -> dict[str, Any]:
        """Freeze the cohort and build the exact masked V4 upload payload.

        This runs before ``submit_commitment``.  The returned chunk bytes,
        proofs and root are retained in ``v2_update`` and the later upload
        sends them verbatim; the post-commit path never re-masks the vector.
        """

        if self._secure_agg_protocol != "dh":
            raise RuntimeError("vector secure aggregation requires the DH protocol")
        if not quantized_values:
            raise ValueError("quantized_values must not be empty")
        if chunk_size <= 0:
            raise ValueError("chunk_size must be positive")
        self._cleanup_session_state(epoch)
        threshold_state = None
        if self._threshold_unmask_enabled:
            threshold_state = self.prepare_threshold_unmask(
                worker_id=worker_id,
                task_id=task_id,
                epoch=epoch,
                shard_index=shard_index,
                timeout=timeout,
                poll_interval=poll_interval,
            )
            private_bytes = bytes(threshold_state["mask_private"])
            public_key = bytes(threshold_state["mask_public"])
            expected_peer_keys = {
                str(peer_id): bytes(participant["dh_public_key"])
                for peer_id, participant in threshold_state[
                    "participants_by_id"
                ].items()
                if str(peer_id) != worker_id
            }
        else:
            private_key, public_key = self._ensure_dh_keypair(epoch, worker_id)
            private_bytes = DHMaskingProtocol.raw_private_bytes(private_key)
            expected_peer_keys = None
        total_chunks = max(1, -(-len(quantized_values) // int(chunk_size)))
        deadline = time.monotonic() + max(0.0, float(timeout))
        response = None
        while True:
            request = worker_pb2.VectorPrepareRequest(
                worker_id=worker_id,
                task_id=int(task_id),
                epoch=int(epoch),
                shard_index=int(shard_index),
                dh_public_key=bytes(public_key),
                vector_length=len(quantized_values),
                total_chunks=total_chunks,
                protocol_version=PAYLOAD_PROTOCOL_VERSION,
            )
            response = self._call_with_retry(
                "prepare_vector_upload",
                lambda request=request: self._stub.PrepareVectorUpload(
                    request, **self._vector_prepare_kwargs(request)
                ),
            )
            if response.ready:
                break
            if time.monotonic() >= deadline:
                raise TimeoutError(
                    "timed out waiting for authoritative masking cohort: "
                    f"{response.message}"
                )
            self._sleep(max(0.01, float(poll_interval)))

        cohort_hash = bytes(response.cohort_hash)
        if len(cohort_hash) != 32:
            raise RuntimeError("aggregator returned a malformed cohort commitment")
        peer_keys = {
            str(peer_id): bytes(public_key)
            for peer_id, public_key in response.peer_public_keys.items()
        }
        if any(len(key) != 32 for key in peer_keys.values()):
            raise RuntimeError("aggregator returned a malformed peer DH key")
        if expected_peer_keys is not None and peer_keys != expected_peer_keys:
            raise RuntimeError(
                "vector masking keys disagree with the frozen contribution context"
            )
        if threshold_state is None:
            self._peer_public_keys_by_epoch[(worker_id, int(epoch))] = dict(peer_keys)

        secure_round_id = (
            int(threshold_state["context_id"])
            if threshold_state is not None
            else _secure_agg_round_id(
                task_id, epoch, _secure_agg_cohort_shard(shard_index)
            )
        )
        masked = DHMaskingProtocol.mask_vector(
            [int(value) for value in quantized_values],
            worker_id,
            private_bytes,
            public_key,
            peer_keys,
            secure_round_id,
        )
        if threshold_state is not None:
            offset = 0
            for self_masks in iter_self_mask_stream_batches(
                threshold_state["self_seed"],
                context=threshold_state["context"],
                worker_id=worker_id,
                start_index=0,
                count=len(masked),
            ):
                end = offset + len(self_masks)
                masked[offset:end] = [
                    reduce_centered(int(value) + int(self_mask))
                    for value, self_mask in zip(
                        masked[offset:end], self_masks, strict=True
                    )
                ]
                offset = end
            if offset != len(masked):
                raise RuntimeError("self-mask stream ended before the vector")
        chunks = chunk_vector(masked, chunk_size=int(chunk_size))
        if len(chunks) != total_chunks:
            raise RuntimeError(
                "masked vector chunk count changed after cohort preparation"
            )

        stream_hashes: dict[str, bytes] = {}
        for peer_id, peer_public_key in peer_keys.items():
            stream_bytes = self._signed_unmask_stream_bytes(
                worker_id=worker_id,
                private_bytes=private_bytes,
                own_public_key=public_key,
                peer_id=peer_id,
                peer_public_key=peer_public_key,
                round_id=secure_round_id,
                vector_length=len(quantized_values),
            )
            stream_hashes[peer_id] = DHMaskingProtocol.unmask_stream_commitment(
                task_id=task_id,
                epoch=epoch,
                revealer_id=worker_id,
                dropped_peer_id=peer_id,
                stream_bytes=stream_bytes,
            )

        manifest = build_payload_manifest(
            chunks,
            protocol_version=PAYLOAD_PROTOCOL_VERSION,
            task_id=int(task_id),
            epoch=int(epoch),
            shard_index=int(shard_index),
            vector_len=len(quantized_values),
        )
        return {
            "protocol_version": PAYLOAD_PROTOCOL_VERSION,
            "cohort_hash": cohort_hash,
            "payload_root": manifest.root,
            "masked_payload_hash": hashlib.sha256(b"".join(chunks)).digest(),
            "chunks": tuple(bytes(chunk) for chunk in chunks),
            "payload_hashes": tuple(manifest.chunk_hashes),
            "payload_proofs": tuple(
                tuple(manifest.proof(index)) for index in range(len(chunks))
            ),
            "stream_hashes": stream_hashes,
            "vector_length": len(quantized_values),
            "total_chunks": len(chunks),
            "threshold_context_id": (
                int(threshold_state["context_id"]) if threshold_state is not None else 0
            ),
        }

    def heartbeat(self, worker_id: str, epoch: int, current_step: int):
        self._cleanup_session_state(epoch)
        request = worker_pb2.WorkerHeartbeat(
            worker_id=worker_id,
            epoch=epoch,
            current_step=current_step,
            gpu_memory_gb=0,
            bandwidth_mbps=0,
            gpu_utilization=0.0,
        )
        return self._call_with_retry(
            "heartbeat",
            lambda: self._stub.Heartbeat(
                request,
                **self._rpc_call_kwargs(),
            ),
        )

    def submit_masked_gradient(
        self,
        *,
        worker_id: str,
        task_id: int,
        epoch: int,
        peer_worker_ids: list[str],
        shard_index: int,
        bundle: CommitmentBundle,
        num_samples: int,
        num_steps: int,
        model_hash: str,
        v2_update: dict[str, Any] | None = None,
    ):
        self._cleanup_session_state(epoch)
        weighted_norm = bundle.quantized_norm * num_samples
        # Fail loudly if this value could overflow the secure-aggregation
        # transport group and silently corrupt the aggregate (rather than wrap).
        assert_weighted_norm_fits(weighted_norm)
        commitment_message = _aggregator_commitment_for_submit(
            worker_id=worker_id,
            task_id=int(task_id),
            epoch=int(epoch),
            shard_index=int(shard_index),
            bundle=bundle,
            num_samples=int(num_samples),
            num_steps=int(num_steps),
            model_hash=model_hash,
            v2_update=v2_update,
        )
        # MED-11: ``share_key`` snapshots the aggregator's peer-key set for the
        # epoch, and the snapshot can go stale mid-round — a peer that registers
        # its DH key after our snapshot is still in the aggregator's expected
        # commitment group, so the first submission is rejected with
        # INVALID_ARGUMENT ("missing DH unmask commitments"). Re-fetch the
        # peer keys (refreshing the snapshot) and retry, bounded.
        last_error: Exception | None = None
        for _attempt in range(3):
            unmask_commitments: dict[str, bytes] = {}
            if self._secure_agg_protocol == "dh":
                threshold_state = None
                if self._threshold_unmask_enabled:
                    threshold_state = self.prepare_threshold_unmask(
                        worker_id=worker_id,
                        task_id=task_id,
                        epoch=epoch,
                        shard_index=shard_index,
                    )
                    from cryptography.hazmat.primitives.asymmetric.x25519 import (
                        X25519PrivateKey,
                    )

                    private_key = X25519PrivateKey.from_private_bytes(
                        bytes(threshold_state["mask_private"])
                    )
                    public_key = bytes(threshold_state["mask_public"])
                    peer_keys = {
                        str(peer_id): bytes(participant["dh_public_key"])
                        for peer_id, participant in threshold_state[
                            "participants_by_id"
                        ].items()
                        if str(peer_id) != worker_id
                    }
                else:
                    # Legacy dropout recovery refreshes epoch-scoped peer keys
                    # until the first accepted submission.
                    peer_keys = self.share_key(worker_id, epoch)
                    private_key, public_key = self._ensure_dh_keypair(epoch, worker_id)
                round_id = (
                    int(threshold_state["context_id"])
                    if threshold_state is not None
                    else _secure_agg_round_id(
                        task_id, epoch, _secure_agg_cohort_shard(shard_index)
                    )
                )
                masked_norm = weighted_norm
                openings: dict[str, bytes] = {}
                for peer_id, peer_public_key in peer_keys.items():
                    contribution = DHMaskingProtocol.mask_contribution(
                        worker_id,
                        private_key,
                        peer_id,
                        peer_public_key,
                        round_id,
                    )
                    masked_norm += contribution
                    if threshold_state is None:
                        nonce = secrets.token_bytes(32)
                        opening = DHMaskingProtocol.encode_unmask_share(
                            contribution, nonce
                        )
                        openings[peer_id] = opening
                        unmask_commitments[peer_id] = (
                            DHMaskingProtocol.unmask_share_commitment(
                                task_id=task_id,
                                epoch=epoch,
                                revealer_id=worker_id,
                                dropped_peer_id=peer_id,
                                revealer_public_key=public_key,
                                dropped_peer_public_key=peer_public_key,
                                contribution=contribution,
                                nonce=nonce,
                            )
                        )
                # Center the masked value into the signed output group so masks
                # cancel modulo 2^k when the aggregator sums all submissions.
                masked_norm = reduce_centered(masked_norm)
                if threshold_state is not None:
                    masked_norm = apply_self_mask_scalar(
                        masked_norm,
                        threshold_state["self_seed"],
                        context=threshold_state["context"],
                        worker_id=worker_id,
                    )
                if threshold_state is None:
                    self._unmask_openings_by_round[(task_id, epoch)] = openings
            else:
                # Center into the same signed output group as the DH path so the
                # value always fits the sint64 transport and the aggregator's
                # modular reduction recovers the true sum consistently.
                masked_norm = reduce_centered(
                    PairwiseMaskingProtocol.mask_value(
                        worker_id,
                        peer_worker_ids,
                        epoch,
                        weighted_norm,
                    )
                )
            request = worker_pb2.MaskedGradientRequest(
                worker_id=worker_id,
                task_id=task_id,
                epoch=epoch,
                masked_norm=masked_norm,
                num_samples=num_samples,
                commitment=commitment_message,
                unmask_commitments=unmask_commitments,
            )
            try:
                return self._call_with_retry(
                    "submit_masked_gradient",
                    lambda request=request: self._stub.SubmitMaskedGradient(
                        request,
                        **self._rpc_call_kwargs(),
                    ),
                )
            except grpc.RpcError as exc:
                if self._secure_agg_protocol == "dh" and _is_dh_cohort_stale_error(exc):
                    last_error = exc
                    continue  # peer set changed after our snapshot: re-fetch and retry
                raise
        if last_error is not None:
            raise last_error
        raise RuntimeError("submit_masked_gradient failed after key re-fetch retries")

    def submit_gradient_chunk(
        self,
        *,
        worker_id: str,
        task_id: int,
        epoch: int,
        shard_index: int,
        chunk_index: int,
        masked_chunk: bytes,
        payload_hash: bytes,
        commitment_ref: bytes,
        total_chunks: int = 0,
        vector_length: int = 0,
        unmask_stream_hashes: dict[str, bytes] | None = None,
        payload_root: bytes,
        payload_proof: list[bytes] | tuple[bytes, ...],
        protocol_version: int = PAYLOAD_PROTOCOL_VERSION,
    ):
        self._cleanup_session_state(epoch)
        request = worker_pb2.GradientChunkRequest(
            worker_id=worker_id,
            task_id=task_id,
            epoch=epoch,
            shard_index=shard_index,
            chunk_index=chunk_index,
            masked_chunk=masked_chunk,
            payload_hash=payload_hash,
            commitment_ref=commitment_ref,
            total_chunks=total_chunks,
            vector_length=vector_length,
            unmask_stream_hashes=unmask_stream_hashes or {},
            payload_root=bytes(payload_root),
            payload_proof=[bytes(item) for item in payload_proof],
            protocol_version=int(protocol_version),
        )
        response = self._call_with_retry(
            "submit_gradient_chunk",
            lambda: self._stub.SubmitGradientChunk(
                request,
                **self._rpc_call_kwargs(),
            ),
        )
        if bytes(response.payload_root) != bytes(payload_root) or int(
            response.protocol_version
        ) != int(protocol_version):
            raise RuntimeError(
                "aggregator chunk acknowledgement is bound to a different "
                "payload root or protocol version"
            )
        self._persist_receipt(
            response,
            worker_id=worker_id,
            task_id=task_id,
            epoch=epoch,
            scope=0,
            index=chunk_index,
            payload_hash=payload_hash,
            payload_root=bytes(payload_root),
            protocol_version=int(protocol_version),
        )
        return response

    def _persist_receipt(
        self,
        response,
        *,
        worker_id: str,
        task_id: int,
        epoch: int,
        scope: int,
        index: int,
        payload_hash: bytes,
        payload_root: bytes | None = None,
        protocol_version: int = 0,
    ) -> None:
        """Store an M4 aggregator receipt if the response carries one."""
        if self._receipt_store is None:
            return
        signature = bytes(getattr(response, "receipt_signature", b"") or b"")
        if not signature:
            return
        from .receipts import Receipt

        try:
            self._receipt_store.append(
                Receipt(
                    worker_id=worker_id,
                    task_id=int(task_id),
                    epoch=int(epoch),
                    round_id=int(getattr(response, "receipt_round_id", 0)),
                    attempt=int(getattr(response, "receipt_attempt", 0)),
                    shard_index=int(getattr(response, "receipt_shard_index", 0)),
                    scope=int(scope),
                    index=int(index),
                    payload_hash=bytes(payload_hash).hex(),
                    payload_root=(
                        bytes(payload_root).hex() if payload_root is not None else ""
                    ),
                    protocol_version=int(protocol_version),
                    signature=signature.hex(),
                    signer=bytes(getattr(response, "receipt_signer", b"") or b"").hex(),
                )
            )
        except Exception as exc:  # noqa: BLE001 - receipts must never fail a submit
            # …but a silently dropped receipt is an unverifiable reward path:
            # surface it in the ops log so the gap is diagnosable.
            print(
                json.dumps(
                    {"event": "receipt_persist_failed", "error": str(exc)[:200]}
                ),
                flush=True,
            )

    def _persist_completion_receipt(
        self,
        response,
        *,
        worker_id: str,
        task_id: int,
        epoch: int,
        shard_index: int,
        payload_root: bytes,
        masked_payload_hash: bytes,
    ) -> None:
        """Durably store an explicitly accepted protocol-6 completion receipt.

        Unlike transport receipts, losing this reserved receipt can remove the
        worker's objective proof that the full committed payload and opening
        completed. Production therefore fails the round leg on any missing or
        failed persistence so the same opening is replayed idempotently.
        """
        from .receipts import (
            COMPLETION_RECEIPT_INDEX,
            COMPLETION_RECEIPT_PROTOCOL_VERSION,
            SCOPE_CHUNK,
            Receipt,
        )

        signature = bytes(getattr(response, "receipt_signature", b"") or b"")
        signer = bytes(getattr(response, "receipt_signer", b"") or b"")
        if len(signature) != 64 or len(signer) != 32:
            raise RuntimeError("aggregator returned a malformed completion receipt")
        round_id = getattr(response, "receipt_round_id", None)
        attempt = getattr(response, "receipt_attempt", None)
        receipt_shard = getattr(response, "receipt_shard_index", None)
        for name, value, maximum in (
            ("round id", round_id, (1 << 32) - 1),
            ("attempt", attempt, (1 << 32) - 1),
            ("shard", receipt_shard, (1 << 16) - 1),
        ):
            if type(value) is not int or value < 0 or value > maximum:
                raise RuntimeError(
                    f"aggregator returned a malformed completion receipt {name}"
                )
        if receipt_shard != int(shard_index):
            raise RuntimeError(
                "aggregator completion receipt is bound to a different shard"
            )
        self._verify_production_completion_receipt(
            response,
            worker_id=worker_id,
            task_id=task_id,
            epoch=epoch,
            shard_index=shard_index,
            payload_root=payload_root,
            masked_payload_hash=masked_payload_hash,
        )

        receipt = Receipt(
            worker_id=worker_id,
            task_id=int(task_id),
            epoch=int(epoch),
            round_id=round_id,
            attempt=attempt,
            shard_index=int(shard_index),
            scope=SCOPE_CHUNK,
            index=COMPLETION_RECEIPT_INDEX,
            payload_hash=bytes(masked_payload_hash).hex(),
            payload_root=bytes(payload_root).hex(),
            protocol_version=COMPLETION_RECEIPT_PROTOCOL_VERSION,
            signature=signature.hex(),
            signer=signer.hex(),
        )
        if self._receipt_store is None:
            if getattr(self, "_production_mode", False):
                raise RuntimeError(
                    "production completion receipt persistence is not configured"
                )
            return
        try:
            self._receipt_store.append(receipt)
        except Exception as exc:
            raise RuntimeError(
                "failed to durably persist the completion receipt; "
                "the sketch opening must be replayed"
            ) from exc

    def _verify_production_completion_receipt(
        self,
        response,
        *,
        worker_id: str,
        task_id: int,
        epoch: int,
        shard_index: int,
        payload_root: bytes,
        masked_payload_hash: bytes,
    ) -> None:
        """Verify completion authority against one atomic finalized snapshot."""
        if not getattr(self, "_production_mode", False):
            return
        chain = getattr(self, "_chain_client", None)
        authority_reader = getattr(chain, "get_finalized_receipt_authority", None)
        worker_reader = getattr(chain, "proof_worker_bytes", None)
        leader_reader = getattr(chain, "account_pubkey", None)
        if not all(
            callable(reader)
            for reader in (
                authority_reader,
                worker_reader,
                leader_reader,
            )
        ):
            raise RuntimeError("production completion receipt authority is unavailable")
        try:
            response_round = int(response.receipt_round_id)
            response_attempt = int(response.receipt_attempt)
            authority = authority_reader(
                int(task_id),
                shard_index=int(shard_index),
                round_id=response_round,
            )
            if not isinstance(authority, dict):
                raise ValueError("completion receipt authority is unavailable")
            authority_round = authority.get("round_id")
            authority_attempt = authority.get("attempt")
            authority_shard = authority.get("shard_index")
            authority_epoch = authority.get("task_epoch")
            authority_phase = authority.get("phase")
            if (
                type(authority_round) is not int
                or authority_round != response_round
                or type(authority_attempt) is not int
                or authority_attempt != response_attempt
                or type(authority_shard) is not int
                or authority_shard != int(shard_index)
                or type(authority_epoch) is not int
                or authority_epoch != int(epoch)
                or authority_phase
                not in {
                    "Open",
                    "CommitClosed",
                    "SeedFinalized",
                    "OpeningsVerified",
                    "AggregateProposed",
                    "Attesting",
                    "Finalized",
                    "Settled",
                }
            ):
                raise ValueError(
                    "completion receipt authority is malformed, stale, or "
                    "belongs to another task epoch"
                )
            leader = authority.get("leader")
            if leader is None:
                raise ValueError("finalized aggregation round has no leader")
            leader_pubkey = bytes(leader_reader(leader))
            worker_pubkey = bytes(worker_reader(worker_id))
            if len(leader_pubkey) != 32 or len(worker_pubkey) != 32:
                raise ValueError("finalized receipt identity is malformed")
            signer = bytes(response.receipt_signer)
            if not hmac.compare_digest(signer, leader_pubkey):
                raise ValueError(
                    "completion receipt signer is not the finalized round leader"
                )
            from .receipts import completion_receipt_digest

            digest = completion_receipt_digest(
                worker_pubkey,
                int(task_id),
                int(shard_index),
                response_round,
                response_attempt,
                bytes(payload_root),
                bytes(masked_payload_hash),
            )
            if not _verify_threshold_chain_signature(
                leader_pubkey, digest, bytes(response.receipt_signature)
            ):
                raise ValueError("completion receipt signature is invalid")
        except Exception as exc:
            raise RuntimeError(
                "completion receipt could not be verified against one atomic "
                "GRANDPA-finalized authority snapshot"
            ) from exc

    def _persist_chunk_receipts(
        self,
        response,
        *,
        worker_id: str,
        task_id: int,
        epoch: int,
    ) -> None:
        """Persist the repeated ``ChunkReceipt`` receipts of a streaming
        UploadAck / UploadStatus (each entry carries its own chunk_index and
        payload_hash, unlike the unary response fields)."""
        if self._receipt_store is None:
            return
        for entry in getattr(response, "receipts", ()) or ():
            signature = bytes(getattr(entry, "receipt_signature", b"") or b"")
            if not signature:
                continue
            from .receipts import Receipt

            try:
                self._receipt_store.append(
                    Receipt(
                        worker_id=worker_id,
                        task_id=int(task_id),
                        epoch=int(epoch),
                        round_id=int(getattr(entry, "receipt_round_id", 0)),
                        attempt=int(getattr(entry, "receipt_attempt", 0)),
                        shard_index=int(getattr(entry, "receipt_shard_index", 0)),
                        scope=0,
                        index=int(getattr(entry, "chunk_index", 0)),
                        payload_hash=bytes(
                            getattr(entry, "payload_hash", b"") or b""
                        ).hex(),
                        payload_root=bytes(
                            getattr(entry, "payload_root", b"") or b""
                        ).hex(),
                        protocol_version=int(
                            getattr(entry, "protocol_version", 0) or 0
                        ),
                        signature=signature.hex(),
                        signer=bytes(
                            getattr(entry, "receipt_signer", b"") or b""
                        ).hex(),
                    )
                )
            except Exception as exc:  # noqa: BLE001 - receipts must never fail a submit
                print(
                    json.dumps(
                        {
                            "event": "receipt_persist_failed",
                            "error": str(exc)[:200],
                        }
                    ),
                    flush=True,
                )

    def submit_v2_vector(
        self,
        *,
        worker_id: str,
        task_id: int,
        epoch: int,
        shard_index: int,
        quantized_values: list[int],
        commitment_ref: bytes,
        chunk_size: int = 1024,
        prepared_payload: dict[str, Any] | None = None,
    ) -> int:
        """Upload the exact pre-commit masked payload and its Merkle proofs."""
        if self._secure_agg_protocol != "dh":
            raise RuntimeError("vector secure aggregation requires the DH protocol")
        if prepared_payload is None:
            if self._production_mode:
                raise RuntimeError(
                    "production upload requires payload prepared before the chain commitment"
                )
            # Compatibility for local data-plane tests only. Production never
            # reaches this post-commit preparation path.
            prepared_payload = self.prepare_v2_payload(
                worker_id=worker_id,
                task_id=task_id,
                epoch=epoch,
                shard_index=shard_index,
                quantized_values=quantized_values,
                chunk_size=chunk_size,
            )
        chunks = [bytes(chunk) for chunk in prepared_payload["chunks"]]
        payload_hashes = [bytes(item) for item in prepared_payload["payload_hashes"]]
        payload_proofs = [
            tuple(bytes(item) for item in proof)
            for proof in prepared_payload["payload_proofs"]
        ]
        payload_root = bytes(prepared_payload["payload_root"])
        protocol_version = int(prepared_payload["protocol_version"])
        stream_hashes = {
            str(peer): bytes(digest)
            for peer, digest in prepared_payload["stream_hashes"].items()
        }
        vector_length = int(prepared_payload["vector_length"])
        if (
            protocol_version != PAYLOAD_PROTOCOL_VERSION
            or len(payload_root) != 32
            or len(chunks) != int(prepared_payload["total_chunks"])
            or len(payload_hashes) != len(chunks)
            or len(payload_proofs) != len(chunks)
            or vector_length != len(quantized_values)
        ):
            raise RuntimeError("prepared payload metadata is inconsistent")
        if self._threshold_unmask_enabled:
            threshold_state = self.prepare_threshold_unmask(
                worker_id=worker_id,
                task_id=task_id,
                epoch=epoch,
                shard_index=shard_index,
            )
            if int(prepared_payload.get("threshold_context_id", 0)) != int(
                threshold_state["context_id"]
            ):
                raise RuntimeError(
                    "prepared payload belongs to another threshold contribution context"
                )
            prepare_request = worker_pb2.VectorPrepareRequest(
                worker_id=worker_id, task_id=int(task_id), epoch=int(epoch),
                shard_index=int(shard_index),
                dh_public_key=bytes(threshold_state["mask_public"]),
                vector_length=vector_length, total_chunks=len(chunks),
                protocol_version=protocol_version,
            )
            prepare_response = self._call_with_retry(
                "prepare_vector_upload",
                lambda: self._stub.PrepareVectorUpload(
                    prepare_request, **self._vector_prepare_kwargs(prepare_request)
                ),
            )
            if not prepare_response.ready:
                raise RuntimeError(
                    "frozen contribution cohort is not ready after restart: "
                    f"{prepare_response.message}"
                )
            if not hmac.compare_digest(
                bytes(prepare_response.cohort_hash),
                bytes(prepared_payload.get("cohort_hash", b"")),
            ):
                raise RuntimeError("prepared payload cohort changed before replay")
            expected_peer_keys = {
                str(peer_id): bytes(participant["dh_public_key"])
                for peer_id, participant in threshold_state[
                    "participants_by_id"
                ].items()
                if str(peer_id) != worker_id
            }
            returned_peer_keys = {
                str(peer_id): bytes(public_key)
                for peer_id, public_key in prepare_response.peer_public_keys.items()
            }
            if returned_peer_keys != expected_peer_keys:
                raise RuntimeError("prepared payload peer keys changed before replay")
        if _env_flag("FLCHAIN_STREAMING"):
            return self._stream_v2_chunks(
                worker_id=worker_id,
                task_id=task_id,
                epoch=epoch,
                shard_index=shard_index,
                chunks=chunks,
                commitment_ref=commitment_ref,
                vector_length=vector_length,
                stream_hashes=stream_hashes,
                payload_root=payload_root,
                payload_hashes=payload_hashes,
                payload_proofs=payload_proofs,
                protocol_version=protocol_version,
            )
        for index, chunk in enumerate(chunks):
            self.submit_gradient_chunk(
                worker_id=worker_id,
                task_id=task_id,
                epoch=epoch,
                shard_index=shard_index,
                chunk_index=index,
                masked_chunk=chunk,
                payload_hash=payload_hashes[index],
                commitment_ref=commitment_ref,
                total_chunks=len(chunks),
                vector_length=vector_length,
                unmask_stream_hashes=stream_hashes if index == 0 else None,
                payload_root=payload_root,
                payload_proof=payload_proofs[index],
                protocol_version=protocol_version,
            )
        return len(chunks)

    def _stream_v2_chunks(
        self,
        *,
        worker_id: str,
        task_id: int,
        epoch: int,
        shard_index: int,
        chunks: list[bytes],
        commitment_ref: bytes,
        vector_length: int,
        stream_hashes: dict[str, bytes],
        payload_root: bytes,
        payload_hashes: list[bytes],
        payload_proofs: list[tuple[bytes, ...]],
        protocol_version: int,
        round_id: int = 0,
        attempt: int = 0,
    ) -> int:
        """M6 streaming upload (WorkerDataPlaneV2) with resume support.

        One frame per chunk; ``sequence == chunk_index``. Before streaming,
        QueryUpload returns the session's last contiguous sequence so a
        restarted worker resumes instead of re-uploading. The idempotency
        token is derived from the commitment_ref, so retries of the same
        committed vector share a session while a new commitment starts a
        fresh one."""
        token = hashlib.sha256(
            b"flchain-upload-session-v1"
            + worker_id.encode()
            + int(task_id).to_bytes(8, "big")
            + int(epoch).to_bytes(4, "big")
            + bytes(payload_root)
        ).hexdigest()
        status = self._call_with_retry(
            "query_upload",
            lambda: self._dataplane_stub.QueryUpload(
                worker_pb2.UploadQuery(
                    worker_id=worker_id,
                    task_id=task_id,
                    epoch=epoch,
                    round_id=round_id,
                    attempt=attempt,
                    idempotency_token=token,
                    payload_root=bytes(payload_root),
                    protocol_version=int(protocol_version),
                ),
                **self._rpc_call_kwargs(),
            ),
        )
        if status.known and (
            bytes(status.payload_root) != bytes(payload_root)
            or int(status.protocol_version) != int(protocol_version)
        ):
            raise RuntimeError("resume status is bound to another payload root")
        start = int(status.last_sequence) + 1 if status.known else 0

        def frames():
            for index in range(start, len(chunks)):
                chunk = chunks[index]
                yield worker_pb2.ChunkFrame(
                    chunk=worker_pb2.GradientChunkRequest(
                        worker_id=worker_id,
                        task_id=task_id,
                        epoch=epoch,
                        shard_index=shard_index,
                        chunk_index=index,
                        masked_chunk=chunk,
                        payload_hash=payload_hashes[index],
                        commitment_ref=commitment_ref,
                        total_chunks=len(chunks),
                        vector_length=vector_length,
                        unmask_stream_hashes=stream_hashes if index == 0 else {},
                        payload_root=bytes(payload_root),
                        payload_proof=list(payload_proofs[index]),
                        protocol_version=int(protocol_version),
                    ),
                    sequence=index,
                    idempotency_token=token,
                    round_id=round_id,
                    attempt=attempt,
                )

        if start < len(chunks):
            # RE-QUERY the resume point on each attempt: `_call_with_retry`
            # replays the generator, and a retry after the server already
            # consumed some frames would restart at the stale `start` and be
            # rejected OUT_OF_RANGE forever (the session's expected sequence
            # had advanced). Rebuilding `start` per attempt makes the retry
            # resume where the server actually stopped.
            def _stream_attempt():
                nonlocal start
                status = self._dataplane_stub.QueryUpload(
                    worker_pb2.UploadQuery(
                        worker_id=worker_id,
                        task_id=task_id,
                        epoch=epoch,
                        round_id=round_id,
                        attempt=attempt,
                        idempotency_token=token,
                        payload_root=bytes(payload_root),
                        protocol_version=int(protocol_version),
                    ),
                    **self._rpc_call_kwargs(),
                )
                start = int(status.last_sequence) + 1 if status.known else 0
                return self._dataplane_stub.StreamGradientChunks(
                    frames(),
                    **self._rpc_call_kwargs(),
                )

            ack = self._call_with_retry("stream_gradient_chunks", _stream_attempt)
            if not ack.accepted:
                raise RuntimeError(f"streaming upload rejected: {ack.message}")
            if bytes(ack.payload_root) != bytes(payload_root) or int(
                ack.protocol_version
            ) != int(protocol_version):
                raise RuntimeError(
                    "stream acknowledgement is bound to another payload root"
                )
            # The ack carries receipts for the FULL stored vector (including
            # chunks from an earlier aborted stream), so persisting from the
            # ack alone covers everything without double-writing the status
            # receipts.
            self._persist_chunk_receipts(
                ack, worker_id=worker_id, task_id=task_id, epoch=epoch
            )
            # Loggable proof that the STREAMING plane carried this vector —
            # the unary path is byte-equivalent on-chain, so the live smoke
            # (SMOKE_STREAMING=1) keys on this event to know the variant
            # actually exercised WorkerDataPlaneV2.
            print(
                json.dumps(
                    {
                        "event": "v2_streamed",
                        "worker_id": worker_id,
                        "task_id": int(task_id),
                        "epoch": int(epoch),
                        "frames": len(chunks) - start,
                        "resumed_from": start,
                        "receipts": len(getattr(ack, "receipts", []) or []),
                    }
                ),
                flush=True,
            )
        else:
            # Nothing left to stream: the vector already completed in a
            # previous process, so recover receipts from the resume query.
            self._persist_chunk_receipts(
                status, worker_id=worker_id, task_id=task_id, epoch=epoch
            )
        return len(chunks)

    @staticmethod
    def _signed_unmask_stream_bytes(
        *,
        worker_id: str,
        private_bytes: bytes,
        own_public_key: bytes,
        peer_id: str,
        peer_public_key: bytes,
        round_id: int,
        vector_length: int,
    ) -> bytes:
        """Encode the SIGNED per-coordinate mask contribution vs one peer.

        The Rust masking adds the pairwise stream when ``worker_id < peer_id``
        and subtracts it otherwise; the reveal carries the same signed values
        so the aggregator can subtract them from the aggregate directly."""
        stream = DHMaskingProtocol.derive_mask_stream(
            private_bytes,
            worker_id,
            own_public_key,
            peer_id,
            peer_public_key,
            round_id,
            0,
            vector_length,
        )
        signed = stream if worker_id < peer_id else [-mask for mask in stream]
        return encode_int_vector(signed)

    def reveal_vector_unmask(
        self,
        *,
        worker_id: str,
        task_id: int,
        epoch: int,
        dropped_worker_ids: list[str],
        vector_length: int,
        shard_index: int,
    ) -> dict[str, Any]:
        """Reveal the signed mask streams applied vs each dropped peer.

        Re-derives the exact streams that went into this worker's masked
        vector (deterministic from the DH pair + round), so the aggregator's
        chunk-0 hash check binds the reveal to what was actually applied."""
        if self._secure_agg_protocol != "dh":
            raise RuntimeError("vector dropout recovery requires the DH protocol")
        peer_keys = self.share_key(worker_id, epoch)
        private_key, public_key = self._ensure_dh_keypair(epoch, worker_id)
        private_bytes = DHMaskingProtocol.raw_private_bytes(private_key)
        round_id = _secure_agg_round_id(
            task_id, epoch, _secure_agg_cohort_shard(shard_index)
        )
        responses: dict[str, Any] = {}
        for dropped_id in dropped_worker_ids:
            peer_public_key = peer_keys.get(dropped_id)
            if peer_public_key is None:
                # The aggregator only hands us keys for our own masking group
                # (ShareKey restricts to same-shard peers when partitioned), so
                # a dropped peer without a key was never masked against and has
                # no precommitted stream hash for us to reveal. Skip it.
                continue
            stream_bytes = self._signed_unmask_stream_bytes(
                worker_id=worker_id,
                private_bytes=private_bytes,
                own_public_key=public_key,
                peer_id=dropped_id,
                peer_public_key=peer_public_key,
                round_id=round_id,
                vector_length=vector_length,
            )
            request = worker_pb2.VectorUnmaskRequest(
                worker_id=worker_id,
                task_id=task_id,
                epoch=epoch,
                dropped_worker_id=dropped_id,
                stream=stream_bytes,
            )
            responses[dropped_id] = self._call_with_retry(
                "reveal_vector_unmask",
                lambda request=request: self._stub.RevealVectorUnmask(
                    request,
                    **self._rpc_call_kwargs(),
                ),
            )
        return responses

    def wait_for_round_sketch_seed(
        self,
        *,
        worker_id: str,
        task_id: int,
        epoch: int,
        timeout: float = 30.0,
        interval: float = 0.2,
        on_wait: Any = None,
    ) -> bytes:
        """Poll until the round's delayed shared sketch seed is published."""
        seed, _ = self.wait_for_round_sketch(
            worker_id=worker_id,
            task_id=task_id,
            epoch=epoch,
            timeout=timeout,
            interval=interval,
            on_wait=on_wait,
        )
        return seed

    def wait_for_round_sketch(
        self,
        *,
        worker_id: str,
        task_id: int,
        epoch: int,
        timeout: float = 30.0,
        interval: float = 0.2,
        on_wait: Any = None,
        shard_index: int | None = None,
        round_watchdog: RoundWatchdog | None = None,
    ) -> tuple[bytes, list[str]]:
        """Poll for the shared sketch seed plus the round's dropped workers.

        Survivors must reveal their pairwise mask streams vs every returned
        dropped worker (see :meth:`reveal_vector_unmask`) before the round can
        finalize.

        ``on_wait`` is invoked once per idle iteration. S6b needs it: the
        aggregator cannot fix this seed until it knows the chain's exclusion
        set, the chain cannot compute that set until every worker has
        submitted its on-chain openings, and a worker parked in this loop
        would never submit its own — a three-way deadlock in which the last
        worker to upload waits on a set that only it can complete. Driving
        ``chain_openings.poll()`` from here breaks it. Exceptions from the
        callback are swallowed: a failed opening submission is retried on the
        next pass and must never abort the round leg.

        The daemon supplies the uploaded shard. Keep polling the existing
        upload during a confirmed on-chain replay, rechecking the attempt
        and gate at each ordinary timeout without resetting the hard cap.
        A released round still needs an actual seed from the aggregator.
        Recheck it at least every 30 s, without rearming the watchdog.
        """
        started = time.monotonic()
        deadline = started + timeout
        replay_limit = started + _MAX_REPLAY_SEED_WAIT
        chain = getattr(self, "_chain_client", None)
        initial = _live_seed_context(chain, task_id, shard_index, epoch)
        context = initial[0] if initial else None
        extended = False
        release: _SeedRelease | None = None

        def gate():
            current = _live_seed_context(chain, task_id, shard_index, epoch, check_gate=True)
            if current is None or current[0] != context:
                raise SeedNotReadyTimeout("replay authority unavailable or changed")
            witness = current[1]
            if release is not None and (
                witness is None
                or witness.deadline != release.deadline
                or witness.height < release.height
            ):
                raise SeedNotReadyTimeout("replay release changed or expired")
            return witness

        def report(event, witness):
            print(
                json.dumps(
                    {
                        "event": event,
                        "task_id": task_id,
                        "shard_index": shard_index,
                        "epoch": epoch,
                        "round_id": context[0],
                        "attempt": context[1],
                        "height": witness.height,
                        "phase_deadline": witness.deadline,
                        "monotonic_ms": int(time.monotonic() * 1000),
                    }
                ),
                flush=True,
            )

        while True:
            if extended and time.monotonic() >= replay_limit:
                raise SeedNotReadyTimeout("absolute replay wait expired")
            response = self.get_round_sketch_seed(
                worker_id=worker_id, task_id=task_id, epoch=epoch
            )
            if response.ready:
                if extended:
                    confirmed = gate()
                    now = time.monotonic()
                    if confirmed is None or now >= replay_limit:
                        raise SeedNotReadyTimeout("seed outside the confirmed replay release")
                    # An RPC can straddle a poll boundary. Even a ready seed
                    # needs fresh progress if the last release check expired.
                    if release is not None and now > deadline and confirmed.height <= release.height:
                        raise SeedNotReadyTimeout("finality stalled after replay release")
                    report("worker_replay_seed_received", confirmed)
                return bytes(response.sketch_seed), [
                    str(worker) for worker in response.dropped_worker_ids
                ]
            now = time.monotonic()
            if now >= deadline:
                if context is None or timeout <= 0 or now >= replay_limit:
                    raise SeedNotReadyTimeout("timed out waiting for the round sketch seed")
                current = gate()
                if time.monotonic() >= replay_limit:
                    raise SeedNotReadyTimeout("absolute replay wait expired")
                if current is not None and not extended:
                    raise SeedNotReadyTimeout("no confirmed replay before seed delay")
                if not extended:
                    print(
                        json.dumps(
                            {
                                "event": "worker_waiting_for_replay",
                                "task_id": task_id,
                                "shard_index": shard_index,
                                "epoch": epoch,
                                "round_id": context[0],
                                "attempt": context[1],
                            }
                        ),
                        flush=True,
                    )
                    extended = True
                if current is not None:
                    # An upload is acknowledged. The same release can cover
                    # another read-only poll window only if finality advanced
                    # within the original on-chain phase. No watchdog renewal.
                    if release is not None and current.height <= release.height:
                        raise SeedNotReadyTimeout("finality stalled after replay release")
                    event = "worker_waiting_for_released_seed" if release is None else (
                        "worker_awaiting_seed_progress"
                    )
                    release = current
                    deadline = min(now + min(timeout, 30.0), replay_limit)
                    report(event, release)
                else:
                    if round_watchdog is not None:
                        round_watchdog.arm(epoch=epoch)
                    deadline = min(now + timeout, replay_limit)
                # Replay progress is block-paced. Keep the disclosure and
                # opening pumps running without a five-Hz RPC loop.
                interval = max(interval, 1.0)
            if on_wait is not None:
                try:
                    on_wait()
                except Exception:  # noqa: BLE001 - retried next iteration
                    pass
            if extended:
                time.sleep(min(interval, max(0.0, deadline - time.monotonic())))
            else:
                time.sleep(interval)

    def submit_sketch_opening(
        self,
        *,
        worker_id: str,
        task_id: int,
        epoch: int,
        opening,
        payload_root: bytes | None = None,
        masked_payload_hash: bytes | None = None,
    ):
        self._cleanup_session_state(epoch)
        request = worker_pb2.SketchOpeningRequest(
            worker_id=worker_id,
            task_id=task_id,
            epoch=epoch,
            opening=opening,
        )
        response = self._call_with_retry(
            "submit_sketch_opening",
            lambda: self._stub.SubmitSketchOpening(
                request,
                **self._rpc_call_kwargs(),
            ),
        )
        if getattr(response, "accepted", False) is not True:
            raise RuntimeError("aggregator did not durably accept the sketch opening")
        completion_receipt = bool(getattr(response, "completion_receipt", False))
        response_protocol = int(getattr(response, "receipt_protocol_version", 0) or 0)
        response_root = bytes(getattr(response, "payload_root", b"") or b"")
        response_masked_hash = bytes(
            getattr(response, "masked_payload_hash", b"") or b""
        )
        has_v6_binding = payload_root is not None or masked_payload_hash is not None
        if (payload_root is None) != (masked_payload_hash is None):
            raise RuntimeError(
                "both prepared payload bindings are required for a completion receipt"
            )
        if completion_receipt:
            from .receipts import COMPLETION_RECEIPT_PROTOCOL_VERSION

            if payload_root is None or masked_payload_hash is None:
                raise RuntimeError(
                    "completion receipt cannot be verified without the prepared "
                    "payload binding"
                )
            expected_root = bytes(payload_root)
            expected_masked_hash = bytes(masked_payload_hash)
            if len(expected_root) != 32 or len(expected_masked_hash) != 32:
                raise RuntimeError("prepared completion receipt binding is malformed")
            if (
                response_protocol != COMPLETION_RECEIPT_PROTOCOL_VERSION
                or len(response_root) != 32
                or len(response_masked_hash) != 32
                or not hmac.compare_digest(response_root, expected_root)
                or not hmac.compare_digest(response_masked_hash, expected_masked_hash)
            ):
                raise RuntimeError(
                    "aggregator completion receipt is bound to a different "
                    "protocol or masked payload"
                )
            self._persist_completion_receipt(
                response,
                worker_id=worker_id,
                task_id=task_id,
                epoch=epoch,
                shard_index=int(getattr(opening, "shard_index", 0)),
                payload_root=expected_root,
                masked_payload_hash=expected_masked_hash,
            )
        else:
            if has_v6_binding:
                raise RuntimeError(
                    "aggregator did not return the required protocol-6 completion "
                    "receipt; replay the exact sketch opening"
                )
            if response_protocol != 0 or response_root or response_masked_hash:
                raise RuntimeError(
                    "aggregator returned ambiguous completion receipt metadata"
                )
            self._persist_receipt(
                response,
                worker_id=worker_id,
                task_id=task_id,
                epoch=epoch,
                scope=1,
                index=0,
                payload_hash=hashlib.sha256(
                    opening.SerializeToString(deterministic=True)
                    if hasattr(opening, "SerializeToString")
                    else bytes(opening)
                ).digest(),
            )
        return response

    def get_round_sketch_seed(self, *, worker_id: str, task_id: int, epoch: int):
        """Poll the delayed shared sketch seed (ready once all chunks are in)."""
        request = worker_pb2.SketchSeedRequest(
            worker_id=worker_id,
            task_id=task_id,
            epoch=epoch,
        )
        return self._call_with_retry(
            "get_round_sketch_seed",
            lambda: self._stub.GetRoundSketchSeed(request, **self._rpc_call_kwargs()),
        )

    def get_global_model(
        self, *, worker_id: str, task_id: int, offset: int = 0, limit: int = 0
    ):
        """Fetch the accumulated global mean-delta vector (one page).

        MED-12: ``limit=0`` is clamped to a bounded page size instead of
        returning the whole vector, so a single call can never exceed the gRPC
        message limit. Use :meth:`fetch_global_model` to page the full vector."""
        requested = (
            DEFAULT_GLOBAL_MODEL_PAGE_SIZE
            if limit is None or int(limit) <= 0
            else int(limit)
        )
        page_limit = min(requested, DEFAULT_GLOBAL_MODEL_PAGE_SIZE)
        request = worker_pb2.GlobalModelRequest(
            worker_id=worker_id,
            task_id=task_id,
            offset=offset,
            limit=page_limit,
        )
        return self._call_with_retry(
            "get_global_model",
            lambda: self._stub.GetGlobalModel(request, **self._rpc_call_kwargs()),
        )

    def fetch_global_model(
        self,
        *,
        worker_id: str,
        task_id: int,
        page_size: int = 65_536,
        max_restarts: int = 5,
    ) -> tuple[int, list[float]]:
        """Page through the full global mean-delta vector.

        Returns ``(rounds_aggregated, delta)``. Each page is bounded by
        ``page_size`` coordinates (~8 bytes each on the wire), so arbitrarily
        large vectors stay inside the gRPC message limit.

        LOW-13: a round finalized mid-fetch restarts the whole fetch, which
        used to recurse unboundedly; restarts are now bounded by
        ``max_restarts`` and then fail loudly instead of recursing forever."""
        if page_size <= 0:
            raise ValueError("page_size must be positive")
        for _restart in range(max_restarts + 1):
            first = self.get_global_model(
                worker_id=worker_id, task_id=task_id, offset=0, limit=page_size
            )
            rounds = int(first.rounds_aggregated)
            total = int(first.vector_length)
            delta: list[float] = list(first.accumulated_delta)
            while len(delta) < total:
                page = self.get_global_model(
                    worker_id=worker_id,
                    task_id=task_id,
                    offset=len(delta),
                    limit=page_size,
                )
                if (
                    int(page.rounds_aggregated) != rounds
                    or int(page.vector_length) != total
                ):
                    # A round finalized mid-fetch; restart for a consistent view.
                    break
                if not page.accumulated_delta:
                    raise RuntimeError("global model page fetch made no progress")
                delta.extend(page.accumulated_delta)
            else:
                return rounds, delta
        raise RuntimeError(
            "global model kept changing across fetch restarts; giving up "
            f"after {max_restarts} restarts"
        )

    def get_round_anchor(self, *, worker_id: str, task_id: int, epoch: int):
        """Fetch the finalized round's on-chain anchor material (Phase A)."""
        request = worker_pb2.RoundAnchorRequest(
            worker_id=worker_id, task_id=task_id, epoch=epoch
        )
        return self._call_with_retry(
            "get_round_anchor",
            lambda: self._stub.GetRoundAnchor(request, **self._rpc_call_kwargs()),
        )

    def reveal_unmask_shares(
        self,
        worker_id: str,
        task_id: int,
        epoch: int,
        dropped_peer_ids: list[str],
    ):
        if self._secure_agg_protocol != "dh":
            return None

        self._cleanup_session_state(epoch)
        peer_keys = self.share_key(worker_id, epoch)
        unmask_contributions: dict[str, bytes] = {}
        openings = self._unmask_openings_by_round.get((task_id, epoch), {})
        for dropped_peer_id in dropped_peer_ids:
            peer_key = peer_keys.get(dropped_peer_id)
            if peer_key is None:
                raise ValueError(
                    f"missing DH public key for dropped peer {dropped_peer_id}"
                )
            opening = openings.get(dropped_peer_id)
            if opening is None:
                raise RuntimeError(
                    "missing precommitted dropout unmask opening; submit the masked "
                    "gradient before revealing dropout shares"
                )
            unmask_contributions[dropped_peer_id] = opening

        request = worker_pb2.UnmaskRequest(
            worker_id=worker_id,
            epoch=epoch,
            unmask_seeds=unmask_contributions,
            task_id=task_id,
        )
        return self._call_with_retry(
            "reveal_unmask_shares",
            lambda: self._stub.RevealUnmaskShares(
                request,
                **self._rpc_call_kwargs(),
            ),
        )

    def reveal_threshold_shares(
        self,
        *,
        worker_id: str,
        task_id: int,
        epoch: int,
        shard_index: int,
        timeout: float = 120.0,
        poll_interval: float = 0.2,
        on_wait: Any = None,
    ):
        """Reveal exactly the secret class authorized by the finalized plan."""

        if not self._threshold_unmask_enabled:
            raise RuntimeError("threshold unmasking is not enabled")
        round_state = self.prepare_threshold_unmask(
            worker_id=worker_id,
            task_id=task_id,
            epoch=epoch,
            shard_index=shard_index,
        )
        deadline = time.monotonic() + max(0.0, float(timeout))
        plan = None
        while True:
            plan_request = worker_pb2.GetThresholdUnmaskPlanRequest(
                worker_id=worker_id,
                task_id=int(task_id),
                epoch=int(epoch),
                shard_index=int(shard_index),
                protocol_version=THRESHOLD_UNMASK_PROTOCOL_VERSION,
                context_id=int(round_state["context_id"]),
            )
            plan = self._call_with_retry(
                "get_threshold_unmask_plan",
                lambda plan_request=plan_request: self._stub.GetThresholdUnmaskPlan(
                    plan_request, **self._rpc_call_kwargs()
                ),
            )
            if plan.ready and plan.immutable:
                if int(plan.protocol_version) != THRESHOLD_UNMASK_PROTOCOL_VERSION:
                    raise RuntimeError(
                        "aggregator returned an unsupported threshold plan version"
                    )
                if self._threshold_plan_matches_finalized_chain(round_state, plan):
                    break
            if time.monotonic() >= deadline:
                raise TimeoutError(
                    "timed out waiting for immutable threshold unmask plan: "
                    f"{plan.message}"
                )
            if on_wait is not None:
                try:
                    on_wait()
                except Exception:  # noqa: BLE001 - retried on the next poll
                    pass
            self._sleep(max(0.01, float(poll_interval)))

        survivors = {str(value) for value in plan.survivor_worker_ids}
        dropped = {str(value) for value in plan.dropped_worker_ids}
        cohort = set(round_state["participants_by_id"])
        if survivors & dropped or survivors | dropped != cohort:
            raise RuntimeError("threshold plan does not partition the frozen cohort")
        if worker_id not in survivors:
            raise RuntimeError("only finalized survivors may reveal threshold material")
        if len(bytes(plan.plan_hash)) != 32:
            raise RuntimeError("threshold plan hash is malformed")
        round_state["plan_hash"] = bytes(plan.plan_hash)
        round_state["survivors"] = survivors
        round_state["dropped"] = dropped

        store = self._threshold_store(worker_id)
        reveal_entry_id = f"reveal-{int(round_state['context_id'])}"
        if store is not None:
            journaled = store.load().reveal_journal.get(reveal_entry_id)
            if journaled is not None:
                try:
                    request = worker_pb2.RevealThresholdSharesRequest.FromString(
                        bytes(journaled)
                    )
                except Exception as exc:
                    raise ThresholdUnmaskStateError(
                        "persisted threshold reveal request is malformed"
                    ) from exc
                if (
                    request.worker_id != worker_id
                    or int(request.task_id) != int(task_id)
                    or int(request.epoch) != int(epoch)
                    or int(request.shard_index) != int(shard_index)
                    or int(request.protocol_version)
                    != THRESHOLD_UNMASK_PROTOCOL_VERSION
                    or int(request.context_id) != int(round_state["context_id"])
                    or not hmac.compare_digest(
                        bytes(request.plan_hash), bytes(plan.plan_hash)
                    )
                ):
                    raise ThresholdUnmaskStateError(
                        "persisted threshold reveal request conflicts with the finalized plan"
                    )
                return self._call_with_retry(
                    "reveal_threshold_shares",
                    lambda request=request: self._stub.RevealThresholdShares(
                        request, **self._rpc_call_kwargs()
                    ),
                )

        own = round_state["participants_by_id"][worker_id]
        reveals = [
            worker_pb2.ThresholdShareReveal(
                dealer_worker_id=worker_id,
                holder_worker_id=worker_id,
                holder_id=int(own["holder_id"]),
                secret_kind=int(worker_pb2.SELF_MASK_SEED),
                direct_self_seed=bytes(round_state["self_seed"]),
            )
        ]
        for (dealer_id, proto_kind), package in sorted(round_state["received"].items()):
            authorized_kind = (
                int(worker_pb2.PAIRWISE_DH_SK)
                if dealer_id in dropped
                else int(worker_pb2.SELF_MASK_SEED)
            )
            if int(proto_kind) != authorized_kind:
                continue
            reveals.append(
                worker_pb2.ThresholdShareReveal(
                    dealer_worker_id=dealer_id,
                    holder_worker_id=worker_id,
                    holder_id=int(own["holder_id"]),
                    secret_kind=int(proto_kind),
                    share=bytes(package["share"]),
                    dealer_signature=bytes(package["signature"]),
                    envelope_hash=bytes(package["envelope_hash"]),
                )
            )
        signer = getattr(self._chain_client, "sign_audit_reveal", None)
        for reveal in reveals:
            if callable(signer):
                reveal.holder_signature = bytes(
                    signer(
                        _threshold_reveal_digest(
                            context_id=int(round_state["context_id"]),
                            plan_hash=bytes(plan.plan_hash),
                            reveal=reveal,
                        )
                    )
                )
        request = worker_pb2.RevealThresholdSharesRequest(
            worker_id=worker_id,
            task_id=int(task_id),
            epoch=int(epoch),
            shard_index=int(shard_index),
            protocol_version=THRESHOLD_UNMASK_PROTOCOL_VERSION,
            context_id=int(round_state["context_id"]),
            plan_hash=bytes(plan.plan_hash),
            reveals=reveals,
        )
        if store is not None:
            store.record_reveal(
                reveal_entry_id,
                request.SerializeToString(deterministic=True),
            )
        return self._call_with_retry(
            "reveal_threshold_shares",
            lambda: self._stub.RevealThresholdShares(
                request, **self._rpc_call_kwargs()
            ),
        )

    def close(self) -> None:
        self._channel.close()

    def _call_with_retry(self, operation: str, invoke):
        attempt = 0
        delay = self._initial_backoff_seconds
        while True:
            try:
                return invoke()
            except grpc.RpcError as exc:
                if (
                    not self._should_retry_rpc_error(exc)
                    or attempt >= self._max_retries
                ):
                    raise
            except OSError:
                if attempt >= self._max_retries:
                    raise

            attempt += 1
            if delay > 0:
                self._sleep(delay)
            delay = min(
                self._max_backoff_seconds,
                delay * self._backoff_multiplier
                if delay > 0
                else self._initial_backoff_seconds,
            )

    def _should_retry_rpc_error(self, exc: grpc.RpcError) -> bool:
        try:
            code = exc.code()
        except Exception:
            return False
        return code in self._RETRYABLE_GRPC_CODES

    def _vector_prepare_kwargs(self, request) -> dict[str, Any]:
        kwargs = self._rpc_call_kwargs()
        signer = self._registration_signers.get(request.worker_id) or getattr(
            self._chain_client, "sign_audit_reveal", None
        )
        if callable(signer):
            genesis_reader = getattr(self._chain_client, "get_genesis_hash", None)
            genesis = bytes(genesis_reader()) if callable(genesis_reader) else bytes(32)
            metadata = list(kwargs.get("metadata", ()))
            metadata.extend([
                ("flchain-vector-prepare-genesis-bin", genesis),
                ("flchain-vector-prepare-signature-bin", bytes(signer(vector_prepare_digest(request, genesis)))),
            ])
            kwargs["metadata"] = metadata
        return kwargs

    def _rpc_call_kwargs(self) -> dict[str, Any]:
        kwargs: dict[str, Any] = {"timeout": self._rpc_timeout_seconds}
        if self._auth_metadata is not None:
            kwargs["metadata"] = self._auth_metadata
        return kwargs

    def _cleanup_session_state(self, current_epoch: int) -> None:
        if self._threshold_unmask_enabled:
            self._prune_settled_threshold_state()
            return
        cutoff = current_epoch - self._session_retention_epochs
        if cutoff < 0:
            return

        for store in self._threshold_stores.values():
            store.prune_rounds_through_epoch(cutoff)

        for key in [key for key in self._dh_keypairs_by_epoch if key[1] <= cutoff]:
            self._dh_keypairs_by_epoch.pop(key, None)
        for key in [key for key in self._peer_public_keys_by_epoch if key[1] <= cutoff]:
            self._peer_public_keys_by_epoch.pop(key, None)
        for round_key in [
            round_key
            for round_key in self._unmask_openings_by_round
            if round_key[1] <= cutoff
        ]:
            self._unmask_openings_by_round.pop(round_key, None)
        for round_key in [
            round_key for round_key in self._threshold_rounds if round_key[2] <= cutoff
        ]:
            self._threshold_rounds.pop(round_key, None)
        for context_key in [
            context_key
            for context_key in self._threshold_mask_keys
            if context_key[2] <= cutoff
        ]:
            self._threshold_mask_keys.pop(context_key, None)
        for context_key in [
            context_key
            for context_key in self._threshold_relay_keys
            if context_key[2] <= cutoff
        ]:
            self._threshold_relay_keys.pop(context_key, None)

    def _prune_settled_threshold_state(self) -> None:
        """Retire secrets only from a positive finalized settlement result."""

        resolver = getattr(self._chain_client, "is_task_epoch_settled", None)
        if not callable(resolver) or not self._threshold_stores:
            return
        contributions_by_store: dict[
            str, tuple[ThresholdUnmaskStateStore, set[tuple[int, int, int]]]
        ] = {}
        all_contributions: set[tuple[int, int, int]] = set()
        for worker_id, store in self._threshold_stores.items():
            contributions = store.contribution_contexts()
            contributions_by_store[worker_id] = (store, contributions)
            all_contributions.update(contributions)

        settled_task_epochs: set[tuple[int, int]] = set()
        for task_id, epoch in sorted(
            {(task_id, epoch) for task_id, epoch, _shard in all_contributions}
        ):
            try:
                if resolver(int(task_id), int(epoch)) is True:
                    settled_task_epochs.add((int(task_id), int(epoch)))
            except Exception:  # noqa: BLE001 - unknown/error always retains secrets
                continue
        if not settled_task_epochs:
            return

        settled_contributions = {
            contribution
            for contribution in all_contributions
            if (int(contribution[0]), int(contribution[1])) in settled_task_epochs
        }
        for _worker_id, (store, contributions) in contributions_by_store.items():
            store.prune_contributions(contributions & settled_contributions)

        for cache in (
            self._threshold_rounds,
            self._threshold_mask_keys,
            self._threshold_relay_keys,
        ):
            for cache_key in list(cache):
                contribution = (
                    int(cache_key[1]),
                    int(cache_key[2]),
                    int(cache_key[3]),
                )
                if contribution in settled_contributions:
                    cache.pop(cache_key, None)

    def prune_settled_completion_receipts(self) -> int:
        """Retire completion evidence only after finalized task settlement.

        The chain reader is intentionally passed through to ``ReceiptStore``:
        that store caches exact task/epoch answers for one atomic pruning pass
        and treats every non-``True`` value or reader error as unknown/retain.
        """
        store = self._receipt_store
        resolver = getattr(self._chain_client, "is_task_epoch_settled", None)
        if store is None or not callable(resolver):
            return 0
        return int(store.prune_settled_completion_receipts(resolver))


class FLWorker:
    def __init__(self, config: FLConfig, chain_client: Any) -> None:
        config.chain.validate()
        config.privacy.validate()
        config.verification.validate()
        config.worker.validate()
        self.config = config
        self.chain_client = chain_client
        self.dp = DifferentialPrivacy(
            max_gradient_norm=config.privacy.max_gradient_norm,
            sigma=config.privacy.dp_sigma,
        )
        # M7: optional accountant persistence — reported epsilon stays
        # monotone across worker restarts / retries (state file is reloaded
        # via the conservative elementwise-max merge in load_state_dict).
        self._dp_state_file = os.getenv("FLCHAIN_DP_STATE_FILE") or None
        deployment_mode = normalize_deployment_mode(
            os.getenv("FLCHAIN_DEPLOYMENT_MODE", "local")
        )
        self._deployment_mode = deployment_mode
        self._compression_mode = _configured_compression_mode()
        if deployment_mode == "production" and self._compression_mode != "none":
            raise RuntimeError(
                "production top-k compression is disabled until its transform "
                "metadata and error-feedback residual are protocol-bound and durable"
            )
        try:
            self._compression_top_k = int(os.getenv("FLCHAIN_TOPK", "0"))
        except ValueError as exc:
            raise ValueError("FLCHAIN_TOPK must be a non-negative integer") from exc
        if self._compression_top_k < 0:
            raise ValueError("FLCHAIN_TOPK must be a non-negative integer")
        self._compressors: dict[tuple[int, int, bool], tuple[tuple[Any, ...], Any]] = {}
        if deployment_mode == "production" and not self._dp_state_file:
            raise RuntimeError(
                "FLCHAIN_DP_STATE_FILE is required in production so the tight "
                "RDP accountant survives worker restarts"
            )
        if self._dp_state_file:
            parent = os.path.dirname(os.path.abspath(self._dp_state_file))
            os.makedirs(parent, mode=0o700, exist_ok=True)
            self.dp_accountant = RDPAccountant.load_state(self._dp_state_file)
            # Create/validate the state file before doing any training. The
            # chain budget is the rollback-resistant authority; this file
            # provides tight local accounting across normal restarts.
            self.dp_accountant.save_state(self._dp_state_file)
        else:
            self.dp_accountant = RDPAccountant()
        # M7: the FULL DP policy committed into every noise attestation.
        self.dp_policy = DpPolicy.from_floats(
            sample_rate=config.privacy.dp_sampling_rate,
            clip_norm=config.privacy.max_gradient_norm,
        )
        # The task's shard count. The config's legacy CRT prime list is only
        # the default; a chain backend overrides it from the task below.
        self.num_shards = len(config.privacy.crt_primes)
        # V2 commitments carry the task's `SketchConfig::params_id`. Until the
        # chain value is read at startup, use the default the task creator
        # derives when it supplies none (spec 44, ADR 0055).
        self.params_id = default_task_params_id(
            config.chain.task_id, config.chain.model_hash
        )
        self._vrf_seed_file = os.getenv("FLCHAIN_VRF_SEED_FILE") or None
        if deployment_mode == "production" and not self._vrf_seed_file:
            raise RuntimeError(
                "FLCHAIN_VRF_SEED_FILE is required in production because the "
                "registered VRF key is immutable"
            )
        self._vrf_keypair = (
            _load_or_create_vrf_keypair(self._vrf_seed_file)
            if self._vrf_seed_file
            else _generate_vrf_keypair()
        )
        # The in-memory backend also records this key so its wheel-free audit
        # verifier can exercise the full selected-reveal path.
        vrf_pub = self._vrf_keypair[0]
        self.chain_client.bootstrap_demo_state(
            task_id=config.chain.task_id,
            model_hash=config.chain.model_hash,
            crt_primes=config.privacy.crt_primes,
            min_train_steps=max(50, config.worker.local_steps),
            worker_id=config.worker.worker_id,
            vrf_public_key=vrf_pub,
        )
        if hasattr(self.chain_client, "get_task_params_id"):
            chain_params_id = self.chain_client.get_task_params_id(
                config.chain.task_id
            )
            if chain_params_id is not None:
                self.set_params_id(chain_params_id)
        if hasattr(self.chain_client, "get_task_num_shards"):
            self.num_shards = int(
                self.chain_client.get_task_num_shards(config.chain.task_id)
            )
        # Keep the quantizer's clip in lockstep with the DP policy clip, so
        # the published privatized norm never exceeds MAX_GRADIENT_NORM.
        self.quantizer = GradientQuantizer(
            quantization_bits=config.privacy.quantization_bits,
            max_gradient_norm=config.privacy.max_gradient_norm,
        )
        # (worker, task_id, epoch, shard_index) -> DP audit reveal material.
        # This MUST survive the delay between commitment inclusion and audit
        # selection.  A worker restart during that window must not turn an
        # otherwise answerable audit into an inconclusive missing reveal.
        explicit_reveal_state = os.getenv("FLCHAIN_AUDIT_REVEAL_STATE_FILE", "").strip()
        if explicit_reveal_state:
            self._audit_reveal_state_file = explicit_reveal_state
        elif self._dp_state_file:
            self._audit_reveal_state_file = os.path.join(
                os.path.dirname(os.path.abspath(self._dp_state_file)),
                "audit-reveal-state",
                "pending.json",
            )
        else:
            self._audit_reveal_state_file = None
        if deployment_mode == "production" and not self._audit_reveal_state_file:
            raise RuntimeError(
                "durable pending audit reveal state is required in production"
            )
        self._audit_reveal_state = (
            PendingAuditRevealState(self._audit_reveal_state_file)
            if self._audit_reveal_state_file
            else None
        )
        explicit_envelope_dir = os.getenv(
            "FLCHAIN_PREPARED_AUDIT_REVEAL_DIR", ""
        ).strip()
        if explicit_envelope_dir:
            envelope_dir = explicit_envelope_dir
        elif self._audit_reveal_state_file:
            envelope_dir = os.path.join(
                os.path.dirname(os.path.abspath(self._audit_reveal_state_file)),
                "prepared-envelopes",
            )
        else:
            envelope_dir = ""
        if deployment_mode == "production" and not envelope_dir:
            raise RuntimeError(
                "durable prepared audit reveal storage is required in production"
            )
        self._prepared_audit_reveal_store = (
            PreparedAuditRevealEnvelopeStore(envelope_dir) if envelope_dir else None
        )
        self.audit_reveals: dict[tuple[str, int, int, int], dict[str, Any]] = (
            self._audit_reveal_state.load() if self._audit_reveal_state else {}
        )
        self._max_audit_reveals = MAX_PENDING_AUDIT_REVEALS
        explicit_payload_dir = os.getenv("FLCHAIN_PREPARED_PAYLOAD_DIR", "").strip()
        if explicit_payload_dir:
            payload_dir = explicit_payload_dir
        elif self._dp_state_file:
            payload_dir = os.path.join(
                os.path.dirname(os.path.abspath(self._dp_state_file)),
                "prepared-payloads",
            )
        else:
            payload_dir = ""
        if deployment_mode == "production" and not payload_dir:
            raise RuntimeError(
                "durable FLCHAIN_PREPARED_PAYLOAD_DIR is required in production"
            )
        if payload_dir:
            self._prepared_payload_store = PreparedPayloadStore(payload_dir)
        else:
            self._prepared_payload_store = None
        # P2a: set by `enable_pott()` once the shard assignment is known.
        # Absent = rounds submit no transcript binding and are unauditable.
        self.pott_session: Any = None

    def _persist_prepared_v2_update(
        self, v2_update: dict[str, Any], *, epoch: int, shard_index: int
    ) -> None:
        store = self._prepared_payload_store
        if store is None:
            if self._deployment_mode == "production":
                raise RuntimeError("production prepared payload store is unavailable")
            return
        prepared = v2_update.get("prepared_payload")
        if not isinstance(prepared, dict):
            raise ValueError("V2 update has no prepared masked payload")
        path = store.save(
            worker_id=self.config.worker.worker_id,
            task_id=int(self.config.chain.task_id),
            epoch=int(epoch),
            shard_index=int(shard_index),
            update_root=bytes(v2_update["update_root"]),
            quantized_values=[int(value) for value in v2_update["quantized_values"]],
            salts=[bytes(salt) for salt in v2_update["salts"]],
            prepared_payload=prepared,
        )
        v2_update["prepared_payload_path"] = path

    def _seal_prepared_v2_replay(
        self,
        v2_update: dict[str, Any],
        *,
        epoch: int,
        shard_index: int,
        bundle: CommitmentBundle,
        num_samples: int,
        num_steps: int,
        loss: float,
    ) -> None:
        """Fsync the exact daemon replay result before chain submission."""

        store = self._prepared_payload_store
        if store is None:
            if self._deployment_mode == "production":
                raise RuntimeError("production prepared payload store is unavailable")
            return
        path = v2_update.get("prepared_payload_path")
        prepared = v2_update.get("prepared_payload")
        if not isinstance(path, str) or not isinstance(prepared, dict):
            raise ValueError("V2 update was not durably prepared before replay seal")
        if flchain_pb2 is None:
            raise RuntimeError("protobuf support is required to seal V2 replay state")
        commitment = _bundle_to_proto_commitment(
            worker_id=self.config.worker.worker_id,
            task_id=int(self.config.chain.task_id),
            epoch=int(epoch),
            shard_index=int(shard_index),
            bundle=bundle,
            num_samples=int(num_samples),
            num_steps=int(num_steps),
            model_hash=self.config.chain.model_hash,
            v2_update=v2_update,
        )
        serialized = commitment.SerializeToString(deterministic=True)
        store.seal_replay(
            path,
            worker_id=self.config.worker.worker_id,
            task_id=int(self.config.chain.task_id),
            epoch=int(epoch),
            shard_index=int(shard_index),
            threshold_context_id=int(prepared.get("threshold_context_id", 0)),
            commitment_proto=serialized,
            num_samples=int(num_samples),
            num_steps=int(num_steps),
            quantized_norm=int(bundle.quantized_norm),
            loss=float(loss),
            model_hash=self.config.chain.model_hash,
            sketch_seed=bytes(v2_update["sketch_seed"]),
        )
        # Keep this exact protobuf in the in-process retry too. The recovered
        # path uses the same field, so normal retries and daemon restarts drive
        # byte-identical aggregator commitments.
        v2_update["replay_commitment_proto"] = serialized

    def _transition_prepared_v2_replay(
        self,
        v2_update: dict[str, Any] | None,
        state: str,
        *,
        submission_index: int | str | None = None,
        delivered_round_id: int | None = None,
        delivered_attempt: int | None = None,
    ) -> None:
        if v2_update is None or self._prepared_payload_store is None:
            return
        path = v2_update.get("prepared_payload_path")
        if not isinstance(path, str):
            if self._deployment_mode == "production":
                raise RuntimeError("production V2 replay state has no durable path")
            return
        self._prepared_payload_store.transition_replay(
            path,
            state,
            submission_index=submission_index,
            delivered_round_id=delivered_round_id,
            delivered_attempt=delivered_attempt,
        )

    def _current_prepared_v2_receipt_authority(
        self, *, epoch: int, shard_index: int
    ) -> dict[str, Any]:
        """Return one strict same-head authority for delivery rollover checks."""

        reader = getattr(self.chain_client, "get_finalized_receipt_authority", None)
        if not callable(reader):
            raise PreparedPayloadRecoveryError(
                "chain client lacks the atomic finalized receipt authority reader"
            )
        try:
            authority = reader(
                int(self.config.chain.task_id), shard_index=int(shard_index)
            )
        except Exception as exc:
            raise PreparedPayloadRecoveryError(
                "could not resolve the current finalized receipt authority"
            ) from exc
        if not isinstance(authority, dict):
            raise PreparedPayloadRecoveryError(
                "current finalized receipt authority is unavailable"
            )
        round_id = authority.get("round_id")
        attempt = authority.get("attempt")
        authority_shard = authority.get("shard_index")
        task_epoch = authority.get("task_epoch")
        phase = authority.get("phase")
        if (
            type(round_id) is not int
            or not 0 <= round_id < 2**32
            or type(attempt) is not int
            or not 0 <= attempt < 2**32
            or type(authority_shard) is not int
            or authority_shard != int(shard_index)
            or type(task_epoch) is not int
            or task_epoch != int(epoch)
            or authority.get("leader") is None
            or phase
            not in {
                "Open",
                "CommitClosed",
                "SeedFinalized",
                "OpeningsVerified",
                "AggregateProposed",
                "Attesting",
                "Finalized",
                "Settled",
            }
        ):
            raise PreparedPayloadRecoveryError(
                "current finalized receipt authority is malformed or stale"
            )
        return authority

    def _check_batch_accountant(self, snapshot: dict[str, Any], steps: int) -> None:
        """Check the local post-charge floor without changing either accountant."""
        if not self._dp_state_file or steps <= 0:
            raise ValueError("missing durable batch accounting")
        # Loading folds each cumulative counter by maximum. A changed copy
        # means at least one durable counter regressed after signing.
        disk = RDPAccountant.load_state(self._dp_state_file)
        before = disk.state_dict()
        disk.load_state_dict(snapshot)
        if (
            snapshot.get("schema") != RDPAccountant.STATE_SCHEMA
            or snapshot.get("steps", 0) < steps
            or disk.state_dict() != before
        ):
            raise ValueError("batch privacy accountant below signed-round floor")

    def recover_prepared_v2_round(
        self,
        *,
        epoch: int,
        shard_index: int,
        retry_missing_batch: bool = False,
    ) -> WorkerResult | None:
        """Recover one finalized, still-unsettled V2 contribution.

        An explicit batch recovery may send the same signed intent once as
        a single after proving the finalized key vacant. A missing record
        alone never authorizes upload, new training or a new privacy charge.

        Recovery is intentionally stricter than an in-process retry. It reads
        the exact finalized chain commitment and current shard assignment
        before rebuilding a ``WorkerResult``. Missing, malformed or ambiguous
        state raises ``PreparedPayloadRecoveryError`` so the daemon parks; it
        never treats unknown state as permission to retrain or upload.
        """

        store = self._prepared_payload_store
        if store is None:
            return None
        try:
            loaded = store.load_replay(
                worker_id=self.config.worker.worker_id,
                task_id=int(self.config.chain.task_id),
                epoch=int(epoch),
                shard_index=int(shard_index),
            )
        except PreparedPayloadRecoveryError:
            raise
        except Exception as exc:  # noqa: BLE001 - durable ambiguity parks
            raise PreparedPayloadRecoveryError(
                "could not read durable prepared V2 replay state"
            ) from exc
        if loaded is None:
            return None
        replay = loaded["replay"]
        delivery_rollover: dict[str, Any] | None = None
        if replay["state"] == "delivered":
            authority = self._current_prepared_v2_receipt_authority(
                epoch=int(epoch), shard_index=int(shard_index)
            )
            delivered_round = replay.get("delivered_round_id")
            delivered_attempt = replay.get("delivered_attempt")
            if (
                type(delivered_round) is int
                and type(delivered_attempt) is int
                and delivered_round == authority["round_id"]
                and delivered_attempt == authority["attempt"]
            ):
                # Production completion is marked only after a finalized
                # threshold plan, which requires the worker's RoundOpening to
                # be finalized already. Exact-attempt completion therefore has
                # no chain opening left to restore and remains idempotent.
                return None
            # A timeout/leader rollover keeps the contribution commitment and
            # privacy charge fixed while opening a new receipt authority. The
            # immutable payload must therefore replay even though the prior
            # attempt reached its local delivered marker. Legacy unscoped
            # delivered journals take this conservative replay path once.
            delivery_rollover = {
                "round_id": int(authority["round_id"]),
                "attempt": int(authority["attempt"]),
                "leader": authority["leader"],
            }
        if flchain_pb2 is None:
            raise PreparedPayloadRecoveryError(
                "protobuf support is unavailable for prepared V2 recovery"
            )
        commitment = flchain_pb2.GradientCommitment()
        try:
            commitment.ParseFromString(bytes(replay["commitment_proto"]))
            _validate_replay_commitment(
                commitment,
                worker_id=self.config.worker.worker_id,
                task_id=int(self.config.chain.task_id),
                epoch=int(epoch),
                shard_index=int(shard_index),
                loaded=loaded,
            )
        except Exception as exc:  # noqa: BLE001 - malformed protobuf parks
            raise PreparedPayloadRecoveryError(
                "prepared V2 commitment envelope is malformed or inconsistent"
            ) from exc

        identity_reader = getattr(self.chain_client, "proof_worker_bytes", None)
        receipt_reader = getattr(self.chain_client, "get_vector_commitment", None)
        if not callable(identity_reader) or not callable(receipt_reader):
            raise PreparedPayloadRecoveryError(
                "chain client lacks the finalized V2 commitment receipt reader"
            )
        try:
            worker_identity = bytes(identity_reader(self.config.worker.worker_id))
            chain_record = receipt_reader(
                int(self.config.chain.task_id),
                worker_identity,
                int(epoch),
                int(shard_index),
            )
        except Exception as exc:  # noqa: BLE001 - infrastructure is unknown
            raise PreparedPayloadRecoveryError(
                "could not verify the prepared V2 commitment at a finalized head"
            ) from exc
        if "batch_leaf" in replay:
            leaf = replay["batch_leaf"]
            key = self._audit_reveal_key(epoch, shard_index)
            try:
                signed = leaf["commitment"]
                self._check_batch_accountant(
                    replay["batch_accountant"], signed["num_steps"]
                )
                _validate_recovered_chain_commitment(signed, commitment, loaded)
                if (
                    bytes(commitment.proof_worker) != worker_identity
                    or _chain_field_bytes(signed["dp_noise_commitment"])
                    != bytes(commitment.dp_noise_commitment)
                    or signed["verification_profile"] != "V2Sketch"
                    or signed["vector_meta"]["quantization_version"]
                    != int(commitment.vector_meta.quantization_version)
                ):
                    raise ValueError("signed batch does not match the durable payload")

                def prepare_retry():
                    # Never retrain or recharge the local RDP accountant. Require
                    # the durable opening for the exact previously charged update.
                    reveal = self.audit_reveals[key]
                    if (
                        replay["state"] != "submitting"
                        or signed.get("dp_policy") != self.dp_policy.as_dict()
                        or reveal.get(SUBMISSION_STATE_FIELD) != SUBMISSION_SUBMITTING
                        or self._audit_opening_published(reveal)
                    ):
                        raise ValueError("missing pending batch opening")
                    original = build_commitment_bundle(
                        quantized_norm=int(replay["quantized_norm"]),
                        shard_index=shard_index,
                        dp_noise_seed=reveal["dp_noise_seed"],
                        dp_sigma=reveal["dp_sigma"],
                        dp_policy=self.dp_policy,
                        proof_worker=worker_identity,
                    )
                    if (
                        bytes.fromhex(original.dp_noise_commitment)
                        != bytes(commitment.dp_noise_commitment)
                        or original.dp_sigma_quantized != signed["dp_sigma_quantized"]
                    ):
                        raise ValueError("DP evidence changed since batch signing")
                    meta = signed.get("transcript_meta")
                    if meta is not None:
                        session = self.pott_session
                        transcript = session.transcript_for(epoch) if session else None
                        if (
                            not transcript
                            or transcript.root()
                            != _chain_field_bytes(meta["transcript_root"])
                            or transcript.commitment()
                            != _chain_field_bytes(meta["training_commitment"])
                            or session.update_vector_len(epoch)
                            != int(loaded["vector_length"])
                        ):
                            raise ValueError("missing exact batch transcript or update")
                    proof = _sign_vrf(
                        self._vrf_keypair,
                        int(self.config.chain.task_id),
                        epoch,
                        shard_index,
                        self.chain_client,
                    )
                    store.claim_batch_retry(str(loaded["prepared_payload_path"]), leaf)
                    return proof

                chain_record = self.chain_client.reconcile_batch_leaf(
                    leaf,
                    task_id=int(self.config.chain.task_id),
                    epoch=epoch,
                    shard_index=shard_index,
                    record=chain_record,
                    vrf_public_key=bytes(self._vrf_keypair[0]),
                    prepare_retry=prepare_retry if retry_missing_batch else None,
                )
            except Exception as exc:
                raise PreparedPayloadRecoveryError(
                    "cannot reconcile signed batch with finalized state"
                ) from exc
        if chain_record is None:
            raise PreparedPayloadRecoveryError(
                "prepared V2 state has no matching finalized chain commitment"
            )
        try:
            _validate_recovered_chain_commitment(chain_record, commitment, loaded)
        except Exception as exc:  # noqa: BLE001 - mismatch is never replayable
            raise PreparedPayloadRecoveryError(
                "finalized chain commitment does not match prepared replay bytes"
            ) from exc

        context_id = int(replay["threshold_context_id"])
        if context_id:
            assignment_reader = getattr(
                self.chain_client, "get_task_shard_workers", None
            )
            if not callable(assignment_reader):
                raise PreparedPayloadRecoveryError(
                    "chain client lacks the finalized shard-assignment reader"
                )
            try:
                assigned = assignment_reader(
                    int(self.config.chain.task_id), int(shard_index)
                )
                if assigned is None:
                    raise ValueError("finalized shard assignment is unavailable")
                normalized = {_account_identity_bytes(item) for item in assigned}
            except Exception as exc:  # noqa: BLE001 - unknown assignment parks
                raise PreparedPayloadRecoveryError(
                    "could not verify the current finalized shard assignment"
                ) from exc
            if worker_identity not in normalized:
                raise PreparedPayloadRecoveryError(
                    "prepared contribution worker is no longer in its shard assignment"
                )

        # Finalized receipt authority resolves a crash that happened before
        # either local lifecycle transition reached disk. Advance only after
        # every current receipt/assignment check above has succeeded, one step
        # at a time so the journal's monotone transition checks remain useful.
        replay_state = str(replay["state"])
        if "batch_leaf" in replay and key in self.audit_reveals:
            self._set_audit_submission_state(key, SUBMISSION_CONFIRMED)
        if replay_state == "prepared":
            store.transition_replay(str(loaded["prepared_payload_path"]), "submitting")
            replay_state = "submitting"
        if replay_state == "submitting":
            store.transition_replay(
                str(loaded["prepared_payload_path"]),
                "committed",
                submission_index=replay.get("submission_index", "recovered-finalized"),
            )
            replay_state = "committed"
        replay["state"] = replay_state

        try:
            bundle = _bundle_from_proto_commitment(commitment)
            prepared_payload = {
                "protocol_version": int(loaded["protocol_version"]),
                "cohort_hash": bytes(loaded["cohort_hash"]),
                "payload_root": bytes(loaded["payload_root"]),
                "masked_payload_hash": bytes(loaded["masked_payload_hash"]),
                "chunks": tuple(bytes(chunk) for chunk in loaded["chunks"]),
                "payload_hashes": tuple(
                    bytes(digest) for digest in loaded["payload_hashes"]
                ),
                "payload_proofs": tuple(
                    tuple(bytes(digest) for digest in proof)
                    for proof in loaded["payload_proofs"]
                ),
                "stream_hashes": {
                    str(peer): bytes(digest)
                    for peer, digest in loaded["stream_hashes"].items()
                },
                "vector_length": int(loaded["vector_length"]),
                "total_chunks": int(loaded["total_chunks"]),
                "threshold_context_id": context_id,
            }
            v2_update = _build_v2_update_metadata(
                worker_id=self.config.worker.worker_id,
                task_id=int(self.config.chain.task_id),
                epoch=int(epoch),
                shard_index=int(shard_index),
                quantized_values=[int(value) for value in loaded["quantized_values"]],
                params_id=bytes(commitment.params_id),
                salts=[bytes(salt) for salt in loaded["salts"]],
                sketch_seed=bytes(replay["sketch_seed"]),
                sketch_dim=int(self.config.verification.sketch_dim),
                prepared_payload=prepared_payload,
            )
        except Exception as exc:  # noqa: BLE001 - reconstruction must be exact
            raise PreparedPayloadRecoveryError(
                "prepared V2 replay result could not be reconstructed exactly"
            ) from exc
        v2_update["prepared_payload_path"] = str(loaded["prepared_payload_path"])
        v2_update["replay_commitment_proto"] = bytes(replay["commitment_proto"])
        if delivery_rollover is not None:
            v2_update["replay_delivery_rollover"] = delivery_rollover
        return WorkerResult(
            submission_index=str(replay.get("submission_index", "recovered-finalized")),
            bundle=bundle,
            quantized_norm=int(replay["quantized_norm"]),
            epoch=int(epoch),
            num_samples=int(replay["num_samples"]),
            num_steps=int(replay["num_steps"]),
            loss=float(replay["loss"]),
            v2_update=v2_update,
        )

    def mark_prepared_v2_delivered(
        self, result: WorkerResult, *, round_id: int, attempt: int
    ) -> None:
        """Bind delivery to the exact receipt authority that accepted it."""

        self._transition_prepared_v2_replay(
            result.v2_update,
            "delivered",
            submission_index=result.submission_index,
            delivered_round_id=round_id,
            delivered_attempt=attempt,
        )

    def prune_settled_prepared_payloads(self) -> int:
        """Delete private vectors only after positive finalized settlement."""

        store = self._prepared_payload_store
        resolver = getattr(self.chain_client, "is_task_epoch_settled", None)
        if store is None or not callable(resolver):
            return 0
        contexts = store.contribution_contexts()
        settled_task_epochs: set[tuple[int, int]] = set()
        for task_id, epoch in sorted(
            {(task_id, epoch) for task_id, epoch, _shard in contexts}
        ):
            try:
                result = resolver(int(task_id), int(epoch))
            except Exception:  # noqa: BLE001 - unknown retains private payload
                continue
            if result is True:
                settled_task_epochs.add((int(task_id), int(epoch)))
        if not settled_task_epochs:
            return 0
        return store.prune_contributions(
            {
                contribution
                for contribution in contexts
                if (int(contribution[0]), int(contribution[1])) in settled_task_epochs
            }
        )

    def enable_pott(self, shard_index: int, *, state_dir: str | None = None) -> Any:
        """Turn on Proof of Training Transcript for this worker.

        Called after shard resolution, because the transcript, the round seed
        and the dataset commitment are all shard-scoped — enabling it earlier
        would bind every round to shard 0.
        """
        from .pott_session import PottConfig, PottSession

        if self._compression_mode != "none":
            # PoTT v2 audits bind the committed update to clip·(θ_k − θ_0)
            # (ADR 0045). A top-k/error-feedback vector is not that, so an
            # honest worker would fail every audit.
            raise RuntimeError(
                "PoTT requires dense V2 updates; unset FLCHAIN_COMPRESSION"
            )
        directory = state_dir or os.getenv(
            "FLCHAIN_POTT_DIR", os.path.join(".flchain", "pott")
        )
        self.pott_session = PottSession(
            PottConfig(
                task_id=int(self.config.chain.task_id),
                shard_index=int(shard_index),
                worker_id=self.config.worker.worker_id,
                state_dir=directory,
            )
        )
        return self.pott_session

    def consume_audit_reveal(
        self,
        worker: str,
        task_id: int,
        epoch: int,
        shard_index: int,
    ) -> dict[str, Any] | None:
        """Return one selected opening once and retain its durable tombstone."""
        key = (str(worker), int(task_id), int(epoch), int(shard_index))
        if key[0] != self._audit_worker_identity():
            return None
        reveal = self.audit_reveals.get(key)
        if reveal is None or self._audit_opening_published(reveal):
            return None
        self._set_audit_opening_published(key)
        return self._audit_reveal_material(reveal)

    def _persist_audit_reveals(self) -> None:
        state = getattr(self, "_audit_reveal_state", None)
        if state is not None:
            state.save(self.audit_reveals)

    def _store_audit_reveal(
        self,
        key: tuple[str, int, int, int],
        reveal: dict[str, Any],
    ) -> None:
        marker = object()
        previous = self.audit_reveals.get(key, marker)
        self.audit_reveals[key] = reveal
        try:
            self._persist_audit_reveals()
        except Exception:
            if previous is marker:
                self.audit_reveals.pop(key, None)
            else:
                self.audit_reveals[key] = previous
            raise

    def _prune_finished_audit_reveals(
        self,
        snapshot: tuple[
            int,
            list[dict[str, Any]],
            frozenset[tuple[int, str]],
        ]
        | None = None,
    ) -> int:
        """Delete only keys retired in one GRANDPA-finalized state snapshot.

        Task epoch, delayed-selection counters, and pending audits must all be
        queried at the same finalized block hash. Sequential best-head reads
        are unsafe even in a monotone hand-off order: a transient fork can show
        an advanced task epoch while the canonical finalized state still needs
        this opening.

        A missing snapshot API, malformed result, or finality/RPC failure
        retains evidence. It is safer to stop at the bounded queue limit than
        to guess that an old commitment was not selected and silently destroy
        its only opening.
        """
        if not self.audit_reveals:
            return 0
        if snapshot is None:
            try:
                snapshot = self._finalized_audit_snapshot()
            except Exception:  # noqa: BLE001 - unknown means retain, never delete
                return 0
        current_epoch, pending_entries, selection_pending = snapshot
        task_id = int(self.config.chain.task_id)

        candidates = [
            key
            for key, reveal in self.audit_reveals.items()
            if key[1] == task_id
            and key[2] < current_epoch
            # A disclosure journal is written immediately before the mailbox
            # publish.  Until its charge completes, publication may already
            # have reached durable storage even when the later opening
            # tombstone did not, so no pruning path may discard it.
            and reveal.get(DISCLOSURE_CHARGED_FIELD) is not False
        ]
        if not candidates:
            return 0

        try:
            pending_keys = {
                (
                    str(entry.get("worker", "")),
                    task_id,
                    int(entry["epoch"]),
                    int(entry["shard_index"]),
                )
                for entry in pending_entries
            }
        except Exception:  # noqa: BLE001 - unknown means retain, never delete
            return 0

        removable = [
            key
            for key in candidates
            if key not in pending_keys and (key[2], key[0]) not in selection_pending
        ]
        if not removable:
            return 0
        snapshot = dict(self.audit_reveals)
        prepared_store = getattr(self, "_prepared_audit_reveal_store", None)
        if prepared_store is not None:
            for key in removable:
                digest = self.audit_reveals[key].get(PREPARED_ENVELOPE_DIGEST_FIELD)
                if digest is not None:
                    # The finalized snapshot already proved this audit and
                    # every delayed selection terminal. Delete only the exact
                    # content-addressed private spool entry; the remote
                    # janitor has its own chain-gated lifecycle.
                    prepared_store.delete(key, bytes(digest))
        for key in removable:
            self.audit_reveals.pop(key, None)
        try:
            self._persist_audit_reveals()
        except Exception:
            self.audit_reveals = snapshot
            raise
        return len(removable)

    def _finalized_audit_snapshot(
        self,
    ) -> tuple[
        int,
        list[dict[str, Any]],
        frozenset[tuple[int, str]],
    ]:
        """Return strictly normalized audit state from one finalized block."""
        reader = getattr(self.chain_client, "get_audit_prune_snapshot", None)
        if not callable(reader):
            raise RuntimeError("chain client has no finalized audit snapshot reader")
        task_id = int(self.config.chain.task_id)
        epoch_workers = {
            (int(key[2]), str(key[0]))
            for key in self.audit_reveals
            if int(key[1]) == task_id
        }
        raw = reader(task_id, epoch_workers)
        finalized_hash = getattr(raw, "finalized_block_hash", None)
        if not isinstance(finalized_hash, str) or not finalized_hash:
            raise RuntimeError("finalized audit snapshot has no block identity")
        task_epoch = getattr(raw, "task_epoch", None)
        if isinstance(task_epoch, bool) or not isinstance(task_epoch, int):
            raise RuntimeError("finalized audit snapshot has an invalid task epoch")
        pending = [dict(entry) for entry in getattr(raw, "pending_audits")]
        selection: set[tuple[int, str]] = set()
        for item in getattr(raw, "selection_pending"):
            if not isinstance(item, (tuple, list)) or len(item) != 2:
                raise RuntimeError("finalized audit snapshot has an invalid selection")
            epoch, worker = item
            if isinstance(epoch, bool) or not isinstance(epoch, int):
                raise RuntimeError("finalized audit snapshot has an invalid selection")
            selection.add((epoch, str(worker)))
        return task_epoch, pending, frozenset(selection)

    def _ensure_audit_reveal_capacity(self, key: tuple[str, int, int, int]) -> None:
        if (
            key in self.audit_reveals
            or len(self.audit_reveals) < self._max_audit_reveals
        ):
            return
        self._prune_finished_audit_reveals()
        if len(self.audit_reveals) >= self._max_audit_reveals:
            raise RuntimeError(
                "pending audit reveal state is full; refusing a new commitment "
                "until delayed selections can be verified and pruned"
            )

    def _audit_worker_identity(self) -> str:
        """Return the identity represented in ``PendingAudits`` storage."""
        resolver = getattr(self.chain_client, "audit_worker_identity", None)
        if resolver is None:
            return str(self.config.worker.worker_id)
        return str(resolver(self.config.worker.worker_id))

    def _audit_reveal_key(
        self, epoch: int, shard_index: int
    ) -> tuple[str, int, int, int]:
        return (
            self._audit_worker_identity(),
            int(self.config.chain.task_id),
            int(epoch),
            int(shard_index),
        )

    @staticmethod
    def _audit_submission_state(reveal: dict[str, Any]) -> str:
        # Missing state is a pre-state-machine entry. It may have survived an
        # ambiguous RPC response, so it is never treated as ``prepared``.
        state = str(reveal.get(SUBMISSION_STATE_FIELD, SUBMISSION_SUBMITTING))
        return state if state in SUBMISSION_STATES else SUBMISSION_SUBMITTING

    @staticmethod
    def _audit_opening_published(reveal: dict[str, Any]) -> bool:
        return reveal.get(OPENING_PUBLISHED_FIELD) is True

    @staticmethod
    def _audit_reveal_material(reveal: dict[str, Any]) -> dict[str, Any]:
        """Strip private submission metadata from an audit opening payload."""
        return {
            field: value
            for field, value in reveal.items()
            if field
            not in {
                SUBMISSION_STATE_FIELD,
                OPENING_PUBLISHED_FIELD,
                PREPARED_ENVELOPE_DIGEST_FIELD,
                *DISCLOSURE_JOURNAL_FIELDS,
            }
        }

    def _set_audit_submission_state(
        self,
        key: tuple[str, int, int, int],
        submission_state: str,
    ) -> None:
        if submission_state not in SUBMISSION_STATES:
            raise ValueError(
                f"invalid audit reveal submission state {submission_state!r}"
            )
        reveal = self.audit_reveals.get(key)
        if reveal is None:
            raise RuntimeError("pending audit reveal disappeared during submission")
        if self._audit_submission_state(reveal) == submission_state:
            return
        self._store_audit_reveal(
            key,
            {**reveal, SUBMISSION_STATE_FIELD: submission_state},
        )

    def _set_audit_opening_published(self, key: tuple[str, int, int, int]) -> None:
        reveal = self.audit_reveals.get(key)
        if reveal is None:
            raise RuntimeError("pending audit reveal disappeared during publication")
        if self._audit_opening_published(reveal):
            return
        self._store_audit_reveal(
            key,
            {**reveal, OPENING_PUBLISHED_FIELD: True},
        )

    def require_round_submission_safe(
        self,
        epoch: int,
        shard_index: int,
    ) -> None:
        """Fail closed before re-training a round with a retained opening.

        A ``prepared`` entry proves the submit RPC was never entered because
        the transition to ``submitting`` is durably fsynced first. It does *not*
        prove whether the separately persisted local RDP charge completed. The
        worker therefore parks that state too: automatically retraining and
        replacing it can charge the same logical round repeatedly after a proof
        backend failure or a crash between the two durable files. Once an RPC
        was attempted, a false lookup additionally cannot exclude a
        mempool/inclusion race.
        """
        key = self._audit_reveal_key(epoch, shard_index)
        reveal = self.audit_reveals.get(key)
        if reveal is None:
            return
        submission_state = self._audit_submission_state(reveal)
        if submission_state not in SUBMISSION_STATES:
            submission_state = SUBMISSION_SUBMITTING

        checker = getattr(self.chain_client, "is_commitment_verified", None)
        if not callable(checker):
            raise PendingCommitmentRecoveryError(
                "unknown",
                submission_state,
                "cannot reconcile retained audit opening: the chain client has "
                "no exact commitment reader",
            )
        try:
            # On Substrate this MUST be the signer SS58, not the friendly
            # WORKER_ID label; VerifiedCommitments is keyed by the signer.
            matched = checker(
                self._audit_worker_identity(),
                int(self.config.chain.task_id),
                int(epoch),
                int(shard_index),
            )
        except Exception as exc:
            raise PendingCommitmentRecoveryError(
                "unknown",
                submission_state,
                "cannot reconcile retained audit opening because the exact "
                "on-chain commitment query failed",
            ) from exc
        if not isinstance(matched, bool):
            raise PendingCommitmentRecoveryError(
                "unknown",
                submission_state,
                "cannot reconcile retained audit opening because the exact "
                "on-chain commitment query returned a non-boolean result",
            )
        if matched:
            if submission_state != SUBMISSION_CONFIRMED:
                self._set_audit_submission_state(key, SUBMISSION_CONFIRMED)
            raise PendingCommitmentRecoveryError(
                "confirmed",
                SUBMISSION_CONFIRMED,
                "the exact round commitment is already on-chain; retaining its "
                "opening and refusing to re-train or spend privacy budget",
            )
        if submission_state == SUBMISSION_PREPARED:
            raise PendingCommitmentRecoveryError(
                "prepared",
                submission_state,
                "this round has durable pre-submission material whose local RDP "
                "charge may already have completed; refusing to retrain or "
                "overwrite it without explicit reconciliation",
            )
        raise PendingCommitmentRecoveryError(
            "ambiguous",
            submission_state,
            "a commitment RPC was already attempted for this retained opening; "
            "current absence cannot exclude mempool/inclusion ambiguity, so the "
            "worker refuses to overwrite it",
        )

    def _load_or_prepare_audit_reveal_envelope(
        self,
        key: tuple[str, int, int, int],
        material: dict[str, Any],
        context: Any,
    ) -> tuple[bytes, bytes]:
        """Persist one exact signed V5 envelope before any chain/network I/O."""
        prepared_store = getattr(self, "_prepared_audit_reveal_store", None)
        if prepared_store is None:
            raise RuntimeError("prepared audit reveal envelope store is unavailable")
        reveal = self.audit_reveals.get(key)
        if reveal is None:
            raise RuntimeError("pending audit reveal disappeared before encoding")
        existing = reveal.get(PREPARED_ENVELOPE_DIGEST_FIELD)
        if existing is not None:
            digest = bytes(existing)
            return prepared_store.load(key, digest), digest

        signer = getattr(self.chain_client, "sign_audit_reveal", None)
        if not callable(signer):
            raise RuntimeError("chain client has no audit reveal signer")
        from .audit_reveal_v5 import (
            audit_reveal_v5_digest,
            encode_audit_reveal_envelope_v5,
        )

        encoded = encode_audit_reveal_envelope_v5(
            *key,
            material,
            context=context,
            signer=signer,
        )
        digest = prepared_store.save(key, encoded)
        if digest != audit_reveal_v5_digest(encoded):
            raise RuntimeError("prepared audit reveal digest is inconsistent")
        # This fsync happens before call 19. A process can therefore never
        # commit bytes that it cannot reload after losing the RPC response.
        self._store_audit_reveal(
            key,
            {
                **self.audit_reveals[key],
                PREPARED_ENVELOPE_DIGEST_FIELD: digest,
            },
        )
        return encoded, digest

    def _publish_chain_anchored_audit_reveal(
        self,
        store: Any,
        key: tuple[str, int, int, int],
        material: dict[str, Any],
        context: Any,
    ) -> bool:
        """Commit, reconcile and publish one exact V5 envelope.

        Returns ``False`` when call 19 has been submitted but its digest is
        not yet visible at a GRANDPA-finalized head. The next polling pass
        reloads the same signed bytes and continues; it never re-signs.
        """
        encoded, digest = self._load_or_prepare_audit_reveal_envelope(
            key, material, context
        )
        context_reader = getattr(self.chain_client, "get_audit_reveal_context", None)
        committer = getattr(self.chain_client, "commit_audit_reveal_digest", None)
        verifier = getattr(self.chain_client, "verify_audit_reveal_signature", None)
        raw_publisher = getattr(store, "publish_encoded", None)
        if not all(
            callable(item)
            for item in (context_reader, committer, verifier, raw_publisher)
        ):
            raise RuntimeError("protocol-V5 audit reveal interfaces are incomplete")

        chain_digest = getattr(context, "reveal_digest", None)
        if chain_digest is None:
            committer(key[1], key[0], key[2], key[3], digest)
            # Inclusion is not finality. Re-read the entire immutable context
            # at one finalized head and publish only if the exact digest is
            # already visible there. Otherwise the next loop retries safely.
            context = context_reader(key[1], key[0], key[2], key[3])
            chain_digest = getattr(context, "reveal_digest", None)
            if context is None or chain_digest is None:
                return False
        if bytes(chain_digest) != digest:
            raise RuntimeError(
                "on-chain audit reveal digest conflicts with private prepared bytes"
            )

        from .audit_reveal_v5 import decode_audit_reveal_envelope_v5

        prepared = decode_audit_reveal_envelope_v5(
            encoded,
            *key,
            context=context,
            expected_digest=digest,
            verifier=verifier,
        )
        # Journal immediately before the first operation that can disclose
        # records outside the worker. A crash after this point conservatively
        # charges once even if the publish response is lost.
        self._prepare_audit_disclosure(key, prepared.transcript)
        reference = raw_publisher(*key, encoded)
        remote_digest = getattr(reference, "sha256", digest.hex())
        if str(remote_digest).removeprefix("0x").lower() != digest.hex():
            raise RuntimeError("remote audit reveal store returned another digest")
        self._set_audit_opening_published(key)
        self._reconcile_audit_disclosure(key)
        return True

    def publish_selected_audit_reveals(self, store: Any) -> int:
        """Publish only reveals that the chain has selected for audit.

        Reveal material remains in private durable worker state until the exact
        commitment key is present in ``PendingAudits``. After a successful
        mailbox publish the entry becomes a durable, non-republishable restart
        guard; it is pruned only after the task epoch advances and delayed
        selection is authoritatively complete.
        """
        # A previous process may have durably published the mailbox entry and
        # then died before its disclosure charge (or before that charge's
        # completion marker). Reconcile every such keyed journal before reading
        # chain work or pruning anything; a disappeared PendingAudit must not
        # make an already-disclosed payload invisible to the local ledger.
        self._reconcile_pending_audit_disclosures()
        if not self.audit_reveals:
            return 0
        try:
            snapshot = self._finalized_audit_snapshot()
        except Exception:  # noqa: BLE001 - no finality means no disclosure/deletion
            return 0
        worker = self._audit_worker_identity()
        task_id = int(self.config.chain.task_id)
        published = 0
        _current_epoch, pending, _selection_pending = snapshot
        for entry in pending:
            if str(entry.get("worker", "")) != worker:
                continue
            key = (
                worker,
                task_id,
                int(entry["epoch"]),
                int(entry["shard_index"]),
            )
            reveal = self.audit_reveals.get(key)
            if reveal is None:
                continue
            if self._audit_opening_published(reveal):
                continue
            context_reader = getattr(
                self.chain_client, "get_audit_reveal_context", None
            )
            context = None
            if callable(context_reader):
                if self._prepared_audit_reveal_store is None or not callable(
                    getattr(store, "publish_encoded", None)
                ):
                    raise RuntimeError(
                        "on-chain audit reveal publication requires a durable "
                        "spool and raw write-once store"
                    )
                context = context_reader(task_id, worker, key[2], key[3])
                if context is None:
                    # An anomaly can queue a new audit before the delayed
                    # beacon is final. A legacy write here would tombstone the
                    # journal and prevent the later chain-bound publication.
                    continue
            elif getattr(self, "_deployment_mode", "local") == "production":
                raise RuntimeError(
                    "production audit reveal publication requires protocol-V5 "
                    "finalized context, durable spool and raw write-once store"
                )

            # A PoTT-bound opening with no transcript is malformed evidence.
            # Withhold it so that the committee can abstain on absent data.
            transcript = self._pott_audit_reveal(key[2], key[3])
            if transcript is None and self._audit_is_pott_bound(key, context=context):
                print(
                    json.dumps(
                        {
                            "event": "pott_audit_reveal_withheld",
                            "epoch": key[2],
                            "shard_index": key[3],
                            "reason": "transcript_unavailable_for_bound_audit",
                        }
                    ),
                    flush=True,
                )
                continue
            if context is not None:
                material = self._audit_reveal_material(self.audit_reveals[key])
                if transcript is not None:
                    material["transcript"] = transcript
                if self._publish_chain_anchored_audit_reveal(
                    store, key, material, context
                ):
                    published += 1
                continue

            # Protocol-3 local mailboxes have no chain context API.
            self._prepare_audit_disclosure(key, transcript)
            # Preparing the disclosure journal replaces the in-memory mapping,
            # so build the public material from the refreshed entry.
            reveal = self.audit_reveals[key]
            material = self._audit_reveal_material(reveal)
            if transcript is not None:
                material["transcript"] = transcript
            store.publish(*key, material)
            # Keep a durable tombstone (and the small opening itself) until the
            # task epoch advances. Removing it here re-enabled duplicate
            # training on the daemon's next iteration after a restart.
            self._set_audit_opening_published(key)
            # T1 disclosure accounting (S7). The keyed write-ahead journal
            # distinguishes a charge that never started from one whose
            # accountant save completed but whose completion marker did not.
            # Once that publication intent exists, a crash/error cannot prove
            # the payload stayed private, so restart conservatively charges it
            # once even when the later opening tombstone is absent.
            self._reconcile_audit_disclosure(key)
            published += 1
        self._prune_finished_audit_reveals(snapshot)
        return published

    def _audit_is_pott_bound(
        self,
        key: tuple[str, int, int, int],
        *,
        context: Any = None,
    ) -> bool:
        """Whether this selected audit is bound to a claimed PoTT transcript.

        A live v5 ``context`` exists only for a commitment that carries
        ``transcript_meta`` and derives non-empty ``selected_steps``. Without
        one, the authoritative answer is the commitment the worker actually
        submitted: ``get_commitment_transcript_meta`` on chain clients, or a
        ``transcript_meta`` field inside the ``list_commitments`` record on
        local/in-memory doubles.

        The distinction matters because the outcomes are asymmetric: a bound
        audit answered by a transcript-less envelope is scored MALFORMED (a
        hard finding that votes FAIL and slashes), while an absent reveal is
        an inconclusive outcome the committee abstains on. An honest worker
        therefore withholds the whole reveal when the binding exists but the
        opening cannot be built.
        """
        if context is not None and getattr(context, "selected_steps", None):
            return True
        meta_reader = getattr(self.chain_client, "get_commitment_transcript_meta", None)
        if callable(meta_reader):
            try:
                if meta_reader(key[1], key[0], key[2], key[3]) is not None:
                    return True
            except Exception:  # noqa: BLE001 - fall through to the record scan
                pass
        lister = getattr(self.chain_client, "list_commitments", None)
        if not callable(lister):
            return False
        try:
            commitments = lister(key[1])
        except Exception:  # noqa: BLE001 - unknown; keep the local semantics
            return False
        try:
            identity = _account_identity_bytes(key[0])
        except ValueError:
            return False
        for raw in commitments or []:
            try:
                record = dict(raw)
            except (TypeError, ValueError):
                continue
            if (
                int(record.get("epoch", -1)) != int(key[2])
                or int(record.get("shard_index", -1)) != int(key[3])
            ):
                continue
            account = record.get("worker", record.get("worker_id", ""))
            if str(account) != key[0]:
                try:
                    if _account_identity_bytes(account) != identity:
                        continue
                except ValueError:
                    continue
            meta = record.get("transcript_meta", record.get("transcriptMeta"))
            if meta:
                return True
        return False

    @staticmethod
    def _audit_disclosure_records(transcript: dict[str, Any] | None) -> int | None:
        """Count records in the exact payload, or ``None`` for DP-only reveals."""
        if transcript is None:
            return None
        try:
            return sum(
                len(step.get("batch") or []) for step in transcript.get("steps") or []
            )
        except (AttributeError, TypeError):
            return None

    def _prepare_audit_disclosure(
        self,
        key: tuple[str, int, int, int],
        transcript: dict[str, Any] | None,
    ) -> None:
        """Durably journal one selected raw-record disclosure before publish.

        The journal stores the ledger's exact pre-charge counters. Those totals
        make the later reconciliation idempotent even when the accountant file
        was fsynced but this audit entry's completion bit was not.
        """
        reveal = self.audit_reveals.get(key)
        if reveal is None:
            raise RuntimeError("pending audit reveal disappeared before publication")
        records = self._audit_disclosure_records(transcript)
        has_journal = DISCLOSURE_RECORDS_FIELD in reveal
        if has_journal:
            if records is None or int(reveal[DISCLOSURE_RECORDS_FIELD]) != records:
                raise RuntimeError(
                    "audit disclosure payload changed after its durable journal "
                    "was prepared"
                )
            return
        if records is None:
            return
        accountant = getattr(self, "dp_accountant", None)
        ledger = getattr(accountant, "audit_disclosure", None)
        if ledger is None:
            return
        self._store_audit_reveal(
            key,
            {
                **reveal,
                DISCLOSURE_RECORDS_FIELD: records,
                DISCLOSURE_BASE_RECORDS_FIELD: int(ledger.disclosed_records),
                DISCLOSURE_BASE_AUDITS_FIELD: int(ledger.audits),
                DISCLOSURE_CHARGED_FIELD: False,
            },
        )

    def _reconcile_audit_disclosure(self, key: tuple[str, int, int, int]) -> bool:
        """Charge one publication-intent journal exactly once when needed."""
        reveal = self.audit_reveals.get(key)
        if (
            reveal is None
            or DISCLOSURE_RECORDS_FIELD not in reveal
            or reveal.get(DISCLOSURE_CHARGED_FIELD) is True
        ):
            return False
        accountant = getattr(self, "dp_accountant", None)
        ledger = getattr(accountant, "audit_disclosure", None)
        if ledger is None:
            raise RuntimeError(
                "published audit disclosure cannot be reconciled without its ledger"
            )

        records = int(reveal[DISCLOSURE_RECORDS_FIELD])
        base_records = int(reveal[DISCLOSURE_BASE_RECORDS_FIELD])
        base_audits = int(reveal[DISCLOSURE_BASE_AUDITS_FIELD])
        current = (int(ledger.disclosed_records), int(ledger.audits))
        before = (base_records, base_audits)
        after = (base_records + records, base_audits + 1)
        if current == before:
            ledger.record_disclosure(records)
        elif current != after:
            # Another writer or a rolled-back/partially restored accountant
            # makes additive repair ambiguous. Stop rather than under-counting
            # this disclosure or charging it twice.
            raise RuntimeError(
                "audit disclosure ledger diverged from its keyed durable journal"
            )

        state_file = getattr(self, "_dp_state_file", None)
        if state_file:
            # Do not swallow this error: the published entry remains journaled
            # and every later loop/restart retries the idempotent reconciliation.
            accountant.save_state(state_file)
        self._store_audit_reveal(
            key,
            {**self.audit_reveals[key], DISCLOSURE_CHARGED_FIELD: True},
        )
        return True

    def _reconcile_pending_audit_disclosures(self) -> int:
        """Repair every unconfirmed publication intent before chain work."""
        reconciled = 0
        for key in list(self.audit_reveals):
            if self._reconcile_audit_disclosure(key):
                reconciled += 1
        return reconciled

    def _charge_audit_disclosure(self, transcript: dict[str, Any] | None) -> None:
        """Legacy in-process helper retained for callers outside publication.

        Publication itself uses the keyed journal above. This helper has no
        crash-safe audit key and therefore must never be used on that path.
        """
        records = self._audit_disclosure_records(transcript)
        if records is None:
            return
        accountant = getattr(self, "dp_accountant", None)
        ledger = getattr(accountant, "audit_disclosure", None)
        if ledger is None:
            return
        ledger.record_disclosure(records)
        state_file = getattr(self, "_dp_state_file", None)
        if state_file:
            accountant.save_state(state_file)

    def _pott_record_update(
        self, epoch: int, v2_update: dict[str, Any], *, clip_scale: float
    ) -> None:
        session = getattr(self, "pott_session", None)
        if session is None:
            return
        session.record_update(
            int(epoch),
            quantized_values=v2_update["quantized_values"],
            salts=v2_update["salts"],
            clip_scale=clip_scale,
            num_shards=self.num_shards,
        )

    def _pott_audit_reveal(self, epoch: int, shard_index: int) -> dict[str, Any] | None:
        """The transcript opening for a selected audit, or `None`.

        The audited step indices come from the CHAIN (`audit_steps_for`),
        never from a local derivation: the committee checks against those
        same indices, and deriving them locally from moving entropy would
        produce an opening for steps nobody asked about.

        Failures are reported, not raised. The caller decides what ``None``
        means: for a PoTT-bound audit it withholds the ENTIRE reveal — a
        transcript-less envelope is scored MALFORMED and votes FAIL, whereas
        an absent reveal stays INCONCLUSIVE with committee abstention.
        """
        session = getattr(self, "pott_session", None)
        if session is None:
            return None
        task_id = int(self.config.chain.task_id)
        reader = getattr(self.chain_client, "audit_steps_for", None)
        if not callable(reader):
            return None
        try:
            steps = reader(
                task_id, self._audit_worker_identity(), int(epoch), int(shard_index)
            )
            if not steps:
                return None
            # ADR 0045: the bound update coordinates come from the same pinned
            # beacon as the steps. Without the beacon there are no steps
            # either, so a missing binding here is never an infra artefact.
            coordinates = None
            beacon_reader = getattr(self.chain_client, "audit_beacon_for", None)
            if callable(beacon_reader):
                beacon = beacon_reader(
                    task_id,
                    self._audit_worker_identity(),
                    int(epoch),
                    int(shard_index),
                )
                vector_len = session.update_vector_len(int(epoch))
                if beacon is not None and vector_len:
                    from .pott import UPDATE_BINDING_COORDS, derive_update_coordinates

                    coordinates = derive_update_coordinates(
                        bytes(beacon), vector_len, UPDATE_BINDING_COORDS
                    )
            return session.build_audit_reveal(
                int(epoch), steps, update_coordinates=coordinates
            )
        except Exception as exc:  # noqa: BLE001
            print(
                json.dumps(
                    {
                        "event": "pott_audit_reveal_failed",
                        "epoch": int(epoch),
                        "shard_index": int(shard_index),
                        "error": str(exc)[:200],
                    }
                ),
                flush=True,
            )
            return None

    def set_params_id(self, params_id: bytes | str) -> None:
        """Adopt the task's ``SketchConfig::params_id`` for V2 commitments."""
        if isinstance(params_id, str):
            value = params_id[2:] if params_id.startswith("0x") else params_id
            params_id = bytes.fromhex(value)
        params_id = bytes(params_id)
        if len(params_id) != 32:
            raise ValueError("params_id must be exactly 32 bytes")
        if not any(params_id):
            raise ValueError("params_id must be non-zero")
        self.params_id = params_id

    def _project_privacy_spend(self, num_steps: int) -> float:
        """Fail before local preparation when a round cannot fit the budget."""
        num_steps = _require_uint(num_steps, bits=32, name="num_steps", positive=True)
        projected_epsilon = self.dp_accountant.projected_epsilon(
            additional_steps=num_steps,
            sigma=self.config.privacy.dp_sigma,
            delta=self.config.privacy.dp_delta,
            sampling_rate=self.config.privacy.dp_sampling_rate,
        )
        if projected_epsilon > self.config.privacy.dp_target_epsilon:
            raise RuntimeError(
                "privacy budget exhausted: projected epsilon "
                f"{projected_epsilon:.6f} exceeds target "
                f"{self.config.privacy.dp_target_epsilon:.6f}"
            )
        return projected_epsilon

    def _record_privacy_spend(self, num_steps: int) -> float:
        projected_epsilon = self._project_privacy_spend(num_steps)
        self.dp_accountant.record_steps(
            int(num_steps),
            sigma=self.config.privacy.dp_sigma,
            sampling_rate=self.config.privacy.dp_sampling_rate,
        )
        if self._dp_state_file:
            self.dp_accountant.save_state(self._dp_state_file)
        return projected_epsilon

    def _current_chain_beacon(self) -> tuple[int, bytes]:
        """Fetch the pre-commitment chain beacon used by the DP PRF.

        The aggregation opening seed does not exist until commitments have
        closed, so M7 uses a GRANDPA-finalized block available before the
        worker produces its commitment. Production fails closed if that beacon
        cannot be obtained; dev/in-memory clients provide a synthetic beacon.
        """
        try:
            block_number, beacon = self.chain_client.get_dp_noise_beacon(
                self.config.chain.task_id
            )
            beacon = bytes(beacon)
            if len(beacon) != 32 or not any(beacon):
                raise ValueError("chain beacon must be a non-zero 32-byte hash")
            return int(block_number), beacon
        except Exception as exc:
            if self._deployment_mode == "production":
                raise RuntimeError(
                    "could not obtain a finalized chain beacon for DP noise; "
                    "refusing production commitment"
                ) from exc
            return 0, hashlib.sha256(b"flchain-local-dp-beacon").digest()

    def _dp_vrf_entropy(
        self,
        chain_beacon: bytes,
        *,
        epoch: int,
        shard_index: int,
    ) -> tuple[bytes, bytes, bytes]:
        """Unique, auditable VRF entropy for the delayed chain beacon.

        Production requires the Rust sr25519 implementation. The key was
        immutably registered before the beacon block existed; the auditor can
        therefore verify both the proof and that the worker had no alternate
        key/beacon pair to grind.
        """
        if _rust_privacy is not None and hasattr(_rust_privacy, "sign_sr25519_vrf"):
            result = _rust_privacy.sign_sr25519_vrf(
                self._vrf_keypair[1],
                int(self.config.chain.task_id),
                int(epoch),
                int(shard_index),
                bytes(chain_beacon),
            )
            output = bytes(result["output"])
            pre_output = bytes(result["pre_output"])
            proof = bytes(result["proof"])
            if len(output) != 32 or len(pre_output) != 32 or len(proof) != 64:
                raise RuntimeError("Rust DP VRF returned malformed output")
            return output, pre_output, proof

        if self._deployment_mode == "production":
            raise RuntimeError(
                "production DP entropy requires the flchain_privacy sr25519 VRF"
            )

        # Wheel-free unit-test fallback. It is intentionally accepted only by
        # InMemoryChainClient, never by the Substrate production verifier.
        message = (
            b"FLCHAIN-DP-VRF-FALLBACK-V1"
            + int(self.config.chain.task_id).to_bytes(8, "little")
            + int(epoch).to_bytes(4, "little")
            + int(shard_index).to_bytes(2, "little")
            + bytes(chain_beacon)
        )
        signature = hashlib.pbkdf2_hmac(
            "sha256", message, self._vrf_keypair[0], 1, dklen=32
        )
        output = hashlib.sha256(b"FLCHAIN-DP-VRF-OUTPUT-V1" + signature).digest()
        return output, output, signature + hashlib.sha256(signature).digest()

    def process_round(
        self,
        gradient_norm: float,
        shard_index: int,
        num_samples: int,
        epoch: int,
        *,
        num_steps: int | None = None,
        loss: float = 0.0,
        v2_update: dict[str, Any] | None = None,
        transcript_meta: dict[str, Any] | None = None,
    ) -> WorkerResult:
        _require_uint(shard_index, bits=16, name="shard_index")
        if shard_index >= self.num_shards:
            raise ValueError("shard_index is outside the task shard set")
        _require_uint(epoch, bits=32, name="epoch")
        _require_uint(num_samples, bits=32, name="num_samples", positive=True)
        raw_num_steps = (
            num_steps if num_steps is not None else self.config.worker.local_steps
        )
        effective_num_steps = _require_uint(
            raw_num_steps, bits=32, name="num_steps", positive=True
        )
        gradient_norm = _require_finite_number(
            gradient_norm, name="gradient_norm", non_negative=True
        )
        loss = _require_finite_number(loss, name="loss")
        transcript_meta = _normalize_transcript_meta(
            transcript_meta, num_steps=effective_num_steps
        )
        if v2_update is not None:
            v2_update = _validate_v2_update_structure(
                v2_update, params_id=self.params_id
            )

        reveal_key = self._audit_reveal_key(epoch, shard_index)
        # Defense in depth for direct callers: daemon-level reconciliation is
        # intentionally before training, but nobody may enter the DP-spend /
        # opening-overwrite section while an earlier submission is unresolved.
        self.require_round_submission_safe(epoch, shard_index)
        # The real charge stays after the durable ``prepared`` guard, but a
        # read-only budget preflight belongs before all round preparation. A
        # known exhausted budget must not strand a prepared opening that can
        # only be cleared by operator reconciliation.
        self._project_privacy_spend(effective_num_steps)
        # Never evict an older opening to make room: its delayed selection may
        # still resolve in a later block. Refuse this commitment before the
        # bounded durable queue or local privacy journal advances.
        self._ensure_audit_reveal_capacity(reveal_key)
        # M7: mix fresh worker entropy with the on-chain round seed so noise
        # cannot be pre-ground before the chain fixes the round randomness;
        # the derived seed is still what the attestation commits to (and is
        # revealed on audit), so audit reproducibility is unchanged.
        beacon_block, chain_beacon = self._current_chain_beacon()
        local_entropy, dp_vrf_pre_output, dp_vrf_proof = self._dp_vrf_entropy(
            chain_beacon,
            epoch=epoch,
            shard_index=shard_index,
        )
        dp_seed = derive_dp_noise_seed(
            local_entropy,
            chain_beacon,
            task_id=self.config.chain.task_id,
            epoch=epoch,
            shard_index=shard_index,
        )
        privatized_norm, dp_seed = self.dp.privatize_norm(gradient_norm, seed=dp_seed)
        # Retain the DP audit material so this worker can answer a
        # probabilistic audit for this commitment (see flchain_fl.settlement).
        clipped_norm = max(0.0, min(gradient_norm, self.dp.max_gradient_norm))
        batching = getattr(self.chain_client, "batch_relay", None) is not None
        if batching:
            if (
                v2_update is None
                or self._prepared_payload_store is None
                or not self._vrf_seed_file
                or not self._dp_state_file
                or not self._audit_reveal_state
            ):
                raise RuntimeError(
                    "batch submission requires durable V2, VRF and audit state"
                )
            self.chain_client.require_batch_vrf(bytes(self._vrf_keypair[0]))
        # All numeric/wire conversion stays before durable state or privacy
        # spend. A deterministic configuration failure must not consume a
        # logical round that was never submitted.
        bundle = build_commitment_bundle(
            quantized_norm=self.quantizer.quantize_norm(privatized_norm),
            shard_index=shard_index,
            dp_noise_seed=dp_seed,
            dp_sigma=self.config.privacy.dp_sigma,
            dp_policy=self.dp_policy,
            proof_worker=self.chain_client.proof_worker_bytes(
                self.config.worker.worker_id
            ),
        )
        if v2_update is not None:
            # The exact masked bytes must survive any crash after the chain
            # commitment. Persist and fsync them before DP spend or submission
            # intent advances; a storage failure releases nothing.
            self._persist_prepared_v2_update(
                v2_update, epoch=int(epoch), shard_index=int(shard_index)
            )
        self._store_audit_reveal(
            reveal_key,
            {
                "dp_noise_seed": dp_seed,
                "dp_sigma": self.config.privacy.dp_sigma,
                "local_entropy": local_entropy,
                "chain_beacon": chain_beacon,
                "beacon_block": beacon_block,
                "dp_vrf_pre_output": dp_vrf_pre_output,
                "dp_vrf_proof": dp_vrf_proof,
                "claimed_privatized_norm": privatized_norm,
                # Historical protocol-6 field name. This is a worker-local
                # copy, NOT verifier re-execution; spec 39 ignores it for
                # security decisions and keeps it only for envelope/rollback
                # compatibility.
                "reexecuted_clipped_norm": clipped_norm,
                "max_gradient_norm": self.dp.max_gradient_norm,
                # This state is durable before any submission RPC is entered.
                SUBMISSION_STATE_FIELD: SUBMISSION_PREPARED,
                OPENING_PUBLISHED_FIELD: False,
            },
        )
        # Persist the round guard BEFORE the local RDP charge. Every operation
        # above is local preparation and releases nothing; a beacon/VRF/noise or
        # state-write failure must therefore consume no budget. Conversely, a
        # crash after this point leaves ``prepared`` behind, and the recovery
        # guard parks rather than automatically charging/retraining the same
        # logical round a second time.
        self._record_privacy_spend(effective_num_steps)
        payload = {
            "worker_id": self.config.worker.worker_id,
            "epoch": epoch,
            "shard_index": shard_index,
            "quantized_norm": bundle.quantized_norm,
            "num_samples": num_samples,
            "num_steps": effective_num_steps,
            "bundle": bundle,
            "dp_noise_commitment": bundle.dp_noise_commitment,
            "dp_sigma_quantized": bundle.dp_sigma_quantized,
            "dp_policy": self.dp_policy.as_dict(),
            "model_hash": self.config.chain.model_hash,
            # P2a: `None` leaves the round unauditable, which chains running
            # with RequireTranscript reject outright.
            "transcript_meta": transcript_meta,
            **(v2_update.get("commitment_metadata", {}) if v2_update else {}),
        }
        if v2_update is not None:
            # Seal the complete aggregator-side result while every byte is
            # still local. A crash after entering submit_commitment can then
            # recover this exact commitment/vector instead of parking forever
            # with only chunks and no CommitmentBundle.
            self._seal_prepared_v2_replay(
                v2_update,
                epoch=int(epoch),
                shard_index=int(shard_index),
                bundle=bundle,
                num_samples=int(num_samples),
                num_steps=int(effective_num_steps),
                loss=float(loss),
            )
        # The VRF is signed over the predicted inclusion block's context; if the
        # extrinsic slips to a later block the chain rejects it with
        # VrfProofInvalid. Re-sign against the new head and retry rather than
        # failing the round on an inclusion race. Retries require the decoded
        # FlPow pallet/error identity; names or bare variant bytes without a
        # pallet identity never identify the originating module safely.
        last_error: Exception | None = None
        submission_index = None
        for attempt in range(3):
            if batching:

                def persist_batch_leaf(leaf):
                    snapshot = self.dp_accountant.state_dict()
                    self._check_batch_accountant(snapshot, effective_num_steps)
                    self._prepared_payload_store.bind_batch_leaf(
                        v2_update["prepared_payload_path"], leaf, accountant=snapshot
                    )

                payload["persist_batch_leaf"] = persist_batch_leaf
                payload["batch_vrf_public_key"] = bytes(self._vrf_keypair[0])
                payload["offer_to_batch"] = attempt == 0
            payload["vrf_output"] = _sign_vrf(
                self._vrf_keypair,
                self.config.chain.task_id,
                epoch,
                shard_index,
                self.chain_client,
            )
            # The fsynced state transition is the write-ahead submission intent.
            # After this point a lost response is ambiguous even if a later
            # storage query currently returns false.
            self._transition_prepared_v2_replay(v2_update, "submitting")
            self._set_audit_submission_state(reveal_key, SUBMISSION_SUBMITTING)
            try:
                submission_index = self.chain_client.submit_commitment(
                    self.config.chain.task_id, payload
                )
                self._set_audit_submission_state(reveal_key, SUBMISSION_CONFIRMED)
                self._transition_prepared_v2_replay(
                    v2_update,
                    "committed",
                    submission_index=submission_index,
                )
                last_error = None
                break
            except ConnectionError as exc:
                if not _is_vrf_context_rejection(exc):
                    raise
                # These markers are decoded on-chain dispatch rejections, so a
                # freshly signed in-process retry is safe. Keep the durable
                # state at ``submitting`` nevertheless: ``prepared`` is reserved
                # as proof that no submission RPC was ever entered.
                last_error = exc
        if last_error is not None:
            raise last_error
        return WorkerResult(
            submission_index=submission_index,
            bundle=bundle,
            quantized_norm=bundle.quantized_norm,
            epoch=epoch,
            num_samples=num_samples,
            num_steps=effective_num_steps,
            loss=loss,
            v2_update=v2_update,
        )

    def process_v2_vector_round(
        self,
        *,
        gradient_norm: float,
        quantized_values: list[int],
        shard_index: int,
        num_samples: int,
        epoch: int,
        num_steps: int | None = None,
        loss: float = 0.0,
        salts: list[bytes] | None = None,
        sketch_seed: bytes | None = None,
        masked_payload: bytes | None = None,
        transcript_meta: dict[str, Any] | None = None,
        prepared_payload: dict[str, Any] | None = None,
        payload_preparer: Any = None,
        local_transform: dict[str, Any] | None = None,
        pott_clip_scale: float | None = None,
    ) -> WorkerResult:
        _require_uint(shard_index, bits=16, name="shard_index")
        if shard_index >= self.num_shards:
            raise ValueError("shard_index is outside the task shard set")
        _require_uint(epoch, bits=32, name="epoch")
        _require_uint(num_samples, bits=32, name="num_samples", positive=True)
        effective_num_steps = _require_uint(
            num_steps if num_steps is not None else self.config.worker.local_steps,
            bits=32,
            name="num_steps",
            positive=True,
        )
        _require_finite_number(gradient_norm, name="gradient_norm", non_negative=True)
        _require_finite_number(loss, name="loss")
        transcript_meta = _normalize_transcript_meta(
            transcript_meta, num_steps=effective_num_steps
        )
        local_transform = _normalize_local_transform(local_transform)
        if not quantized_values:
            raise ValueError("quantized_values must not be empty")
        coordinate_min = -(1 << (8 * DEFAULT_VECTOR_INT_BYTES - 1))
        coordinate_max = (1 << (8 * DEFAULT_VECTOR_INT_BYTES - 1)) - 1
        for value in quantized_values:
            if (
                isinstance(value, bool)
                or not isinstance(value, int)
                or not coordinate_min <= value <= coordinate_max
            ):
                raise ValueError(
                    "quantized_values must contain only signed 128-bit integers"
                )
        salts = _normalize_v2_salts(salts, vector_length=len(quantized_values))
        sketch_seed = _normalize_sketch_seed(sketch_seed)
        if masked_payload is not None and not isinstance(
            masked_payload, (bytes, bytearray)
        ):
            raise ValueError("masked_payload must be bytes")
        if masked_payload is not None and (
            prepared_payload is not None or payload_preparer is not None
        ):
            raise ValueError(
                "masked_payload cannot be combined with a prepared payload"
            )
        self.require_round_submission_safe(epoch, shard_index)
        self._project_privacy_spend(effective_num_steps)
        if prepared_payload is None and payload_preparer is not None:
            prepared_payload = payload_preparer(
                quantized_values=list(quantized_values),
                task_id=int(self.config.chain.task_id),
                epoch=int(epoch),
                shard_index=int(shard_index),
                worker_id=self.config.worker.worker_id,
            )
        v2_update = _build_v2_update_metadata(
            worker_id=self.config.worker.worker_id,
            task_id=self.config.chain.task_id,
            epoch=epoch,
            shard_index=shard_index,
            quantized_values=quantized_values,
            params_id=self.params_id,
            salts=salts,
            sketch_seed=sketch_seed,
            sketch_dim=self.config.verification.sketch_dim,
            masked_payload=masked_payload,
            prepared_payload=prepared_payload,
            local_transform=local_transform,
        )
        if transcript_meta is not None and pott_clip_scale is not None:
            # ADR 0045: persisted BEFORE the commitment exists. A failure
            # aborts the round rather than committing a v2 transcript whose
            # update binding this worker could not later open.
            self._pott_record_update(
                epoch,
                v2_update,
                clip_scale=float(pott_clip_scale),
            )
        return self.process_round(
            gradient_norm=gradient_norm,
            shard_index=shard_index,
            num_samples=num_samples,
            epoch=epoch,
            num_steps=num_steps,
            loss=loss,
            v2_update=v2_update,
            transcript_meta=transcript_meta,
        )

    # -- PoTT (P2a of docs/FLPOW_SECURITY.md) ---------------------------

    def _audited_steps_per_round(self) -> int | None:
        """The chain's ``AuditedStepsPerRound`` constant, when readable.

        ``None`` means unknown — the early disclosure-budget check then
        defers to the authoritative gate inside ``build_audit_reveal``. A
        known value lets ``begin_round`` refuse a round that could never
        open an audit before any training budget is spent.
        """
        client = self.chain_client
        value = getattr(client, "audited_steps_per_round", None)
        if value is None:
            constant = getattr(client, "_constant", None)
            if callable(constant):
                try:
                    value = constant("FlPow", "AuditedStepsPerRound", default=0)
                except Exception:  # noqa: BLE001 - unknown defers the check
                    return None
        if callable(value):
            try:
                value = value()
            except Exception:  # noqa: BLE001
                return None
        try:
            count = int(value)
        except (TypeError, ValueError):
            return None
        return count if count > 0 else None

    def _pott_begin(self, trainer: LocalTrainer, epoch: int) -> Any:
        """Attach the transcript recorder + PRF loader, if PoTT is active.

        Best-effort by design: a PoTT setup failure must degrade the round to
        an unauditable-but-valid submission rather than drop a round of real
        training on the floor. The chain is where the policy lives — a chain
        that will not accept unauditable work runs with `RequireTranscript`
        and rejects the submission, which is the correct place for that
        decision.

        The one exception is `AuditDisclosureBudgetExceeded`: a round whose
        audited steps x batch size can never open within the T1 bound is
        statically undefendable, so it is REFUSED, not degraded — degrading
        would still burn training compute and DP budget on a contribution
        that cannot answer its audit.
        """
        from .pott_session import AuditDisclosureBudgetExceeded

        session = getattr(self, "pott_session", None)
        if session is None:
            return None
        try:
            _beacon_block, beacon = self._current_chain_beacon()
            return session.begin_round(
                trainer,
                epoch=epoch,
                beacon=beacon,
                num_steps=int(self.config.worker.local_steps),
                dp_sigma=float(self.config.privacy.dp_sigma),
                audited_steps_per_round=self._audited_steps_per_round(),
            )
        except AuditDisclosureBudgetExceeded:
            raise
        except Exception as exc:  # noqa: BLE001
            print(
                json.dumps(
                    {"event": "pott_round_setup_failed", "error": str(exc)[:200]}
                ),
                flush=True,
            )
            trainer.transcript_recorder = None
            # A PRF loader left over from the LAST successful round still
            # carries that round's seed, so continuing would train this round
            # on an identical batch sequence — a training-quality regression,
            # not just a lost transcript. The round is unauditable either way,
            # so a fresh local seed is strictly better than a repeat.
            loader = trainer.data_loader
            if hasattr(loader, "indices_for_step"):
                from .data_loader import PrfIndexLoader

                trainer.data_loader = PrfIndexLoader(
                    loader.dataset,
                    seed=secrets.token_bytes(32),
                    batch_size=getattr(loader, "_batch_size", 8),
                )
            return None

    def _pott_finish(self, recorder: Any) -> dict[str, Any] | None:
        session = getattr(self, "pott_session", None)
        if session is None or recorder is None:
            return None
        try:
            return session.finish_round(recorder)
        except Exception as exc:  # noqa: BLE001
            print(
                json.dumps(
                    {"event": "pott_transcript_persist_failed", "error": str(exc)[:200]}
                ),
                flush=True,
            )
            # Deliberately drop the binding rather than submit one whose
            # transcript is not on disk: that commitment would advertise an
            # audit this worker could not answer, i.e. a guaranteed failure.
            return None

    def process_training_round(
        self,
        trainer: LocalTrainer,
        shard_index: int,
        epoch: int,
    ) -> WorkerResult:
        _require_uint(shard_index, bits=16, name="shard_index")
        if shard_index >= self.num_shards:
            raise ValueError("shard_index is outside the task shard set")
        _require_uint(epoch, bits=32, name="epoch")
        planned_steps = _require_uint(
            self.config.worker.local_steps,
            bits=32,
            name="local_steps",
            positive=True,
        )
        # This is deliberately before `_pott_begin`: beginning PoTT mutates the
        # loader/recorder, and training writes per-step state. Recovery must not
        # touch either when an earlier submission may already be live.
        self.require_round_submission_safe(epoch, shard_index)
        self._project_privacy_spend(planned_steps)
        recorder = self._pott_begin(trainer, epoch)
        train_result = trainer.train_steps(planned_steps)
        # Reconcile again before persisting the transcript or entering the DP
        # section, closing the window in which a previously ambiguous submit
        # becomes visible while this local training call is running.
        self.require_round_submission_safe(epoch, shard_index)
        transcript_meta = self._pott_finish(recorder)
        return self.process_round(
            gradient_norm=train_result.gradient_norm,
            shard_index=shard_index,
            num_samples=train_result.num_samples,
            epoch=epoch,
            num_steps=train_result.num_steps,
            loss=train_result.loss,
            transcript_meta=transcript_meta,
        )

    def _compress_delta(
        self,
        delta: list[float],
        *,
        shard_index: int,
        adapter_only: bool,
    ) -> tuple[list[int], dict[str, int], Any | None, Any | None]:
        """Prepare a shard-local wire vector without advancing residual state.

        ``FLCHAIN_COMPRESSION=topk_ef`` enables top-k + error feedback
        (``FLCHAIN_TOPK`` sets k; default 1% of coordinates, min 32). The
        residual is committed only after a confirmed chain submission. This
        mode is local/dev-only until residual state and transform metadata are
        protocol-bound and durable.

        Returns ``(quantized, metadata, compressor, candidate)``. The final two
        entries are ``None`` for the dense path.
        """
        from .compression import (
            COMPRESSION_NONE,
            COMPRESSION_TOPK_EF_V1,
            CompressionCandidate,
            CompressionConfig,
            ErrorFeedbackCompressor,
        )

        scale = 1 << self.config.verification.v2_quantization_bits
        if self._compression_mode == "none":
            return (
                quantize_vector(
                    delta,
                    scale=scale,
                    clip_norm=self.config.verification.max_l2_norm,
                ),
                {
                    "compression_version": COMPRESSION_NONE,
                    "compression_top_k": 0,
                },
                None,
                None,
            )

        top_k = self._compression_top_k or max(32, len(delta) // 100)
        top_k = min(top_k, len(delta))
        context_key = (
            int(self.config.chain.task_id),
            int(shard_index),
            bool(adapter_only),
        )
        settings = (
            len(delta),
            COMPRESSION_TOPK_EF_V1,
            top_k,
            self.config.verification.v2_quantization_bits,
            float(self.config.verification.max_l2_norm),
        )
        entry = self._compressors.get(context_key)
        if entry is None:
            compressor = ErrorFeedbackCompressor(
                CompressionConfig(
                    version=COMPRESSION_TOPK_EF_V1,
                    top_k=top_k,
                )
            )
            self._compressors[context_key] = (settings, compressor)
        else:
            prior_settings, compressor = entry
            if prior_settings != settings:
                raise RuntimeError(
                    "compression layout or settings changed within a task/shard"
                )
        candidate = compressor.prepare(
            delta,
            max_output_norm=self.config.verification.max_l2_norm,
            quantization_scale=scale,
        )
        if not isinstance(candidate, CompressionCandidate):
            raise RuntimeError("compressor returned an invalid candidate")
        if candidate.quantized_values is None:
            raise RuntimeError("compressor did not produce a quantized candidate")
        return (
            list(candidate.quantized_values),
            compressor.metadata(),
            compressor,
            candidate,
        )

    def process_v2_training_round(
        self,
        trainer: LocalTrainer,
        shard_index: int,
        epoch: int,
        *,
        payload_preparer: Any = None,
    ) -> WorkerResult:
        """Train locally and submit a V2Sketch-profile commitment.

        The committed update vector is the flattened model-state delta produced
        by this round's local steps, L2-clipped and deterministically quantized
        (same pipeline an auditor re-runs). This is what V2Sketch tasks require
        on-chain: a nonzero coordinate Merkle root (`update_root`), the masked
        payload hash, and the task's `params_id`.

        M6 extensions:
        * adapter-only updates — a trainer flagged ``adapter_only`` (the
          ``lora`` model family) commits ONLY the trainable-parameter
          flatten (deterministic ordering contract:
          ``model_vector.flatten_trainable_state``);
        * experimental local/dev compression — ``FLCHAIN_COMPRESSION=topk_ef``
          applies shard-local top-k + error feedback. Production rejects this
          mode until transform metadata and residual state are protocol-bound;
        * shard coordinate ranges — with ``FLCHAIN_SHARD_RANGES=1`` and a
          multi-shard task the worker commits/uploads ONLY its shard's
          fixed coordinate window (``vector_meta.vector_len`` = uniform
          window size ``ceil(len/num_shards)``, zero-padded last shard).
        """
        _require_uint(shard_index, bits=16, name="shard_index")
        if shard_index >= self.num_shards:
            raise ValueError("shard_index is outside the task shard set")
        _require_uint(epoch, bits=32, name="epoch")
        planned_steps = _require_uint(
            self.config.worker.local_steps,
            bits=32,
            name="local_steps",
            positive=True,
        )
        self.require_round_submission_safe(epoch, shard_index)
        self._project_privacy_spend(planned_steps)
        adapter_only = bool(getattr(trainer, "adapter_only", False))
        recorder = self._pott_begin(trainer, epoch)
        if adapter_only:
            from .model_vector import flatten_trainable_state

            before, _ = flatten_trainable_state(trainer.model)
        else:
            before, _ = flatten_state(trainer.model.state_dict())
        train_result = trainer.train_steps(planned_steps)
        self.require_round_submission_safe(epoch, shard_index)
        if adapter_only:
            after, _ = flatten_trainable_state(trainer.model)
        else:
            after, _ = flatten_state(trainer.model.state_dict())
        delta = [a - b for a, b in zip(after, before, strict=True)]
        _require_finite_vector(delta, name="model delta")
        num_shards = self.num_shards
        if _env_flag("FLCHAIN_SHARD_RANGES") and num_shards > 1:
            from .model_sharding import shard_slice

            # Compression residuals are shard-local. Selecting top-k on the
            # full model first would consume coordinates this shard can never
            # submit and can turn an honest shard update into all zeros.
            delta = shard_slice(delta, num_shards, int(shard_index), pad_value=0.0)
        quantized, compression_meta, compressor, compression_candidate = (
            self._compress_delta(
                delta,
                shard_index=shard_index,
                adapter_only=adapter_only,
            )
        )
        # LOW-16: the aggregator dequantizes with ITS v2_quantization_bits, so
        # our bits must stay within the signed width of the 16-byte coordinate
        # encoding both ends exchange; a bits value beyond that could not
        # round-trip and would silently scale the global model wrong.
        max_bits = 8 * DEFAULT_VECTOR_INT_BYTES - 1
        if int(self.config.verification.v2_quantization_bits) > max_bits:
            raise ValueError(
                "v2_quantization_bits "
                f"{self.config.verification.v2_quantization_bits} exceeds the "
                f"{max_bits} bits representable in {DEFAULT_VECTOR_INT_BYTES}-byte "
                "quantized coordinates"
            )
        transcript_meta = self._pott_finish(recorder)
        # The factor `quantize_vector(..., clip_norm=C)` applies: the audit
        # compares committed coordinates with `clip_scale * (θ_k - θ_0)`.
        # Only the dense path quantizes `delta` directly (ADR 0045).
        pott_clip_scale = None
        if compression_candidate is None:
            delta_norm = math.sqrt(sum(value * value for value in delta))
            clip_norm = float(self.config.verification.max_l2_norm)
            pott_clip_scale = (
                1.0
                if delta_norm <= clip_norm or delta_norm == 0.0
                else clip_norm / delta_norm
            )
        result = self.process_v2_vector_round(
            gradient_norm=train_result.gradient_norm,
            quantized_values=quantized,
            shard_index=shard_index,
            num_samples=train_result.num_samples,
            epoch=epoch,
            num_steps=train_result.num_steps,
            loss=train_result.loss,
            transcript_meta=transcript_meta,
            payload_preparer=payload_preparer,
            pott_clip_scale=pott_clip_scale,
            local_transform={
                "compression": dict(compression_meta),
                "adapter_only": adapter_only,
            },
        )
        if compressor is not None:
            compressor.commit(compression_candidate)
        return result


def _generate_vrf_keypair(seed: bytes | None = None) -> tuple[bytes, bytes]:
    """Generate an sr25519 VRF keypair as `(public_key, 32-byte seed)`."""
    if seed is not None and len(seed) != 32:
        raise ValueError("VRF seed must be exactly 32 bytes")
    if _rust_privacy is not None and hasattr(
        _rust_privacy, "generate_sr25519_vrf_keypair"
    ):
        if seed is None:
            public_key, generated_seed = _rust_privacy.generate_sr25519_vrf_keypair()
        else:
            public_key, generated_seed = _rust_privacy.generate_sr25519_vrf_keypair(
                seed
            )
        return bytes(public_key), bytes(generated_seed)

    if sr25519 is not None:
        seed = seed or os.urandom(32)
        public_key, _secret_key = sr25519.pair_from_seed(seed)
        return public_key, seed

    # Fallback: return dummy keypair for in-memory-only mode
    import secrets as _secrets

    dummy = seed or _secrets.token_bytes(32)
    return (dummy, dummy)


def _load_or_create_vrf_keypair(path: str) -> tuple[bytes, bytes]:
    """Load a private 32-byte VRF seed, creating it atomically if absent."""
    seed_path = os.path.abspath(path)
    parent = os.path.dirname(seed_path)
    os.makedirs(parent, exist_ok=True)
    if os.path.islink(seed_path):
        raise RuntimeError("FLCHAIN_VRF_SEED_FILE must not be a symlink")

    def read_seed() -> bytes:
        flags = os.O_RDONLY | getattr(os, "O_BINARY", 0)
        if hasattr(os, "O_NOFOLLOW"):
            flags |= os.O_NOFOLLOW
        descriptor = os.open(seed_path, flags)
        try:
            seed = os.read(descriptor, 33)
        finally:
            os.close(descriptor)
        if len(seed) != 32:
            raise RuntimeError("FLCHAIN_VRF_SEED_FILE must contain exactly 32 bytes")
        if os.name == "posix" and os.stat(seed_path).st_mode & 0o077:
            raise RuntimeError(
                "FLCHAIN_VRF_SEED_FILE permissions must be 0600 or stricter"
            )
        return seed

    try:
        seed = read_seed()
    except FileNotFoundError:
        candidate = secrets.token_bytes(32)
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0)
        if hasattr(os, "O_NOFOLLOW"):
            flags |= os.O_NOFOLLOW
        try:
            descriptor = os.open(seed_path, flags, 0o600)
        except FileExistsError:
            seed = read_seed()
        else:
            try:
                written = os.write(descriptor, candidate)
                if written != len(candidate):
                    raise OSError("short write while persisting VRF seed")
                os.fsync(descriptor)
            finally:
                os.close(descriptor)
            seed = candidate
    return _generate_vrf_keypair(seed)


def _construct_vrf_input(
    task_id: int,
    epoch: int,
    shard_index: int,
    block_hash: bytes,
) -> bytes:
    """Construct the VRF input message, matching the on-chain construction."""
    h = hashlib.sha256()
    h.update(task_id.to_bytes(8, "little"))
    h.update(epoch.to_bytes(4, "little"))
    h.update(shard_index.to_bytes(2, "little"))
    h.update(block_hash)
    return h.digest()


def _scale_compact(n: int) -> bytes:
    """SCALE compact-length encoding (enough for the sizes used here)."""
    if n < 1 << 6:
        return bytes([n << 2])
    if n < 1 << 14:
        return ((n << 2) | 0b01).to_bytes(2, "little")
    if n < 1 << 30:
        return ((n << 2) | 0b10).to_bytes(4, "little")
    raise ValueError("length too large for compact encoding")


def _audit_submission_context_hash(parent_hash: bytes, submission_block: int) -> bytes:
    """Mirror the pallet's `audit_submission_context_hash`.

    Rust computes `(label, parent_hash_bytes, submission_block).encode()
    .using_encoded(blake2_256)`: the SCALE tuple encoding is hashed *as a
    SCALE-encoded Vec<u8>* (i.e. re-length-prefixed) — reproduce both layers.
    """
    label = b"FLCHAIN-AUDIT-SUBMISSION-CONTEXT-V1"
    inner = (
        _scale_compact(len(label))
        + label
        + _scale_compact(len(parent_hash))
        + parent_hash
        + submission_block.to_bytes(8, "little")
    )
    outer = _scale_compact(len(inner)) + inner
    return hashlib.blake2b(outer, digest_size=32).digest()


def _is_vrf_context_rejection(exc: BaseException) -> bool:
    """Whether an executed dispatch failure is safe to retry with a new VRF.

    Structured metadata is authoritative. Text names and bare hexadecimal
    error bytes are intentionally insufficient because they do not identify
    the pallet that emitted the variant.
    """

    # Runtime pallet index 6 is FlPow and its current VrfProofInvalid variant
    # is 35 (0x23). Python refuses pre-spec-39 runtimes, so this exact numeric
    # fallback is scoped to the same public runtime interface it supports.
    module_index = getattr(exc, "module_index", None)
    error_index = getattr(exc, "error_index", None)
    error_name = getattr(exc, "error_name", None)
    if (module_index, error_index) != (6, 35):
        return False
    # A structured-but-unnamed module error still has the exact public
    # pallet/variant identity. If metadata did return a name, require it to
    # agree instead of trusting inconsistent decoder output.
    return error_name is None or str(error_name) == "VrfProofInvalid"


def _sign_vrf(
    keypair: tuple[bytes, bytes],
    task_id: int,
    epoch: int,
    shard_index: int,
    chain_client: Any,
) -> dict[str, str]:
    """Produce a real sr25519 VRF proof when available."""
    # The chain verifies the VRF over a context hash derived from the
    # *inclusion* block: blake2_256(SCALE(label, parent_hash, block_number)),
    # where parent_hash/block_number are those of the block executing the
    # extrinsic. The worker therefore signs for the next block (parent = the
    # current head); if inclusion slips past it, submission fails closed with
    # VrfProofInvalid and the caller re-signs against the new head.
    block_hash = b"\x00" * 32
    if hasattr(chain_client, "_substrate"):
        try:
            head = chain_client._substrate.get_chain_head()
            header = chain_client._substrate.get_block_header(head)
            head_hash = bytes.fromhex(str(head).removeprefix("0x"))
            raw_number = header.get("header", {}).get("number", 0)
            head_number = (
                int(str(raw_number), 0)
                if isinstance(raw_number, str)
                else int(raw_number)
            )
        except Exception as exc:
            # Do NOT silently fall back to an all-zero context on the real
            # chain: signing the audit VRF over a known constant input destroys
            # the freshness binding and lets a worker grind shard_index/epoch to
            # dodge the probabilistic audit. Fail the round instead.
            raise RuntimeError(
                "could not fetch the chain head for VRF freshness; "
                "refusing to sign the audit VRF over a constant input"
            ) from exc
        if len(head_hash) != 32:
            raise RuntimeError("chain head hash is not 32 bytes")
        block_hash = _audit_submission_context_hash(head_hash, head_number + 1)

    if _rust_privacy is not None and hasattr(_rust_privacy, "sign_sr25519_vrf"):
        result = _rust_privacy.sign_sr25519_vrf(
            keypair[1],
            task_id,
            epoch,
            shard_index,
            block_hash,
        )
        return {
            "output": bytes(result["output"]).hex(),
            "pre_output": bytes(result["pre_output"]).hex(),
            "proof": bytes(result["proof"]).hex(),
        }

    if hasattr(chain_client, "_substrate"):
        raise RuntimeError(
            "Real sr25519 VRF signing requires the flchain_privacy Python extension"
        )

    vrf_input = _construct_vrf_input(task_id, epoch, shard_index, block_hash)

    if sr25519 is not None:
        signature = sr25519.sign(sr25519.pair_from_seed(keypair[1]), vrf_input)
        output = hashlib.sha256(signature).digest()
        return {
            "output": output.hex(),
            "pre_output": output.hex(),
            "proof": signature.hex(),
        }

    # Fallback for in-memory mode only: HMAC-based placeholder.
    import hmac as _hmac

    sig = _hmac.new(keypair[1], vrf_input, hashlib.sha256).digest()
    output = hashlib.sha256(sig).digest()
    return {
        "output": output.hex(),
        "pre_output": output.hex(),
        "proof": sig.hex() + "00" * 32,  # pad to 64 bytes
    }


def _bundle_from_proto_commitment(commitment: Any) -> CommitmentBundle:
    """Rebuild the transport-relevant bundle from its exact protobuf."""

    return CommitmentBundle(
        quantized_norm=int(commitment.gradient_norm_quantized),
        dp_noise_commitment=bytes(commitment.dp_noise_commitment).hex(),
        shard_index=int(commitment.shard_index),
        dp_sigma_quantized=int(commitment.dp_sigma_quantized),
        proof_worker=bytes(commitment.proof_worker),
    )


def _validate_replay_commitment(
    commitment: Any,
    *,
    worker_id: str,
    task_id: int,
    epoch: int,
    shard_index: int,
    loaded: dict[str, Any],
) -> None:
    replay = loaded["replay"]
    if (
        str(commitment.worker_id) != str(worker_id)
        or int(commitment.task_id) != int(task_id)
        or int(commitment.epoch) != int(epoch)
        or int(commitment.shard_index) != int(shard_index)
        or int(commitment.num_samples) != int(replay["num_samples"])
        or int(commitment.num_steps) != int(replay["num_steps"])
        or int(commitment.gradient_norm_quantized) != int(replay["quantized_norm"])
        or str(commitment.model_hash) != str(replay["model_hash"])
        or int(commitment.verification_profile)
        != int(flchain_pb2.VERIFICATION_PROFILE_V2_SKETCH)
        or int(commitment.protocol_version) != PAYLOAD_PROTOCOL_VERSION
        or bytes(commitment.update_root) != bytes(loaded["update_root"])
        or bytes(commitment.masked_payload_hash) != bytes(loaded["masked_payload_hash"])
        or bytes(commitment.vector_meta.payload_root) != bytes(loaded["payload_root"])
        or int(commitment.vector_meta.vector_len) != int(loaded["vector_length"])
        or int(commitment.vector_meta.chunk_count) != int(loaded["total_chunks"])
        or len(bytes(commitment.params_id)) != 32
        or not bytes(commitment.proof_worker)
    ):
        raise ValueError("replay commitment does not match its durable round context")
    bundle = _bundle_from_proto_commitment(commitment)
    if int(bundle.quantized_norm) != int(replay["quantized_norm"]):
        raise ValueError("recovered commitment bundle norm is inconsistent")


def _chain_field_bytes(value: Any) -> bytes:
    if isinstance(value, dict):
        if "value" not in value:
            raise ValueError("chain byte field mapping has no value")
        value = value["value"]
    if isinstance(value, str):
        return bytes.fromhex(value.removeprefix("0x"))
    if isinstance(value, (bytes, bytearray, memoryview)):
        return bytes(value)
    if isinstance(value, (list, tuple)):
        return bytes(int(item) for item in value)
    raise TypeError("unsupported chain byte field")


def _validate_recovered_chain_commitment(
    record: Any,
    commitment: Any,
    loaded: dict[str, Any],
) -> None:
    if not isinstance(record, dict):
        record = dict(record)
    vector_meta = record.get("vector_meta")
    if not isinstance(vector_meta, dict):
        vector_meta = dict(vector_meta or {})
    required_hashes = {
        "update_root": (record.get("update_root"), bytes(loaded["update_root"])),
        "masked_payload_hash": (
            record.get("masked_payload_hash"),
            bytes(loaded["masked_payload_hash"]),
        ),
        "payload_root": (
            vector_meta.get("payload_root"),
            bytes(loaded["payload_root"]),
        ),
        "params_id": (record.get("params_id"), bytes(commitment.params_id)),
    }
    for name, (actual, expected) in required_hashes.items():
        if actual is None or _chain_field_bytes(actual) != expected:
            raise ValueError(f"finalized {name} does not match prepared replay")
    expected_scalars = {
        "epoch": (record.get("epoch"), int(commitment.epoch)),
        "shard_index": (
            record.get("shard_index", 0),
            int(commitment.shard_index),
        ),
        "num_samples": (record.get("num_samples"), int(commitment.num_samples)),
        "num_steps": (record.get("num_steps"), int(commitment.num_steps)),
        "vector_len": (
            vector_meta.get("vector_len"),
            int(commitment.vector_meta.vector_len),
        ),
        "chunk_count": (
            vector_meta.get("chunk_count"),
            int(commitment.vector_meta.chunk_count),
        ),
    }
    for name, (actual, expected) in expected_scalars.items():
        if actual is None or int(actual) != int(expected):
            raise ValueError(f"finalized {name} does not match prepared replay")
    if "protocol_version" in record and int(record["protocol_version"]) != int(
        commitment.protocol_version
    ):
        raise ValueError("finalized protocol_version does not match prepared replay")


def _aggregator_commitment_for_submit(
    *,
    worker_id: str,
    task_id: int,
    epoch: int,
    shard_index: int,
    bundle: CommitmentBundle,
    num_samples: int,
    num_steps: int,
    model_hash: str,
    v2_update: dict[str, Any] | None,
) -> Any:
    serialized = (
        v2_update.get("replay_commitment_proto")
        if isinstance(v2_update, dict)
        else None
    )
    if serialized is None:
        return _bundle_to_proto_commitment(
            worker_id=worker_id,
            task_id=task_id,
            epoch=epoch,
            shard_index=shard_index,
            bundle=bundle,
            num_samples=num_samples,
            num_steps=num_steps,
            model_hash=model_hash,
            v2_update=v2_update,
        )
    commitment = flchain_pb2.GradientCommitment()
    commitment.ParseFromString(bytes(serialized))
    prepared = v2_update.get("prepared_payload") or {}
    loaded = {
        "update_root": bytes(v2_update.get("update_root", b"")),
        "masked_payload_hash": bytes(v2_update.get("masked_payload_hash", b"")),
        "payload_root": bytes(prepared.get("payload_root", b"")),
        "vector_length": int(v2_update.get("vector_length", 0)),
        "total_chunks": int(prepared.get("total_chunks", 0)),
        "replay": {
            "num_samples": int(num_samples),
            "num_steps": int(num_steps),
            "quantized_norm": int(bundle.quantized_norm),
            "model_hash": str(model_hash),
        },
    }
    _validate_replay_commitment(
        commitment,
        worker_id=worker_id,
        task_id=task_id,
        epoch=epoch,
        shard_index=shard_index,
        loaded=loaded,
    )
    return commitment


def _bundle_to_proto_commitment(
    *,
    worker_id: str,
    task_id: int,
    epoch: int,
    shard_index: int,
    bundle: CommitmentBundle,
    num_samples: int,
    num_steps: int,
    model_hash: str,
    v2_update: dict[str, Any] | None = None,
):
    metadata = v2_update.get("commitment_metadata", {}) if v2_update else {}
    return flchain_pb2.GradientCommitment(
        worker_id=worker_id,
        task_id=task_id,
        shard_index=shard_index,
        epoch=epoch,
        gradient_norm_quantized=bundle.quantized_norm,
        num_samples=num_samples,
        num_steps=num_steps,
        dp_noise_commitment=bytes.fromhex(bundle.dp_noise_commitment),
        vrf_output=flchain_pb2.VrfOutputData(output=b"\x00" * 32, proof=b""),
        model_hash=model_hash,
        proof_worker=bundle.proof_worker,
        verification_profile=(
            flchain_pb2.VERIFICATION_PROFILE_V2_SKETCH
            if metadata.get("verification_profile") == "V2Sketch"
            else flchain_pb2.VERIFICATION_PROFILE_V1_NORM
        ),
        update_root=metadata.get("update_root", b""),
        masked_payload_hash=metadata.get("masked_payload_hash", b""),
        params_id=metadata.get("params_id", b""),
        protocol_version=(
            PAYLOAD_PROTOCOL_VERSION
            if metadata.get("verification_profile") == "V2Sketch"
            else 0
        ),
        vector_meta=(
            flchain_pb2.VectorCommitmentMetaData(
                vector_len=int(metadata["vector_meta"]["vector_len"]),
                chunk_count=int(metadata["vector_meta"]["chunk_count"]),
                quantization_version=int(
                    metadata["vector_meta"]["quantization_version"]
                ),
                payload_root=bytes(metadata["vector_meta"]["payload_root"]),
            )
            if metadata.get("vector_meta") is not None
            else None
        ),
    )


def _build_v2_update_metadata(
    *,
    worker_id: str,
    task_id: int,
    epoch: int,
    shard_index: int,
    quantized_values: list[int],
    params_id: bytes,
    salts: list[bytes] | None = None,
    sketch_seed: bytes | None = None,
    sketch_dim: int = 128,
    masked_payload: bytes | None = None,
    chunk_size: int = 1024,
    prepared_payload: dict[str, Any] | None = None,
    local_transform: dict[str, Any] | None = None,
) -> dict[str, Any]:
    local_transform = _normalize_local_transform(local_transform)
    if not quantized_values:
        raise ValueError("quantized_values must not be empty")
    if chunk_size <= 0:
        raise ValueError("chunk_size must be positive")
    if salts is None:
        salts = [os.urandom(16) for _ in quantized_values]
    if len(salts) != len(quantized_values):
        raise ValueError("salts and quantized_values must have the same length")
    if any(
        not isinstance(salt, (bytes, bytearray)) or len(salt) != 16 for salt in salts
    ):
        raise ValueError("each coordinate salt must be exactly 16 bytes")
    salts = [bytes(salt) for salt in salts]
    if sketch_seed is None:
        sketch_seed = os.urandom(32)
    if not isinstance(sketch_seed, (bytes, bytearray)):
        raise ValueError("sketch_seed must be 32 bytes")
    sketch_seed = bytes(sketch_seed)
    if len(sketch_seed) != 32:
        raise ValueError("sketch_seed must be 32 bytes")
    if len(params_id) != 32:
        raise ValueError("params_id must be 32 bytes")

    update_root = coordinate_merkle_root(quantized_values, salts)
    if prepared_payload is None:
        if (
            normalize_deployment_mode(os.getenv("FLCHAIN_DEPLOYMENT_MODE", "local"))
            == "production"
        ):
            raise RuntimeError(
                "production V2 commitment requires a pre-commit masked payload"
            )
        # Single-worker/local fallback: with an empty peer set the actual
        # masked vector is the quantized vector itself. Multi-worker daemons
        # always pass AggregatorClient.prepare_v2_payload instead.
        if masked_payload is not None:
            raise ValueError(
                "masked_payload bytes are ambiguous without chunk boundaries; "
                "pass prepared_payload"
            )
        local_chunks = chunk_vector(quantized_values, chunk_size=chunk_size)
        local_manifest = build_payload_manifest(
            local_chunks,
            protocol_version=PAYLOAD_PROTOCOL_VERSION,
            task_id=int(task_id),
            epoch=int(epoch),
            shard_index=int(shard_index),
            vector_len=len(quantized_values),
        )
        prepared_payload = {
            "protocol_version": PAYLOAD_PROTOCOL_VERSION,
            "cohort_hash": b"\x00" * 32,
            "payload_root": local_manifest.root,
            "masked_payload_hash": hashlib.sha256(b"".join(local_chunks)).digest(),
            "chunks": tuple(local_chunks),
            "payload_hashes": tuple(local_manifest.chunk_hashes),
            "payload_proofs": tuple(
                tuple(local_manifest.proof(index)) for index in range(len(local_chunks))
            ),
            "stream_hashes": {},
            "vector_length": len(quantized_values),
            "total_chunks": len(local_chunks),
        }
    chunks = tuple(bytes(chunk) for chunk in prepared_payload.get("chunks", ()))
    if not chunks:
        raise ValueError("prepared_payload must contain at least one chunk")
    prepared_manifest = build_payload_manifest(
        chunks,
        protocol_version=int(prepared_payload.get("protocol_version", -1)),
        task_id=int(task_id),
        epoch=int(epoch),
        shard_index=int(shard_index),
        vector_len=len(quantized_values),
    )
    if (
        int(prepared_payload.get("protocol_version", -1)) != PAYLOAD_PROTOCOL_VERSION
        or int(prepared_payload.get("vector_length", -1)) != len(quantized_values)
        or int(prepared_payload.get("total_chunks", -1)) != len(chunks)
        or bytes(prepared_payload.get("payload_root", b"")) != prepared_manifest.root
    ):
        raise ValueError("prepared payload context/root is inconsistent")
    payload_hashes = tuple(
        bytes(item) for item in prepared_payload.get("payload_hashes", ())
    )
    payload_proofs = tuple(
        tuple(bytes(item) for item in proof)
        for proof in prepared_payload.get("payload_proofs", ())
    )
    if payload_hashes != prepared_manifest.chunk_hashes or payload_proofs != tuple(
        tuple(prepared_manifest.proof(index)) for index in range(len(chunks))
    ):
        raise ValueError("prepared payload hashes/proofs are inconsistent")
    masked_payload_hash = hashlib.sha256(b"".join(chunks)).digest()
    if bytes(prepared_payload.get("masked_payload_hash", b"")) != masked_payload_hash:
        raise ValueError("prepared masked_payload_hash is inconsistent")
    opening = build_sketch_opening(
        worker_id=worker_id,
        task_id=task_id,
        epoch=epoch,
        shard_index=shard_index,
        quantized_values=quantized_values,
        salts=salts,
        update_root=update_root,
        sketch_seed=sketch_seed,
        sketch_dim=sketch_dim,
    )
    sketch_values = list(opening.sketch_values) if opening is not None else []

    return {
        "commitment_metadata": {
            "verification_profile": "V2Sketch",
            "update_root": update_root,
            "masked_payload_hash": masked_payload_hash,
            "params_id": params_id,
            # FL-005 / protocol v4: the chain commitment binds the exact
            # pre-masked off-chain chunks before any upload occurs.
            "vector_meta": {
                "vector_len": len(quantized_values),
                "chunk_count": len(chunks),
                "quantization_version": 1,
                "payload_root": prepared_manifest.root,
            },
        },
        "opening": opening,
        "update_root": update_root,
        "masked_payload_hash": masked_payload_hash,
        "sketch_seed": sketch_seed,
        "sketch_values": sketch_values,
        "vector_length": len(quantized_values),
        # Retained so the closed loop can rebuild the opening later with the
        # round's delayed shared seed (same commitments, different coords).
        "quantized_values": list(quantized_values),
        "salts": list(salts),
        "prepared_payload": {
            **prepared_payload,
            "chunks": chunks,
            "payload_root": prepared_manifest.root,
            "masked_payload_hash": masked_payload_hash,
        },
        # Local/dev observability only. Production rejects non-dense
        # compression until these fields and the residual transition are
        # protocol-bound and durably journaled.
        "local_transform": dict(local_transform or {}),
    }


def build_sketch_opening(
    *,
    worker_id: str,
    task_id: int,
    epoch: int,
    shard_index: int,
    quantized_values: list[int],
    salts: list[bytes],
    update_root: bytes,
    sketch_seed: bytes,
    sketch_dim: int,
):
    """Build a SketchOpening for ``sketch_seed`` over committed values.

    The aggregator expects exactly ``min(sketch_dim, vector_length)`` opened
    coordinates, each Merkle-proved against ``update_root``."""
    if flchain_pb2 is None:
        return None
    count = min(int(sketch_dim), len(quantized_values))
    coords = derive_signed_coordinates(sketch_seed, len(quantized_values), count)
    sketch_values = [
        coord.sign * int(quantized_values[coord.index]) for coord in coords
    ]
    openings = [
        flchain_pb2.SketchCoordinateOpening(
            coordinate_index=coord.index,
            quantized_value=int(quantized_values[coord.index]),
            chunk_index=coord.index,
            merkle_proof=coordinate_merkle_proof(quantized_values, salts, coord.index),
            chunk_salt=salts[coord.index],
        )
        for coord in coords
    ]
    return flchain_pb2.SketchOpening(
        worker_id=worker_id,
        task_id=task_id,
        epoch=epoch,
        shard_index=shard_index,
        update_root=update_root,
        sketch_seed=sketch_seed,
        sketch_values=sketch_values,
        openings=openings,
        vector_length=len(quantized_values),
    )


def _secure_agg_round_id(task_id: int, epoch: int, shard_index: int) -> int:
    # spec 45: bind the shard. The legacy pad derives from (worker, peer,
    # round_id) — without the shard a worker multi-assigned to two cohorts
    # in one epoch re-derives an identical pairwise pad in each, and the
    # aggregator can subtract the two masked vectors to learn plaintext
    # deltas. Domain bumped to v2 because every worker in a cohort must
    # derive the same pad.
    digest = hashlib.sha256(
        b"flchain-secagg-round-v2"
        + int(task_id).to_bytes(8, "big")
        + int(epoch).to_bytes(8, "big")
        + int(shard_index).to_bytes(8, "big")
    ).digest()
    return int.from_bytes(digest[:8], "big")


def _secure_agg_cohort_shard(shard_index: int) -> int:
    """The shard component of the mask round id: the COHORT's shard.

    Pairwise pads cancel only when every member of a masking cohort derives
    the same round_id. When masking groups are shard-partitioned
    (``FLCHAIN_SHARD_RANGES=1``, mirroring the aggregator's
    ``_shard_partitioned``) the cohort IS the worker's own shard. Otherwise
    the whole epoch masks together and the component must be the canonical
    0 — mixing each worker's own shard in there would mint cross-shard pads
    that never cancel.
    """
    return int(shard_index) if _env_flag("FLCHAIN_SHARD_RANGES") else 0


def _threshold_put_part(out: bytearray, value: bytes) -> None:
    value = bytes(value)
    out.extend(len(value).to_bytes(8, "big"))
    out.extend(value)


def _threshold_key_binding_digest(request) -> bytes:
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


def _threshold_account32(value: bytes) -> bytes:
    raw = bytes(value)
    if len(raw) == 32:
        return raw
    return hashlib.sha256(b"FLCHAIN-LOCAL-ACCOUNT32\x00" + raw).digest()


def _threshold_cohort_hash(
    *,
    task_id: int,
    epoch: int,
    shard_index: int,
    chain_round_id: int,
    attempt: int,
    genesis_hash: bytes,
    participants: list[dict[str, Any]],
    threshold: int,
) -> bytes:
    out = bytearray(b"FLCHAIN-THRESHOLD-UNMASK-COHORT-V1\x00")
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
        _threshold_put_part(out, participant["worker_id"].encode("utf-8"))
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


def _threshold_share_context(
    round_state: dict[str, Any], dealer_worker_id: str, secret_kind: int
) -> dict[str, Any]:
    dealer = round_state["participants_by_id"][dealer_worker_id]
    return {
        "protocol_version": THRESHOLD_UNMASK_PROTOCOL_VERSION,
        "genesis_hash": bytes(round_state["context"].genesis_hash),
        "task_id": int(round_state["context"].task_id),
        "epoch": int(round_state["context"].epoch),
        "shard_index": int(round_state["context"].shard_id),
        "chain_round_id": int(round_state["context"].chain_round),
        "attempt": int(round_state["context"].attempt),
        "cohort_hash": bytes(round_state["cohort_hash"]),
        "threshold": int(round_state["threshold"]),
        "secret_kind": (
            "pairwise_dh_sk"
            if int(secret_kind) == int(worker_pb2.PAIRWISE_DH_SK)
            else "self_mask_seed"
        ),
        "dealer": {
            "worker_id": dealer_worker_id,
            "account": _threshold_account32(dealer["chain_pubkey"]),
            "mask_public_key": bytes(dealer["dh_public_key"]),
            "identity_public_key": bytes(dealer["identity_public_key"]),
        },
    }


def _threshold_share_payload(
    round_state: dict[str, Any], holder_worker_id: str, share: bytes
) -> dict[str, Any]:
    holder = round_state["participants_by_id"][holder_worker_id]
    return {
        "holder": {
            "worker_id": holder_worker_id,
            "account": _threshold_account32(holder["chain_pubkey"]),
            "holder_id": int(holder["holder_id"]),
        },
        "share": bytes(share),
    }


def _threshold_plan_hash(
    round_state: dict[str, Any],
    survivors: set[str],
    dropped: set[str],
    finality_reference: bytes,
    release_chain_round_id: int,
    release_attempt: int,
) -> bytes:
    out = bytearray(_THRESHOLD_PLAN_DOMAIN)
    out.extend(THRESHOLD_UNMASK_PROTOCOL_VERSION.to_bytes(4, "big"))
    out.extend(int(round_state["context_id"]).to_bytes(8, "big"))
    _threshold_put_part(out, bytes(round_state["cohort_hash"]))
    for label, members in ((b"survivors", survivors), (b"dropped", dropped)):
        _threshold_put_part(out, label)
        out.extend(len(members).to_bytes(2, "big"))
        for worker_id in sorted(members):
            _threshold_put_part(out, worker_id.encode("utf-8"))
    out.extend(int(release_chain_round_id).to_bytes(4, "big"))
    out.extend(int(release_attempt).to_bytes(4, "big"))
    _threshold_put_part(out, bytes(finality_reference))
    return hashlib.sha256(out).digest()


def _threshold_reveal_digest(*, context_id: int, plan_hash: bytes, reveal) -> bytes:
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


def _verify_threshold_chain_signature(
    public_key: bytes, digest: bytes, signature: bytes
) -> bool:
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


def _normalize_grpc_target(target: str) -> str:
    parsed = urlparse(target)
    if parsed.scheme and parsed.netloc:
        return parsed.netloc
    return target.removeprefix("http://").removeprefix("https://")


def _allow_insecure_grpc_target(target: str) -> bool:
    host = target.rsplit(":", 1)[0].strip("[]")
    if host in {"localhost", "127.0.0.1", "::1"}:
        return True
    if os.getenv("FLCHAIN_ALLOW_INSECURE_GRPC", "0") == "1":
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def _select_secure_agg_protocol(protocol: str | None) -> str:
    requested = (protocol or "dh").strip().lower()
    if requested not in {"dh", "simple"}:
        raise ValueError(f"unsupported secure aggregation protocol: {requested}")
    if requested == "simple":
        if os.getenv("FLCHAIN_ALLOW_SIMPLE_AGG", "0") != "1":
            raise ValueError(
                "simple secure aggregation is disabled unless FLCHAIN_ALLOW_SIMPLE_AGG=1"
            )
        return "simple"

    try:
        DHMaskingProtocol.generate_keypair()
    except ImportError as exc:
        raise ImportError(
            "DH secure aggregation requires cryptography or the Rust privacy backend; "
            "pass secure_agg_protocol='simple' only for local tests"
        ) from exc
    return "dh"


def _split_aggregator_urls(raw: str | None) -> list[str]:
    """``AGGREGATOR_URL`` as an ordered failover list (comma-separated)."""
    return [part.strip() for part in (raw or "").split(",") if part.strip()]


class SeedNotReadyTimeout(TimeoutError):
    """The round's delayed sketch seed was not published in time.

    A PROTOCOL-level "not ready yet" (typically one slow peer still
    uploading), NOT an unreachable endpoint: failing over on it walks away
    from a perfectly healthy aggregator mid-round."""


def _aggregator_unavailable(exc: Exception) -> bool:
    """Whether an aggregator-leg failure looks like the ENDPOINT being down
    (connect failure / timeout) rather than a protocol-level rejection.

    Only these trigger failover: an INVALID_ARGUMENT or FAILED_PRECONDITION
    from a healthy aggregator must never be answered by hopping endpoints."""
    if isinstance(exc, SeedNotReadyTimeout):
        return False
    try:
        import grpc
    except ImportError:
        return isinstance(exc, TimeoutError)
    if isinstance(exc, grpc.RpcError):
        code = exc.code() if callable(getattr(exc, "code", None)) else None
        return code in (
            grpc.StatusCode.UNAVAILABLE,
            grpc.StatusCode.DEADLINE_EXCEEDED,
        )
    return isinstance(exc, TimeoutError)


def _aggregator_registration_lost(exc: Exception) -> bool:
    """Whether the failure says the aggregator no longer knows this worker.

    A restarted aggregator keeps its endpoint but loses its in-memory
    per-epoch registration table, and answers every subsequent leg with
    FAILED_PRECONDITION "worker is not registered for epoch". The endpoint is
    healthy, so failover is wrong; the correct response is to re-register."""
    try:
        import grpc
    except ImportError:
        return False
    if not isinstance(exc, grpc.RpcError):
        return False
    code = exc.code() if callable(getattr(exc, "code", None)) else None
    if code is not grpc.StatusCode.FAILED_PRECONDITION:
        return False
    details = ""
    if callable(getattr(exc, "details", None)):
        details = (exc.details() or "").lower()
    return "not registered" in details


#: Aggregator FAILED_PRECONDITION details that only mean its finalized
#: round/epoch authority and the worker's differ by one refresh interval.
_FINALIZED_AUTHORITY_SKEW_DETAILS = (
    "request epoch is not the current finalized chain task epoch",
    "threshold setup does not match the current chain round attempt",
)


def _is_finalized_authority_skew(exc: Exception) -> bool:
    """Whether a rejection is transient finalized-view skew, not a fault."""
    if grpc is None or not isinstance(exc, grpc.RpcError):
        return False
    code = exc.code() if callable(getattr(exc, "code", None)) else None
    if code is not grpc.StatusCode.FAILED_PRECONDITION:
        return False
    details = exc.details() if callable(getattr(exc, "details", None)) else ""
    return (details or "") in _FINALIZED_AUTHORITY_SKEW_DETAILS


def _resolve_chain_leader_endpoint(
    chain_client: Any, task_id: int, shard_index: int = 0
) -> str | None:
    """The current round leader's advertised endpoint, or ``None``.

    Since spec 21 each shard runs its OWN round with its own elected
    leader, so a shard-N worker must resolve shard N's leader — resolving
    shard 0's sent every worker to the wrong aggregator."""
    if not hasattr(chain_client, "get_aggregator_endpoint"):
        return None
    try:
        leader = None
        if hasattr(chain_client, "get_round"):
            try:
                round_state = (
                    chain_client.get_round(task_id, shard_index=int(shard_index)) or {}
                )
            except TypeError:  # in-memory clients without the shard kwarg
                round_state = chain_client.get_round(task_id) or {}
            leader = round_state.get("leader")
        endpoint = chain_client.get_aggregator_endpoint(leader)
        return str(endpoint) if endpoint else None
    except Exception:  # noqa: BLE001 - discovery is best-effort
        return None


def _next_aggregator_url(
    current: str,
    fallbacks: list[str],
    chain_client: Any,
    task_id: int,
    *,
    endpoint_from_chain: bool,
    shard_index: int = 0,
) -> str | None:
    """The endpoint to fail over to after ``current`` became unreachable.

    Preference order: the chain-advertised endpoint of the CURRENT round
    leader (the leader may have rotated to a different bonded aggregator),
    then the next entry of the static failover list. ``None`` when no
    alternative differs from ``current``."""
    if endpoint_from_chain:
        chain_endpoint = _resolve_chain_leader_endpoint(
            chain_client, task_id, int(shard_index)
        )
        if chain_endpoint and chain_endpoint != current:
            return chain_endpoint
    if current in fallbacks:
        start = fallbacks.index(current) + 1
        rotated = fallbacks[start:] + fallbacks[:start]
    else:
        rotated = list(fallbacks)
    for candidate in rotated:
        if candidate != current:
            return candidate
    return None


def _resume_round_result(
    pending_round: tuple[int, Any] | None, epoch: int
) -> Any | None:
    """The cached round result to replay for ``epoch``, or ``None``.

    The daemon caches ``(epoch, result)`` the moment the on-chain commitment
    lands; a same-epoch retry after an aggregator-leg failure must replay
    those exact materials (every aggregator leg accepts byte-identical
    re-submissions idempotently) instead of re-training — which would waste
    DP budget — and re-committing — which the chain rejects with
    ``DuplicateCommitment``, previously deadlocking the epoch."""
    if pending_round is not None and int(pending_round[0]) == int(epoch):
        return pending_round[1]
    return None


def _retain_chain_openings_for_result(
    chain_openings: Any | None, epoch: int, result: Any
) -> None:
    """Refill the in-memory opening submitter from every replayable result.

    A daemon restart creates an empty ``ChainOpeningsSubmitter``. Recovered
    prepared payloads must repopulate it before any aggregator wait can
    depend on the matching on-chain opening. Repeating this for an
    in-process retry is idempotent.
    """

    v2_update = getattr(result, "v2_update", None)
    if chain_openings is not None and isinstance(v2_update, dict):
        chain_openings.retain(int(epoch), v2_update)


def _resolve_round_epoch(chain_client, task_id: int, fallback_epoch: int) -> int:
    """The on-chain task epoch when the backend exposes it, else the local counter.

    Following the chain epoch makes all workers agree on the epoch by
    construction: heterogeneous hardware paces rounds very differently, so
    free-running local counters drift apart and fall out of the aggregator's
    retained session window. Falls back to the local counter for backends
    without task epochs (in-memory tests) and on transient RPC failures.
    """
    if hasattr(chain_client, "get_task_epoch"):
        try:
            chain_epoch = int(chain_client.get_task_epoch(task_id))
        except Exception:  # noqa: BLE001 - transient RPC failure: keep local counter
            return fallback_epoch
        if chain_epoch >= 1:
            return chain_epoch
    return fallback_epoch


def _finalized_round_wait_reason(
    chain_client, task_id: int, shard_index: int, epoch: int, *,
    pott_session=None, steps: int | None = None, loader=None,
) -> str | None:
    """Why this shard's round for ``epoch`` is not yet workable, or ``None``.

    ``_resolve_round_epoch`` follows the BEST head, but the aggregator binds
    every data-plane RPC to the GRANDPA-finalized receipt authority, which
    keeps reporting the previous round's archived epoch until the NEXT
    round's ``Open`` is itself finalized. Starting in that window trained a
    full round only to have ``PrepareThresholdUnmask`` reject it with
    FAILED_PRECONDITION "request epoch is not the current finalized chain
    task epoch"; the retrain then desynchronised the shard's threshold cohort
    past its ACK barrier and stranded the round across attempt restarts
    (nightly shard-ranges smoke, 2026-09-22).

    Returns ``None`` once the finalized authority is a LIVE round of
    ``epoch`` — exactly the state the aggregator accepts. Backends without a
    finalized authority reader keep the previous (ungated) behaviour. A
    failed read is a reason to wait, never a round failure. A substrate
    PoTT session also needs its own dataset at this exact head before
    training. Prepared payload recovery remains ahead of this gate.
    """
    reader = getattr(chain_client, "get_finalized_receipt_authority", None)
    if not callable(reader):
        return "missing finalized PoTT authority" if pott_session is not None else None
    try:
        authority = reader(int(task_id), shard_index=int(shard_index))
    except Exception as exc:  # noqa: BLE001 - transient: wait and re-poll
        return f"finalized round authority unavailable: {str(exc)[:120]}"
    if not authority:
        return "round not opened at the finalized head"
    if authority.get("authority_source", "live") != "live":
        return "finalized head still shows the previous round"
    finalized_epoch = authority.get("task_epoch")
    if type(finalized_epoch) is not int or finalized_epoch != int(epoch):
        return f"finalized task epoch is {finalized_epoch}, not {int(epoch)}"
    if pott_session is not None:
        head = authority.get("finalized_head")
        if not head or loader is None or type(steps) is not int or steps < 1:
            return "incomplete finalized PoTT context"
        try:
            entry = chain_client.get_dataset_commitment(int(task_id), block_hash=head)
        except Exception as exc:  # noqa: BLE001 - transient RPC failure
            return f"finalized dataset unavailable: {str(exc)[:120]}"
        return pott_session.dataset_wait_reason(entry, epoch, steps, loader)
    return None


def _submit_v2_data_plane(
    aggregator_client,
    *,
    worker_id: str,
    task_id: int,
    epoch: int,
    shard_index: int,
    v2_update: dict[str, Any],
    sketch_dim: int,
    seed_timeout: float = 60.0,
    on_wait: Any = None,
    round_watchdog: RoundWatchdog | None = None,
) -> Any:
    """Complete the aggregator-side V2 vector data plane for one round.

    ``submit_masked_gradient`` only carries the masked NORM + commitment;
    the vector itself travels in phases 2-3 of the round (previously only
    driven by ``run_experiment --v2-loop``, so daemon deployments never
    finalized an aggregator round and the leader's anchor was never
    ready): chunked masked-vector upload, wait for the delayed shared
    sketch seed (fixed once every registered worker's chunks landed), and
    submit the seed-bound Merkle sketch opening. The aggregator finalizes
    its round on the last verified opening.

    ``on_wait`` runs on every idle poll of the seed wait — the worker's
    ON-CHAIN openings must keep flowing while this leg is parked, or S6b
    deadlocks (see :meth:`wait_for_round_sketch`)."""
    aggregator_client.submit_v2_vector(
        worker_id=worker_id,
        task_id=task_id,
        epoch=epoch,
        shard_index=shard_index,
        quantized_values=v2_update["quantized_values"],
        commitment_ref=v2_update["update_root"],
        prepared_payload=v2_update["prepared_payload"],
    )
    seed, dropped_worker_ids = aggregator_client.wait_for_round_sketch(
        worker_id=worker_id,
        task_id=task_id,
        epoch=epoch,
        timeout=seed_timeout,
        shard_index=shard_index,
        round_watchdog=round_watchdog,
        on_wait=on_wait,
    )
    opening = build_sketch_opening(
        worker_id=worker_id,
        task_id=task_id,
        epoch=epoch,
        shard_index=shard_index,
        quantized_values=v2_update["quantized_values"],
        salts=v2_update["salts"],
        update_root=v2_update["update_root"],
        sketch_seed=seed,
        sketch_dim=sketch_dim,
    )
    opening_response = aggregator_client.submit_sketch_opening(
        worker_id=worker_id,
        task_id=task_id,
        epoch=epoch,
        opening=opening,
        payload_root=bytes(v2_update["prepared_payload"]["payload_root"]),
        masked_payload_hash=bytes(v2_update["prepared_payload"]["masked_payload_hash"]),
    )
    if getattr(opening_response, "accepted", False) is not True:
        raise RuntimeError("aggregator did not durably accept the sketch opening")

    # Freeze/reveal a threshold plan only after this survivor's exact opening
    # is durably ACKed. If the process dies before this point, the aggregator
    # remains free to exclude it; if the ACK is lost, replay resubmits the same
    # seed-bound opening idempotently before polling GetPlan again.
    if aggregator_client.threshold_unmask_enabled:
        aggregator_client.reveal_threshold_shares(
            worker_id=worker_id,
            task_id=task_id,
            epoch=epoch,
            shard_index=shard_index,
            timeout=_v2_post_opening_watch_seconds(seed_timeout),
            on_wait=on_wait,
        )
    elif dropped_worker_ids:
        aggregator_client.reveal_vector_unmask(
            worker_id=worker_id,
            task_id=task_id,
            epoch=epoch,
            dropped_worker_ids=dropped_worker_ids,
            vector_length=len(v2_update["quantized_values"]),
            shard_index=shard_index,
        )
    # A peer may upload chunks then vanish before opening. After the
    # opening deadline the aggregator adds them to `dropped`, and
    # survivors must reveal extra unmask streams. Keep polling until the
    # round anchor is ready (Codex P1).
    known_dropped = set(dropped_worker_ids)
    watch_window = _v2_post_opening_watch_seconds(seed_timeout)
    watch_deadline = time.monotonic() + watch_window
    while True:
        if on_wait is not None:
            try:
                on_wait()
            except Exception:  # noqa: BLE001 - retried next iteration
                pass
        saw_new_dropouts = False
        try:
            seed_resp = aggregator_client.get_round_sketch_seed(
                worker_id=worker_id, task_id=task_id, epoch=epoch
            )
        except Exception:  # noqa: BLE001
            seed_resp = None
        if seed_resp is not None and getattr(seed_resp, "ready", False):
            current_dropped = {str(worker) for worker in seed_resp.dropped_worker_ids}
            extra = current_dropped - known_dropped
            if extra and not aggregator_client.threshold_unmask_enabled:
                aggregator_client.reveal_vector_unmask(
                    worker_id=worker_id,
                    task_id=task_id,
                    epoch=epoch,
                    dropped_worker_ids=sorted(extra),
                    vector_length=len(v2_update["quantized_values"]),
                    shard_index=shard_index,
                )
                known_dropped |= extra
                saw_new_dropouts = True
                # Staged non-revealer drops restart the aggregator reveal
                # window; refresh so we can unmask the new peers (Codex P1).
                watch_deadline = _extend_watch_deadline(watch_deadline, watch_window)
        try:
            anchor = aggregator_client.get_round_anchor(
                worker_id=worker_id, task_id=task_id, epoch=epoch
            )
            if getattr(anchor, "ready", False):
                return opening_response
        except Exception:  # noqa: BLE001
            pass
        if time.monotonic() >= watch_deadline and not saw_new_dropouts:
            return opening_response
        time.sleep(0.2)


def _extend_watch_deadline(
    deadline: float, window: float, *, now: float | None = None
) -> float:
    """Push ``deadline`` to at least ``now + window`` after a new dropout."""
    stamp = time.monotonic() if now is None else float(now)
    return max(float(deadline), stamp + float(window))


def _v2_post_opening_watch_seconds(seed_timeout: float) -> float:
    """How long to keep polling after we open.

    Must cover the aggregator's opening/reveal deadline (host compose
    ships 120s) and the abort cap, not just the 60s seed wait
    (Codex P1).
    """
    watch = max(float(seed_timeout), 60.0)
    for name, default in (
        ("AGGREGATOR_V2_ROUND_DEADLINE_SECONDS", "0"),
        ("AGGREGATOR_ROUND_ABORT_SECONDS", "600"),
    ):
        raw = os.getenv(name, default) or default
        try:
            watch = max(watch, float(raw))
        except ValueError:
            continue
    return watch


def _resolve_min_local_steps(chain_client, configured_steps: int) -> int:
    """At least the chain's adaptive-difficulty minimum step count k.

    FL-PoW moves k over time; training fewer steps gets the commitment
    rejected with InsufficientSteps.
    """
    if hasattr(chain_client, "get_current_difficulty_k"):
        try:
            difficulty_k = int(chain_client.get_current_difficulty_k())
        except Exception:  # noqa: BLE001 - keep previous value on RPC hiccups
            difficulty_k = 0
        if difficulty_k > 0:
            return max(configured_steps, difficulty_k)
    return configured_steps


def _is_dh_rekey_rejection(exc: Exception) -> bool:
    """Whether an aggregator error means our DH key share was already on file.

    Happens when the worker restarts mid-epoch: the old DH public key is
    registered with the aggregator but the matching private key died with the
    previous process, so the worker cannot mask correctly with it.
    """
    return "already registered" in str(exc).lower()


def _is_dh_cohort_stale_error(exc: BaseException) -> bool:
    """Whether the aggregator rejected a DH submit because the peer set moved.

    Missing/unexpected commitments and a mid-verify cohort change all mean
    the worker should re-fetch ShareKey and retry, not fail the epoch.
    """
    message = str(exc).lower()
    return any(
        token in message
        for token in (
            "missing dh unmask commitments",
            "unexpected dh unmask commitments",
            "cohort changed",
        )
    )


def build_demo_trainer(
    *,
    batch_size: int,
    max_grad_norm: float,
    input_dim: int = 8,
    output_dim: int = 1,
    num_samples: int = 128,
    learning_rate: float = 0.01,
) -> LocalTrainer:
    import torch
    import torch.nn as nn

    torch.manual_seed(0)
    x = torch.randn(num_samples, input_dim)
    true_weight = torch.randn(input_dim, output_dim)
    y = x @ true_weight + 0.01 * torch.randn(num_samples, output_dim)

    class DemoModel(nn.Module):
        def __init__(self) -> None:
            super().__init__()
            self.linear = nn.Linear(input_dim, output_dim)

        def forward(self, input, **kwargs):  # noqa: A002
            return self.linear(input)

    model = DemoModel()
    optimizer = torch.optim.SGD(model.parameters(), lr=learning_rate)
    loader = TorchDataLoader(
        [{"input": x_i, "target": y_i} for x_i, y_i in zip(x, y, strict=True)],
        batch_size=batch_size,
        shuffle=True,
    )

    def loss_fn(output, batch):
        return nn.functional.mse_loss(output, batch["target"])

    return LocalTrainer(
        model=model,
        optimizer=optimizer,
        data_loader=loader,
        loss_fn=loss_fn,
        config=TrainerConfig(max_grad_norm=max_grad_norm),
    )


def _env_flag(name: str, default: bool = False) -> bool:
    """Parse a boolean env var, treating only explicit truthy values as True so
    that e.g. ``CHAIN_AUTO_SEAL=false`` does not accidentally enable a feature."""
    raw = os.getenv(name)
    if raw is None:
        return default
    return raw.strip().lower() in {"1", "true", "yes", "on"}


def _single_implicit_shard(assigned: list[int]) -> int | None:
    """Resolve an implicit shard without silently dropping assignments."""

    unique = sorted({int(shard) for shard in assigned})
    if not unique:
        return None
    if len(unique) != 1:
        raise RuntimeError(
            "worker signer has multiple on-chain shard assignments; set "
            "SHARD_INDEX and run one independently persisted worker process "
            "per assigned shard"
        )
    return unique[0]


def _trainer_update_vector_length(trainer: Any) -> int:
    """Count the exact V2 coordinate layout without materializing a vector."""
    model = getattr(trainer, "model", None)
    if model is None:
        raise ValueError("trainer must expose its model for V2 shape validation")
    if bool(getattr(trainer, "adapter_only", False)):
        values = [
            parameter
            for _name, parameter in model.named_parameters()
            if getattr(parameter, "requires_grad", True)
        ]
    else:
        state = model.state_dict()
        values = list(state.values())
    total = 0
    for value in values:
        numel = getattr(value, "numel", None)
        if not callable(numel):
            raise TypeError("V2 model state must contain tensor-like values")
        count = numel()
        if isinstance(count, bool) or not isinstance(count, int) or count < 0:
            raise ValueError("V2 model state returned an invalid coordinate count")
        total += count
    return _require_uint(total, bits=64, name="V2 model vector length", positive=True)



def _global_model_fetcher() -> Any:
    """DA store holding the chain-anchored round checkpoints (ADR 0046).

    Workers read the same kind of independently operated replica verifiers
    use (`VERIFIER_DA_*`), configured under their own names.
    """
    from .verifier import DAFetcher

    return DAFetcher.from_env(
        {
            "VERIFIER_DA_URL": os.getenv("FLCHAIN_GLOBAL_DA_URL", ""),
            "VERIFIER_DA_DIR": os.getenv("FLCHAIN_GLOBAL_DA_DIR", ""),
            "VERIFIER_DA_BACKEND": os.getenv("FLCHAIN_GLOBAL_DA_BACKEND", ""),
        }
    )


def require_verified_global_model_source(
    *,
    deployment_mode: str,
    pott_on: bool,
    task_profile: str,
    has_baseline: bool,
    fetcher: Any,
) -> None:
    """Production PoTT workers must be able to start from the verified model."""
    if deployment_mode != "production" or not pott_on or task_profile != "V2Sketch":
        return
    if not has_baseline:
        raise RuntimeError(
            "production PoTT workers must start every round from the global "
            "model; FLCHAIN_PULL_GLOBAL cannot be disabled"
        )
    if fetcher is None:
        raise RuntimeError(
            "production PoTT workers need FLCHAIN_GLOBAL_DA_URL or "
            "FLCHAIN_GLOBAL_DA_DIR to verify the global model against the chain"
        )


def _load_verified_global_model(
    trainer: Any,
    chain_client: Any,
    fetcher: Any,
    *,
    task_id: int,
    epoch: int,
    baseline: tuple[list[float], Any],
    deployment_mode: str,
) -> bool:
    """Load ``init + canonical delta`` for `epoch` into the trainer.

    Always loads, including the zero delta of a task's first epoch, so a
    round never starts from whatever this process trained last. Returns
    ``False`` when the canonical model cannot be verified: production then
    skips the epoch, while development keeps the current model and says so.
    """
    from .global_model import GlobalModelUnavailable, canonical_global_delta
    from .model_vector import unflatten

    base, manifest = baseline
    try:
        delta = canonical_global_delta(
            chain_client, fetcher, task_id=task_id, epoch=epoch, length=manifest.total
        )
    except GlobalModelUnavailable as exc:
        print(
            json.dumps(
                {
                    "event": "global_model_unverifiable",
                    "epoch": epoch,
                    "error": str(exc)[:200],
                    "action": "skip_epoch"
                    if deployment_mode == "production"
                    else "train_on_current_model",
                }
            ),
            flush=True,
        )
        return deployment_mode != "production"
    import torch

    state = unflatten([base[i] + delta[i] for i in range(manifest.total)], manifest)
    trainer.model.load_state_dict(
        {key: torch.tensor(value) for key, value in state.items()}, strict=False
    )
    print(
        json.dumps(
            {
                "event": "global_model_verified",
                "epoch": epoch,
                "nonzero_coordinates": sum(1 for value in delta if value),
            }
        ),
        flush=True,
    )
    return True


#: `scripts/check_prod_spec.py::SEED_MODEL_RUNTIME_FINGERPRINT` — the
#: public-testnet placeholder, never a real runtime's fingerprint.
_SEED_POLICY_FINGERPRINT = b"\x01" * 32


def declare_worker_runtime_fingerprints(
    chain_client: Any,
    *,
    task_id: int,
    trainer: Any,
    model_name: str,
    batch_size: int,
    max_grad_norm: float,
    scale_log2: int,
    deployment_mode: str,
) -> dict[str, Any]:
    """ADR 0050: tell the chain which runtime this worker trains under.

    The chain only assigns a task to workers whose declaration holds the task
    policy's `model_runtime_fingerprint`, so this runs before shard
    resolution. The declaration is this process's locally derived fingerprint,
    plus the public-testnet seed placeholder when the task's policy is that
    seed (the preflight already lets workers train under it; without the
    declaration no worker could be scheduled on an uncalibrated testnet).

    Production refuses to start when the fingerprint cannot be derived or the
    declaration fails: a worker that never declares is never scheduled, and
    it should say so at startup rather than wait silently for shards.
    """
    setter = getattr(chain_client, "set_worker_runtime_fingerprints", None)
    if not callable(setter):
        if deployment_mode == "production":
            raise RuntimeError(
                "runtime-fingerprint declaration failed: chain client cannot "
                "declare runtime fingerprints (ADR 0050)"
            )
        return {"event": "runtime_fingerprints_unsupported_client"}

    from .runtime_profile import build_runtime_profile, runtime_profile_fingerprint

    declared: list[bytes] = []
    try:
        declared.append(
            bytes.fromhex(
                runtime_profile_fingerprint(
                    build_runtime_profile(
                        trainer,
                        model_name=model_name,
                        batch_size=batch_size,
                        max_grad_norm=max_grad_norm,
                        scale_log2=scale_log2,
                    )
                )
            )
        )
    except Exception as exc:  # noqa: BLE001 - raised in production below
        # e.g. a non-auditable optimizer (AdamW): no calibrated policy can
        # match it, so there is nothing truthful to declare.
        if deployment_mode == "production":
            raise RuntimeError(
                f"runtime-fingerprint declaration failed: {exc}; this worker "
                "could never be scheduled on a calibrated task"
            ) from exc
        return {"event": "runtime_fingerprints_underivable", "detail": str(exc)}

    reader = getattr(chain_client, "task_audit_policy", None)
    policy = None
    if callable(reader):
        try:
            policy = reader(int(task_id))
        except Exception:  # noqa: BLE001 - the seed extra is best-effort
            policy = None
    if policy and bytes(policy.get("model_runtime_fingerprint") or b"") == (
        _SEED_POLICY_FINGERPRINT
    ):
        declared.append(_SEED_POLICY_FINGERPRINT)

    try:
        setter(declared)
    except Exception as exc:  # noqa: BLE001 - reported or raised below
        if deployment_mode == "production":
            raise RuntimeError(
                f"runtime-fingerprint declaration failed: {str(exc)[:200]}; "
                "refusing to start a worker the chain cannot schedule"
            ) from exc
        return {"event": "runtime_fingerprints_declare_failed", "error": str(exc)[:200]}
    return {
        "event": "runtime_fingerprints_declared",
        "fingerprints": [value.hex() for value in declared],
    }


def preflight_execution_profile(
    chain_client: Any,
    *,
    task_id: int,
    trainer: Any,
    model_name: str,
    batch_size: int,
    max_grad_norm: float,
    scale_log2: int,
    deployment_mode: str,
) -> dict[str, Any]:
    """Refuse to train a profile the task's chain audit policy did not pin.

    The policy's `model_runtime_fingerprint` commits to the whole execution
    profile (model, optimizer groups, dtype, batch size, clipping, scale,
    image and replay source), and it is immutable once the task is assigned.
    A fingerprint-matched verifier treats a transcript whose hyperparameters
    leave that profile as a worker FAIL (ADR 0044), so an honest worker must
    find out here, before it trains or commits anything. Production refuses to
    start; development logs the mismatch and continues.
    """
    reader = getattr(chain_client, "task_audit_policy", None)
    policy = None
    error = None
    if callable(reader):
        try:
            policy = reader(int(task_id))
        except Exception as exc:  # noqa: BLE001 - reported below
            error = str(exc)[:200]
    if not policy:
        detail = error or "chain has no audit-execution policy for this task"
        if deployment_mode == "production":
            raise RuntimeError(
                f"execution-profile preflight failed: {detail}; refusing to train "
                "a round whose audit profile is unknown"
            )
        return {"event": "execution_profile_unchecked", "detail": detail}

    expected = bytes(policy.get("model_runtime_fingerprint") or b"")
    if expected == _SEED_POLICY_FINGERPRINT:
        # The checked-in public-testnet seed policy calibrates nothing: no
        # verifier runtime can match it, so every audit abstains and none can
        # FAIL this worker. Refusing would only halt an uncalibrated testnet.
        return {
            "event": "execution_profile_uncalibrated_seed_policy",
            "policy_id": policy.get("policy_id"),
        }

    from .runtime_profile import build_runtime_profile, runtime_profile_fingerprint

    try:
        local = bytes.fromhex(
            runtime_profile_fingerprint(
                build_runtime_profile(
                    trainer,
                    model_name=model_name,
                    batch_size=batch_size,
                    max_grad_norm=max_grad_norm,
                    scale_log2=scale_log2,
                )
            )
        )
    except ValueError as exc:
        # e.g. a non-auditable optimizer (AdamW): no policy can match it.
        if deployment_mode == "production":
            raise RuntimeError(
                f"execution-profile preflight failed: {exc}; refusing to train "
                "a round no audit could decide"
            ) from exc
        return {
            "event": "execution_profile_unauditable",
            "detail": str(exc),
            "policy_id": policy.get("policy_id"),
        }
    if local != expected:
        if deployment_mode == "production":
            raise RuntimeError(
                "execution-profile preflight failed: this worker's runtime "
                f"fingerprint {local.hex()[:16]}… does not match the task's chain "
                f"policy {expected.hex()[:16]}…; an audit would FAIL this "
                "profile. Run the calibrated image with the calibrated "
                "WORKER_MODEL/BATCH_SIZE/MAX_GRADIENT_NORM"
            )
        return {
            "event": "execution_profile_mismatch",
            "local_fingerprint": local.hex(),
            "policy_fingerprint": expected.hex(),
            "policy_id": policy.get("policy_id"),
        }
    return {
        "event": "execution_profile_verified",
        "fingerprint": local.hex(),
        "policy_id": policy.get("policy_id"),
    }

def _validate_v2_model_shape(
    trainer: Any,
    *,
    sketch_dim: int,
    num_shards: int,
    shard_ranges: bool,
    model_name: str,
) -> tuple[int, int]:
    """Fail before training when one submitted vector cannot satisfy V2."""
    sketch_dim = _require_uint(sketch_dim, bits=32, name="sketch_dim", positive=True)
    num_shards = _require_uint(num_shards, bits=16, name="num_shards", positive=True)
    if type(shard_ranges) is not bool:
        raise ValueError("shard_ranges must be a boolean")
    full_vector_length = _trainer_update_vector_length(trainer)
    committed_vector_length = full_vector_length
    if shard_ranges and num_shards > 1:
        committed_vector_length = (full_vector_length + num_shards - 1) // num_shards
    if committed_vector_length < sketch_dim:
        raise RuntimeError(
            "worker model is incompatible with the finalized task sketch: "
            f"model={model_name!r}, full_vector_length={full_vector_length}, "
            f"committed_vector_length={committed_vector_length}, "
            f"sketch_dim={sketch_dim}"
        )
    return full_vector_length, committed_vector_length


def _apply_authoritative_sketch_config(
    config: FLConfig, active_params_id: bytes, sketch: Mapping[str, Any]
) -> None:
    """Pin worker vector encoding to the task policy read from chain state."""
    if (
        not isinstance(active_params_id, (bytes, bytearray))
        or len(active_params_id) != 32
    ):
        raise ValueError("active public-parameter id must be exactly 32 bytes")
    active_params_id = bytes(active_params_id)
    if not any(active_params_id):
        raise ValueError("active public-parameter id must be non-zero")
    quantization_bits = _require_uint(
        sketch.get("quantization_bits"),
        bits=16,
        name="task sketch quantization_bits",
        positive=True,
    )
    max_l2_norm_quantized = _require_uint(
        sketch.get("max_l2_norm_quantized"),
        bits=128,
        name="task sketch max_l2_norm_quantized",
        positive=True,
    )
    params_id = sketch.get("params_id")
    if not isinstance(params_id, (bytes, bytearray)) or len(params_id) != 32:
        raise ValueError("task sketch params_id must be exactly 32 bytes")
    params_id = bytes(params_id)
    if not any(params_id):
        raise ValueError("task sketch params_id must be non-zero")
    if params_id != active_params_id:
        raise RuntimeError(
            "task sketch params_id differs from the active public parameters"
        )
    config.verification.v2_quantization_bits = quantization_bits
    try:
        max_l2_norm = max_l2_norm_quantized / (1 << quantization_bits)
    except OverflowError as exc:
        raise ValueError(
            "task sketch max_l2_norm exceeds worker numeric support"
        ) from exc
    if int(round(max_l2_norm * (1 << quantization_bits))) != max_l2_norm_quantized:
        raise ValueError(
            "task sketch max_l2_norm is not exactly representable by the worker"
        )
    config.verification.max_l2_norm = max_l2_norm
    config.verification.sketch_dim = _require_uint(
        sketch.get("sketch_dim"),
        bits=32,
        name="task sketch sketch_dim",
        positive=True,
    )
    config.verification.opened_coords_per_round = _require_uint(
        sketch.get("opened_coords_per_round"),
        bits=32,
        name="task sketch opened_coords_per_round",
        positive=True,
    )
    config.verification.min_worker_stake = _require_uint(
        sketch.get("min_worker_stake"),
        bits=128,
        name="task sketch min_worker_stake",
        positive=True,
    )
    config.verification.params_id = params_id.hex()
    config.verification.validate()


def _apply_privacy_env(config: FLConfig) -> None:
    """Apply and validate worker DP policy environment overrides."""
    config.privacy.max_gradient_norm = float(
        os.getenv("MAX_GRADIENT_NORM", str(config.privacy.max_gradient_norm))
    )
    config.privacy.dp_sigma = float(os.getenv("DP_SIGMA", str(config.privacy.dp_sigma)))
    config.privacy.dp_target_epsilon = float(
        os.getenv("DP_TARGET_EPSILON", str(config.privacy.dp_target_epsilon))
    )
    config.privacy.dp_delta = float(os.getenv("DP_DELTA", str(config.privacy.dp_delta)))
    config.privacy.dp_sampling_rate = float(
        os.getenv("DP_SAMPLING_RATE", str(config.privacy.dp_sampling_rate))
    )
    if (
        not math.isfinite(config.privacy.max_gradient_norm)
        or config.privacy.max_gradient_norm <= 0
    ):
        raise ValueError("MAX_GRADIENT_NORM must be positive and finite")
    if not math.isfinite(config.privacy.dp_sigma) or config.privacy.dp_sigma <= 0:
        raise ValueError("DP_SIGMA must be positive and finite")
    if (
        not math.isfinite(config.privacy.dp_target_epsilon)
        or config.privacy.dp_target_epsilon <= 0
    ):
        raise ValueError("DP_TARGET_EPSILON must be positive and finite")
    if (
        not math.isfinite(config.privacy.dp_delta)
        or not 0 < config.privacy.dp_delta < 1
    ):
        raise ValueError("DP_DELTA must be finite and between 0 and 1")
    if (
        not math.isfinite(config.privacy.dp_sampling_rate)
        or not 0 < config.privacy.dp_sampling_rate <= 1
    ):
        raise ValueError("DP_SAMPLING_RATE must be finite and in (0, 1]")
    config.privacy.validate()


def _build_chain_client(config: FLConfig, chain_backend: str):
    if chain_backend == "substrate":
        auto_seal = _env_flag("CHAIN_AUTO_SEAL", False)
        signer_uri = os.getenv("CHAIN_SIGNER_URI")
        sudo_uri = os.getenv("CHAIN_SUDO_URI") or None
        if not signer_uri:
            raise RuntimeError("CHAIN_SIGNER_URI is required for substrate backend")
        if os.getenv("CHAIN_ALLOW_DEV_KEYS", "0") != "1":
            for label, value in {
                "CHAIN_SIGNER_URI": signer_uri,
                "CHAIN_SUDO_URI": sudo_uri,
            }.items():
                if value in {
                    "//Alice",
                    "//Bob",
                    "//Charlie",
                    "//Dave",
                    "//Eve",
                    "//Ferdie",
                }:
                    raise RuntimeError(
                        f"{label} uses a public dev key; set CHAIN_ALLOW_DEV_KEYS=1 only for local tests"
                    )
        return SubstrateRPCClient(
            config.chain.rpc_url,
            signer_uri=signer_uri,
            sudo_uri=sudo_uri,
            auto_seal=auto_seal,
            max_retries=int(os.getenv("CHAIN_MAX_RETRIES", "3")),
            initial_backoff_seconds=float(
                os.getenv("CHAIN_INITIAL_BACKOFF_SECONDS", "0.25")
            ),
            backoff_multiplier=float(os.getenv("CHAIN_BACKOFF_MULTIPLIER", "2.0")),
            max_backoff_seconds=float(os.getenv("CHAIN_MAX_BACKOFF_SECONDS", "2.0")),
        )
    return InMemoryChainClient()


def _build_worker_audit_reveal_store(
    chain_client,
    *,
    deployment_mode: str,
    environ: dict[str, str] | None = None,
):
    """Build the worker-owned reveal writer against the connected chain.

    Development keeps the historical directory-only shorthand. Production
    requires an explicit remote s3 or gcs backend unless the operator has also
    acknowledged that this is a single-host rehearsal.
    """
    from .audit_object_store import AuditRevealStoreRole, build_audit_reveal_store

    store_env = dict(os.environ if environ is None else environ)
    mode = deployment_mode.strip().lower()
    configured_mode = store_env.get("FLCHAIN_DEPLOYMENT_MODE", "").strip().lower()
    if configured_mode and configured_mode != mode:
        raise RuntimeError(
            "audit reveal deployment mode differs from FLCHAIN_DEPLOYMENT_MODE"
        )
    store_env["FLCHAIN_DEPLOYMENT_MODE"] = mode
    production = mode == "production"
    backend = store_env.get("FLCHAIN_AUDIT_REVEAL_STORE", "").strip().lower()
    directory = store_env.get("FLCHAIN_DP_AUDIT_REVEAL_DIR", "").strip()
    rehearsal = store_env.get("FLCHAIN_SINGLE_HOST_REHEARSAL", "").strip().lower() in {
        "1",
        "true",
        "yes",
        "on",
    }

    if not backend:
        if production:
            raise RuntimeError(
                "production workers require FLCHAIN_AUDIT_REVEAL_STORE=s3 or gcs; "
                "local storage requires both FLCHAIN_AUDIT_REVEAL_STORE=local "
                "and FLCHAIN_SINGLE_HOST_REHEARSAL=1"
            )
        if not directory:
            return None
        # Backward-compatible local/dev shorthand. Do not mutate os.environ.
        store_env["FLCHAIN_AUDIT_REVEAL_STORE"] = "local"
        backend = "local"

    if (
        production
        and backend not in {"s3", "gcs"}
        and not (backend == "local" and rehearsal)
    ):
        raise RuntimeError(
            "production workers require the remote s3 or gcs audit reveal store; "
            "FLCHAIN_AUDIT_REVEAL_STORE=local is allowed only with "
            "FLCHAIN_SINGLE_HOST_REHEARSAL=1"
        )

    genesis_reader = getattr(chain_client, "get_genesis_hash", None)
    if not callable(genesis_reader):
        raise RuntimeError(  # noqa: TRY004 - capability/configuration error
            "chain client cannot pin the audit reveal genesis hash"
        )
    try:
        genesis_hash = genesis_reader()
    except Exception as exc:
        raise RuntimeError("could not read the connected chain genesis hash") from exc

    return build_audit_reveal_store(
        store_env,
        role=AuditRevealStoreRole.WRITER,
        genesis_hash=genesis_hash,
        signer=getattr(chain_client, "sign_audit_reveal", None),
    )


def main() -> int:
    config = FLConfig()
    chain_backend = os.getenv("CHAIN_BACKEND", "memory").lower()
    deployment_mode = normalize_deployment_mode(
        os.getenv("FLCHAIN_DEPLOYMENT_MODE", "local")
    )

    config.chain.rpc_url = os.getenv("CHAIN_RPC_URL", config.chain.rpc_url)
    if chain_backend == "substrate" and "TASK_ID" not in os.environ:
        config.chain.task_id = 0
    config.chain.task_id = int(os.getenv("TASK_ID", str(config.chain.task_id)))
    config.chain.model_hash = os.getenv("MODEL_HASH", config.chain.model_hash)
    _apply_privacy_env(config)
    config.worker.worker_id = os.getenv("WORKER_ID", config.worker.worker_id)
    config.worker.local_steps = int(
        os.getenv("LOCAL_STEPS", str(config.worker.local_steps))
    )
    config.worker.batch_size = int(
        os.getenv("BATCH_SIZE", str(config.worker.batch_size))
    )
    # Reject malformed operator input before applying the Substrate minimum;
    # otherwise a negative LOCAL_STEPS value would be silently repaired by
    # max(50, value) and the original configuration error would disappear.
    config.worker.validate()
    if chain_backend == "substrate":
        config.worker.local_steps = max(50, config.worker.local_steps)

    shard_index_env = os.getenv("SHARD_INDEX")
    shard_index = int(shard_index_env) if shard_index_env is not None else 0
    initial_epoch = int(os.getenv("EPOCH", "1"))
    max_rounds = int(os.getenv("MAX_ROUNDS", "1"))
    round_interval_seconds = float(os.getenv("ROUND_INTERVAL_SECONDS", "0"))
    chain_ready_timeout = float(os.getenv("CHAIN_READY_TIMEOUT", "60"))
    aggregator_ready_timeout = float(os.getenv("AGGREGATOR_READY_TIMEOUT", "30"))
    # Hard wall-clock bound on a single epoch round. The socket-layer timeout in
    # SubstrateRPCClient is the primary defence (a wedged RPC now raises and the
    # client reconnects); this watchdog is the backstop for any residual hang
    # that no inner deadline can interrupt — it force-exits so the container
    # restarts with a fresh connection. Defaults to 180s on the substrate
    # backend and disabled (0) for the in-memory backend used by local tests.
    round_watchdog_seconds = float(
        os.getenv(
            "FL_WORKER_ROUND_WATCHDOG_SECONDS",
            "180" if chain_backend == "substrate" else "0",
        )
    )
    round_watchdog = RoundWatchdog(round_watchdog_seconds)

    # Validate every configuration and wire identity before opening a network
    # connection or starting any trainer/aggregator side effect.
    config.chain.validate()
    config.privacy.validate()
    config.verification.validate()
    config.worker.validate()
    _require_uint(shard_index, bits=16, name="SHARD_INDEX")
    _require_uint(initial_epoch, bits=32, name="EPOCH")

    chain_client = _build_chain_client(config, chain_backend)
    if hasattr(chain_client, "wait_until_ready"):
        chain_client.wait_until_ready(timeout=chain_ready_timeout)
    worker = FLWorker(config=config, chain_client=chain_client)
    audit_reveal_store = _build_worker_audit_reveal_store(
        chain_client,
        deployment_mode=deployment_mode,
    )

    # V2 commitments carry the task's on-chain `SketchConfig::params_id`.
    if hasattr(chain_client, "get_task_params_id"):
        try:
            chain_params_id = chain_client.get_task_params_id(config.chain.task_id)
        except Exception as exc:
            if deployment_mode == "production":
                raise RuntimeError("could not read the task params_id") from exc
            chain_params_id = None
        if chain_params_id is not None:
            worker.set_params_id(chain_params_id)
    # Submit with the profile the on-chain task actually requires. Runtimes with
    # AllowV1Tasks=false only accept V2Sketch tasks, and fl-pow rejects any
    # commitment whose profile differs from the task's. Substrate clients read
    # the complete sketch policy from one finalized task snapshot; those chain
    # values, not local defaults, drive vector encoding and openings.
    task_profile = "V1Norm"
    authoritative_sketch = None
    if hasattr(chain_client, "get_task_sketch_config"):
        authoritative_sketch = chain_client.get_task_sketch_config(config.chain.task_id)
        if authoritative_sketch is not None:
            task_profile = "V2Sketch"
            _apply_authoritative_sketch_config(
                config, worker.params_id, authoritative_sketch
            )
    elif hasattr(chain_client, "get_task_verification_profile"):
        task_profile = chain_client.get_task_verification_profile(config.chain.task_id)
    if (
        deployment_mode == "production"
        and task_profile == "V2Sketch"
        and authoritative_sketch is None
    ):
        raise RuntimeError("production V2 worker requires finalized task sketch config")

    # WORKER_MODEL selects what this worker actually trains (model_zoo).
    # The default demo-v2 has 256 coordinates and satisfies the V2 sketch
    # floor; the 9-coordinate "demo" fixture remains legacy/test-only.
    from .model_zoo import build_trainer as build_zoo_trainer

    model_name = os.getenv("WORKER_MODEL", "demo-v2")
    trainer = build_zoo_trainer(
        model_name,
        batch_size=config.worker.batch_size,
        max_grad_norm=config.privacy.max_gradient_norm,
    )
    if task_profile == "V2Sketch":
        _validate_v2_model_shape(
            trainer,
            sketch_dim=config.verification.sketch_dim,
            num_shards=worker.num_shards,
            shard_ranges=_env_flag("FLCHAIN_SHARD_RANGES"),
            model_name=model_name,
        )

    # Closed federated loop (docs/SOAK_M1_RESULTS.md §7.6): before each epoch,
    # pull the aggregator's accumulated global mean-delta and load
    # init + delta into the local model — the same base+delta scheme as
    # run_experiment's --v2-loop. Workers build the trainer from a fixed seed,
    # so the flattened init vector is identical across the fleet and the
    # accumulated delta applies cleanly. Opt out with FLCHAIN_PULL_GLOBAL=0.
    pull_global = _env_flag("FLCHAIN_PULL_GLOBAL", True)
    global_baseline: tuple[list[float], Any] | None = None
    if pull_global and task_profile == "V2Sketch":
        try:
            from .model_vector import flatten_trainable_state

            init_flat, init_manifest = flatten_trainable_state(trainer.model)
            global_baseline = (init_flat, init_manifest)
        except Exception as exc:  # noqa: BLE001 - pull-back is best-effort
            print(
                json.dumps(
                    {
                        "event": "global_model_pull_disabled",
                        "error": str(exc)[:200],
                    }
                ),
                flush=True,
            )
    # ADR 0046: the base model comes from the chain-anchored DA checkpoint,
    # not the aggregator's word. An audit FAILs a round that did not start
    # from it, so a production PoTT worker must be able to verify it.
    global_da_fetcher = _global_model_fetcher()
    from .pott_session import pott_enabled as _pott_on

    require_verified_global_model_source(
        deployment_mode=deployment_mode,
        pott_on=_pott_on(),
        task_profile=task_profile,
        has_baseline=global_baseline is not None,
        fetcher=global_da_fetcher,
    )

    # ADR 0050: declare this runtime BEFORE waiting for an assignment. The
    # chain only schedules a task on workers that declared the fingerprint
    # of the task's audit policy.
    from .pott import DEFAULT_SCALE_LOG2

    print(
        json.dumps(
            declare_worker_runtime_fingerprints(
                chain_client,
                task_id=int(config.chain.task_id),
                trainer=trainer,
                model_name=model_name,
                batch_size=int(config.worker.batch_size),
                max_grad_norm=float(config.privacy.max_gradient_norm),
                scale_log2=DEFAULT_SCALE_LOG2,
                deployment_mode=deployment_mode,
            )
        ),
        flush=True,
    )

    # Without an explicit SHARD_INDEX, follow the on-chain shard assignment for
    # this signer (fl-pow rejects commitments for shards the worker is not
    # assigned to, and assignments differ per worker on a multi-machine devnet).
    if shard_index_env is None and hasattr(chain_client, "get_assigned_shards"):
        # RETRY with backoff instead of silently defaulting to shard 0: a
        # single RPC hiccup (or querying before the task's assignments are
        # written) pinned the process to shard 0 for its whole lifetime, and
        # fl-pow then rejects every commitment with WorkerNotAssigned.
        assigned: list[int] = []
        attempts = max(1, int(os.getenv("FLCHAIN_SHARD_RESOLVE_ATTEMPTS", "5")))
        for attempt_index in range(attempts):
            try:
                assigned = chain_client.get_assigned_shards(config.chain.task_id, None)
            except Exception as exc:  # noqa: BLE001
                assigned = []
                last_error: str | None = str(exc)[:200]
            else:
                last_error = None
            if assigned:
                break
            if attempt_index + 1 < attempts:
                time.sleep(min(2.0 * (attempt_index + 1), 10.0))
        if not assigned:
            print(
                json.dumps(
                    {
                        "event": "shard_resolution_failed",
                        "worker_id": config.worker.worker_id,
                        "attempts": attempts,
                        "error": last_error,
                        "using_shard": shard_index,
                    }
                ),
                flush=True,
            )
        if assigned:
            shard_index = _single_implicit_shard(assigned)
            assert shard_index is not None
            print(
                json.dumps(
                    {
                        "worker_id": config.worker.worker_id,
                        "assigned_shards": assigned,
                        "using_shard": shard_index,
                    }
                ),
                flush=True,
            )

    # P2a Proof of Training Transcript: enabled AFTER shard resolution, for
    # the same reason the openings submitter is — the round seed, the
    # transcript and the dataset commitment are all shard-scoped, and
    # enabling this earlier would bind every round to shard 0.
    #
    # The dataset commitment is published once here rather than per round: it
    # takes effect at the task's NEXT epoch, so committing it mid-round would
    # leave the current round pointing at an entry that does not cover it.
    from .pott_session import pott_enabled

    if pott_enabled():
        session = worker.enable_pott(int(shard_index))
        print(
            json.dumps(
                preflight_execution_profile(
                    chain_client,
                    task_id=int(config.chain.task_id),
                    trainer=trainer,
                    model_name=model_name,
                    batch_size=int(config.worker.batch_size),
                    max_grad_norm=float(config.privacy.max_gradient_norm),
                    scale_log2=int(session._config.scale_log2),
                    deployment_mode=deployment_mode,
                )
            ),
            flush=True,
        )
        try:
            print(
                json.dumps(
                    session.ensure_dataset_committed(chain_client, trainer.data_loader)
                ),
                flush=True,
            )
        except Exception as exc:  # noqa: BLE001 - see _pott_begin: policy is on-chain
            print(
                json.dumps(
                    {
                        "event": "pott_dataset_commit_failed",
                        "worker_id": config.worker.worker_id,
                        "error": str(exc)[:200],
                    }
                ),
                flush=True,
            )

    # Spec 12 chain openings: V2.1 commitments opt into on-chain coordinate
    # opening verification, and the round leader can only reach
    # OpeningsVerified once workers actually submit them. The submitter
    # retains each committed epoch's vector and opens the chain-derived
    # coordinates when the round seed is finalized. Best-effort (the chain
    # re-verifies everything); opt out with FLCHAIN_CHAIN_OPENINGS=0.
    # Per-shard rounds (phase 5): built AFTER the shard resolution above so
    # a non-zero shard's openings target ITS shard's round — spec 21 scopes
    # round participants to same-shard commitments, so submitting against
    # the shard-0 round would be NotRoundParticipant.
    chain_openings = None
    if task_profile == "V2Sketch" and _env_flag("FLCHAIN_CHAIN_OPENINGS", True):
        from .chain_openings import ChainOpeningsSubmitter

        openings_chain = chain_client
        if int(shard_index):
            from .chain_client import ShardScopedChain

            openings_chain = ShardScopedChain(chain_client, int(shard_index))
        chain_openings = ChainOpeningsSubmitter.for_chain(
            openings_chain,
            config.chain.task_id,
            sketch_dim=config.verification.sketch_dim,
        )

    def _pump_chain_openings() -> None:
        """One best-effort on-chain opening pass.

        Called both from the main loop AND from inside the data-plane seed
        wait (S6b): a worker parked on the aggregator must keep submitting
        its chain openings, because the exclusion set the aggregator is
        waiting for cannot be computed until every participant has opened.
        Never raises — a failed pass is retried on the next tick."""
        # Evidence-triggered audits may be scheduled while the data plane
        # waits for this very audit. Publish without waiting for seed release.
        if audit_reveal_store is not None:
            try:
                worker.publish_selected_audit_reveals(audit_reveal_store)
            except Exception as exc:  # noqa: BLE001 - retry on the next tick
                print(json.dumps({"event": "audit_reveal_pump_error", "error": str(exc)[:200]}), flush=True)
        if chain_openings is None:
            return
        try:
            openings_event = chain_openings.poll()
            if openings_event is not None:
                print(json.dumps(openings_event), flush=True)
        except Exception as exc:  # noqa: BLE001 - never fail the caller
            print(
                json.dumps({"event": "chain_openings_error", "error": str(exc)[:200]}),
                flush=True,
            )

    aggregator_client = None
    peer_worker_ids: list[str] = []
    # AGGREGATOR_URL is an ordered failover list (comma-separated); the
    # chain-advertised leader endpoint (FLCHAIN_ENDPOINT_FROM_CHAIN=1) is
    # preferred over every static entry.
    aggregator_fallback_urls = _split_aggregator_urls(os.getenv("AGGREGATOR_URL"))
    endpoint_from_chain = os.getenv("FLCHAIN_ENDPOINT_FROM_CHAIN", "0") == "1"
    aggregator_url = aggregator_fallback_urls[0] if aggregator_fallback_urls else None
    # M4 endpoint discovery: resolve the current round leader's advertised
    # endpoint from the chain (TaskRegistry.AggregatorEndpoints), keeping
    # AGGREGATOR_URL as the devnet fallback when the round/leader/endpoint
    # is not resolvable yet.
    if endpoint_from_chain:
        chain_endpoint = _resolve_chain_leader_endpoint(
            chain_client, config.chain.task_id, int(shard_index)
        )
        if chain_endpoint:
            aggregator_url = chain_endpoint
            print(
                json.dumps(
                    {
                        "worker_id": config.worker.worker_id,
                        "aggregator_endpoint_from_chain": chain_endpoint,
                    }
                ),
                flush=True,
            )

    def _build_aggregator_client(url: str) -> AggregatorClient:
        threshold_state_dir = os.getenv(
            "FLCHAIN_THRESHOLD_UNMASK_STATE_DIR", ""
        ).strip()
        if not threshold_state_dir and getattr(worker, "_dp_state_file", None):
            threshold_state_dir = os.path.join(
                os.path.dirname(os.path.abspath(worker._dp_state_file)),
                "threshold-unmask",
            )
        return AggregatorClient(
            url,
            tls_ca_cert_path=os.getenv("AGGREGATOR_CA_CERT_PATH"),
            secure_agg_protocol=os.getenv("SECURE_AGG_PROTOCOL"),
            rpc_timeout_seconds=float(
                os.getenv("AGGREGATOR_RPC_TIMEOUT_SECONDS", "10")
            ),
            max_retries=int(os.getenv("AGGREGATOR_MAX_RETRIES", "3")),
            initial_backoff_seconds=float(
                os.getenv("AGGREGATOR_INITIAL_BACKOFF_SECONDS", "0.25")
            ),
            backoff_multiplier=float(os.getenv("AGGREGATOR_BACKOFF_MULTIPLIER", "2.0")),
            max_backoff_seconds=float(
                os.getenv("AGGREGATOR_MAX_BACKOFF_SECONDS", "2.0")
            ),
            session_retention_epochs=int(os.getenv("SESSION_RETENTION_EPOCHS", "2")),
            auth_token=os.getenv("AGGREGATOR_AUTH_TOKEN"),
            max_message_bytes=int(
                os.getenv("AGGREGATOR_MAX_GRPC_MESSAGE_BYTES", str(4 * 1024 * 1024))
            ),
            threshold_state_dir=threshold_state_dir or None,
            chain_client=chain_client,
            worker_protocol_state=True,
        )

    if aggregator_url:
        # Startup failover: try the resolved endpoint first, then each
        # remaining static candidate, so one dead aggregator does not keep
        # the whole worker down.
        candidates = [aggregator_url] + [
            url for url in aggregator_fallback_urls if url != aggregator_url
        ]
        per_candidate_timeout = max(
            5.0, aggregator_ready_timeout / max(1, len(candidates))
        )
        last_error: Exception | None = None
        for index, candidate in enumerate(candidates):
            client = _build_aggregator_client(candidate)
            try:
                client.wait_until_ready(timeout=per_candidate_timeout)
            except TimeoutError as exc:
                last_error = exc
                client.close()
                print(
                    json.dumps(
                        {
                            "event": "aggregator_unreachable",
                            "endpoint": candidate,
                            "remaining_candidates": len(candidates) - index - 1,
                        }
                    ),
                    flush=True,
                )
                continue
            aggregator_client = client
            aggregator_url = candidate
            break
        if aggregator_client is None:
            raise last_error or TimeoutError("no aggregator endpoint reachable")

    round_index = 0
    registered_epoch: int | None = None
    last_processed_epoch: int | None = None
    # Round-resume cache: (epoch, result) captured right after the ON-CHAIN
    # commitment lands. If a later aggregator leg fails, the retry of the
    # same epoch must NOT re-train (wasting DP budget) or re-commit (the
    # chain rejects DuplicateCommitment) — it replays the aggregator legs
    # with these exact materials, which every leg accepts idempotently.
    # Without this, a mid-round gRPC failure deadlocked the epoch live: the
    # retry died on DuplicateCommitment and marked the epoch done without
    # ever delivering the data plane.
    pending_round: tuple[int, Any] | None = None
    base_local_steps = config.worker.local_steps
    # Finality pacing: poll faster than the idle round interval so a worker
    # starts within ~one block of the round's Open being finalized, keeping
    # the shard's threshold cohort inside its setup window.
    finality_poll_seconds = max(0.5, min(float(round_interval_seconds), 1.0))
    finality_wait_logged: tuple[int, str] | None = None

    try:
        while max_rounds <= 0 or round_index < max_rounds:
            try:
                pruned_payloads = worker.prune_settled_prepared_payloads()
                if pruned_payloads:
                    print(
                        json.dumps(
                            {
                                "event": "settled_prepared_payloads_pruned",
                                "count": int(pruned_payloads),
                            }
                        ),
                        flush=True,
                    )
            except PreparedPayloadRecoveryError as exc:
                print(
                    json.dumps(
                        {
                            "event": "prepared_payload_prune_error",
                            "error": str(exc)[:200],
                        }
                    ),
                    flush=True,
                )
            if aggregator_client is not None:
                try:
                    pruned_receipts = (
                        aggregator_client.prune_settled_completion_receipts()
                    )
                    if pruned_receipts:
                        print(
                            json.dumps(
                                {
                                    "event": "settled_completion_receipts_pruned",
                                    "count": int(pruned_receipts),
                                }
                            ),
                            flush=True,
                        )
                except Exception as exc:  # noqa: BLE001 - retain and retry
                    print(
                        json.dumps(
                            {
                                "event": "completion_receipt_prune_error",
                                "error": str(exc)[:200],
                            }
                        ),
                        flush=True,
                    )
            if audit_reveal_store is not None:
                try:
                    published = worker.publish_selected_audit_reveals(
                        audit_reveal_store
                    )
                    if published:
                        print(
                            json.dumps(
                                {
                                    "event": "dp_audit_reveals_published",
                                    "count": published,
                                }
                            ),
                            flush=True,
                        )
                except Exception as exc:  # noqa: BLE001 - retain and retry next poll
                    print(
                        json.dumps(
                            {
                                "event": "dp_audit_reveal_publish_error",
                                "error": str(exc)[:200],
                            }
                        ),
                        flush=True,
                    )
            _pump_chain_openings()

            epoch = _resolve_round_epoch(
                chain_client, config.chain.task_id, initial_epoch + round_index
            )

            resumed = _resume_round_result(pending_round, epoch)
            if resumed is None and task_profile == "V2Sketch":
                try:
                    resumed = worker.recover_prepared_v2_round(
                        epoch=int(epoch),
                        shard_index=int(shard_index),
                        retry_missing_batch=getattr(chain_client, "batch_relay", None)
                        is not None,
                    )
                except PreparedPayloadRecoveryError as exc:
                    # Durable bytes exist but finality, assignment, context or
                    # integrity could not be proven. Park this exact logical
                    # round; never fall through to re-training/DP spend.
                    print(
                        json.dumps(
                            {
                                "event": "prepared_v2_recovery_parked",
                                "epoch": int(epoch),
                                "shard_index": int(shard_index),
                                "error": str(exc)[:200],
                            }
                        ),
                        flush=True,
                    )
                    time.sleep(max(round_interval_seconds, 3.0))
                    continue
                if resumed is not None:
                    pending_round = (int(epoch), resumed)
                    print(
                        json.dumps(
                            {
                                "event": "prepared_v2_recovered",
                                "epoch": int(epoch),
                                "shard_index": int(shard_index),
                            }
                        ),
                        flush=True,
                    )
            if resumed is not None:
                # Do this immediately after recovery, before registration or
                # any aggregator wait can retry/continue. In particular, a
                # restarted submitter begins empty and must retain the exact
                # durable vector before the next opening pump runs.
                _retain_chain_openings_for_result(chain_openings, epoch, resumed)
            if (
                last_processed_epoch is not None
                and epoch == last_processed_epoch
                and resumed is None
            ):
                # V2 delivered payloads are checked above before parking: a
                # same-epoch attempt/leader rollover replays the exact durable
                # vector. Exact-attempt delivery already followed a finalized
                # threshold plan (and thus a finalized RoundOpening), so it
                # waits here for epoch advancement without aggregator replay.
                time.sleep(max(round_interval_seconds, 3.0))
                continue
            rollover = (
                resumed.v2_update.get("replay_delivery_rollover")
                if resumed is not None and isinstance(resumed.v2_update, dict)
                else None
            )
            if rollover is not None:
                # Registration and endpoint selection are authority-scoped too.
                # A new attempt may rotate the bonded leader while keeping the
                # task epoch fixed, so do not reuse the prior attempt's cached
                # registration or endpoint merely because ``epoch`` matches.
                registered_epoch = None
                peer_worker_ids = []
                if aggregator_client is not None and endpoint_from_chain:
                    rollover_url = _resolve_chain_leader_endpoint(
                        chain_client,
                        config.chain.task_id,
                        int(shard_index),
                    )
                    if rollover_url and rollover_url != aggregator_url:
                        aggregator_client.close()
                        aggregator_client = _build_aggregator_client(rollover_url)
                        aggregator_url = rollover_url
                print(
                    json.dumps(
                        {
                            "event": "prepared_v2_attempt_rollover",
                            "epoch": int(epoch),
                            "round_id": int(rollover["round_id"]),
                            "attempt": int(rollover["attempt"]),
                        }
                    ),
                    flush=True,
                )
            config.worker.local_steps = _resolve_min_local_steps(
                chain_client, base_local_steps
            )
            if resumed is None and task_profile == "V2Sketch":
                # Wait for finality BEFORE arming the watchdog or training:
                # this is protocol pacing, not a round failure, so it emits
                # no round_error and spends no DP budget or training time.
                wait_reason = _finalized_round_wait_reason(
                    chain_client, config.chain.task_id, shard_index, epoch,
                    pott_session=(
                        worker.pott_session
                        if isinstance(chain_client, SubstrateRPCClient)
                        else None
                    ),
                    steps=config.worker.local_steps,
                    loader=trainer.data_loader,
                )
                if wait_reason is not None:
                    if finality_wait_logged != (epoch, wait_reason):
                        finality_wait_logged = (epoch, wait_reason)
                        print(
                            json.dumps(
                                {
                                    "event": "round_waiting_for_finality",
                                    "epoch": int(epoch),
                                    "shard_index": int(shard_index),
                                    "reason": wait_reason,
                                }
                            ),
                            flush=True,
                        )
                    time.sleep(finality_poll_seconds)
                    continue
            if resumed is None:
                try:
                    worker.require_round_submission_safe(epoch, shard_index)
                except PendingCommitmentRecoveryError as exc:
                    # No watchdog is armed and no trainer/PoTT state has been
                    # touched. Re-poll until the epoch advances or an operator
                    # reconciles the ambiguous submission; never call a
                    # duplicate "done" merely because the chain rejected it.
                    recovery_action = {
                        "confirmed": (
                            "restore exact aggregator round materials or use the "
                            "operator-approved stuck-epoch recovery procedure"
                        ),
                        "unknown": "restore authoritative chain RPC and reconcile",
                        "prepared": (
                            "reconcile the durable pre-submission material and its "
                            "local privacy charge before retrying"
                        ),
                        "ambiguous": (
                            "wait for inclusion/finality or perform explicit operator "
                            "reconciliation"
                        ),
                    }.get(exc.status, "perform explicit operator reconciliation")
                    print(
                        json.dumps(
                            {
                                "event": "round_submission_recovery_parked",
                                "epoch": epoch,
                                "shard_index": shard_index,
                                "status": exc.status,
                                "submission_state": exc.submission_state,
                                "recovery_action": recovery_action,
                                "error": str(exc)[:200],
                            }
                        ),
                        flush=True,
                    )
                    time.sleep(max(round_interval_seconds, 3.0))
                    continue

            # Arm the hard per-round deadline for the ENTIRE iteration body,
            # including every remaining chain RPC and aggregator call below.
            # Disarmed before the idle inter-round sleep (and in the finally)
            # so only in-round time is charged against it.
            round_watchdog.arm(epoch=epoch)

            if aggregator_client is not None and registered_epoch != epoch:
                # spec-46: a declared chain_pubkey must be proven with an
                # sr25519 signature over the canonical registration binding.
                # Only declare the identity when this backend can sign for
                # it — the substrate client exposes `sign_audit_reveal`;
                # the in-memory backend has no key, and its expected
                # proof_worker is the worker_id-bytes fallback either way.
                registration_pubkey = (
                    chain_client.proof_worker_bytes(config.worker.worker_id)
                    if callable(getattr(chain_client, "sign_audit_reveal", None))
                    else b""
                )
                try:
                    registration = aggregator_client.register_worker(
                        config.worker.worker_id,
                        epoch,
                        # Bind the aggregator's expected proof_worker to the same
                        # identity the on-chain commitment uses (sr25519 pubkey for
                        # the substrate backend, ascii worker_id for in-memory).
                        chain_pubkey=registration_pubkey,
                        # Declare the shard this daemon resolved (on-chain
                        # assignment or SHARD_INDEX override) — the
                        # aggregator's registration-order assignment can
                        # disagree with the chain scheduler's ordering.
                        chain_shard_index=shard_index,
                    )
                except Exception as exc:  # noqa: BLE001
                    if _is_dh_rekey_rejection(exc):
                        # Restarted mid-epoch and the aggregator refused a
                        # re-key (a masked payload already references the old
                        # key). Wait and retry: either the epoch advances
                        # (peers submitted) or the aggregator was reset — both
                        # unblock registration. Deliberately do NOT mark the
                        # epoch processed, so all workers sitting out
                        # simultaneously keep probing instead of deadlocking
                        # the permissionless epoch advance.
                        time.sleep(max(round_interval_seconds, 3.0))
                        continue
                    raise
                peer_worker_ids = list(registration.peer_worker_ids)
                if (
                    aggregator_client.secure_agg_protocol == "dh"
                    and not aggregator_client.threshold_unmask_enabled
                ):
                    try:
                        aggregator_client.share_key(config.worker.worker_id, epoch)
                    except Exception as exc:  # noqa: BLE001
                        if _is_dh_rekey_rejection(exc):
                            time.sleep(max(round_interval_seconds, 3.0))
                            continue
                        raise
                registered_epoch = epoch

                if global_baseline is not None and global_da_fetcher is not None:
                    if not _load_verified_global_model(
                        trainer,
                        chain_client,
                        global_da_fetcher,
                        task_id=int(config.chain.task_id),
                        epoch=int(epoch),
                        baseline=global_baseline,
                        deployment_mode=deployment_mode,
                    ):
                        # Unverifiable base model: training on it would be
                        # an audit FAIL. Sit the epoch out and retry; like a
                        # re-key refusal this does NOT mark it processed.
                        time.sleep(max(round_interval_seconds, 3.0))
                        continue
                elif global_baseline is not None:
                    try:
                        rounds, delta = aggregator_client.fetch_global_model(
                            worker_id=config.worker.worker_id,
                            task_id=config.chain.task_id,
                        )
                        base, manifest = global_baseline
                        if rounds > 0 and len(delta) >= manifest.total:
                            # Shard-range rounds zero-pad the shared vector
                            # beyond the model size; the model's coordinates
                            # are always the leading manifest.total entries.
                            import torch

                            from .model_vector import unflatten

                            updated = [
                                base[i] + float(delta[i]) for i in range(manifest.total)
                            ]
                            state = unflatten(updated, manifest)
                            trainer.model.load_state_dict(
                                {
                                    key: torch.tensor(value)
                                    for key, value in state.items()
                                },
                                strict=False,
                            )
                            print(
                                json.dumps(
                                    {
                                        "event": "global_model_pulled",
                                        "epoch": epoch,
                                        "rounds_aggregated": rounds,
                                    }
                                ),
                                flush=True,
                            )
                        elif rounds > 0:
                            print(
                                json.dumps(
                                    {
                                        "event": "global_model_pull_skipped",
                                        "epoch": epoch,
                                        "reason": "vector_shorter_than_model",
                                        "vector_len": len(delta),
                                        "model_len": manifest.total,
                                    }
                                ),
                                flush=True,
                            )
                    except Exception as exc:  # noqa: BLE001 - never fail the round
                        print(
                            json.dumps(
                                {
                                    "event": "global_model_pull_error",
                                    "epoch": epoch,
                                    "error": str(exc)[:200],
                                }
                            ),
                            flush=True,
                        )

            try:
                if resumed is not None:
                    # A previous iteration already committed this epoch
                    # on-chain but died in an aggregator leg — replay the
                    # legs with the SAME materials (no re-train, no
                    # re-commit, no extra DP spend).
                    result = resumed
                    print(
                        json.dumps({"event": "round_resumed", "epoch": epoch}),
                        flush=True,
                    )
                else:
                    pending_round = None  # drop stale state from older epochs
                    if task_profile == "V2Sketch":
                        result = worker.process_v2_training_round(
                            trainer=trainer,
                            shard_index=shard_index,
                            epoch=epoch,
                            payload_preparer=(
                                aggregator_client.prepare_v2_payload
                                if aggregator_client is not None
                                else None
                            ),
                        )
                    else:
                        result = worker.process_training_round(
                            trainer=trainer,
                            shard_index=shard_index,
                            epoch=epoch,
                        )

                    # Fresh commits need the same opening registration as
                    # recovered ones above, before any aggregator data-plane
                    # leg can wait on the on-chain exclusion set.
                    _retain_chain_openings_for_result(chain_openings, epoch, result)
                    # From here on, retries of this epoch replay the
                    # aggregator legs instead of re-processing the round.
                    pending_round = (epoch, result)

                completion_response = None
                if aggregator_client is not None:
                    aggregator_client.heartbeat(
                        config.worker.worker_id,
                        epoch,
                        result.num_steps,
                    )
                    aggregator_client.submit_masked_gradient(
                        worker_id=config.worker.worker_id,
                        task_id=config.chain.task_id,
                        epoch=epoch,
                        peer_worker_ids=peer_worker_ids,
                        shard_index=shard_index,
                        bundle=result.bundle,
                        num_samples=result.num_samples,
                        num_steps=result.num_steps,
                        model_hash=config.chain.model_hash,
                        v2_update=result.v2_update,
                    )
                    if task_profile == "V2Sketch" and result.v2_update is not None:
                        completion_response = _submit_v2_data_plane(
                            aggregator_client,
                            worker_id=config.worker.worker_id,
                            task_id=config.chain.task_id,
                            epoch=epoch,
                            shard_index=shard_index,
                            v2_update=result.v2_update,
                            sketch_dim=config.verification.sketch_dim,
                            on_wait=_pump_chain_openings,
                            round_watchdog=round_watchdog,
                        )
                if result.v2_update is not None and completion_response is not None:
                    # The terminal marker is part of delivery: a failed fsync
                    # keeps the round pending and drives the idempotent legs
                    # again rather than forgetting an irreversible commit.
                    worker.mark_prepared_v2_delivered(
                        result,
                        round_id=int(completion_response.receipt_round_id),
                        attempt=int(completion_response.receipt_attempt),
                    )
                # Every leg delivered — nothing left to resume for this epoch.
                pending_round = None
            except Exception as exc:  # noqa: BLE001
                # A single round's failure must not crash the process: exiting
                # drops the worker until docker restarts it, and the restarted
                # process must reconcile the retained write-ahead submission
                # state before any retry can train again. A later aggregator
                # hiccup still resumes from ``pending_round`` with identical
                # materials. DuplicateCommitment is NEVER interpreted as
                # completion: doing so can strand the data plane and discard
                # the only audit opening after a response-loss restart.
                msg = str(exc)
                print(
                    json.dumps(
                        {
                            "event": "round_error",
                            "epoch": epoch,
                            "error_type": type(exc).__name__,
                            "error": msg[:1000],
                        }
                    ),
                    flush=True,
                )
                # Aggregator failover: when the ENDPOINT looks down (connect
                # failure / deadline, never a protocol rejection), hop to the
                # chain-advertised current-leader endpoint or the next static
                # candidate and force re-registration. The round-resume cache
                # keeps this epoch's materials for replay on the new target.
                if aggregator_client is not None and _aggregator_unavailable(exc):
                    next_url = _next_aggregator_url(
                        aggregator_url or "",
                        aggregator_fallback_urls,
                        chain_client,
                        config.chain.task_id,
                        endpoint_from_chain=endpoint_from_chain,
                        shard_index=int(shard_index),
                    )
                    if next_url:
                        try:
                            aggregator_client.close()
                        except Exception:  # noqa: BLE001
                            pass
                        aggregator_client = _build_aggregator_client(next_url)
                        print(
                            json.dumps(
                                {
                                    "event": "aggregator_failover",
                                    "from": aggregator_url,
                                    "to": next_url,
                                    "epoch": epoch,
                                }
                            ),
                            flush=True,
                        )
                        aggregator_url = next_url
                        registered_epoch = None  # re-register on the new target
                elif _aggregator_registration_lost(exc):
                    # The endpoint is UP but has forgotten us: an aggregator
                    # process restart drops its in-memory per-epoch
                    # registration, and every later leg then fails
                    # FAILED_PRECONDITION "not registered for epoch". That is
                    # neither retryable nor endpoint-down, so without this
                    # branch `registered_epoch` stayed == epoch and the
                    # re-registration path could never run again — the whole
                    # fleet livelocked on a single restarted aggregator until
                    # every worker was restarted by hand.
                    registered_epoch = None
                    print(
                        json.dumps(
                            {
                                "event": "aggregator_registration_lost",
                                "epoch": epoch,
                                "url": aggregator_url,
                            }
                        ),
                        flush=True,
                    )
                round_watchdog.disarm()
                time.sleep(max(round_interval_seconds, 3.0))
                continue

            print(
                json.dumps(
                    {
                        "worker_id": config.worker.worker_id,
                        "task_id": config.chain.task_id,
                        "epoch": result.epoch,
                        "shard_index": shard_index,
                        "quantized_norm": result.quantized_norm,
                        "num_samples": result.num_samples,
                        "num_steps": result.num_steps,
                        "loss": result.loss,
                        "submission_index": result.submission_index,
                    }
                ),
                flush=True,
            )

            last_processed_epoch = epoch
            # Opportunistically crank the permissionless epoch advance (gated
            # on-chain on the current epoch having a verified commitment).
            # Racing workers are fine: one wins, the rest fail harmlessly.
            # V1 tasks ONLY: V2Sketch epochs advance via Aggregation round
            # finalization — cranking the fl-pow path here runs the task
            # epoch ahead of the live round, so the leader (which anchors on
            # the CURRENT task epoch) never sees the aggregated round and
            # the round strands in Open. (Found live by the three-daemon
            # smoke; the fl-pow pallet has no verification-profile gate on
            # advance_task_epoch yet, so the client must not call it.)
            if task_profile != "V2Sketch" and hasattr(
                chain_client, "advance_task_epoch"
            ):
                try:
                    chain_client.advance_task_epoch(config.chain.task_id)
                except Exception:  # noqa: BLE001
                    pass

            if audit_reveal_store is not None:
                try:
                    worker.publish_selected_audit_reveals(audit_reveal_store)
                except Exception as exc:  # noqa: BLE001 - retain and retry next poll
                    print(
                        json.dumps(
                            {
                                "event": "dp_audit_reveal_publish_error",
                                "error": str(exc)[:200],
                            }
                        ),
                        flush=True,
                    )

            round_index += 1
            # Round finished: disarm before the idle interval so the sleep is
            # not charged against the next round's deadline.
            round_watchdog.disarm()
            if max_rounds <= 0 or round_index < max_rounds:
                time.sleep(round_interval_seconds)
    finally:
        round_watchdog.disarm()
        if aggregator_client is not None:
            aggregator_client.close()

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
