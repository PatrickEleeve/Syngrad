from __future__ import annotations

from concurrent import futures
import hashlib
from dataclasses import dataclass
import os
from threading import Lock
import time
from typing import Any

from .ipfs_client import IPFSClient, LocalFileStorage
from .model_sharding import ModelShard, shard_for_index
from .vss_prover import CommitmentBundle, ModProof, PublicParams, RangeProof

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


@dataclass(slots=True)
class AggregatedResult:
    task_id: int
    weighted_average_quantized_norm: float
    total_samples: int
    num_workers: int
    epoch: int | None = None
    checkpoint_cid: str | None = None


@dataclass(slots=True)
class RegisteredWorker:
    worker_id: str
    epoch: int
    capability: dict[str, Any]
    assignment_index: int


class SecureAggregator:
    def __init__(
        self,
        *,
        checkpoint_store: Any | None = None,
        checkpoint_retention: int = 5,
        pin_checkpoints: bool = True,
    ) -> None:
        self._checkpoint_store = checkpoint_store
        self._checkpoint_retention = checkpoint_retention
        self._pin_checkpoints = pin_checkpoints
        self._checkpoint_history: dict[int, dict[int, str]] = {}
        self._checkpoint_lock = Lock()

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
            total_weighted_norm = sum(int(submission["masked_norm"]) for submission in submissions)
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
        cid = self._checkpoint_store.upload_checkpoint(checkpoint)
        if self._pin_checkpoints and hasattr(self._checkpoint_store, "pin"):
            self._checkpoint_store.pin(cid)

        with self._checkpoint_lock:
            per_task = self._checkpoint_history.setdefault(task_id, {})
            previous = per_task.get(epoch)
            per_task[epoch] = cid
            if previous and previous != cid and hasattr(self._checkpoint_store, "unpin"):
                self._checkpoint_store.unpin(previous)
            self._enforce_checkpoint_retention_locked(task_id)
        return cid

    def load_checkpoint(self, cid: str) -> dict[str, Any]:
        if self._checkpoint_store is None:
            raise RuntimeError("checkpoint persistence is not configured")
        return self._checkpoint_store.download_checkpoint(cid)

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
    ) -> None:
        self.public_params = public_params or PublicParams.demo((59, 61, 67, 71))
        self.min_steps = min_steps
        self._secure_aggregator = secure_aggregator or SecureAggregator()
        self._session_retention_epochs = max(1, session_retention_epochs)
        self._model_layers = max(0, model_layers)
        self._model_cid = model_cid
        self._lock = Lock()
        self._workers_by_epoch: dict[int, dict[str, RegisteredWorker]] = {}
        self._submissions_by_round: dict[tuple[int, int], dict[str, dict[str, Any]]] = {}
        self._public_keys_by_epoch: dict[int, dict[str, bytes]] = {}
        self._unmask_shares_by_epoch: dict[int, dict[str, dict[str, bytes]]] = {}

    def Register(self, request, context):  # noqa: N802
        cap = request.capability
        if cap.gpu_memory_gb < 0 or cap.gpu_memory_gb > 1024:
            context.abort(grpc.StatusCode.INVALID_ARGUMENT, "gpu_memory_gb out of range [0, 1024]")
        if cap.bandwidth_mbps < 0 or cap.bandwidth_mbps > 1_000_000:
            context.abort(grpc.StatusCode.INVALID_ARGUMENT, "bandwidth_mbps out of range")
        if cap.reliability_bps < 0 or cap.reliability_bps > 10_000:
            context.abort(grpc.StatusCode.INVALID_ARGUMENT, "reliability_bps out of range [0, 10000]")
        if cap.max_concurrent_shards < 1 or cap.max_concurrent_shards > 256:
            context.abort(grpc.StatusCode.INVALID_ARGUMENT, "max_concurrent_shards out of range [1, 256]")

        with self._lock:
            self._cleanup_epoch_state_locked(request.epoch)
            workers = self._workers_by_epoch.setdefault(request.epoch, {})
            existing = workers.get(request.worker_id)
            assignment_index = (
                existing.assignment_index if existing is not None else len(workers)
            )
            workers[request.worker_id] = RegisteredWorker(
                worker_id=request.worker_id,
                epoch=request.epoch,
                assignment_index=assignment_index,
                capability={
                    "gpu_memory_gb": request.capability.gpu_memory_gb,
                    "bandwidth_mbps": request.capability.bandwidth_mbps,
                    "reliability_bps": request.capability.reliability_bps,
                    "max_concurrent_shards": request.capability.max_concurrent_shards,
                    "active": request.capability.active,
                },
            )
            peer_ids = [worker_id for worker_id in workers if worker_id != request.worker_id]
            shard = self._shard_for_assignment(assignment_index)

        return worker_pb2.WorkerRegisterResponse(
            accepted=True,
            assignment=flchain_pb2.ShardAssignment(
                shard_index=shard.shard_index if shard is not None else assignment_index % max(1, len(self.public_params.crt_primes)),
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
                p_min=self.public_params.p_min,
                randomness_bound_l=self.public_params.randomness_bound_l,
                lift_prime=self.public_params.lift_prime,
            ),
        )

    def Heartbeat(self, request, context):  # noqa: N802
        return worker_pb2.HeartbeatAck(
            continue_training=True,
            updated_min_steps=self.min_steps,
        )

    def SubmitMaskedGradient(self, request, context):  # noqa: N802
        if request.num_samples < 0 or request.num_samples > 10_000_000:
            context.abort(grpc.StatusCode.INVALID_ARGUMENT, "num_samples out of range [0, 10_000_000]")
        if request.masked_norm < -(2**63) or request.masked_norm > (2**63 - 1):
            context.abort(grpc.StatusCode.INVALID_ARGUMENT, "masked_norm out of signed 64-bit range")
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

        verified, reason = _verify_proto_commitment(request.commitment, self.public_params)
        if not verified:
            context.abort(grpc.StatusCode.INVALID_ARGUMENT, reason)

        key = (request.task_id, request.epoch)
        with self._lock:
            self._cleanup_epoch_state_locked(request.epoch)
            submissions = self._submissions_by_round.setdefault(key, {})
            submissions[request.worker_id] = {
                "worker_id": request.worker_id,
                "task_id": request.task_id,
                "epoch": request.epoch,
                "masked_norm": request.masked_norm,
                "quantized_norm": request.commitment.gradient_norm_quantized,
                "num_samples": request.num_samples,
                "commitment": request.commitment,
                "verified": True,
            }
            total_received = len(submissions)

        return worker_pb2.MaskedGradientResponse(
            accepted=True,
            total_received=total_received,
        )

    def ShareKey(self, request, context):  # noqa: N802
        if not request.dh_public_key or len(request.dh_public_key) != 32:
            context.abort(grpc.StatusCode.INVALID_ARGUMENT, "dh_public_key must be exactly 32 bytes")

        with self._lock:
            self._cleanup_epoch_state_locked(request.epoch)
            keys = self._public_keys_by_epoch.setdefault(request.epoch, {})
            keys[request.worker_id] = request.dh_public_key
            peer_keys = {
                worker_id: public_key
                for worker_id, public_key in keys.items()
                if worker_id != request.worker_id
            }

        return worker_pb2.KeyShareResponse(
            accepted=True,
            peer_public_keys=peer_keys,
        )

    def RevealUnmaskShares(self, request, context):  # noqa: N802
        with self._lock:
            self._cleanup_epoch_state_locked(request.epoch)
            epoch_shares = self._unmask_shares_by_epoch.setdefault(request.epoch, {})
            epoch_shares[request.worker_id] = dict(request.unmask_seeds)

        return worker_pb2.UnmaskResponse(accepted=True)

    def submissions_for(self, task_id: int, epoch: int) -> list[dict[str, Any]]:
        with self._lock:
            return list(self._submissions_by_round.get((task_id, epoch), {}).values())

    def aggregate_round(
        self,
        task_id: int,
        epoch: int,
        *,
        model_state: dict[str, Any] | None = None,
        metadata: dict[str, Any] | None = None,
        persist_checkpoint: bool | None = None,
    ) -> AggregatedResult:
        submissions = self.submissions_for(task_id, epoch)
        return self._secure_aggregator.aggregate(
            task_id=task_id,
            submissions=submissions,
            epoch=epoch,
            model_state=model_state,
            metadata=metadata,
            persist_checkpoint=persist_checkpoint,
        )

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

    def _cleanup_epoch_state_locked(self, current_epoch: int) -> None:
        cutoff = current_epoch - self._session_retention_epochs
        if cutoff < 0:
            return

        for epoch in [epoch for epoch in self._workers_by_epoch if epoch <= cutoff]:
            self._workers_by_epoch.pop(epoch, None)
        for epoch in [epoch for epoch in self._public_keys_by_epoch if epoch <= cutoff]:
            self._public_keys_by_epoch.pop(epoch, None)
        for epoch in [epoch for epoch in self._unmask_shares_by_epoch if epoch <= cutoff]:
            self._unmask_shares_by_epoch.pop(epoch, None)
        for round_key in [key for key in self._submissions_by_round if key[1] <= cutoff]:
            self._submissions_by_round.pop(round_key, None)

    def _shard_for_assignment(self, assignment_index: int) -> ModelShard | None:
        return shard_for_index(
            self._model_layers,
            len(self.public_params.crt_primes),
            assignment_index,
            model_cid=self._model_cid,
        )


class AggregatorGrpcServer:
    def __init__(
        self,
        host: str = "0.0.0.0",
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
    ) -> None:
        if grpc is None:
            raise ImportError("grpcio is required to start the aggregator server")

        self._service = AggregatorWorkerService(
            public_params=public_params,
            min_steps=min_steps,
            secure_aggregator=SecureAggregator(
                checkpoint_store=checkpoint_store,
                checkpoint_retention=checkpoint_retention,
            ),
            session_retention_epochs=session_retention_epochs,
            model_layers=model_layers,
            model_cid=model_cid,
        )
        self._server = grpc.server(futures.ThreadPoolExecutor(max_workers=max_workers))
        worker_pb2_grpc.add_WorkerServiceServicer_to_server(self._service, self._server)

        if tls_cert_path and tls_key_path:
            with open(tls_cert_path, "rb") as f:
                cert = f.read()
            with open(tls_key_path, "rb") as f:
                key = f.read()
            credentials = grpc.ssl_server_credentials([(key, cert)])
            self._bound_port = self._server.add_secure_port(f"{host}:{port}", credentials)
        else:
            self._bound_port = self._server.add_insecure_port(f"{host}:{port}")

    @property
    def port(self) -> int:
        return self._bound_port

    @property
    def service(self) -> AggregatorWorkerService:
        return self._service

    def start(self) -> int:
        self._server.start()
        return self._bound_port

    def wait(self) -> None:
        self._server.wait_for_termination()

    def stop(self, grace: float = 0.0) -> None:
        self._server.stop(grace)


def _int_to_bytes(value: int) -> bytes:
    width = max(1, (value.bit_length() + 7) // 8)
    return value.to_bytes(width, "big")


def _bytes_to_int(value: bytes | bytearray | memoryview) -> int:
    return int.from_bytes(bytes(value), "big")


def _biguint_bytes(value: int) -> bytes:
    return _int_to_bytes(value)


def _hash_biguint_parts(domain: bytes, values: list[int], extra: list[bytes] | None = None) -> int:
    hasher = hashlib.sha256()
    hasher.update(domain)
    for value in values:
        hasher.update(_biguint_bytes(value))
    for raw in extra or []:
        hasher.update(raw)
    return int.from_bytes(hasher.digest(), "big")


def _verify_proto_commitment(commitment, params: PublicParams) -> tuple[bool, str]:
    range_kind = commitment.range_proof.WhichOneof("proof")
    if range_kind == "legacy":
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
    if not _verify_boudot_range_proof(params, commitment_value, commitment.range_proof.boudot):
        return False, "Boudot range proof verification failed"
    if (
        int(commitment.public_mod_proof.shard_prime) != int(params.lift_prime)
        or int(commitment.public_mod_proof.shard_residue) != claimed_value
    ):
        return False, "public mod proof metadata mismatch"
    if not _verify_boudot_mod_proof(params, commitment_value, commitment.public_mod_proof):
        return False, "public mod proof verification failed"
    if not _verify_boudot_mod_proof(params, commitment_value, commitment.mod_proof):
        return False, "Boudot mod proof verification failed"
    return True, ""


def _verify_boudot_range_proof(params: PublicParams, commitment_value: int, proof) -> bool:
    if len(proof.lower) != 4 or len(proof.upper) != 4:
        return False
    if not all(_verify_square_proof(params, aux) for aux in proof.lower):
        return False
    if not all(_verify_square_proof(params, aux) for aux in proof.upper):
        return False

    modulus = params.rsa_modulus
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

    commitment_inverse = pow(commitment_value, -1, modulus)
    upper_target = (
        pow(params.generator_g, params.p_min - 1, modulus) * commitment_inverse
    ) % modulus
    return upper_product == upper_target


def _verify_square_proof(params: PublicParams, auxiliary_commitment) -> bool:
    square_proof = auxiliary_commitment.square_proof
    commitment_value = _bytes_to_int(auxiliary_commitment.value)
    root_commitment = _bytes_to_int(square_proof.root_commitment)
    t_root = _bytes_to_int(square_proof.t_root)
    t_consistency = _bytes_to_int(square_proof.t_consistency)
    z_w = _bytes_to_int(square_proof.z_w)
    z_r = _bytes_to_int(square_proof.z_r)
    modulus = params.rsa_modulus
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
            commitment_value,
            root_commitment,
            t_root,
            t_consistency,
        ],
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
) -> bool:
    shard_prime = int(proof.shard_prime)
    shard_residue = int(proof.shard_residue)

    try:
        inverse = pow(pow(params.generator_g, shard_residue, params.rsa_modulus), -1, params.rsa_modulus)
    except ValueError:
        return False

    adjusted_commitment = (commitment_value * inverse) % params.rsa_modulus
    commitment_t = _bytes_to_int(proof.commitment_t)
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
            commitment_t,
        ],
        extra=[
            shard_prime.to_bytes(8, "big"),
            shard_residue.to_bytes(8, "big"),
        ],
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


def main() -> int:
    host = os.getenv("AGGREGATOR_HOST", "0.0.0.0")
    port = int(os.getenv("AGGREGATOR_PORT", "8080"))
    min_steps = int(os.getenv("MIN_TRAIN_STEPS", "50"))
    tls_cert = os.getenv("TLS_CERT_PATH")
    tls_key = os.getenv("TLS_KEY_PATH")
    checkpoint_retention = int(os.getenv("CHECKPOINT_RETENTION_EPOCHS", "5"))
    session_retention_epochs = int(os.getenv("SESSION_RETENTION_EPOCHS", "2"))
    model_layers = int(os.getenv("MODEL_LAYERS", "0"))
    model_cid = os.getenv("MODEL_CID", "")
    checkpoint_store = _build_checkpoint_store()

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
    )
    bound_port = server.start()
    print(f"FLChain aggregator listening on {host}:{bound_port}", flush=True)
    try:
        server.wait()
    except KeyboardInterrupt:
        server.stop(0)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
