from __future__ import annotations

from concurrent import futures
from dataclasses import dataclass, field
import os
from threading import Lock
from typing import Any

from .secure_agg import PairwiseMaskingProtocol
from .vss_prover import PublicParams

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


@dataclass(slots=True)
class RegisteredWorker:
    worker_id: str
    epoch: int
    capability: dict[str, Any]
    assignment_index: int


class SecureAggregator:
    def aggregate(self, task_id: int, submissions: list[dict]) -> AggregatedResult:
        if not submissions:
            return AggregatedResult(
                task_id=task_id,
                weighted_average_quantized_norm=0.0,
                total_samples=0,
                num_workers=0,
            )

        worker_ids = [submission["worker_id"] for submission in submissions]
        round_id = submissions[0]["epoch"]
        masked_totals = []
        masked_weights = []
        for submission in submissions:
            peers = [worker_id for worker_id in worker_ids if worker_id != submission["worker_id"]]
            weighted_norm = submission["quantized_norm"] * submission["num_samples"]
            masked_totals.append(
                PairwiseMaskingProtocol.mask_value(
                    submission["worker_id"], peers, round_id, weighted_norm
                )
            )
            masked_weights.append(
                PairwiseMaskingProtocol.mask_value(
                    submission["worker_id"], peers, round_id + 1, submission["num_samples"]
                )
            )

        total_weighted_norm = sum(masked_totals)
        total_samples = sum(masked_weights)
        average = total_weighted_norm / total_samples if total_samples else 0.0
        return AggregatedResult(
            task_id=task_id,
            weighted_average_quantized_norm=average,
            total_samples=total_samples,
            num_workers=len(submissions),
        )


class AggregatorWorkerService(worker_pb2_grpc.WorkerServiceServicer if worker_pb2_grpc else object):
    """In-process gRPC service for worker registration and submission."""

    def __init__(
        self,
        public_params: PublicParams | None = None,
        min_steps: int = 50,
    ) -> None:
        self.public_params = public_params or PublicParams.demo((59, 61, 67, 71))
        self.min_steps = min_steps
        self._lock = Lock()
        self._workers_by_epoch: dict[int, dict[str, RegisteredWorker]] = {}
        self._submissions_by_round: dict[tuple[int, int], list[dict[str, Any]]] = {}
        self._public_keys_by_epoch: dict[int, dict[str, bytes]] = {}
        self._unmask_shares_by_epoch: dict[int, dict[str, dict[str, bytes]]] = {}

    def Register(self, request, context):  # noqa: N802
        with self._lock:
            workers = self._workers_by_epoch.setdefault(request.epoch, {})
            assignment_index = len(workers)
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

        return worker_pb2.WorkerRegisterResponse(
            accepted=True,
            assignment=flchain_pb2.ShardAssignment(
                shard_index=assignment_index % max(1, len(self.public_params.crt_primes)),
                worker_id=request.worker_id,
                start_layer=0,
                end_layer=0,
                model_cid="",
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
                randomness_bound_l=1_000_000,
            ),
        )

    def Heartbeat(self, request, context):  # noqa: N802
        return worker_pb2.HeartbeatAck(
            continue_training=True,
            updated_min_steps=self.min_steps,
        )

    def SubmitMaskedGradient(self, request, context):  # noqa: N802
        key = (request.task_id, request.epoch)
        with self._lock:
            submissions = self._submissions_by_round.setdefault(key, [])
            submissions.append(
                {
                    "worker_id": request.worker_id,
                    "task_id": request.task_id,
                    "epoch": request.epoch,
                    "masked_norm": request.masked_norm,
                    "num_samples": request.num_samples,
                    "commitment": request.commitment,
                }
            )
            total_received = len(submissions)

        return worker_pb2.MaskedGradientResponse(
            accepted=True,
            total_received=total_received,
        )

    def ShareKey(self, request, context):  # noqa: N802
        with self._lock:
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
            epoch_shares = self._unmask_shares_by_epoch.setdefault(request.epoch, {})
            epoch_shares[request.worker_id] = dict(request.unmask_seeds)

        return worker_pb2.UnmaskResponse(accepted=True)

    def submissions_for(self, task_id: int, epoch: int) -> list[dict[str, Any]]:
        with self._lock:
            return list(self._submissions_by_round.get((task_id, epoch), []))


class AggregatorGrpcServer:
    def __init__(
        self,
        host: str = "0.0.0.0",
        port: int = 8080,
        *,
        public_params: PublicParams | None = None,
        min_steps: int = 50,
        max_workers: int = 8,
    ) -> None:
        if grpc is None:
            raise ImportError("grpcio is required to start the aggregator server")

        self._service = AggregatorWorkerService(
            public_params=public_params,
            min_steps=min_steps,
        )
        self._server = grpc.server(futures.ThreadPoolExecutor(max_workers=max_workers))
        worker_pb2_grpc.add_WorkerServiceServicer_to_server(self._service, self._server)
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


def main() -> int:
    host = os.getenv("AGGREGATOR_HOST", "0.0.0.0")
    port = int(os.getenv("AGGREGATOR_PORT", "8080"))
    min_steps = int(os.getenv("MIN_TRAIN_STEPS", "50"))

    server = AggregatorGrpcServer(host=host, port=port, min_steps=min_steps)
    bound_port = server.start()
    print(f"FLChain aggregator listening on {host}:{bound_port}", flush=True)
    try:
        server.wait()
    except KeyboardInterrupt:
        server.stop(0)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
