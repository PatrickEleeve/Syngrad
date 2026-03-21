from __future__ import annotations

from dataclasses import dataclass
import hashlib
import json
import os
import time
from typing import Any
from urllib.parse import urlparse

from .chain_client import InMemoryChainClient, SubstrateRPCClient
from .config import FLConfig
from .data_loader import TorchDataLoader
from .dp import DifferentialPrivacy
from .secure_agg import PairwiseMaskingProtocol
from .trainer import LocalTrainer, TrainerConfig, TrainResult
from .vss_prover import CommitmentBundle, PublicParams, VSSConfig, VSSProver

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


@dataclass(slots=True)
class WorkerResult:
    submission_index: int | str
    bundle: CommitmentBundle
    quantized_norm: int
    epoch: int
    num_samples: int
    num_steps: int = 0
    loss: float = 0.0


class AggregatorClient:
    def __init__(self, target: str) -> None:
        if grpc is None:
            raise ImportError("grpcio is required to use AggregatorClient")

        self.target = _normalize_grpc_target(target)
        self._channel = grpc.insecure_channel(self.target)
        self._stub = worker_pb2_grpc.WorkerServiceStub(self._channel)

    def register_worker(
        self,
        worker_id: str,
        epoch: int,
        *,
        gpu_memory_gb: int = 16,
        bandwidth_mbps: int = 1_000,
        reliability_bps: int = 9_500,
        max_concurrent_shards: int = 1,
    ):
        return self._stub.Register(
            worker_pb2.WorkerRegisterRequest(
                worker_id=worker_id,
                epoch=epoch,
                capability=flchain_pb2.WorkerCapability(
                    worker_id=worker_id,
                    gpu_memory_gb=gpu_memory_gb,
                    bandwidth_mbps=bandwidth_mbps,
                    reliability_bps=reliability_bps,
                    max_concurrent_shards=max_concurrent_shards,
                    active=True,
                ),
            )
        )

    def wait_until_ready(self, timeout: float = 30.0):
        grpc.channel_ready_future(self._channel).result(timeout=timeout)
        return True

    def heartbeat(self, worker_id: str, epoch: int, current_step: int):
        return self._stub.Heartbeat(
            worker_pb2.WorkerHeartbeat(
                worker_id=worker_id,
                epoch=epoch,
                current_step=current_step,
                gpu_memory_gb=0,
                bandwidth_mbps=0,
                gpu_utilization=0.0,
            )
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
    ):
        masked_norm = PairwiseMaskingProtocol.mask_value(
            worker_id,
            peer_worker_ids,
            epoch,
            bundle.quantized_norm,
        )
        return self._stub.SubmitMaskedGradient(
            worker_pb2.MaskedGradientRequest(
                worker_id=worker_id,
                task_id=task_id,
                epoch=epoch,
                masked_norm=masked_norm,
                num_samples=num_samples,
                commitment=_bundle_to_proto_commitment(
                    worker_id=worker_id,
                    task_id=task_id,
                    epoch=epoch,
                    shard_index=shard_index,
                    bundle=bundle,
                    num_samples=num_samples,
                    num_steps=num_steps,
                    model_hash=model_hash,
                ),
            )
        )

    def close(self) -> None:
        self._channel.close()


class FLWorker:
    def __init__(self, config: FLConfig, chain_client: Any) -> None:
        self.config = config
        self.chain_client = chain_client
        self.dp = DifferentialPrivacy(
            max_gradient_norm=config.privacy.max_gradient_norm,
            sigma=config.privacy.dp_sigma,
            seed=42,
        )
        self.params = PublicParams.demo(config.privacy.crt_primes)
        self.chain_client.bootstrap_demo_state(
            task_id=config.chain.task_id,
            model_hash=config.chain.model_hash,
            crt_primes=config.privacy.crt_primes,
            threshold=self.params.threshold,
            min_train_steps=max(50, config.worker.local_steps),
            worker_id=config.worker.worker_id,
        )
        self.prover = VSSProver(
            params=self.params,
            config=VSSConfig(
                quantization_bits=config.privacy.quantization_bits,
                crt_primes=config.privacy.crt_primes,
                use_rust_backend=config.privacy.use_rust_vss,
            ),
        )

    def process_round(
        self,
        gradient_norm: float,
        shard_index: int,
        num_samples: int,
        epoch: int,
        *,
        num_steps: int | None = None,
        loss: float = 0.0,
    ) -> WorkerResult:
        privatized_norm, dp_seed = self.dp.privatize_norm(gradient_norm)
        bundle = self.prover.commit_and_prove(
            gradient_norm=privatized_norm,
            shard_index=shard_index,
            dp_noise_seed=dp_seed,
            dp_sigma=self.config.privacy.dp_sigma,
        )
        submission_index = self.chain_client.submit_commitment(
            self.config.chain.task_id,
            {
                "worker_id": self.config.worker.worker_id,
                "epoch": epoch,
                "shard_index": shard_index,
                "quantized_norm": bundle.quantized_norm,
                "num_samples": num_samples,
                "num_steps": num_steps if num_steps is not None else self.config.worker.local_steps,
                "commitment": bundle.commitment,
                "bundle": bundle,
                "dp_noise_commitment": bundle.dp_noise_commitment,
                "model_hash": self.config.chain.model_hash,
                "vrf_output": hashlib.sha256(
                    f"{self.config.worker.worker_id}:{epoch}".encode()
                ).hexdigest(),
            },
        )
        return WorkerResult(
            submission_index=submission_index,
            bundle=bundle,
            quantized_norm=bundle.quantized_norm,
            epoch=epoch,
            num_samples=num_samples,
            num_steps=num_steps if num_steps is not None else self.config.worker.local_steps,
            loss=loss,
        )

    def process_training_round(
        self,
        trainer: LocalTrainer,
        shard_index: int,
        epoch: int,
    ) -> WorkerResult:
        train_result = trainer.train_steps(self.config.worker.local_steps)
        return self.process_round(
            gradient_norm=train_result.gradient_norm,
            shard_index=shard_index,
            num_samples=train_result.num_samples,
            epoch=epoch,
            num_steps=train_result.num_steps,
            loss=train_result.loss,
        )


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
):
    return flchain_pb2.GradientCommitment(
        worker_id=worker_id,
        task_id=task_id,
        shard_index=shard_index,
        epoch=epoch,
        gradient_commitment=flchain_pb2.IntegerCommitment(
            value=_int_to_bytes(bundle.commitment)
        ),
        range_proof=_serialize_range_proof(bundle.range_proof, bundle.quantized_norm),
        mod_proof=_serialize_mod_proof(bundle.mod_proof, bundle.quantized_norm),
        gradient_norm_quantized=bundle.quantized_norm,
        num_samples=num_samples,
        num_steps=num_steps,
        dp_noise_commitment=bytes.fromhex(bundle.dp_noise_commitment),
        vrf_output=hashlib.sha256(f"{worker_id}:{epoch}".encode()).digest(),
        model_hash=model_hash,
    )


def _int_to_bytes(value: int) -> bytes:
    width = max(1, (value.bit_length() + 7) // 8)
    return value.to_bytes(width, "big")


def _bytes_to_int(value: bytes | bytearray | memoryview) -> int:
    return int.from_bytes(bytes(value), "big")


def _mapping_get(value: Any, key: str) -> Any:
    if isinstance(value, dict):
        return value[key]
    return getattr(value, key)


def _proto_int(value: Any) -> int:
    if isinstance(value, int):
        return value
    if isinstance(value, (bytes, bytearray, memoryview)):
        return _bytes_to_int(value)
    raise TypeError(f"Unsupported integer payload type: {type(value)!r}")


def _proto_bytes(value: Any) -> bytes:
    if isinstance(value, int):
        return _int_to_bytes(value)
    if isinstance(value, (bytes, bytearray, memoryview)):
        return bytes(value)
    raise TypeError(f"Unsupported byte payload type: {type(value)!r}")


def _serialize_square_proof(square_proof: Any):
    return flchain_pb2.SquareProof(
        root_commitment=_proto_bytes(_mapping_get(square_proof, "root_commitment")),
        t_root=_proto_bytes(_mapping_get(square_proof, "t_root")),
        t_consistency=_proto_bytes(_mapping_get(square_proof, "t_consistency")),
        z_w=_proto_bytes(_mapping_get(square_proof, "z_w")),
        z_r=_proto_bytes(_mapping_get(square_proof, "z_r")),
    )


def _serialize_auxiliary_commitment(auxiliary_commitment: Any):
    return flchain_pb2.AuxiliaryCommitment(
        value=_proto_bytes(_mapping_get(auxiliary_commitment, "value")),
        square_proof=_serialize_square_proof(
            _mapping_get(auxiliary_commitment, "square_proof")
        ),
    )


def _serialize_range_proof(range_proof: Any, quantized_norm: int):
    if hasattr(range_proof, "commitment_t"):
        return flchain_pb2.RangeProof(
            legacy=flchain_pb2.LegacyRangeProof(
                claimed_value=_proto_int(_mapping_get(range_proof, "claimed_value")),
                commitment_t=_proto_bytes(_mapping_get(range_proof, "commitment_t")),
                response_z=_proto_bytes(_mapping_get(range_proof, "response_z")),
            )
        )

    claimed_value = _proto_int(_mapping_get(range_proof, "claimed_value"))
    if claimed_value != quantized_norm:
        raise ValueError("range proof claimed_value does not match quantized norm")

    return flchain_pb2.RangeProof(
        boudot=flchain_pb2.BoudotRangeProof(
            claimed_value=claimed_value,
            lower=[
                _serialize_auxiliary_commitment(commitment)
                for commitment in _mapping_get(range_proof, "lower")
            ],
            upper=[
                _serialize_auxiliary_commitment(commitment)
                for commitment in _mapping_get(range_proof, "upper")
            ],
        )
    )


def _serialize_mod_proof(mod_proof: Any, quantized_norm: int):
    claimed_value = _proto_int(_mapping_get(mod_proof, "claimed_value"))
    if claimed_value != quantized_norm:
        raise ValueError("mod proof claimed_value does not match quantized norm")

    return flchain_pb2.ModProof(
        claimed_value=claimed_value,
        shard_prime=_proto_int(_mapping_get(mod_proof, "shard_prime")),
        shard_residue=_proto_int(_mapping_get(mod_proof, "shard_residue")),
        commitment_t=_proto_bytes(_mapping_get(mod_proof, "commitment_t")),
        response_zk=_proto_bytes(_mapping_get(mod_proof, "response_zk")),
        response_zr=_proto_bytes(_mapping_get(mod_proof, "response_zr")),
    )


def _normalize_grpc_target(target: str) -> str:
    parsed = urlparse(target)
    if parsed.scheme and parsed.netloc:
        return parsed.netloc
    return target.removeprefix("http://").removeprefix("https://")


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


def _build_chain_client(config: FLConfig, chain_backend: str):
    if chain_backend == "substrate":
        return SubstrateRPCClient(
            config.chain.rpc_url,
            signer_uri=os.getenv("CHAIN_SIGNER_URI", "//Alice"),
            sudo_uri=os.getenv("CHAIN_SUDO_URI", "//Alice"),
        )
    return InMemoryChainClient()


def main() -> int:
    config = FLConfig()
    chain_backend = os.getenv("CHAIN_BACKEND", "memory").lower()

    config.chain.rpc_url = os.getenv("CHAIN_RPC_URL", config.chain.rpc_url)
    if chain_backend == "substrate" and "TASK_ID" not in os.environ:
        config.chain.task_id = 0
    config.chain.task_id = int(os.getenv("TASK_ID", str(config.chain.task_id)))
    config.chain.model_hash = os.getenv("MODEL_HASH", config.chain.model_hash)
    config.privacy.use_rust_vss = os.getenv("USE_RUST_VSS", "0") == "1"
    if chain_backend == "substrate":
        config.privacy.use_rust_vss = True
    config.worker.worker_id = os.getenv("WORKER_ID", config.worker.worker_id)
    config.worker.local_steps = int(os.getenv("LOCAL_STEPS", str(config.worker.local_steps)))
    config.worker.batch_size = int(os.getenv("BATCH_SIZE", str(config.worker.batch_size)))
    if chain_backend == "substrate":
        config.worker.local_steps = max(50, config.worker.local_steps)

    shard_index = int(os.getenv("SHARD_INDEX", "0"))
    initial_epoch = int(os.getenv("EPOCH", "1"))
    max_rounds = int(os.getenv("MAX_ROUNDS", "1"))
    round_interval_seconds = float(os.getenv("ROUND_INTERVAL_SECONDS", "0"))
    chain_ready_timeout = float(os.getenv("CHAIN_READY_TIMEOUT", "60"))
    aggregator_ready_timeout = float(os.getenv("AGGREGATOR_READY_TIMEOUT", "30"))

    chain_client = _build_chain_client(config, chain_backend)
    if hasattr(chain_client, "wait_until_ready"):
        chain_client.wait_until_ready(timeout=chain_ready_timeout)
    worker = FLWorker(config=config, chain_client=chain_client)
    trainer = build_demo_trainer(
        batch_size=config.worker.batch_size,
        max_grad_norm=config.privacy.max_gradient_norm,
    )

    aggregator_client = None
    peer_worker_ids: list[str] = []
    aggregator_url = os.getenv("AGGREGATOR_URL")
    if aggregator_url:
        aggregator_client = AggregatorClient(aggregator_url)
        aggregator_client.wait_until_ready(timeout=aggregator_ready_timeout)

    round_index = 0
    registered_epoch: int | None = None

    try:
        while max_rounds <= 0 or round_index < max_rounds:
            epoch = initial_epoch + round_index

            if aggregator_client is not None and registered_epoch != epoch:
                registration = aggregator_client.register_worker(
                    config.worker.worker_id,
                    epoch,
                )
                peer_worker_ids = list(registration.peer_worker_ids)
                registered_epoch = epoch

            result = worker.process_training_round(
                trainer=trainer,
                shard_index=shard_index,
                epoch=epoch,
            )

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
                )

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

            round_index += 1
            if max_rounds <= 0 or round_index < max_rounds:
                time.sleep(round_interval_seconds)
    finally:
        if aggregator_client is not None:
            aggregator_client.close()

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
