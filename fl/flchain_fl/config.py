from dataclasses import dataclass, field
import math


@dataclass(slots=True)
class ChainConfig:
    rpc_url: str = "ws://127.0.0.1:9944"
    task_id: int = 1
    model_hash: str = "demo-gpt-7b"


@dataclass(slots=True)
class PrivacyConfig:
    quantization_bits: int = 16
    max_gradient_norm: float = 10.0
    dp_sigma: float = 0.8
    dp_target_epsilon: float = 100.0
    dp_delta: float = 1e-5
    dp_sampling_rate: float = 1.0
    crt_primes: tuple[int, ...] = (59, 61, 67, 71)
    use_rust_vss: bool = False


@dataclass(slots=True)
class VerificationConfig:
    profile: str = "v1_norm"
    sketch_dim: int = 128
    opened_coords_per_round: int = 2048
    v2_quantization_bits: int = 24
    max_l2_norm: float = 10.0
    min_worker_stake: int = 0
    rsa_params_id: str = ""

    @property
    def required_secret_bits(self) -> int:
        return required_secret_bits(
            max_l2_norm=self.max_l2_norm,
            quantization_bits=self.v2_quantization_bits,
        )


@dataclass(slots=True)
class WorkerConfig:
    worker_id: str = "worker-1"
    local_steps: int = 50
    batch_size: int = 8


@dataclass(slots=True)
class FLConfig:
    chain: ChainConfig = field(default_factory=ChainConfig)
    privacy: PrivacyConfig = field(default_factory=PrivacyConfig)
    verification: VerificationConfig = field(default_factory=VerificationConfig)
    worker: WorkerConfig = field(default_factory=WorkerConfig)


def required_secret_bits(*, max_l2_norm: float, quantization_bits: int, safety_margin_bits: int = 16) -> int:
    if not math.isfinite(max_l2_norm) or max_l2_norm <= 0:
        raise ValueError("max_l2_norm must be a positive finite value")
    if quantization_bits < 0:
        raise ValueError("quantization_bits must be non-negative")
    if safety_margin_bits < 0:
        raise ValueError("safety_margin_bits must be non-negative")
    norm_bits = max(1, math.ceil(math.log2(max_l2_norm)))
    return max(64, norm_bits + quantization_bits + safety_margin_bits)
