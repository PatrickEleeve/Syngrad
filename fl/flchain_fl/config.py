from dataclasses import dataclass, field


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
    crt_primes: tuple[int, ...] = (59, 61, 67, 71)
    use_rust_vss: bool = False


@dataclass(slots=True)
class WorkerConfig:
    worker_id: str = "worker-1"
    local_steps: int = 50
    batch_size: int = 8


@dataclass(slots=True)
class FLConfig:
    chain: ChainConfig = field(default_factory=ChainConfig)
    privacy: PrivacyConfig = field(default_factory=PrivacyConfig)
    worker: WorkerConfig = field(default_factory=WorkerConfig)
