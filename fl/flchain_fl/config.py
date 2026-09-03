from dataclasses import dataclass, field
import math
from numbers import Real

DP_POLICY_QUANT_SCALE = 1_000_000
CURRENT_RUNTIME_MIN_DP_SIGMA_QUANTIZED = 100_000
CURRENT_RUNTIME_MAX_DP_SIGMA_QUANTIZED = 5_000_000
MAX_QUANTIZATION_BITS = 127
SUPPORTED_DEPLOYMENT_MODES = frozenset({"local", "devnet", "production"})


def normalize_deployment_mode(value: str) -> str:
    """Return one canonical mode; reject typos that could bypass safety gates."""
    if not isinstance(value, str):
        raise ValueError("FLCHAIN_DEPLOYMENT_MODE must be a string")
    normalized = value.strip().lower()
    if normalized not in SUPPORTED_DEPLOYMENT_MODES:
        allowed = ", ".join(sorted(SUPPORTED_DEPLOYMENT_MODES))
        raise ValueError(f"FLCHAIN_DEPLOYMENT_MODE must be exactly one of: {allowed}")
    return normalized


def _validate_quantization_bits(value: int, name: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValueError(f"{name} must be an integer")
    if not 0 <= value <= MAX_QUANTIZATION_BITS:
        raise ValueError(f"{name} must be in [0, {MAX_QUANTIZATION_BITS}]")
    return value


def _validate_uint(value: int, *, bits: int, name: str, positive: bool = False) -> int:
    lower = 1 if positive else 0
    if (
        isinstance(value, bool)
        or not isinstance(value, int)
        or not lower <= value <= (1 << bits) - 1
    ):
        qualifier = "positive " if positive else ""
        raise ValueError(f"{name} must be a {qualifier}uint{bits}")
    return value


def _validate_positive_finite(value: float, name: str) -> float:
    if isinstance(value, bool) or not isinstance(value, Real):
        raise ValueError(f"{name} must be a positive finite value")
    try:
        normalized = float(value)
    except (OverflowError, TypeError, ValueError) as exc:
        raise ValueError(f"{name} must be a positive finite value") from exc
    if not math.isfinite(normalized) or normalized <= 0:
        raise ValueError(f"{name} must be a positive finite value")
    return normalized


def _validate_finite_rate(value: float, name: str, *, include_one: bool) -> float:
    if isinstance(value, bool) or not isinstance(value, Real):
        interval = "(0, 1]" if include_one else "(0, 1)"
        raise ValueError(f"{name} must be a finite value in {interval}")
    try:
        normalized = float(value)
    except (OverflowError, TypeError, ValueError) as exc:
        interval = "(0, 1]" if include_one else "(0, 1)"
        raise ValueError(f"{name} must be a finite value in {interval}") from exc
    valid = 0 < normalized <= 1 if include_one else 0 < normalized < 1
    if not math.isfinite(normalized) or not valid:
        interval = "(0, 1]" if include_one else "(0, 1)"
        raise ValueError(f"{name} must be a finite value in {interval}")
    return normalized


def _quantize_positive_policy_value(value: float, name: str) -> int:
    normalized = _validate_positive_finite(value, name)
    scaled = normalized * DP_POLICY_QUANT_SCALE
    if not math.isfinite(scaled):
        raise ValueError(f"{name} is outside the on-chain u64 range")
    quantized = round(scaled)
    if not 1 <= quantized <= (1 << 64) - 1:
        raise ValueError(f"{name} is outside the on-chain u64 range")
    return quantized


def _quantize_sigma_for_budget(value: float) -> int:
    """Round sigma down so the chain never bills a larger-than-used value."""
    normalized = _validate_positive_finite(value, "dp_sigma")
    scaled = normalized * DP_POLICY_QUANT_SCALE
    if not math.isfinite(scaled):
        raise ValueError("dp_sigma is outside the on-chain u64 range")
    quantized = math.floor(scaled)
    if not 1 <= quantized <= (1 << 64) - 1:
        raise ValueError("dp_sigma is outside the on-chain u64 range")
    return quantized


@dataclass(slots=True)
class ChainConfig:
    rpc_url: str = "ws://127.0.0.1:9944"
    task_id: int = 1
    model_hash: str = "demo-gpt-7b"

    def __post_init__(self) -> None:
        self.validate()

    def validate(self) -> None:
        _validate_uint(self.task_id, bits=64, name="task_id")
        if not isinstance(self.model_hash, str) or not self.model_hash:
            raise ValueError("model_hash must be a non-empty string")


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

    def __post_init__(self) -> None:
        self.validate()

    def validate(self) -> None:
        """Reject an invalid privacy policy before any training can start."""
        self.max_gradient_norm = _validate_positive_finite(
            self.max_gradient_norm, "max_gradient_norm"
        )
        self.dp_sigma = _validate_positive_finite(self.dp_sigma, "dp_sigma")
        self.dp_target_epsilon = _validate_positive_finite(
            self.dp_target_epsilon, "dp_target_epsilon"
        )
        sigma_quantized = _quantize_sigma_for_budget(self.dp_sigma)
        if not (
            CURRENT_RUNTIME_MIN_DP_SIGMA_QUANTIZED
            <= sigma_quantized
            <= CURRENT_RUNTIME_MAX_DP_SIGMA_QUANTIZED
        ):
            raise ValueError(
                "dp_sigma must be within the current runtime policy range "
                f"[{CURRENT_RUNTIME_MIN_DP_SIGMA_QUANTIZED / DP_POLICY_QUANT_SCALE}, "
                f"{CURRENT_RUNTIME_MAX_DP_SIGMA_QUANTIZED / DP_POLICY_QUANT_SCALE}]"
            )
        _quantize_positive_policy_value(self.max_gradient_norm, "max_gradient_norm")
        self.dp_delta = _validate_finite_rate(
            self.dp_delta, "dp_delta", include_one=False
        )
        self.dp_sampling_rate = _validate_finite_rate(
            self.dp_sampling_rate, "dp_sampling_rate", include_one=True
        )
        _validate_quantization_bits(self.quantization_bits, "quantization_bits")
        max_quantized_norm = self.max_gradient_norm * (1 << self.quantization_bits)
        if (
            not math.isfinite(max_quantized_norm)
            or round(max_quantized_norm) > (1 << 64) - 1
        ):
            raise ValueError(
                "max_gradient_norm * 2^quantization_bits must fit the "
                "protocol uint64 telemetry field"
            )


@dataclass(slots=True)
class VerificationConfig:
    profile: str = "v1_norm"
    sketch_dim: int = 128
    opened_coords_per_round: int = 2048
    v2_quantization_bits: int = 24
    max_l2_norm: float = 10.0
    min_worker_stake: int = 0
    rsa_params_id: str = ""

    def __post_init__(self) -> None:
        self.validate()

    def validate(self) -> None:
        if (
            isinstance(self.v2_quantization_bits, bool)
            or not isinstance(self.v2_quantization_bits, int)
            or not 1 <= self.v2_quantization_bits <= 64
        ):
            raise ValueError("v2_quantization_bits must be an integer in [1, 64]")
        self.max_l2_norm = _validate_positive_finite(self.max_l2_norm, "max_l2_norm")
        _validate_uint(self.sketch_dim, bits=32, name="sketch_dim", positive=True)
        _validate_uint(
            self.opened_coords_per_round,
            bits=32,
            name="opened_coords_per_round",
            positive=True,
        )
        if not 64 <= self.sketch_dim <= 256:
            raise ValueError("sketch_dim must be in the runtime range [64, 256]")
        if not self.sketch_dim <= self.opened_coords_per_round <= 4096:
            raise ValueError(
                "opened_coords_per_round must be between sketch_dim and 4096"
            )
        _validate_uint(self.min_worker_stake, bits=128, name="min_worker_stake")
        scaled_norm = self.max_l2_norm * (1 << self.v2_quantization_bits)
        if not math.isfinite(scaled_norm) or scaled_norm > (1 << 127) - 1:
            raise ValueError(
                "max_l2_norm * 2^v2_quantization_bits must fit a signed "
                "128-bit coordinate"
            )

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

    def __post_init__(self) -> None:
        self.validate()

    def validate(self) -> None:
        _validate_uint(self.local_steps, bits=32, name="local_steps", positive=True)
        _validate_uint(self.batch_size, bits=32, name="batch_size", positive=True)
        if not isinstance(self.worker_id, str) or not self.worker_id:
            raise ValueError("worker_id must be a non-empty string")


@dataclass(slots=True)
class FLConfig:
    chain: ChainConfig = field(default_factory=ChainConfig)
    privacy: PrivacyConfig = field(default_factory=PrivacyConfig)
    verification: VerificationConfig = field(default_factory=VerificationConfig)
    worker: WorkerConfig = field(default_factory=WorkerConfig)


def required_secret_bits(
    *, max_l2_norm: float, quantization_bits: int, safety_margin_bits: int = 16
) -> int:
    normalized_max_l2_norm = _validate_positive_finite(max_l2_norm, "max_l2_norm")
    _validate_quantization_bits(quantization_bits, "quantization_bits")
    if isinstance(safety_margin_bits, bool) or not isinstance(safety_margin_bits, int):
        raise ValueError("safety_margin_bits must be an integer")
    if safety_margin_bits < 0:
        raise ValueError("safety_margin_bits must be non-negative")
    norm_bits = max(1, math.ceil(math.log2(normalized_max_l2_norm)))
    return max(64, norm_bits + quantization_bits + safety_margin_bits)
