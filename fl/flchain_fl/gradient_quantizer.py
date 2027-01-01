from __future__ import annotations

import math
from dataclasses import dataclass
from numbers import Real
from typing import Sequence

from .config import MAX_QUANTIZATION_BITS


def _finite_real(value: float, name: str) -> float:
    if isinstance(value, bool) or not isinstance(value, Real):
        raise ValueError(f"{name} must be a finite real number")
    try:
        normalized = float(value)
    except (OverflowError, TypeError, ValueError) as exc:
        raise ValueError(f"{name} must be a finite real number") from exc
    if not math.isfinite(normalized):
        raise ValueError(f"{name} must be finite")
    return normalized


@dataclass(slots=True)
class GradientQuantizer:
    quantization_bits: int = 16
    max_gradient_norm: float = 10.0

    def __post_init__(self) -> None:
        if (
            isinstance(self.quantization_bits, bool)
            or not isinstance(self.quantization_bits, int)
            or not 0 <= self.quantization_bits <= MAX_QUANTIZATION_BITS
        ):
            raise ValueError(
                f"quantization_bits must be an integer in [0, {MAX_QUANTIZATION_BITS}]"
            )
        if _finite_real(self.max_gradient_norm, "max_gradient_norm") <= 0:
            raise ValueError("max_gradient_norm must be a positive finite value")
        max_quantized = self.max_gradient_norm * self.scale
        if not math.isfinite(max_quantized) or round(max_quantized) > (1 << 64) - 1:
            raise ValueError("max_gradient_norm * 2^quantization_bits must fit uint64")

    @property
    def scale(self) -> int:
        return 1 << self.quantization_bits

    def quantize_norm(self, gradient_norm: float) -> int:
        normalized = _finite_real(gradient_norm, "gradient_norm")
        if normalized < 0:
            raise ValueError("gradient_norm must be non-negative")
        clipped = min(normalized, self.max_gradient_norm)
        return int(round(clipped * self.scale))

    def dequantize_norm(self, quantized_norm: int) -> float:
        if (
            isinstance(quantized_norm, bool)
            or not isinstance(quantized_norm, int)
            or not 0 <= quantized_norm <= (1 << 64) - 1
        ):
            raise ValueError("quantized_norm must be a uint64 integer")
        return quantized_norm / self.scale


MAX_VECTOR_SCALE = 1 << MAX_QUANTIZATION_BITS


def _l2_norm(values: Sequence[float]) -> float:
    try:
        normalized = [_finite_real(value, "vector value") for value in values]
    except ValueError as exc:
        raise ValueError("vector values must all be finite") from exc
    if not normalized:
        return 0.0
    peak = max(abs(value) for value in normalized)
    if peak == 0.0:
        return 0.0
    norm = peak * math.sqrt(math.fsum((value / peak) ** 2 for value in normalized))
    if not math.isfinite(norm):
        raise ValueError("vector L2 norm overflowed")
    return norm


def clip_vector(values: Sequence[float], max_norm: float) -> list[float]:
    """Scale ``values`` down so their L2 norm is at most ``max_norm``.

    This transport-level bound is independent of the scalar norm telemetry;
    nothing binds that scalar to the model delta vector.
    """
    normalized_max_norm = _finite_real(max_norm, "max_norm")
    if normalized_max_norm <= 0:
        raise ValueError("max_norm must be a positive finite value")
    try:
        normalized = [_finite_real(value, "vector value") for value in values]
    except ValueError as exc:
        raise ValueError("vector values must all be finite") from exc
    norm = _l2_norm(normalized)
    if norm <= normalized_max_norm or norm == 0.0:
        return normalized
    factor = normalized_max_norm / norm
    return [value * factor for value in normalized]


def _validate_vector_scale(scale: int) -> int:
    if isinstance(scale, bool) or not isinstance(scale, int) or scale <= 0:
        raise ValueError("scale must be a positive integer")
    if scale > MAX_VECTOR_SCALE:
        raise ValueError(
            f"scale overflowed maximum supported bound (2^{MAX_QUANTIZATION_BITS})"
        )
    return scale


def quantize_vector(
    values: Sequence[float],
    *,
    scale: int = 1 << 16,
    clip_norm: float | None = None,
) -> list[int]:
    """Deterministically quantize a float vector to fixed-point integers.

    If ``clip_norm`` is given the vector is L2-clipped first. Quantization is
    round-to-nearest and deterministic so an auditor re-quantizing the same delta
    obtains identical integers.
    """
    scale = _validate_vector_scale(scale)
    try:
        vec = [_finite_real(value, "vector value") for value in values]
    except ValueError as exc:
        raise ValueError("vector values must all be finite") from exc
    if clip_norm is not None:
        vec = clip_vector(vec, clip_norm)
    coordinate_min = -(1 << 127)
    coordinate_max = (1 << 127) - 1
    quantized: list[int] = []
    for value in vec:
        try:
            scaled = value * scale
        except (OverflowError, TypeError, ValueError) as exc:
            raise ValueError("quantized vector coordinate overflowed") from exc
        if not math.isfinite(scaled):
            raise ValueError("quantized vector coordinate overflowed")
        try:
            coordinate = int(round(scaled))
        except (OverflowError, TypeError, ValueError) as exc:
            raise ValueError("quantized vector coordinate overflowed") from exc
        if not coordinate_min <= coordinate <= coordinate_max:
            raise ValueError("quantized vector coordinate must fit signed 128-bit")
        quantized.append(coordinate)
    return quantized


def dequantize_vector(values: Sequence[int], *, scale: int = 1 << 16) -> list[float]:
    scale = _validate_vector_scale(scale)
    normalized: list[float] = []
    coordinate_min = -(1 << 127)
    coordinate_max = (1 << 127) - 1
    for value in values:
        if (
            isinstance(value, bool)
            or not isinstance(value, int)
            or not coordinate_min <= value <= coordinate_max
        ):
            raise ValueError("vector values must be signed 128-bit integers")
        normalized.append(value / scale)
    return normalized
