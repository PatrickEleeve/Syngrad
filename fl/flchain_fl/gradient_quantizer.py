from __future__ import annotations

from dataclasses import dataclass
from typing import Sequence


@dataclass(slots=True)
class GradientQuantizer:
    quantization_bits: int = 16
    max_gradient_norm: float = 10.0

    @property
    def scale(self) -> int:
        return 1 << self.quantization_bits

    def quantize_norm(self, gradient_norm: float) -> int:
        clipped = max(0.0, min(gradient_norm, self.max_gradient_norm))
        return int(round(clipped * self.scale))

    def dequantize_norm(self, quantized_norm: int) -> float:
        return quantized_norm / self.scale


def _l2_norm(values: Sequence[float]) -> float:
    return sum(float(v) * float(v) for v in values) ** 0.5


def clip_vector(values: Sequence[float], max_norm: float) -> list[float]:
    """Scale ``values`` down so their L2 norm is at most ``max_norm``.

    This is applied to the model *delta* before quantization so the committed
    scalar VSS range proof (on the delta's norm) remains a valid boundedness
    proof for the vector payload.
    """
    if max_norm <= 0:
        raise ValueError("max_norm must be positive")
    norm = _l2_norm(values)
    if norm <= max_norm or norm == 0.0:
        return [float(v) for v in values]
    factor = max_norm / norm
    return [float(v) * factor for v in values]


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
    if scale <= 0:
        raise ValueError("scale must be positive")
    vec = list(values)
    if clip_norm is not None:
        vec = clip_vector(vec, clip_norm)
    return [int(round(float(v) * scale)) for v in vec]


def dequantize_vector(values: Sequence[int], *, scale: int = 1 << 16) -> list[float]:
    if scale <= 0:
        raise ValueError("scale must be positive")
    return [int(v) / scale for v in values]

