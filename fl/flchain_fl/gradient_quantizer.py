from dataclasses import dataclass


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

