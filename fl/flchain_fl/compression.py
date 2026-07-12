"""Versioned update compression with error-feedback residual carry (M6).

The LoRA/adapter data plane ships compressed update vectors. This module
implements the first compressor: **top-k magnitude sparsification with
error feedback** — coordinates outside the top-k are zeroed for this
round's committed update, and the zeroed mass is carried in a local
residual that is added back into the next round's delta before selection
(Stich et al., "Sparsified SGD with Memory").

Versioning (consumed by the update metadata / DA transcript — the on-chain
``vector_meta.quantization_version`` stays ``1`` because the committed
object is still a full-length fixed-point-quantized integer vector; the
compression version rides in the OFF-CHAIN update metadata and the DA
transcript so auditors replay the same pipeline):

* ``COMPRESSION_NONE = 0``     — dense delta, no transformation.
* ``COMPRESSION_TOPK_EF_V1 = 1`` — top-k + error feedback as implemented
  here: select the ``k`` coordinates of ``delta + residual`` with the
  largest absolute value (ties broken by LOWER coordinate index), keep
  their exact values, zero the rest, and set
  ``residual' = (delta + residual) - compressed``.

Pure Python, no torch — importable and unit-testable everywhere.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Sequence

__all__ = [
    "COMPRESSION_NONE",
    "COMPRESSION_TOPK_EF_V1",
    "CompressionConfig",
    "ErrorFeedbackCompressor",
    "top_k_indices",
]

#: Dense (identity) compression.
COMPRESSION_NONE = 0
#: Top-k magnitude sparsification with error-feedback residual carry.
COMPRESSION_TOPK_EF_V1 = 1


@dataclass(slots=True)
class CompressionConfig:
    """Compressor selection for the worker's V2 update pipeline.

    ``top_k <= 0`` means "keep everything" (the compressor degenerates to
    the identity while still tracking a zero residual)."""

    version: int = COMPRESSION_NONE
    top_k: int = 0

    def validate(self) -> None:
        if self.version not in (COMPRESSION_NONE, COMPRESSION_TOPK_EF_V1):
            raise ValueError(f"unknown compression version: {self.version}")
        if self.version == COMPRESSION_TOPK_EF_V1 and self.top_k <= 0:
            raise ValueError("COMPRESSION_TOPK_EF_V1 requires top_k > 0")


def top_k_indices(values: Sequence[float], k: int) -> list[int]:
    """Indices of the ``k`` largest-|value| coordinates, deterministic.

    Ties break toward the LOWER index so every replayer (worker, auditor)
    selects the identical support set."""
    if k <= 0:
        return []
    order = sorted(range(len(values)), key=lambda i: (-abs(values[i]), i))
    return sorted(order[: min(k, len(values))])


class ErrorFeedbackCompressor:
    """Stateful top-k compressor with error-feedback residual carry.

    One instance per (task, vector layout); the residual persists across
    rounds. ``compress`` is deterministic given (delta, residual), so an
    auditor replaying the recorded round inputs reproduces the committed
    vector bit-for-bit.
    """

    def __init__(self, config: CompressionConfig) -> None:
        config.validate()
        self.config = config
        self._residual: list[float] = []

    @property
    def residual(self) -> list[float]:
        return list(self._residual)

    def compress(self, delta: Sequence[float]) -> list[float]:
        """Return the full-length compressed delta (non-top-k zeroed) and
        carry the suppressed mass into the residual."""
        if self._residual and len(self._residual) != len(delta):
            raise ValueError(
                f"delta length {len(delta)} does not match residual length "
                f"{len(self._residual)} (model layout changed mid-task?)"
            )
        if not self._residual:
            self._residual = [0.0] * len(delta)

        corrected = [float(d) + r for d, r in zip(delta, self._residual)]
        if self.config.version == COMPRESSION_NONE or self.config.top_k <= 0:
            self._residual = [0.0] * len(delta)
            return corrected

        keep = set(top_k_indices(corrected, self.config.top_k))
        compressed = [
            corrected[i] if i in keep else 0.0 for i in range(len(corrected))
        ]
        self._residual = [
            0.0 if i in keep else corrected[i] for i in range(len(corrected))
        ]
        return compressed

    def metadata(self) -> dict[str, int]:
        """Version metadata to attach to the update (and DA transcript)."""
        return {
            "compression_version": int(self.config.version),
            "compression_top_k": int(self.config.top_k),
        }
