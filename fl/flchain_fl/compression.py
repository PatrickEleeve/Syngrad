"""Versioned update compression with error-feedback residual carry (M6).

The LoRA/adapter data plane ships compressed update vectors. This module
implements the first compressor: **top-k magnitude sparsification with
error feedback** — coordinates outside the top-k are zeroed for this
round's committed update, and the zeroed mass is carried in a local
residual that is added back into the next round's delta before selection
(Stich et al., "Sparsified SGD with Memory", NeurIPS 2018).

Versioning is retained for local/dev experiments. The spec-39 reference worker
daemon refuses this mode in production because the transform metadata and
residual transition are not yet bound into the on-chain/DA protocol or durably
recoverable. The runtime itself cannot identify this local transform. The
on-chain ``vector_meta.quantization_version`` remains ``1`` for dense vectors.

* ``COMPRESSION_NONE = 0``     — dense delta, no transformation.
* ``COMPRESSION_TOPK_EF_V1 = 1`` — top-k + error feedback as implemented
  here: select the ``k`` coordinates of ``delta + residual`` with the
  largest absolute value (ties broken by LOWER coordinate index), keep
  their exact values, zero the rest, and set
  ``residual' = (delta + residual) - compressed``.

Pure Python, no torch — importable and unit-testable everywhere.
"""

from __future__ import annotations

from dataclasses import dataclass
import math
from numbers import Real
from typing import Sequence

__all__ = [
    "COMPRESSION_NONE",
    "COMPRESSION_TOPK_EF_V1",
    "CompressionConfig",
    "CompressionCandidate",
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
        if isinstance(self.version, bool) or not isinstance(self.version, int):
            raise ValueError("compression version must be an integer")
        if isinstance(self.top_k, bool) or not isinstance(self.top_k, int):
            raise ValueError("top_k must be an integer")
        if self.top_k < 0:
            raise ValueError("top_k must be non-negative")
        if self.version not in (COMPRESSION_NONE, COMPRESSION_TOPK_EF_V1):
            raise ValueError(f"unknown compression version: {self.version}")
        if self.version == COMPRESSION_TOPK_EF_V1 and self.top_k <= 0:
            raise ValueError("COMPRESSION_TOPK_EF_V1 requires top_k > 0")


@dataclass(frozen=True, slots=True)
class CompressionCandidate:
    """Pure, uncommitted result of one error-feedback transformation.

    ``next_residual`` includes sparsification, clipping, and fixed-point
    quantization error. ``base_revision`` prevents a stale candidate from
    advancing state after another round has committed first.
    """

    values: tuple[float, ...]
    quantized_values: tuple[int, ...] | None
    next_residual: tuple[float, ...]
    base_revision: int


def _safe_l2_norm(values: Sequence[float]) -> float:
    if not values:
        return 0.0
    peak = max(abs(value) for value in values)
    if not math.isfinite(peak):
        return float("inf")
    if peak == 0.0:
        return 0.0
    return peak * math.sqrt(math.fsum((value / peak) ** 2 for value in values))


def top_k_indices(values: Sequence[float], k: int) -> list[int]:
    """Indices of the ``k`` largest-|value| coordinates, deterministic.

    Ties break toward the LOWER index so every replayer (worker, auditor)
    selects the identical support set."""
    if isinstance(k, bool) or not isinstance(k, int):
        raise ValueError("k must be an integer")
    normalized: list[float] = []
    for value in values:
        if isinstance(value, bool) or not isinstance(value, Real):
            raise ValueError("values must contain only finite real numbers")
        try:
            as_float = float(value)
        except (OverflowError, TypeError, ValueError) as exc:
            raise ValueError("values must contain only finite real numbers") from exc
        if math.isnan(as_float) or not math.isfinite(as_float):
            raise ValueError("values must not contain NaN or infinite numbers")
        normalized.append(as_float)
    if k <= 0:
        return []
    order = sorted(range(len(normalized)), key=lambda i: (-abs(normalized[i]), i))
    return sorted(order[: min(k, len(normalized))])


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
        self._revision = 0

    @property
    def residual(self) -> list[float]:
        return list(self._residual)

    def prepare(
        self,
        delta: Sequence[float],
        *,
        max_output_norm: float | None = None,
        quantization_scale: int | None = None,
    ) -> CompressionCandidate:
        """Compute a candidate without mutating the live residual.

        When a norm bound and quantization scale are supplied, the candidate's
        residual includes every difference between ``delta + residual`` and
        the exact dequantized wire vector. This preserves error-feedback mass
        through both clipping and quantization.
        """
        if any(
            isinstance(value, bool) or not isinstance(value, Real) for value in delta
        ):
            raise ValueError("delta must contain only finite real values")
        try:
            normalized = [float(value) for value in delta]
        except (OverflowError, TypeError, ValueError) as exc:
            raise ValueError("delta must contain only finite real values") from exc
        if any(not math.isfinite(value) for value in normalized):
            raise ValueError("delta must contain only finite values")
        if self._residual and len(self._residual) != len(delta):
            raise ValueError(
                f"delta length {len(delta)} does not match residual length "
                f"{len(self._residual)} (model layout changed mid-task?)"
            )
        residual = self._residual or [0.0] * len(normalized)
        if any(not math.isfinite(value) for value in residual):
            raise ValueError("compression residual must contain only finite values")

        corrected = [
            value + carry for value, carry in zip(normalized, residual, strict=True)
        ]
        if any(not math.isfinite(value) for value in corrected):
            raise ValueError("delta plus residual must remain finite")
        if self.config.version == COMPRESSION_NONE or self.config.top_k <= 0:
            selected = corrected
        else:
            keep = set(top_k_indices(corrected, self.config.top_k))
            selected = [
                corrected[i] if i in keep else 0.0 for i in range(len(corrected))
            ]

        if max_output_norm is not None:
            if isinstance(max_output_norm, bool) or not isinstance(
                max_output_norm, Real
            ):
                raise ValueError("max_output_norm must be a positive finite value")
            try:
                max_output_norm = float(max_output_norm)
            except (OverflowError, TypeError, ValueError) as exc:
                raise ValueError(
                    "max_output_norm must be a positive finite value"
                ) from exc
            if not math.isfinite(max_output_norm) or max_output_norm <= 0.0:
                raise ValueError("max_output_norm must be a positive finite value")
            selected_norm = _safe_l2_norm(selected)
            if not math.isfinite(selected_norm):
                raise ValueError("compressed vector L2 norm overflowed")
            if selected_norm > max_output_norm:
                factor = max_output_norm / selected_norm
                selected = [value * factor for value in selected]

        quantized: tuple[int, ...] | None = None
        wire_values = selected
        if quantization_scale is not None:
            from .config import MAX_QUANTIZATION_BITS

            if (
                isinstance(quantization_scale, bool)
                or not isinstance(quantization_scale, int)
                or quantization_scale <= 0
            ):
                raise ValueError("quantization_scale must be a positive integer")
            if quantization_scale > (1 << MAX_QUANTIZATION_BITS):
                raise ValueError(
                    f"quantization_scale overflowed maximum supported bound (2^{MAX_QUANTIZATION_BITS})"
                )
            coordinate_min = -(1 << 127)
            coordinate_max = (1 << 127) - 1
            quantized_list: list[int] = []
            for value in selected:
                try:
                    scaled = value * quantization_scale
                    coordinate = int(round(scaled))
                except (OverflowError, TypeError, ValueError) as exc:
                    raise ValueError("compressed coordinate overflowed") from exc
                if not math.isfinite(scaled) or not (
                    coordinate_min <= coordinate <= coordinate_max
                ):
                    raise ValueError("compressed coordinate must fit signed 128-bit")
                quantized_list.append(coordinate)
            quantized = tuple(quantized_list)
            wire_values = [value / quantization_scale for value in quantized]
            if max_output_norm is not None:
                wire_norm = _safe_l2_norm(wire_values)
                if not math.isfinite(wire_norm):
                    raise ValueError("quantized compressed vector L2 norm overflowed")
                if wire_norm > max_output_norm:
                    # Nearest rounding can cross the norm cap by a fraction of
                    # one quantization unit. Scale once more and truncate each
                    # coordinate toward zero so the actual wire vector stays
                    # within the declared bound; the difference is carried.
                    factor = max_output_norm / wire_norm
                    quantized = tuple(math.trunc(value * factor) for value in quantized)
                    wire_values = [value / quantization_scale for value in quantized]
                final_wire_norm = _safe_l2_norm(wire_values)
                if (
                    not math.isfinite(final_wire_norm)
                    or final_wire_norm > max_output_norm
                ):
                    raise ValueError(
                        "quantized compressed vector exceeds its norm bound"
                    )

        next_residual = [
            target - transmitted
            for target, transmitted in zip(corrected, wire_values, strict=True)
        ]
        if any(not math.isfinite(value) for value in wire_values) or any(
            not math.isfinite(value) for value in next_residual
        ):
            raise ValueError("compressed output and residual must remain finite")
        return CompressionCandidate(
            values=tuple(wire_values),
            quantized_values=quantized,
            next_residual=tuple(next_residual),
            base_revision=self._revision,
        )

    def commit(self, candidate: CompressionCandidate) -> None:
        """Advance residual after the matching chain commitment is accepted.

        This experimental local/dev state does not yet wait for the later
        aggregator delivery receipt; production use is therefore disabled.
        """
        if not isinstance(candidate, CompressionCandidate):
            raise TypeError("candidate must be a CompressionCandidate")
        if candidate.base_revision != self._revision:
            raise RuntimeError("compression candidate is stale or already committed")
        if self._residual and len(candidate.next_residual) != len(self._residual):
            raise ValueError("compression candidate layout does not match residual")
        self._residual = list(candidate.next_residual)
        self._revision += 1

    def compress(self, delta: Sequence[float]) -> list[float]:
        """Compatibility helper that prepares and immediately commits."""
        candidate = self.prepare(delta)
        self.commit(candidate)
        return list(candidate.values)

    def metadata(self) -> dict[str, int]:
        """Version metadata to attach to the update (and DA transcript)."""
        return {
            "compression_version": int(self.config.version),
            "compression_top_k": int(self.config.top_k),
        }
