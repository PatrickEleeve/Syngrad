"""M6 versioned top-k + error-feedback compression (pure Python)."""

from __future__ import annotations

import math

import pytest

from flchain_fl.compression import (
    COMPRESSION_NONE,
    COMPRESSION_TOPK_EF_V1,
    CompressionConfig,
    ErrorFeedbackCompressor,
    top_k_indices,
)


def test_top_k_selection_is_deterministic_with_lower_index_ties():
    values = [1.0, -3.0, 3.0, 0.5]
    # |-3.0| == |3.0|: the LOWER index (1) wins the tie.
    assert top_k_indices(values, 1) == [1]
    assert top_k_indices(values, 2) == [1, 2]
    assert top_k_indices(values, 10) == [0, 1, 2, 3]
    assert top_k_indices(values, 0) == []
    with pytest.raises(ValueError, match="k must be an integer"):
        top_k_indices(values, True)


def test_identity_mode_keeps_delta_and_zero_residual():
    compressor = ErrorFeedbackCompressor(CompressionConfig(version=COMPRESSION_NONE))
    delta = [0.5, -1.5, 2.0]
    assert compressor.compress(delta) == delta
    assert compressor.residual == [0.0, 0.0, 0.0]
    assert compressor.metadata()["compression_version"] == COMPRESSION_NONE


def test_topk_zeroes_non_selected_and_carries_residual():
    compressor = ErrorFeedbackCompressor(
        CompressionConfig(version=COMPRESSION_TOPK_EF_V1, top_k=2)
    )
    delta = [0.1, -4.0, 2.0, 0.3]
    out = compressor.compress(delta)
    assert out == [0.0, -4.0, 2.0, 0.0]
    # compressed + residual == delta (mass conservation).
    assert [o + r for o, r in zip(out, compressor.residual)] == pytest.approx(delta)

    # Next round: the residual is added back BEFORE selection, so a small
    # coordinate eventually accumulates enough mass to be shipped.
    second = compressor.compress([0.1, 0.0, 0.0, 0.3])
    # corrected = [0.2, 0.0, 0.0, 0.6] -> top-2 = indices 0, 3
    assert second == pytest.approx([0.2, 0.0, 0.0, 0.6])
    assert compressor.residual == [0.0, 0.0, 0.0, 0.0]


def test_residual_replay_is_deterministic():
    def run() -> list[list[float]]:
        compressor = ErrorFeedbackCompressor(
            CompressionConfig(version=COMPRESSION_TOPK_EF_V1, top_k=1)
        )
        return [compressor.compress([0.4, 0.3, -0.2]) for _ in range(3)]

    assert run() == run()


def test_layout_change_mid_task_is_rejected():
    compressor = ErrorFeedbackCompressor(
        CompressionConfig(version=COMPRESSION_TOPK_EF_V1, top_k=1)
    )
    compressor.compress([1.0, 2.0])
    with pytest.raises(ValueError):
        compressor.compress([1.0, 2.0, 3.0])


@pytest.mark.parametrize("bad_value", [float("nan"), float("inf"), float("-inf")])
def test_non_finite_delta_is_rejected_without_poisoning_residual(bad_value):
    compressor = ErrorFeedbackCompressor(
        CompressionConfig(version=COMPRESSION_TOPK_EF_V1, top_k=1)
    )
    compressor.compress([1.0, 0.5])
    before = compressor.residual

    with pytest.raises(ValueError, match="finite"):
        compressor.compress([bad_value, 0.0])

    assert compressor.residual == before


@pytest.mark.parametrize("bad_value", [True, "1.0"])
def test_non_real_delta_is_rejected_without_poisoning_residual(bad_value):
    compressor = ErrorFeedbackCompressor(
        CompressionConfig(version=COMPRESSION_TOPK_EF_V1, top_k=1)
    )

    with pytest.raises(ValueError, match="finite real"):
        compressor.compress([1.0, bad_value])

    assert compressor.residual == []


def test_prepare_is_transactional_and_recovers_clip_and_quantization_error():
    compressor = ErrorFeedbackCompressor(
        CompressionConfig(version=COMPRESSION_TOPK_EF_V1, top_k=2)
    )

    candidate = compressor.prepare(
        [100.0, 3.0, 0.5],
        max_output_norm=10.0,
        quantization_scale=256,
    )

    assert compressor.residual == []
    assert candidate.quantized_values is not None
    transmitted = [value / 256 for value in candidate.quantized_values]
    assert math.sqrt(sum(value * value for value in transmitted)) <= 10.0
    # Nearest rounding of both clipped selected coordinates would exceed the
    # cap; the corrective truncation path therefore runs and its loss is kept.
    assert candidate.quantized_values == (2558, 76, 0)
    assert [
        value + residual
        for value, residual in zip(transmitted, candidate.next_residual, strict=True)
    ] == pytest.approx([100.0, 3.0, 0.5])

    compressor.commit(candidate)
    assert compressor.residual == pytest.approx(candidate.next_residual)
    with pytest.raises(RuntimeError, match="stale or already committed"):
        compressor.commit(candidate)


def test_uncommitted_candidate_preserves_an_existing_residual():
    compressor = ErrorFeedbackCompressor(
        CompressionConfig(version=COMPRESSION_TOPK_EF_V1, top_k=1)
    )
    compressor.compress([1.0, 0.5])
    before = compressor.residual

    compressor.prepare([0.0, 0.25], quantization_scale=16)

    assert compressor.residual == before


def test_config_validation():
    with pytest.raises(ValueError):
        CompressionConfig(version=99).validate()
    with pytest.raises(ValueError):
        CompressionConfig(version=COMPRESSION_TOPK_EF_V1, top_k=0).validate()
