"""M6 versioned top-k + error-feedback compression (pure Python)."""

from __future__ import annotations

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


def test_config_validation():
    with pytest.raises(ValueError):
        CompressionConfig(version=99).validate()
    with pytest.raises(ValueError):
        CompressionConfig(version=COMPRESSION_TOPK_EF_V1, top_k=0).validate()
