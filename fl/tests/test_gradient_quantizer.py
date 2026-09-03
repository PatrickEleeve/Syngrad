import pytest

from flchain_fl.gradient_quantizer import (
    GradientQuantizer,
    clip_vector,
    quantize_vector,
)


def test_quantizer_roundtrip():
    quantizer = GradientQuantizer(quantization_bits=8)
    quantized = quantizer.quantize_norm(1.25)

    assert quantized == 320
    assert quantizer.dequantize_norm(quantized) == 1.25


@pytest.mark.parametrize("value", [float("nan"), float("inf"), float("-inf")])
def test_scalar_quantizer_rejects_non_finite_values(value):
    with pytest.raises(ValueError, match="gradient_norm must be finite"):
        GradientQuantizer().quantize_norm(value)


@pytest.mark.parametrize("value", [-1.0, True, "1.0"])
def test_scalar_quantizer_rejects_invalid_norm_values(value):
    with pytest.raises(ValueError, match="gradient_norm"):
        GradientQuantizer().quantize_norm(value)


@pytest.mark.parametrize("value", [float("nan"), float("inf"), float("-inf")])
def test_vector_quantization_rejects_non_finite_values(value):
    with pytest.raises(ValueError, match="vector values must all be finite"):
        quantize_vector([1.0, value])
    with pytest.raises(ValueError, match="vector values must all be finite"):
        clip_vector([1.0, value], 1.0)


@pytest.mark.parametrize("bits", [True, 16.0, -1, 128])
def test_scalar_quantizer_requires_bounded_integer_bits(bits):
    with pytest.raises(ValueError, match="quantization_bits"):
        GradientQuantizer(quantization_bits=bits)


@pytest.mark.parametrize("max_norm", [True, "1.0"])
def test_scalar_quantizer_requires_real_max_norm(max_norm):
    with pytest.raises(ValueError, match="max_gradient_norm"):
        GradientQuantizer(max_gradient_norm=max_norm)


@pytest.mark.parametrize("scale", [True, 0, 1.5])
def test_vector_quantizer_requires_positive_integer_scale(scale):
    with pytest.raises(ValueError, match="positive integer"):
        quantize_vector([1.0], scale=scale)


@pytest.mark.parametrize("value", [True, "1.0"])
def test_vector_quantizer_rejects_non_real_values(value):
    with pytest.raises(ValueError, match="vector"):
        quantize_vector([value])


@pytest.mark.parametrize(
    ("value", "scale"),
    [
        (1e308, 2),
        (float(1 << 127), 1),
        (1.0, 1 << 4096),
    ],
)
def test_vector_quantizer_rejects_coordinate_overflow(value, scale):
    with pytest.raises(ValueError, match="overflowed|signed 128-bit"):
        quantize_vector([value], scale=scale)
