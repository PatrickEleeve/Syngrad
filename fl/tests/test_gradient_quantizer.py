from flchain_fl.gradient_quantizer import GradientQuantizer


def test_quantizer_roundtrip():
    quantizer = GradientQuantizer(quantization_bits=8)
    quantized = quantizer.quantize_norm(1.25)

    assert quantized == 320
    assert quantizer.dequantize_norm(quantized) == 1.25

