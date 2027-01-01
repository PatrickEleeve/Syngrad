from flchain_fl.model_vector import (
    apply_mean_delta,
    flatten_state,
    unflatten,
)
from flchain_fl.gradient_quantizer import (
    clip_vector,
    dequantize_vector,
    quantize_vector,
)


def test_flatten_unflatten_roundtrip():
    state = {
        "layer2.bias": [0.5],
        "layer1.weight": [[1.0, 2.0], [3.0, 4.0]],
        "layer1.bias": [0.1, 0.2],
    }
    vec, manifest = flatten_state(state)
    # Deterministic order: sorted by name -> layer1.bias, layer1.weight, layer2.bias
    assert vec == [0.1, 0.2, 1.0, 2.0, 3.0, 4.0, 0.5]
    assert manifest.total == 7
    restored = unflatten(vec, manifest)
    assert restored["layer1.weight"] == [[1.0, 2.0], [3.0, 4.0]]
    assert restored["layer1.bias"] == [0.1, 0.2]
    assert restored["layer2.bias"] == [0.5]


def test_apply_mean_delta():
    state = {"w": [[1.0, 1.0]], "b": [0.0]}
    _, manifest = flatten_state(state)
    # mean_delta layout matches flatten order: b (len1), w (len2)
    delta = [0.5, 1.0, -1.0]
    updated = apply_mean_delta(state, delta, manifest)
    assert updated["b"] == [0.5]
    assert updated["w"] == [[2.0, 0.0]]


def test_quantize_dequantize_roundtrip_is_close():
    values = [0.1, -0.25, 3.5, 0.0]
    q = quantize_vector(values, scale=1 << 16)
    back = dequantize_vector(q, scale=1 << 16)
    for a, b in zip(values, back):
        assert abs(a - b) < 1e-4


def test_quantize_is_deterministic():
    values = [0.123456, -1.2, 9.9]
    assert quantize_vector(values, scale=1 << 16) == quantize_vector(values, scale=1 << 16)


def test_clip_vector_bounds_norm():
    values = [3.0, 4.0]  # norm 5
    clipped = clip_vector(values, max_norm=1.0)
    norm = sum(v * v for v in clipped) ** 0.5
    assert abs(norm - 1.0) < 1e-9
    # Direction preserved.
    assert abs(clipped[0] / clipped[1] - 0.75) < 1e-9


def test_clip_vector_noop_when_under_bound():
    values = [0.1, 0.2]
    assert clip_vector(values, max_norm=10.0) == [0.1, 0.2]


def test_flatten_trainable_state_on_plain_dict_sorts_by_name():
    from flchain_fl.model_vector import flatten_trainable_state

    vector, manifest = flatten_trainable_state(
        {"b.lora_B": [3.0, 4.0], "a.lora_A": [1.0, 2.0]}
    )
    assert vector == [1.0, 2.0, 3.0, 4.0]
    assert [slot.name for slot in manifest.slots] == ["a.lora_A", "b.lora_B"]


def test_flatten_trainable_state_rejects_unknown_types():
    import pytest

    from flchain_fl.model_vector import flatten_trainable_state

    with pytest.raises(TypeError):
        flatten_trainable_state(42)


def test_apply_mean_delta_enforces_full_manifest_equality():
    import pytest

    state_a = {"a": [1.0, 2.0], "b": [3.0]}
    state_b = {"a": [1.0], "b": [2.0, 3.0]}  # same total=3, different shapes!
    state_c = {"x": [1.0, 2.0], "b": [3.0]}  # same total=3, different slot names!
    _, manifest_a = flatten_state(state_a)
    with pytest.raises(ValueError, match="layout does not match"):
        apply_mean_delta(state_b, [0.1, 0.2, 0.3], manifest_a)
    with pytest.raises(ValueError, match="layout does not match"):
        apply_mean_delta(state_c, [0.1, 0.2, 0.3], manifest_a)


def test_to_flat_list_rejects_bool_nonfinite_ragged_and_strings():
    import pytest

    with pytest.raises(TypeError):
        flatten_state({"w": [True, 1.0]})
    with pytest.raises(TypeError):
        flatten_state({"w": "abc"})
    with pytest.raises(ValueError):
        flatten_state({"w": [1.0, float("nan")]})
    with pytest.raises(ValueError):
        flatten_state({"w": [float("inf")]})
    with pytest.raises(ValueError, match="ragged"):
        flatten_state({"w": [[1.0, 2.0], [3.0]]})
    torch = pytest.importorskip("torch")
    with pytest.raises(TypeError):
        flatten_state({"w": torch.tensor([True, False])})
    with pytest.raises(ValueError):
        flatten_state({"w": torch.tensor([1.0, float("nan")])})
