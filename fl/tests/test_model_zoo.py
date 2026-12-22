"""WORKER_MODEL registry models plug into the V2 flatten/quantize pipeline."""

from __future__ import annotations

import gzip
import struct

import pytest

torch = pytest.importorskip("torch")

from flchain_fl.model_zoo import (  # noqa: E402
    MnistCNN,
    build_mnist_trainer,
    build_trainer,
    load_mnist_idx,
    synthetic_mnist,
)
from flchain_fl.model_vector import flatten_state  # noqa: E402


def test_mnist_cnn_is_a_real_small_model():
    params = sum(p.numel() for p in MnistCNN().parameters())
    assert 90_000 <= params <= 120_000  # "real small model" scale, not a toy


def test_demo_v2_meets_sketch_minimum_without_changing_legacy_demo():
    legacy = build_trainer("demo", batch_size=8, max_grad_norm=10.0)
    v2 = build_trainer("demo-v2", batch_size=8, max_grad_norm=10.0)

    assert legacy.model.linear.in_features == 8
    assert sum(p.numel() for p in legacy.model.parameters()) == 9
    assert v2.model.linear.in_features == 255
    assert v2.model.linear.out_features == 1
    assert sum(p.numel() for p in v2.model.parameters()) == 256


def test_unspecified_worker_model_defaults_to_v2_compatible_fixture():
    trainer = build_trainer("", batch_size=8, max_grad_norm=10.0)
    assert sum(p.numel() for p in trainer.model.parameters()) == 256


def test_synthetic_task_is_learnable():
    trainer = build_mnist_trainer(batch_size=32, max_grad_norm=10.0, seed=0)
    first = trainer.train_steps(5)
    later = trainer.train_steps(60)
    assert later.loss < first.loss
    assert later.loss < 1.0  # prototypes + noise: converges fast


def test_flattened_delta_matches_parameter_count():
    trainer = build_mnist_trainer(batch_size=16, max_grad_norm=10.0, seed=1)
    before, _ = flatten_state(trainer.model.state_dict())
    trainer.train_steps(2)
    after, _ = flatten_state(trainer.model.state_dict())
    assert (
        len(before) == len(after) == sum(p.numel() for p in trainer.model.parameters())
    )
    assert any(a != b for a, b in zip(after, before))


def _write_idx(tmp_path, *, gzipped: bool):
    pixels = bytes((i * 7) % 256 for i in range(2 * 28 * 28))
    image_blob = struct.pack(">IIII", 2051, 2, 28, 28) + pixels
    label_blob = struct.pack(">II", 2049, 2) + bytes([3, 9])
    if gzipped:
        (tmp_path / "train-images-idx3-ubyte.gz").write_bytes(gzip.compress(image_blob))
        (tmp_path / "train-labels-idx1-ubyte.gz").write_bytes(gzip.compress(label_blob))
    else:
        (tmp_path / "train-images-idx3-ubyte").write_bytes(image_blob)
        (tmp_path / "train-labels-idx1-ubyte").write_bytes(label_blob)


@pytest.mark.parametrize("gzipped", [False, True])
def test_load_mnist_idx_parses_plain_and_gzip(tmp_path, gzipped):
    _write_idx(tmp_path, gzipped=gzipped)
    images, labels = load_mnist_idx(tmp_path)
    assert images.shape == (2, 1, 28, 28)
    assert labels.tolist() == [3, 9]
    # Normalization applied: raw byte 0 maps to (0 - mean)/std.
    assert images.min() < 0


def test_load_mnist_idx_missing_files_is_actionable(tmp_path):
    with pytest.raises(FileNotFoundError, match="fetch_mnist"):
        load_mnist_idx(tmp_path)


def test_build_trainer_registry(monkeypatch, tmp_path):
    demo = build_trainer("demo", batch_size=8, max_grad_norm=10.0)
    assert sum(p.numel() for p in demo.model.parameters()) == 9

    demo_v2 = build_trainer("demo-v2", batch_size=8, max_grad_norm=10.0)
    assert sum(p.numel() for p in demo_v2.model.parameters()) == 256

    monkeypatch.delenv("MNIST_DATA_DIR", raising=False)
    mnist = build_trainer("mnist-cnn", batch_size=8, max_grad_norm=10.0)
    assert isinstance(mnist.model, MnistCNN)

    _write_idx(tmp_path, gzipped=True)
    monkeypatch.setenv("MNIST_DATA_DIR", str(tmp_path))
    from_idx = build_trainer("mnist", batch_size=1, max_grad_norm=10.0)
    assert isinstance(from_idx.model, MnistCNN)

    with pytest.raises(ValueError, match="unknown WORKER_MODEL"):
        build_trainer("gpt-4", batch_size=8, max_grad_norm=10.0)


def test_synthetic_mnist_is_deterministic():
    a_images, a_labels = synthetic_mnist(64, seed=7)
    b_images, b_labels = synthetic_mnist(64, seed=7)
    assert torch.equal(a_images, b_images) and torch.equal(a_labels, b_labels)


# --- M6: LoRA/adapter family (transformers + peft; CI-only when missing) ----


def test_lora_trainer_adapter_only_update_vector(monkeypatch):
    pytest.importorskip("transformers")
    pytest.importorskip("peft")
    from flchain_fl.model_vector import flatten_trainable_state
    from flchain_fl.model_zoo import build_lora_trainer

    monkeypatch.delenv("FLCHAIN_LORA_DENSE", raising=False)
    try:
        trainer = build_lora_trainer(batch_size=4, max_grad_norm=1.0, seed=0)
    except OSError as exc:  # no network / no cached base model
        pytest.skip(f"LoRA base model unavailable: {exc}")

    assert trainer.adapter_only is True
    # PoTT v3 audits SGD optimizer-state continuity, never AdamW (ADR 0049).
    assert type(trainer.optimizer).__name__ == "SGD"
    adapter_vec, manifest = flatten_trainable_state(trainer.model)
    total_params = sum(p.numel() for p in trainer.model.parameters())
    # The committed update space is the adapter only — a small fraction of
    # the base model.
    assert 0 < len(adapter_vec) < total_params
    # Ordering contract: slots sorted by parameter name.
    names = [slot.name for slot in manifest.slots]
    assert names == sorted(names)
    assert all("lora" in name.lower() for name in names)

    # Training moves ONLY the adapter coordinates.
    before, _ = flatten_trainable_state(trainer.model)
    result = trainer.train_steps(2)
    after, _ = flatten_trainable_state(trainer.model)
    assert result.num_steps == 2
    assert any(a != b for a, b in zip(after, before))


def test_lora_dense_flag_disables_adapter_only(monkeypatch):
    pytest.importorskip("transformers")
    pytest.importorskip("peft")
    from flchain_fl.model_zoo import build_lora_trainer

    monkeypatch.setenv("FLCHAIN_LORA_DENSE", "1")
    try:
        trainer = build_lora_trainer(batch_size=4, max_grad_norm=1.0, seed=0)
    except OSError as exc:
        pytest.skip(f"LoRA base model unavailable: {exc}")
    assert trainer.adapter_only is False


def test_open_idx_caps_gzip_bomb_size(tmp_path):
    from flchain_fl.model_zoo import _open_idx

    bomb = tmp_path / "bomb.gz"
    bomb.write_bytes(gzip.compress(b"\x00" * 4096))
    with pytest.raises(ValueError, match="exceeds"):
        _open_idx(bomb, max_bytes=1024)


def test_load_mnist_idx_rejects_truncated_and_mismatched_payloads(tmp_path):
    # Truncated image header
    (tmp_path / "train-images-idx3-ubyte").write_bytes(b"\x00" * 4)
    (tmp_path / "train-labels-idx1-ubyte").write_bytes(struct.pack(">II", 2049, 1) + b"\x01")
    with pytest.raises(ValueError, match="truncated"):
        load_mnist_idx(tmp_path)

    # Image payload shorter than declared count * rows * cols
    (tmp_path / "train-images-idx3-ubyte").write_bytes(
        struct.pack(">IIII", 2051, 2, 28, 28) + b"\x00" * 10
    )
    (tmp_path / "train-labels-idx1-ubyte").write_bytes(
        struct.pack(">II", 2049, 2) + b"\x01\x02"
    )
    with pytest.raises(ValueError, match="length mismatch"):
        load_mnist_idx(tmp_path)

    # Zero dimension
    (tmp_path / "train-images-idx3-ubyte").write_bytes(
        struct.pack(">IIII", 2051, 0, 28, 28)
    )
    with pytest.raises(ValueError, match="invalid IDX image dimensions"):
        load_mnist_idx(tmp_path)


def test_assert_no_active_dropout_covers_nd_alpha_and_mha():
    import torch.nn as nn
    from flchain_fl.model_zoo import assert_no_active_dropout

    assert_no_active_dropout(nn.Sequential(nn.Dropout2d(0.0), nn.AlphaDropout(0.0)))
    assert_no_active_dropout(nn.MultiheadAttention(8, 2, dropout=0.0))

    with pytest.raises(ValueError, match="active dropout"):
        assert_no_active_dropout(nn.Sequential(nn.Dropout2d(0.1)))
    with pytest.raises(ValueError, match="active dropout"):
        assert_no_active_dropout(nn.Sequential(nn.AlphaDropout(0.2)))
    with pytest.raises(ValueError, match="active dropout"):
        assert_no_active_dropout(nn.MultiheadAttention(8, 2, dropout=0.1))


def test_build_trainer_lora_self_test_key_includes_env_knobs(monkeypatch):
    import flchain_fl.model_zoo as mz

    keys = []
    monkeypatch.setattr(mz, "_build_named_trainer", lambda *a, **kw: object())
    monkeypatch.setattr(
        mz, "finish_trainer", lambda trainer, *, key: (keys.append(key), trainer)[1]
    )

    monkeypatch.setenv("FLCHAIN_LORA_R", "4")
    monkeypatch.setenv("FLCHAIN_LORA_ALPHA", "8")
    monkeypatch.setenv("FLCHAIN_LORA_DENSE", "0")
    mz.build_trainer("lora", batch_size=4, max_grad_norm=1.0)

    monkeypatch.setenv("FLCHAIN_LORA_R", "8")
    mz.build_trainer("lora", batch_size=4, max_grad_norm=1.0)

    monkeypatch.setenv("FLCHAIN_LORA_ALPHA", "16")
    mz.build_trainer("lora", batch_size=4, max_grad_norm=1.0)

    monkeypatch.setenv("FLCHAIN_LORA_DENSE", "1")
    mz.build_trainer("lora", batch_size=4, max_grad_norm=1.0)

    assert len(set(keys)) == 4
