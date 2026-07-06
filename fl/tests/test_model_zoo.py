"""WORKER_MODEL registry: the first real model (MNIST CNN) trains and plugs
into the V2 flatten/quantize pipeline."""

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
    assert len(before) == len(after) == sum(p.numel() for p in trainer.model.parameters())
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
    assert sum(p.numel() for p in demo.model.parameters()) < 100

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
