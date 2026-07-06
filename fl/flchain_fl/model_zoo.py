"""Selectable real models for the worker daemon (``WORKER_MODEL`` env).

The V2 training pipeline is model-agnostic — it flattens whatever
``nn.Module`` the trainer holds — but the daemon previously hardcoded a
9-parameter demo regressor. This registry makes the model a deployment
choice:

- ``demo``       — the original tiny linear regressor (pipeline smoke tests)
- ``mnist-cnn``  — a ~103k-parameter CNN on MNIST: the first *real* model.
  Uses IDX files from ``MNIST_DATA_DIR`` (fetch with
  ``scripts/fetch_mnist.py``); without data it falls back to a synthetic,
  learnable MNIST-shaped task so containers and CI never need network.

Scale note (see docs/SCALING.md): the dense-delta path is comfortable to
~1M parameters. Bigger models need the M3 work — compressed updates and
per-shard aggregation — not a bigger entry in this zoo.
"""

from __future__ import annotations

import gzip
import os
import struct
from pathlib import Path
from typing import Any

from .data_loader import TorchDataLoader
from .trainer import LocalTrainer, TrainerConfig

try:
    import torch
    import torch.nn as nn
except ImportError:  # pragma: no cover - exercised when torch is unavailable
    torch = None
    nn = None

MNIST_IMAGE_MAGIC = 2051
MNIST_LABEL_MAGIC = 2049
MNIST_MEAN = 0.1307
MNIST_STD = 0.3081

# Canonical IDX file names (accepted plain or .gz).
MNIST_TRAIN_IMAGES = "train-images-idx3-ubyte"
MNIST_TRAIN_LABELS = "train-labels-idx1-ubyte"


def _require_torch() -> None:
    if torch is None:
        raise ImportError("torch is required for model-zoo trainers")


class MnistCNN(nn.Module if nn is not None else object):
    """~103k-parameter CNN: 2 conv blocks + 2 FC layers, 10-way softmax."""

    def __init__(self) -> None:
        _require_torch()
        super().__init__()
        self.features = nn.Sequential(
            nn.Conv2d(1, 8, kernel_size=3, padding=1),
            nn.ReLU(),
            nn.MaxPool2d(2),
            nn.Conv2d(8, 16, kernel_size=3, padding=1),
            nn.ReLU(),
            nn.MaxPool2d(2),
        )
        self.classifier = nn.Sequential(
            nn.Flatten(),
            nn.Linear(16 * 7 * 7, 128),
            nn.ReLU(),
            nn.Linear(128, 10),
        )

    def forward(self, input, **kwargs):  # noqa: A002 - trainer batch key
        return self.classifier(self.features(input))


def _open_idx(path: Path):
    raw = path.read_bytes()
    if raw[:2] == b"\x1f\x8b":
        raw = gzip.decompress(raw)
    return raw


def load_mnist_idx(data_dir: str | Path) -> tuple[Any, Any]:
    """Load MNIST train images/labels from IDX files (plain or gzipped).

    Returns ``(images, labels)``: images normalized ``(N, 1, 28, 28)``
    float32, labels ``(N,)`` int64.
    """
    _require_torch()
    directory = Path(data_dir)
    images_path = labels_path = None
    for candidate in (MNIST_TRAIN_IMAGES, MNIST_TRAIN_IMAGES + ".gz"):
        if (directory / candidate).exists():
            images_path = directory / candidate
            break
    for candidate in (MNIST_TRAIN_LABELS, MNIST_TRAIN_LABELS + ".gz"):
        if (directory / candidate).exists():
            labels_path = directory / candidate
            break
    if images_path is None or labels_path is None:
        raise FileNotFoundError(
            f"MNIST IDX files not found under {directory} "
            f"(expected {MNIST_TRAIN_IMAGES}[.gz] and {MNIST_TRAIN_LABELS}[.gz]; "
            "run scripts/fetch_mnist.py)"
        )

    image_bytes = _open_idx(images_path)
    magic, count, rows, cols = struct.unpack(">IIII", image_bytes[:16])
    if magic != MNIST_IMAGE_MAGIC:
        raise ValueError(f"bad IDX image magic in {images_path}: {magic}")
    images = torch.frombuffer(
        bytearray(image_bytes[16 : 16 + count * rows * cols]), dtype=torch.uint8
    ).reshape(count, 1, rows, cols)

    label_bytes = _open_idx(labels_path)
    magic, label_count = struct.unpack(">II", label_bytes[:8])
    if magic != MNIST_LABEL_MAGIC:
        raise ValueError(f"bad IDX label magic in {labels_path}: {magic}")
    if label_count != count:
        raise ValueError(f"image/label count mismatch: {count} != {label_count}")
    labels = torch.frombuffer(
        bytearray(label_bytes[8 : 8 + label_count]), dtype=torch.uint8
    ).to(torch.int64)

    normalized = (images.to(torch.float32) / 255.0 - MNIST_MEAN) / MNIST_STD
    return normalized, labels


def synthetic_mnist(num_samples: int = 512, *, seed: int = 0) -> tuple[Any, Any]:
    """A learnable MNIST-shaped task with no dataset dependency.

    Each class has a fixed random prototype image; samples are noisy
    prototypes, so the CNN genuinely converges — good enough to exercise the
    full commit/train/aggregate pipeline and observe loss go down.
    """
    _require_torch()
    generator = torch.Generator().manual_seed(seed)
    prototypes = torch.randn(10, 1, 28, 28, generator=generator)
    labels = torch.randint(0, 10, (num_samples,), generator=generator)
    noise = 0.5 * torch.randn(num_samples, 1, 28, 28, generator=generator)
    images = prototypes[labels] + noise
    return images, labels


def build_mnist_trainer(
    *,
    batch_size: int,
    max_grad_norm: float,
    data_dir: str | Path | None = None,
    max_samples: int = 8192,
    learning_rate: float = 0.05,
    seed: int = 0,
) -> LocalTrainer:
    """A LocalTrainer for the MNIST CNN (real IDX data or synthetic fallback)."""
    _require_torch()
    torch.manual_seed(seed)
    if data_dir and Path(data_dir).exists():
        images, labels = load_mnist_idx(data_dir)
    else:
        images, labels = synthetic_mnist(seed=seed)
    if max_samples and len(images) > max_samples:
        images, labels = images[:max_samples], labels[:max_samples]

    model = MnistCNN()
    optimizer = torch.optim.SGD(model.parameters(), lr=learning_rate, momentum=0.9)
    loader = TorchDataLoader(
        [{"input": x, "target": y} for x, y in zip(images, labels, strict=True)],
        batch_size=batch_size,
        shuffle=True,
    )

    def loss_fn(output, batch):
        return nn.functional.cross_entropy(output, batch["target"])

    return LocalTrainer(
        model=model,
        optimizer=optimizer,
        data_loader=loader,
        loss_fn=loss_fn,
        config=TrainerConfig(max_grad_norm=max_grad_norm),
    )


def build_trainer(
    model_name: str,
    *,
    batch_size: int,
    max_grad_norm: float,
) -> LocalTrainer:
    """Build the worker's trainer by registry name (``WORKER_MODEL``)."""
    name = (model_name or "demo").strip().lower()
    if name == "demo":
        from .worker import build_demo_trainer

        return build_demo_trainer(batch_size=batch_size, max_grad_norm=max_grad_norm)
    if name in {"mnist-cnn", "mnist"}:
        return build_mnist_trainer(
            batch_size=batch_size,
            max_grad_norm=max_grad_norm,
            data_dir=os.getenv("MNIST_DATA_DIR"),
        )
    raise ValueError(f"unknown WORKER_MODEL: {model_name!r} (choices: demo, mnist-cnn)")
