"""Selectable real models for the worker daemon (``WORKER_MODEL`` env).

The V2 training pipeline is model-agnostic — it flattens whatever
``nn.Module`` the trainer holds — but the daemon previously hardcoded a
9-parameter demo regressor. This registry makes the model a deployment
choice:

- ``demo``       — the original 9-parameter linear regressor (legacy smoke tests)
- ``demo-v2``    — a 256-parameter linear regressor meeting V2 sketch minima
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
import hashlib
import json
import os
import struct
from dataclasses import dataclass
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

# ``nn.Linear(255, 1)`` has 255 weights plus one bias.  Keeping these values
# named lets the verifier replay the worker's exact seed-0 construction
# without changing the original 8 -> 1 (9-parameter) ``demo`` contract.
DEMO_V2_INPUT_DIM = 255
DEMO_V2_OUTPUT_DIM = 1
DEMO_V2_TRAIN_SAMPLES = 128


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


#: Cap decompressed MNIST IDX files (60k 28x28 images is ~45 MiB) to prevent
#: gzip-bomb DoS when reading untrusted or corrupted dataset paths.
_MAX_MNIST_IDX_BYTES = 128 * 1024 * 1024


def _open_idx(path: Path, *, max_bytes: int = _MAX_MNIST_IDX_BYTES) -> bytes:
    with path.open("rb") as raw_handle:
        magic = raw_handle.read(2)
        raw_handle.seek(0)
        if magic == b"\x1f\x8b":
            with gzip.GzipFile(fileobj=raw_handle, mode="rb") as gz_handle:
                raw = gz_handle.read(max_bytes + 1)
        else:
            if path.stat().st_size > max_bytes:
                raise ValueError(
                    f"MNIST IDX file {path} exceeds {max_bytes}-byte limit"
                )
            raw = raw_handle.read(max_bytes + 1)
    if len(raw) > max_bytes:
        raise ValueError(
            f"MNIST IDX payload {path} exceeds {max_bytes}-byte limit"
        )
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
    if len(image_bytes) < 16:
        raise ValueError(f"truncated IDX image header in {images_path}")
    magic, count, rows, cols = struct.unpack(">IIII", image_bytes[:16])
    if magic != MNIST_IMAGE_MAGIC:
        raise ValueError(f"bad IDX image magic in {images_path}: {magic}")
    if count <= 0 or rows <= 0 or cols <= 0:
        raise ValueError(
            f"invalid IDX image dimensions in {images_path}: "
            f"count={count}, rows={rows}, cols={cols}"
        )
    expected_image_bytes = count * rows * cols
    if len(image_bytes) - 16 != expected_image_bytes:
        raise ValueError(
            f"IDX image payload length mismatch in {images_path}: "
            f"got {len(image_bytes) - 16}, expected {expected_image_bytes}"
        )
    images = torch.frombuffer(
        bytearray(image_bytes[16 : 16 + expected_image_bytes]), dtype=torch.uint8
    ).reshape(count, 1, rows, cols)

    label_bytes = _open_idx(labels_path)
    if len(label_bytes) < 8:
        raise ValueError(f"truncated IDX label header in {labels_path}")
    magic, label_count = struct.unpack(">II", label_bytes[:8])
    if magic != MNIST_LABEL_MAGIC:
        raise ValueError(f"bad IDX label magic in {labels_path}: {magic}")
    if label_count != count:
        raise ValueError(f"image/label count mismatch: {count} != {label_count}")
    if len(label_bytes) - 8 != label_count:
        raise ValueError(
            f"IDX label payload length mismatch in {labels_path}: "
            f"got {len(label_bytes) - 8}, expected {label_count}"
        )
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


# ---------------------------------------------------------------------------
# M6: LoRA/adapter family (transformers + peft, optional dependencies)
# ---------------------------------------------------------------------------

#: Default base model for CI / local smoke tests (a ~few-MB GPT-2 clone).
DEFAULT_LORA_BASE = "sshleifer/tiny-gpt2"


def _require_lora_deps() -> tuple[Any, Any]:
    """Import transformers + peft, raising ImportError with install hints."""
    _require_torch()
    try:
        import transformers  # type: ignore[import-untyped]
    except ImportError as exc:  # pragma: no cover - exercised without the extra
        raise ImportError(
            "transformers is required for the lora model family; "
            "install with `pip install flchain-fl[lora]`"
        ) from exc
    try:
        import peft  # type: ignore[import-untyped]
    except ImportError as exc:  # pragma: no cover - exercised without the extra
        raise ImportError(
            "peft is required for the lora model family; "
            "install with `pip install flchain-fl[lora]`"
        ) from exc
    return transformers, peft


def synthetic_lm_batches(
    vocab_size: int,
    *,
    num_samples: int = 64,
    seq_len: int = 16,
    seed: int = 0,
) -> list[dict[str, Any]]:
    """Learnable synthetic causal-LM data (no dataset/network dependency):
    each sample is a noisy copy of a per-class token pattern, so the LoRA
    adapter genuinely reduces loss."""
    _require_torch()
    generator = torch.Generator().manual_seed(seed)
    prototypes = torch.randint(0, vocab_size, (8, seq_len), generator=generator)
    labels = torch.randint(0, 8, (num_samples,), generator=generator)
    batches = []
    for i in range(num_samples):
        ids = prototypes[labels[i]].clone()
        flip = torch.rand(seq_len, generator=generator) < 0.1
        noise = torch.randint(0, vocab_size, (seq_len,), generator=generator)
        ids[flip] = noise[flip]
        batches.append({"input_ids": ids, "labels": ids.clone()})
    return batches


#: Config keys that are bookkeeping, not numerics: a local snapshot path or
#: the transformers release that wrote the file must not change the identity.
_LORA_CONFIG_IGNORED_KEYS = frozenset(
    {"_name_or_path", "name_or_path", "transformers_version", "_commit_hash"}
)


def _is_dropout_key(key: str) -> bool:
    lowered = key.lower()
    return "dropout" in lowered or "pdrop" in lowered


def _zero_config_dropout(config: Any) -> None:
    """Set every numeric dropout probability in a HF config to 0.

    PoTT replays a step and compares parameters, so the forward pass must be
    a pure function of (state, batch). GPT-2-family configs default
    ``attn_pdrop``/``resid_pdrop``/``embd_pdrop`` to 0.1, and the auditor's
    dropout masks would never match the worker's.
    """
    for key, value in list(config.to_dict().items()):
        if (
            _is_dropout_key(key)
            and isinstance(value, (int, float))
            and not isinstance(value, bool)
        ):
            setattr(config, key, 0.0)


def assert_no_active_dropout(model: Any) -> None:
    """Refuse a model whose forward pass can draw a random dropout mask."""
    _require_torch()
    dropout_types = (
        nn.Dropout,
        nn.Dropout1d,
        nn.Dropout2d,
        nn.Dropout3d,
        nn.AlphaDropout,
        nn.FeatureAlphaDropout,
    )
    for name, module in model.named_modules():
        if isinstance(module, dropout_types) and float(module.p) != 0.0:
            raise ValueError(
                f"LoRA model has active dropout at {name or '<root>'} "
                f"(p={module.p}); an auditor cannot replay a random mask"
            )
        if isinstance(module, (nn.MultiheadAttention, nn.RNNBase)):
            drop = getattr(module, "dropout", 0.0)
            if (
                isinstance(drop, (int, float))
                and not isinstance(drop, bool)
                and float(drop) != 0.0
            ):
                raise ValueError(
                    f"LoRA model has active dropout at {name or '<root>'} "
                    f"(dropout={drop}); an auditor cannot replay a random mask"
                )
    config = getattr(model, "config", None)
    if config is not None:
        for key, value in config.to_dict().items():
            if (
                _is_dropout_key(key)
                and isinstance(value, (int, float))
                and not isinstance(value, bool)
                and float(value) != 0.0
            ):
                raise ValueError(
                    f"LoRA base config sets {key}={value}; dropout must be 0"
                )


def lora_base_weights_sha256(model: Any) -> str:
    """SHA-256 over the base model's parameters, independent of file layout.

    Parameters are hashed by sorted name with dtype, shape and raw bytes, so
    the same weights loaded from a hub snapshot, a baked image or a GCS copy
    hash the same, and any changed weight changes the digest.
    """
    _require_torch()
    digest = hashlib.sha256(b"flchain.lora.base-weights.v1")
    for name, param in sorted(model.named_parameters(), key=lambda item: item[0]):
        tensor = param.detach().cpu().contiguous()
        header = json.dumps(
            [name, str(tensor.dtype), list(tensor.shape)], separators=(",", ":")
        ).encode("utf-8")
        digest.update(len(header).to_bytes(4, "big"))
        digest.update(header)
        payload = tensor.reshape(-1).view(torch.uint8).numpy().tobytes()
        digest.update(len(payload).to_bytes(8, "big"))
        digest.update(payload)
    return digest.hexdigest()


def lora_base_config_sha256(config: Any) -> str:
    """SHA-256 of the numerics-relevant base config (rope, eps, vocab, ...)."""
    values = {
        key: value
        for key, value in config.to_dict().items()
        if key not in _LORA_CONFIG_IGNORED_KEYS
    }
    return hashlib.sha256(
        json.dumps(values, sort_keys=True, separators=(",", ":"), default=str).encode(
            "utf-8"
        )
    ).hexdigest()


@dataclass(frozen=True)
class LoraBaseModel:
    """A loaded, dropout-free LoRA base and the digests that identify it.

    Hashing a 1B base reads gigabytes, so callers that build many trainers
    over one base (the calibration auditor builds one per replayed step)
    load it once and pass each build its own ``copy.deepcopy`` of ``model``.
    """

    model: Any
    weights_sha256: str
    config_sha256: str


def load_lora_base(name: str, *, revision: str | None = None) -> LoraBaseModel:
    """Load a causal-LM base with every dropout probability set to 0."""
    transformers, _peft = _require_lora_deps()
    config = transformers.AutoConfig.from_pretrained(
        name, revision=revision, trust_remote_code=False
    )
    _zero_config_dropout(config)
    model = transformers.AutoModelForCausalLM.from_pretrained(
        name,
        revision=revision,
        config=config,
        trust_remote_code=False,
        use_safetensors=True,
    )
    return LoraBaseModel(
        model=model,
        weights_sha256=lora_base_weights_sha256(model),
        config_sha256=lora_base_config_sha256(model.config),
    )


def build_lora_trainer(
    *,
    batch_size: int,
    max_grad_norm: float,
    base_model: str | None = None,
    revision: str | None = None,
    base: LoraBaseModel | None = None,
    lora_r: int | None = None,
    lora_alpha: int | None = None,
    learning_rate: float = 3e-2,
    seed: int = 0,
) -> LocalTrainer:
    """A LocalTrainer over a PEFT LoRA-wrapped causal LM (M6 adapter path).

    * Base model: ``base`` (already loaded; the trainer takes ownership of
      ``base.model``), else ``base_model`` or ``FLCHAIN_LORA_BASE`` (default
      :data:`DEFAULT_LORA_BASE`, a tiny GPT-2 for CI); a hub name or a local
      snapshot directory. ``revision`` or ``FLCHAIN_LORA_REVISION`` pins the
      hub snapshot. 1B-scale bases are a deployment choice — the pipeline is
      identical, only the download/VRAM budget changes.
    * ONLY the LoRA adapter weights are trainable; the base model is
      frozen by PEFT. The worker's committed update vector is the flatten
      of the TRAINABLE (adapter) parameters — deterministic ordering
      contract in ``flchain_fl.model_vector.flatten_trainable_state`` —
      a few MB instead of GBs.
    * Every dropout probability is forced to 0 and checked after wrapping:
      a replayed step must not depend on a random mask.
    * The returned trainer carries ``adapter_only=True``; set
      ``FLCHAIN_LORA_DENSE=1`` to keep the dense full-state delta
      (benchmarks only).
    * ``trainer.model_identity`` binds the base weights, base config and
      adapter shape; the runtime profile folds it into the fingerprint, so a
      different base snapshot can never reuse another base's ε policy.
    * The optimizer is SGD with momentum so PoTT v3 can audit its state
      continuity; AdamW is not auditable (ADR 0049).
    """
    _transformers, peft = _require_lora_deps()
    if base is None:
        name = base_model or os.getenv("FLCHAIN_LORA_BASE", DEFAULT_LORA_BASE)
        # Pin the hub snapshot (tag / branch / commit hash). A floating
        # "main" base can silently change between workers, breaking the
        # deterministic-adapter contract; local-path bases ignore the
        # revision. Unset keeps the hub default.
        if revision is None:
            revision = os.getenv("FLCHAIN_LORA_REVISION", "").strip() or None
        base = load_lora_base(name, revision=revision)
    r = int(lora_r if lora_r is not None else os.getenv("FLCHAIN_LORA_R", "4"))
    alpha = int(
        lora_alpha if lora_alpha is not None else os.getenv("FLCHAIN_LORA_ALPHA", "8")
    )
    lora_config = peft.LoraConfig(
        task_type=peft.TaskType.CAUSAL_LM,
        r=r,
        lora_alpha=alpha,
        lora_dropout=0.0,
    )
    # Seed right before the adapter draws its init, so the adapter does not
    # depend on whether (or how) the base was loaded first.
    torch.manual_seed(seed)
    model = peft.get_peft_model(base.model, lora_config)
    assert_no_active_dropout(model)

    vocab_size = int(model.config.vocab_size)
    samples = synthetic_lm_batches(vocab_size, seed=seed)
    loader = TorchDataLoader(samples, batch_size=batch_size, shuffle=True)
    trainable = [p for p in model.parameters() if p.requires_grad]
    # SGD with momentum, not AdamW: PoTT v3 can audit SGD optimizer-state
    # continuity, while AdamW audits are always INCONCLUSIVE (ADR 0049).
    optimizer = torch.optim.SGD(trainable, lr=learning_rate, momentum=0.9)

    trainer = LocalTrainer(
        model=model,
        optimizer=optimizer,
        data_loader=loader,
        config=TrainerConfig(max_grad_norm=max_grad_norm),
    )
    # Signal to the worker's V2 pipeline that the committed update vector is
    # the trainable-adapter flatten, not the full state delta.
    trainer.adapter_only = os.getenv("FLCHAIN_LORA_DENSE", "0") != "1"
    # PEFT resolves the default target modules per architecture; record the
    # resolved set, not the request.
    target_modules = sorted(
        str(module) for module in (model.peft_config["default"].target_modules or ())
    )
    trainer.model_identity = {
        "family": "lora",
        "base_weights_sha256": base.weights_sha256,
        "base_config_sha256": base.config_sha256,
        "base_dtype": str(next(model.get_base_model().parameters()).dtype),
        "lora_r": r,
        "lora_alpha": alpha,
        "lora_dropout": 0.0,
        "target_modules": target_modules,
        "adapter_only": bool(trainer.adapter_only),
    }
    return trainer


def build_trainer(
    model_name: str,
    *,
    batch_size: int,
    max_grad_norm: float,
    lora_base: str | None = None,
    lora_revision: str | None = None,
) -> LocalTrainer:
    """Build the worker's trainer by registry name (``WORKER_MODEL``).

    ``lora_base``/``lora_revision`` override ``FLCHAIN_LORA_BASE`` /
    ``FLCHAIN_LORA_REVISION`` for the ``lora`` family only.
    """
    from .runtime_profile import apply_numeric_profile

    # Workers, verifiers and the calibration harness all build models here,
    # so they all take the same kernel path.
    apply_numeric_profile()
    trainer = _build_named_trainer(
        model_name,
        batch_size=batch_size,
        max_grad_norm=max_grad_norm,
        lora_base=lora_base,
        lora_revision=lora_revision,
    )
    normalized_name = (model_name or "demo-v2").strip().lower()
    lora_key: tuple[Any, ...] = ()
    if normalized_name == "lora":
        lora_key = (
            lora_base or os.getenv("FLCHAIN_LORA_BASE", DEFAULT_LORA_BASE),
            (
                lora_revision
                if lora_revision is not None
                else (os.getenv("FLCHAIN_LORA_REVISION", "").strip() or None)
            ),
            os.getenv("FLCHAIN_LORA_R", "4"),
            os.getenv("FLCHAIN_LORA_ALPHA", "8"),
            os.getenv("FLCHAIN_LORA_DENSE", "0") == "1",
        )
    return finish_trainer(
        trainer,
        key=(
            normalized_name,
            batch_size,
            max_grad_norm,
            lora_base,
            lora_revision,
            *lora_key,
        ),
    )


#: Trainer configurations that already passed the CUDA determinism self-test
#: in this process. Verifiers build a fresh trainer for every audit; one
#: passing run per configuration is enough.
_SELF_TESTED: set[tuple[Any, ...]] = set()


def finish_trainer(trainer: LocalTrainer, *, key: tuple[Any, ...]) -> LocalTrainer:
    """Move a built trainer onto the execution device and prove it deterministic.

    Every trainer a worker, verifier or calibration run uses goes through
    here after `runtime_profile.apply_numeric_profile`. On CUDA the first
    trainer of each configuration must pass
    `runtime_profile.determinism_self_test`, or the process refuses to go
    on. CPU trainers are left as built: their replay is covered by the CPU
    calibration evidence (ADR 0048).
    """
    from .runtime_profile import (
        determinism_self_test,
        execution_device,
        place_on_execution_device,
    )

    place_on_execution_device(trainer)
    if execution_device() == "cuda" and key not in _SELF_TESTED:
        determinism_self_test(trainer)
        _SELF_TESTED.add(key)
    return trainer


def _build_named_trainer(
    model_name: str,
    *,
    batch_size: int,
    max_grad_norm: float,
    lora_base: str | None = None,
    lora_revision: str | None = None,
) -> LocalTrainer:
    # The protocol's V2 sketch floor is 64 coordinates. Keep the 9-parameter
    # model available for legacy unit/smoke callers, but make the 256-parameter
    # fixture the safe default for an unspecified daemon model.
    name = (model_name or "demo-v2").strip().lower()
    from .model_registry import (
        build_registered_trainer, registered_trainers, require_local_training,
    )

    if name == "byte-lm":
        require_local_training()
        from .pretraining import build_pretrainer

        path = os.getenv("FLCHAIN_TRAIN_TEXT", "")
        if not path:
            raise ValueError("byte-lm requires FLCHAIN_TRAIN_TEXT (UTF-8 training file)")
        return build_pretrainer(path, batch_size=batch_size, max_grad_norm=max_grad_norm)
    if name in registered_trainers():
        return build_registered_trainer(
            name, batch_size=batch_size, max_grad_norm=max_grad_norm,
        )
    if name == "demo":
        from .worker import build_demo_trainer

        return build_demo_trainer(batch_size=batch_size, max_grad_norm=max_grad_norm)
    if name == "demo-v2":
        from .worker import build_demo_trainer

        return build_demo_trainer(
            batch_size=batch_size,
            max_grad_norm=max_grad_norm,
            input_dim=DEMO_V2_INPUT_DIM,
            output_dim=DEMO_V2_OUTPUT_DIM,
            num_samples=DEMO_V2_TRAIN_SAMPLES,
        )
    if name in {"mnist-cnn", "mnist"}:
        return build_mnist_trainer(
            batch_size=batch_size,
            max_grad_norm=max_grad_norm,
            data_dir=os.getenv("MNIST_DATA_DIR"),
        )
    if name == "lora":
        return build_lora_trainer(
            batch_size=batch_size,
            max_grad_norm=max_grad_norm,
            base_model=lora_base,
            revision=lora_revision,
        )
    raise ValueError(
        f"unknown WORKER_MODEL: {model_name!r} "
        "(built-ins: demo, demo-v2, mnist-cnn, lora, byte-lm; or registered local trainer)"
    )
