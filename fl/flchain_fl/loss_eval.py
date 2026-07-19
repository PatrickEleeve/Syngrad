"""Verifier-side checkpoint loss evaluation (spec 14 data plane).

Fills the ``RoundVerifier.evaluate_loss_delta`` stub: given a version-2 DA
checkpoint (``da_checkpoint.RoundCheckpoint`` carrying ``accumulated_delta``
+ ``round_delta``), rebuild the proposed and previous global models and
measure the validation-loss delta on a FIXED validation set, returning
``(loss_delta_milli, validation_set_hash)`` for ``report_round_loss``.

Model reconstruction reuses the pipeline-wide global-model contract:
``model = deterministic init + accumulated_delta`` (the same base+delta
scheme the worker's global pull and ``run_experiment --v2-loop`` use). The
previous model is ``proposed − round_delta``, so one checkpoint object is
self-contained — no cross-round DA fetches.

Validation-set semantics (the ``validation_set_hash`` pinned on-chain):
the 32-byte hash commits to the canonical DESCRIPTOR of the validation set
— ``sha256(domain ‖ canonical-JSON{family, seed, num_samples, version})`` —
not to raw tensor bytes (which would be torch-version-dependent). Every
committee member evaluating the same descriptor derives the same hash and
the same deterministic samples; the chain pins the first reported hash and
rejects mismatching reports, so a verifier configured with a different
validation set is refused rather than silently averaged.

Import policy: stdlib + the pure-Python ``model_vector`` module at import
time; torch (and the model zoo) are imported lazily when an evaluator is
actually constructed, so the verifier sidecar stays importable on
torch-less hosts. Enable via ``VERIFIER_EVAL_MODEL`` (see ``from_env``).
"""

from __future__ import annotations

import hashlib
import json
import math
import os
from dataclasses import dataclass
from typing import Any

from .da_checkpoint import RoundCheckpoint
from .model_vector import VectorManifest, flatten_state, unflatten

__all__ = [
    "VALIDATION_SET_DOMAIN",
    "SUPPORTED_EVAL_MODELS",
    "ValidationSetSpec",
    "CheckpointLossEvaluator",
]

VALIDATION_SET_DOMAIN = b"flchain-validation-set-v1"

#: Model families the evaluator can rebuild deterministically. The lora
#: family needs transformers/peft plus the base-model download — out of
#: scope for the sidecar until the adapter checkpoint format lands.
SUPPORTED_EVAL_MODELS = ("demo", "mnist-cnn")

_EVAL_BATCH_SIZE = 64

#: Sanity clamp for the reported milli value (the chain additionally clips
#: the committee median to ±MaxLossDeltaMilli = 1000).
_MAX_REPORT_MILLI = 1_000_000_000


@dataclass(frozen=True, slots=True)
class ValidationSetSpec:
    """Canonical identity of a fixed validation set."""

    model: str
    seed: int
    num_samples: int

    def canonical_bytes(self) -> bytes:
        return json.dumps(
            {
                "family": str(self.model),
                "num_samples": int(self.num_samples),
                "seed": int(self.seed),
                "version": 1,
            },
            sort_keys=True,
            separators=(",", ":"),
        ).encode("utf-8")

    def hash(self) -> bytes:
        """The 32-byte ``validation_set_hash`` pinned by the first
        ``report_round_loss`` of a round."""
        return hashlib.sha256(VALIDATION_SET_DOMAIN + self.canonical_bytes()).digest()


@dataclass(slots=True)
class _EvalTask:
    """Deterministically rebuilt model + fixed validation batches."""

    model: Any
    base_vector: list[float]
    manifest: VectorManifest
    #: (inputs, targets) validation batches, fixed for the process lifetime.
    batches: list[tuple[Any, Any]]
    loss_fn: Any


def _require_torch() -> Any:
    try:
        import torch
    except ImportError as exc:  # pragma: no cover - exercised without torch
        raise ImportError(
            "torch is required for checkpoint loss evaluation; install it or "
            "unset VERIFIER_EVAL_MODEL"
        ) from exc
    return torch


def _build_demo_eval_task(spec: ValidationSetSpec) -> _EvalTask:
    """Rebuild the demo regressor exactly as ``worker.build_demo_trainer``
    does (same ``torch.manual_seed(0)`` draw sequence with the default
    dimensions), then hold out a validation set on the SAME ground-truth
    weight, drawn from a dedicated generator so it never overlaps the
    training samples."""
    torch = _require_torch()
    import torch.nn as nn

    input_dim, output_dim, train_samples = 8, 1, 128
    torch.manual_seed(0)
    _ = torch.randn(train_samples, input_dim)  # training inputs (draw order)
    true_weight = torch.randn(input_dim, output_dim)
    _ = torch.randn(train_samples, output_dim)  # training label noise

    class _DemoRegressor(nn.Module):
        def __init__(self) -> None:
            super().__init__()
            self.linear = nn.Linear(input_dim, output_dim)

        def forward(self, input):  # noqa: A002 - trainer batch key
            return self.linear(input)

    model = _DemoRegressor()  # init draws follow the data draws, as in worker

    generator = torch.Generator().manual_seed(int(spec.seed))
    x_val = torch.randn(int(spec.num_samples), input_dim, generator=generator)
    noise = 0.01 * torch.randn(int(spec.num_samples), output_dim, generator=generator)
    y_val = x_val @ true_weight + noise

    batches = [
        (x_val[i : i + _EVAL_BATCH_SIZE], y_val[i : i + _EVAL_BATCH_SIZE])
        for i in range(0, int(spec.num_samples), _EVAL_BATCH_SIZE)
    ]
    base_vector, manifest = flatten_state(model.state_dict())
    return _EvalTask(
        model=model,
        base_vector=base_vector,
        manifest=manifest,
        batches=batches,
        loss_fn=nn.functional.mse_loss,
    )


def _build_mnist_eval_task(spec: ValidationSetSpec) -> _EvalTask:
    """Rebuild the MNIST CNN exactly as ``model_zoo.build_mnist_trainer``
    does (``torch.manual_seed(0)`` then ``MnistCNN()``; the synthetic data
    generator never touches the global RNG), then hold out validation
    samples over the SAME class prototypes with a dedicated generator."""
    torch = _require_torch()
    import torch.nn as nn

    from .model_zoo import MnistCNN

    torch.manual_seed(0)
    model = MnistCNN()

    # Same prototypes as model_zoo.synthetic_mnist(seed=0) — its first draw.
    proto_generator = torch.Generator().manual_seed(0)
    prototypes = torch.randn(10, 1, 28, 28, generator=proto_generator)

    generator = torch.Generator().manual_seed(int(spec.seed))
    labels = torch.randint(0, 10, (int(spec.num_samples),), generator=generator)
    noise = 0.5 * torch.randn(int(spec.num_samples), 1, 28, 28, generator=generator)
    images = prototypes[labels] + noise

    batches = [
        (images[i : i + _EVAL_BATCH_SIZE], labels[i : i + _EVAL_BATCH_SIZE])
        for i in range(0, int(spec.num_samples), _EVAL_BATCH_SIZE)
    ]
    base_vector, manifest = flatten_state(model.state_dict())
    return _EvalTask(
        model=model,
        base_vector=base_vector,
        manifest=manifest,
        batches=batches,
        loss_fn=nn.functional.cross_entropy,
    )


_EVAL_TASK_BUILDERS = {
    "demo": _build_demo_eval_task,
    "mnist-cnn": _build_mnist_eval_task,
}


class CheckpointLossEvaluator:
    """Evaluates a v2 DA checkpoint's validation-loss delta.

    ``evaluate`` returns ``(loss_delta_milli, validation_set_hash)`` —
    positive = validation loss went DOWN — or ``None`` when the checkpoint
    cannot be evaluated (v1 metadata-only payload, model-family mismatch,
    vector shorter than the model, non-finite losses). The eval task
    (model + validation batches) is built once and reused across rounds."""

    def __init__(self, spec: ValidationSetSpec) -> None:
        family = str(spec.model).strip().lower()
        if family not in SUPPORTED_EVAL_MODELS:
            raise ValueError(
                f"unsupported eval model family: {spec.model!r} "
                f"(choices: {', '.join(SUPPORTED_EVAL_MODELS)})"
            )
        if int(spec.num_samples) <= 0:
            raise ValueError("validation num_samples must be positive")
        self.spec = ValidationSetSpec(
            model=family, seed=int(spec.seed), num_samples=int(spec.num_samples)
        )
        _require_torch()  # fail loudly at construction, not mid-round
        self._task: _EvalTask | None = None

    @classmethod
    def from_env(cls, env: dict[str, str] | None = None) -> "CheckpointLossEvaluator | None":
        """Build from ``VERIFIER_EVAL_MODEL`` (demo|mnist-cnn; unset =
        evaluation disabled), ``VERIFIER_EVAL_SEED`` (default 1337) and
        ``VERIFIER_EVAL_SAMPLES`` (default 256)."""
        environ = env if env is not None else dict(os.environ)
        model = environ.get("VERIFIER_EVAL_MODEL", "").strip().lower()
        if not model:
            return None
        return cls(
            ValidationSetSpec(
                model=model,
                seed=int(environ.get("VERIFIER_EVAL_SEED", "1337")),
                num_samples=int(environ.get("VERIFIER_EVAL_SAMPLES", "256")),
            )
        )

    def _eval_task(self) -> _EvalTask:
        if self._task is None:
            self._task = _EVAL_TASK_BUILDERS[self.spec.model](self.spec)
        return self._task

    def _mean_loss(self, task: _EvalTask, vector: list[float]) -> float:
        torch = _require_torch()
        state = unflatten(vector, task.manifest)
        task.model.load_state_dict(
            {key: torch.tensor(value) for key, value in state.items()}
        )
        task.model.eval()
        total_loss = 0.0
        total_samples = 0
        with torch.no_grad():
            for inputs, targets in task.batches:
                loss = task.loss_fn(task.model(inputs), targets)
                total_loss += float(loss.item()) * int(inputs.shape[0])
                total_samples += int(inputs.shape[0])
        return total_loss / max(1, total_samples)

    def evaluate(self, checkpoint: RoundCheckpoint) -> tuple[int, bytes] | None:
        if checkpoint.accumulated_delta is None or checkpoint.round_delta is None:
            return None  # v1 metadata-only checkpoint: nothing to evaluate
        if checkpoint.model and str(checkpoint.model).strip().lower() != self.spec.model:
            return None  # never report a loss measured on the wrong family
        task = self._eval_task()
        total = task.manifest.total
        # Shard-range rounds zero-pad the shared vector beyond the model
        # size; the model's coordinates are the leading ``total`` entries
        # (same convention as the worker's global pull).
        if len(checkpoint.accumulated_delta) < total:
            return None
        base = task.base_vector
        proposed = [base[i] + float(checkpoint.accumulated_delta[i]) for i in range(total)]
        previous = [proposed[i] - float(checkpoint.round_delta[i]) for i in range(total)]

        loss_previous = self._mean_loss(task, previous)
        loss_proposed = self._mean_loss(task, proposed)
        if not (math.isfinite(loss_previous) and math.isfinite(loss_proposed)):
            return None
        delta_milli = int(round((loss_previous - loss_proposed) * 1000.0))
        delta_milli = max(-_MAX_REPORT_MILLI, min(_MAX_REPORT_MILLI, delta_milli))
        return delta_milli, self.spec.hash()
