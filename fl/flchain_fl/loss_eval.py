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
from typing import Any, Callable

from .da_checkpoint import RoundCheckpoint
from .model_vector import VectorManifest, flatten_state, unflatten

__all__ = [
    "VALIDATION_SET_DOMAIN",
    "SUPPORTED_EVAL_MODELS",
    "ValidationSetSpec",
    "CheckpointLossEvaluator",
]

VALIDATION_SET_DOMAIN = b"flchain-validation-set-v1"

#: Model families the evaluator can rebuild deterministically. ``lora``
#: additionally needs transformers/peft and the (pinned) base model; its
#: committed vector is the ADAPTER-only flatten
#: (``flatten_trainable_state``), mirroring the worker's M6 adapter path.
SUPPORTED_EVAL_MODELS = ("demo", "demo-v2", "mnist-cnn", "lora")

_EVAL_BATCH_SIZE = 64

#: Sanity clamp for the reported milli value (the chain additionally clips
#: the committee median to ±MaxLossDeltaMilli = 1000).
_MAX_REPORT_MILLI = 1_000_000_000

#: Upper bound on held-out validation samples to prevent DoS allocations.
_MAX_EVAL_SAMPLES = 100_000


@dataclass(frozen=True, slots=True)
class ValidationSetSpec:
    """Canonical identity of a fixed validation set.

    ``params`` are extra family-specific identity pairs (sorted
    ``(key, value)`` string tuples) — for ``lora`` they pin the base model
    and adapter shape, so verifiers with different configurations derive
    DIFFERENT hashes and the chain's first-report-pins rule separates
    them. Empty for demo/demo-v2/mnist-cnn (hashes unchanged from before the
    field existed)."""

    model: str
    seed: int
    num_samples: int
    params: tuple[tuple[str, str], ...] = ()

    def canonical_bytes(self) -> bytes:
        obj: dict[str, Any] = {
            "family": str(self.model),
            "num_samples": int(self.num_samples),
            "seed": int(self.seed),
            "version": 1,
        }
        if self.params:
            obj["params"] = {str(k): str(v) for k, v in self.params}
        return json.dumps(obj, sort_keys=True, separators=(",", ":")).encode("utf-8")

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
    #: False when the committed vector covers only a SUBSET of the model's
    #: parameters (lora: the adapter flatten) — load_state_dict is partial.
    strict: bool = True


def _require_torch() -> Any:
    try:
        import torch
    except ImportError as exc:  # pragma: no cover - exercised without torch
        raise ImportError(
            "torch is required for checkpoint loss evaluation; install it or "
            "unset VERIFIER_EVAL_MODEL"
        ) from exc
    return torch


def _seeded_model_build(build: Callable[[], Any]) -> Any:
    """Run a model builder under ``torch.manual_seed(0)`` WITHOUT disturbing
    the process-global RNG.

    The worker's trainers seed the global generator and draw the model init
    from it (``nn.Linear`` / ``MnistCNN`` / PEFT LoRA-A all consume the global
    RNG), so the verifier MUST replay that same global-RNG sequence to rebuild
    the identical "deterministic init" the committed delta is added to. A
    dedicated ``torch.Generator`` cannot drive ``nn.Linear``/PEFT init, so we
    snapshot and restore the global state (CPU + CUDA) around the seed-0 draw
    sequence instead — the global RNG is untouched once the builder returns
    (MED-6)."""
    torch = _require_torch()
    rng_state = torch.get_rng_state()
    cuda_states = None
    if torch.cuda.is_available():
        cuda_states = [
            torch.cuda.get_rng_state(device)
            for device in range(torch.cuda.device_count())
        ]
    try:
        torch.manual_seed(0)
        return build()
    finally:
        torch.set_rng_state(rng_state)
        if cuda_states is not None:
            for device, state in enumerate(cuda_states):
                torch.cuda.set_rng_state(state, device)


def _build_demo_regression_eval_task(
    spec: ValidationSetSpec,
    *,
    input_dim: int,
    output_dim: int,
    train_samples: int,
) -> _EvalTask:
    """Rebuild one demo regressor using the worker's exact seed-0 sequence.

    ``worker.build_demo_trainer`` draws training inputs, the ground-truth
    weight, label noise, and finally ``nn.Linear`` initialization in that
    order.  Replaying the same dimensions and order gives the verifier both
    the identical base vector and the identical ground-truth function for its
    independently seeded validation samples.
    """
    torch = _require_torch()
    import torch.nn as nn

    def _seeded() -> tuple[Any, Any]:
        _ = torch.randn(train_samples, input_dim)  # training inputs (draw order)
        true_weight = torch.randn(input_dim, output_dim)
        _ = torch.randn(train_samples, output_dim)  # training label noise

        class _DemoRegressor(nn.Module):
            def __init__(self) -> None:
                super().__init__()
                self.linear = nn.Linear(input_dim, output_dim)

            def forward(self, input, **kwargs):  # noqa: A002 - trainer batch key
                return self.linear(input)

        model = _DemoRegressor()  # init draws follow the data draws, as in worker
        return true_weight, model

    true_weight, model = _seeded_model_build(_seeded)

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


def _build_demo_eval_task(spec: ValidationSetSpec) -> _EvalTask:
    """Rebuild the original 8 -> 1, 9-parameter demo contract."""
    return _build_demo_regression_eval_task(
        spec,
        input_dim=8,
        output_dim=1,
        train_samples=128,
    )


def _build_demo_v2_eval_task(spec: ValidationSetSpec) -> _EvalTask:
    """Rebuild the 255 -> 1 demo-v2 worker (256 committed parameters)."""
    from .model_zoo import (
        DEMO_V2_INPUT_DIM,
        DEMO_V2_OUTPUT_DIM,
        DEMO_V2_TRAIN_SAMPLES,
    )

    return _build_demo_regression_eval_task(
        spec,
        input_dim=DEMO_V2_INPUT_DIM,
        output_dim=DEMO_V2_OUTPUT_DIM,
        train_samples=DEMO_V2_TRAIN_SAMPLES,
    )


def _build_mnist_eval_task(spec: ValidationSetSpec) -> _EvalTask:
    """Rebuild the MNIST CNN exactly as ``model_zoo.build_mnist_trainer``
    does (``torch.manual_seed(0)`` then ``MnistCNN()``; the synthetic data
    generator never touches the global RNG), then hold out validation
    samples over the SAME class prototypes with a dedicated generator."""
    torch = _require_torch()
    import torch.nn as nn

    from .model_zoo import MnistCNN

    # ``MnistCNN.__init__`` draws the whole init from the global RNG; run it
    # under a saved/restored global state so the process RNG is untouched.
    model = _seeded_model_build(MnistCNN)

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


def _build_lora_eval_task(spec: ValidationSetSpec) -> _EvalTask:
    """Rebuild the PEFT LoRA-wrapped causal LM exactly as
    ``model_zoo.build_lora_trainer`` does (``torch.manual_seed(0)`` →
    ``from_pretrained`` (no RNG) → ``get_peft_model`` (LoRA-A init draws
    the global RNG)), with the base model + adapter shape pinned by
    ``spec.params``. The committed vector is the ADAPTER-only flatten
    (``flatten_trainable_state``). The validation set replays
    ``synthetic_lm_batches``' class prototypes (its generator's first
    draw, seed 0) and holds out samples from a dedicated generator."""
    torch = _require_torch()
    import torch.nn as nn

    from .model_vector import flatten_trainable_state
    from .model_zoo import (
        _require_lora_deps,
        _zero_config_dropout,
        assert_no_active_dropout,
    )

    transformers, peft = _require_lora_deps()
    params = dict(spec.params)
    base = params["base"]
    lora_r = int(params["lora_r"])
    lora_alpha = int(params["lora_alpha"])
    # Optional pinned hub snapshot (tag / branch / commit hash). Part of the
    # hashed validation-set identity when present, so every committee member
    # evaluates against the exact same base weights.
    revision = params.get("revision") or None

    def _seeded() -> Any:
        config = transformers.AutoConfig.from_pretrained(
            base,
            revision=revision,
            trust_remote_code=False,
        )
        _zero_config_dropout(config)
        model = transformers.AutoModelForCausalLM.from_pretrained(
            base,
            revision=revision,
            config=config,
            trust_remote_code=False,
            use_safetensors=True,
        )
        lora_config = peft.LoraConfig(
            task_type=peft.TaskType.CAUSAL_LM,
            r=lora_r,
            lora_alpha=lora_alpha,
            lora_dropout=0.0,
        )
        wrapped = peft.get_peft_model(model, lora_config)
        assert_no_active_dropout(wrapped)
        return wrapped

    model = _seeded_model_build(_seeded)
    base_vector, manifest = flatten_trainable_state(model)

    # Same prototypes as model_zoo.synthetic_lm_batches(seed=0) — its
    # generator's first draw; then held-out samples from spec.seed.
    vocab_size = int(model.config.vocab_size)
    seq_len = 16
    proto_generator = torch.Generator().manual_seed(0)
    prototypes = torch.randint(0, vocab_size, (8, seq_len), generator=proto_generator)
    generator = torch.Generator().manual_seed(int(spec.seed))
    samples = []
    for _ in range(int(spec.num_samples)):
        label = int(torch.randint(0, 8, (1,), generator=generator).item())
        ids = prototypes[label].clone()
        flip = torch.rand(seq_len, generator=generator) < 0.1
        noise = torch.randint(0, vocab_size, (seq_len,), generator=generator)
        ids[flip] = noise[flip]
        samples.append(ids)
    stacked = torch.stack(samples)
    batches = [
        (stacked[i : i + _EVAL_BATCH_SIZE], stacked[i : i + _EVAL_BATCH_SIZE])
        for i in range(0, int(spec.num_samples), _EVAL_BATCH_SIZE)
    ]

    def causal_lm_loss(output: Any, targets: Any) -> Any:
        logits = output.logits if hasattr(output, "logits") else output
        return nn.functional.cross_entropy(
            logits[:, :-1].reshape(-1, logits.size(-1)),
            targets[:, 1:].reshape(-1),
        )

    return _EvalTask(
        model=model,
        base_vector=base_vector,
        manifest=manifest,
        batches=batches,
        loss_fn=causal_lm_loss,
        strict=False,  # the vector covers only the adapter parameters
    )


_EVAL_TASK_BUILDERS = {
    "demo": _build_demo_eval_task,
    "demo-v2": _build_demo_v2_eval_task,
    "mnist-cnn": _build_mnist_eval_task,
    "lora": _build_lora_eval_task,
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
        if (
            isinstance(spec.num_samples, bool)
            or not isinstance(spec.num_samples, int)
            or spec.num_samples <= 0
            or spec.num_samples > _MAX_EVAL_SAMPLES
        ):
            raise ValueError(
                f"validation num_samples must be an integer in 1..{_MAX_EVAL_SAMPLES}"
            )
        if isinstance(spec.seed, bool) or not isinstance(spec.seed, int):
            raise ValueError("validation seed must be an integer")
        params = {str(k): str(v) for k, v in (spec.params or ())}
        if family == "lora":
            # Pin the EFFECTIVE adapter configuration into the hashed spec,
            # so a verifier relying on defaults and one passing them
            # explicitly derive the SAME validation_set_hash.
            from .model_zoo import DEFAULT_LORA_BASE

            merged = {"base": DEFAULT_LORA_BASE, "lora_r": "4", "lora_alpha": "8"}
            merged.update(params)
            params = merged
        self.spec = ValidationSetSpec(
            model=family,
            seed=int(spec.seed),
            num_samples=int(spec.num_samples),
            params=tuple(sorted(params.items())),
        )
        _require_torch()  # fail loudly at construction, not mid-round
        self._task: _EvalTask | None = None

    @classmethod
    def from_env(cls, env: dict[str, str] | None = None) -> "CheckpointLossEvaluator | None":
        """Build from ``VERIFIER_EVAL_MODEL``
        (demo|demo-v2|mnist-cnn|lora; unset = evaluation disabled),
        ``VERIFIER_EVAL_SEED`` (default 1337) and ``VERIFIER_EVAL_SAMPLES``
        (default 256). The lora family
        additionally reads ``VERIFIER_EVAL_LORA_BASE`` /
        ``VERIFIER_EVAL_LORA_R`` / ``VERIFIER_EVAL_LORA_ALPHA`` (defaults:
        the model-zoo tiny base, 4, 8) and the optional
        ``VERIFIER_EVAL_LORA_REVISION`` (exact hub snapshot: tag / branch /
        commit hash; unset = unpinned, preserving pre-revision hashes) —
        these become part of the hashed validation-set identity."""
        environ = env if env is not None else dict(os.environ)
        model = environ.get("VERIFIER_EVAL_MODEL", "").strip().lower()
        if not model:
            return None
        params: dict[str, str] = {}
        if model == "lora":
            for key, env_name in (
                ("base", "VERIFIER_EVAL_LORA_BASE"),
                ("lora_r", "VERIFIER_EVAL_LORA_R"),
                ("lora_alpha", "VERIFIER_EVAL_LORA_ALPHA"),
                ("revision", "VERIFIER_EVAL_LORA_REVISION"),
            ):
                value = environ.get(env_name, "").strip()
                if value:
                    params[key] = value
        return cls(
            ValidationSetSpec(
                model=model,
                seed=int(environ.get("VERIFIER_EVAL_SEED", "1337")),
                num_samples=int(environ.get("VERIFIER_EVAL_SAMPLES", "256")),
                params=tuple(sorted(params.items())),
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
            {key: torch.tensor(value) for key, value in state.items()},
            strict=task.strict,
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
        checkpoint_model = str(checkpoint.model or "").strip().lower()
        if not checkpoint_model or checkpoint_model != self.spec.model:
            return None  # never report a loss measured on an unlabeled or wrong family
        task = self._eval_task()
        total = task.manifest.total
        # Shard-range rounds zero-pad the shared vector beyond the model
        # size; the model's coordinates are the leading ``total`` entries
        # (same convention as the worker's global pull).
        if (
            len(checkpoint.accumulated_delta) < total
            or len(checkpoint.round_delta) < total
        ):
            return None
        base = task.base_vector
        proposed = [base[i] + float(checkpoint.accumulated_delta[i]) for i in range(total)]
        previous = [proposed[i] - float(checkpoint.round_delta[i]) for i in range(total)]
        if any(not math.isfinite(v) for v in proposed) or any(
            not math.isfinite(v) for v in previous
        ):
            return None

        loss_previous = self._mean_loss(task, previous)
        loss_proposed = self._mean_loss(task, proposed)
        if not (math.isfinite(loss_previous) and math.isfinite(loss_proposed)):
            return None
        scaled_delta = (loss_previous - loss_proposed) * 1000.0
        if not math.isfinite(scaled_delta):
            return None
        delta_milli = int(round(scaled_delta))
        delta_milli = max(-_MAX_REPORT_MILLI, min(_MAX_REPORT_MILLI, delta_milli))
        return delta_milli, self.spec.hash()
