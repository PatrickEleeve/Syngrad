from __future__ import annotations

import math
from dataclasses import dataclass
from typing import Any, Callable

try:
    import torch
    import torch.nn as nn
except ImportError:  # pragma: no cover - exercised when torch is unavailable
    torch = None
    nn = None


@dataclass(slots=True)
class TrainResult:
    """Result of a local training run."""

    gradient_norm: float
    loss: float
    num_samples: int
    num_steps: int


@dataclass(slots=True)
class TrainerConfig:
    """Configuration for :class:`LocalTrainer`."""

    max_grad_norm: float | None = None
    """If set, gradients are clipped to this L2 norm before each optimizer step."""

    log_interval: int = 0
    """If > 0, log loss every *log_interval* steps (via the optional *log_fn*)."""


class LocalTrainer:
    """Runs local SGD training steps on any :class:`torch.nn.Module`.

    This is a model-agnostic training loop used by FL workers to perform
    their assigned local training steps within a single FL-PoW epoch.

    Parameters
    ----------
    model:
        Any ``nn.Module``.  The trainer does not modify the model
        architecture; it only calls ``forward`` / ``backward`` /
        ``optimizer.step``.
    optimizer:
        A PyTorch optimizer already wrapping ``model.parameters()``.
    data_loader:
        An iterable that yields batches.  Each batch must be acceptable
        by the *loss_fn* together with the model's output.
    loss_fn:
        A callable ``(model_output, batch) -> scalar_loss``.  The
        default expects the batch to be a dict with a ``"labels"`` key
        and the model output to be a tensor (or an object with a
        ``.loss`` attribute, a la HuggingFace).
    config:
        Optional :class:`TrainerConfig`.
    log_fn:
        Optional logging callback ``(step, loss) -> None``.
    transcript_recorder:
        Optional :class:`~flchain_fl.pott.TranscriptRecorder`.  When set,
        every step appends a leaf binding the parameter state and the
        **optimizer** state before the step to the parameter state after it
        (docs/FLPOW_SECURITY.md S1).  Recording costs two extra state
        flattens per step, so it stays opt-in.
    """

    def __init__(
        self,
        model: nn.Module,
        optimizer: torch.optim.Optimizer,
        data_loader: Any,
        loss_fn: Callable[..., torch.Tensor] | None = None,
        config: TrainerConfig | None = None,
        log_fn: Callable[[int, float], None] | None = None,
        transcript_recorder: Any = None,
    ) -> None:
        self.model = model
        self.optimizer = optimizer
        self.data_loader = data_loader
        self.loss_fn = loss_fn or self._default_loss_fn
        self.config = config or TrainerConfig()
        self.log_fn = log_fn
        self.transcript_recorder = transcript_recorder

    # ------------------------------------------------------------------
    # Default loss function
    # ------------------------------------------------------------------

    @staticmethod
    def _default_loss_fn(output: Any, batch: Any) -> torch.Tensor:
        """Fallback loss function.

        Handles two common patterns:
        1.  ``output`` has a ``.loss`` attribute (HuggingFace-style).
        2.  ``batch`` is a dict with ``"labels"`` and ``output`` is a
            raw logits tensor -- uses cross-entropy.
        """
        _require_torch()
        if hasattr(output, "loss") and output.loss is not None:
            return output.loss

        if isinstance(batch, dict) and "labels" in batch:
            labels = batch["labels"]
            if isinstance(output, torch.Tensor):
                return nn.functional.cross_entropy(
                    output.view(-1, output.size(-1)), labels.view(-1)
                )

        # Last resort: assume output is already a scalar loss.
        if isinstance(output, torch.Tensor) and output.dim() == 0:
            return output

        raise TypeError(
            "Cannot determine loss from model output and batch. "
            "Provide a custom loss_fn to LocalTrainer."
        )

    # ------------------------------------------------------------------
    # Gradient norm computation
    # ------------------------------------------------------------------

    @staticmethod
    def compute_gradient_norm(model: nn.Module) -> float:
        """Compute the total L2 norm of all parameter gradients.

        Parameters without a gradient (frozen / not yet computed) are
        silently skipped.

        Returns 0.0 if no gradients are present.
        """
        _require_torch()
        total_sq = 0.0
        for param in model.parameters():
            if param.grad is not None:
                total_sq += param.grad.data.norm(2).item() ** 2
        return math.sqrt(total_sq)

    # ------------------------------------------------------------------
    # Training loop
    # ------------------------------------------------------------------

    def train_steps(self, num_steps: int) -> TrainResult:
        """Run *num_steps* SGD steps and return a :class:`TrainResult`.

        The data loader is cycled as many times as needed to reach
        *num_steps*.  If *num_steps* is 0 or negative, no training is
        performed and a zero-valued result is returned.

        Gradient clipping (if configured) is applied before the
        optimizer step.
        """
        _require_torch()
        if num_steps <= 0:
            return TrainResult(gradient_norm=0.0, loss=0.0, num_samples=0, num_steps=0)

        self.model.train()
        device = next(self.model.parameters()).device

        total_loss = 0.0
        total_samples = 0
        total_grad_norm = 0.0
        steps_done = 0

        data_iter = iter(self.data_loader)

        while steps_done < num_steps:
            # Fetch next batch, cycling the data loader if exhausted.
            try:
                batch = next(data_iter)
            except StopIteration:
                data_iter = iter(self.data_loader)
                try:
                    batch = next(data_iter)
                except StopIteration:
                    # Data loader is empty -- nothing to train on. MED-10: fail
                    # loudly instead of returning a zero-sample "success" that
                    # the worker would commit (or retry forever) while silently
                    # wasting the round and the DP budget.
                    raise RuntimeError(
                        "data loader is empty: cannot perform the requested "
                        f"{num_steps} training steps"
                    ) from None

            # Move tensors to model device if batch is a dict of tensors.
            if isinstance(batch, dict):
                batch = {
                    k: v.to(device) if isinstance(v, torch.Tensor) else v
                    for k, v in batch.items()
                }
                batch_size = self._infer_batch_size_from_dict(batch)
            elif isinstance(batch, (list, tuple)):
                batch_size = len(batch[0]) if len(batch) > 0 and hasattr(batch[0], "__len__") else 1
            elif isinstance(batch, torch.Tensor):
                batch = batch.to(device)
                batch_size = batch.size(0)
            else:
                batch_size = 1

            # PoTT: snapshot BEFORE the step. Both states are needed — for
            # SGD-with-momentum (mnist-cnn) and AdamW (lora) the transition
            # theta_{i-1} -> theta_i is not reproducible from parameters
            # alone, so an auditor without the optimizer state cannot
            # re-execute the step at all.
            state_before = optimizer_before = None
            batch_indices = None
            if self.transcript_recorder is not None:
                state_before = self.flatten_parameters(self.model)
                optimizer_before = self.flatten_optimizer_state(self.optimizer)
                indices_for_step = getattr(self.data_loader, "indices_for_step", None)
                if callable(indices_for_step):
                    batch_indices = indices_for_step(steps_done)

            # Forward
            self.optimizer.zero_grad()
            output = self.model(batch) if not isinstance(batch, dict) else self.model(**batch)
            loss = self.loss_fn(output, batch)

            # Backward
            loss.backward()

            # Gradient clipping
            if self.config.max_grad_norm is not None:
                nn.utils.clip_grad_norm_(
                    self.model.parameters(), self.config.max_grad_norm
                )

            step_grad_norm = self.compute_gradient_norm(self.model)
            total_grad_norm += step_grad_norm

            # Step
            self.optimizer.step()

            if self.transcript_recorder is not None:
                from .pott import quantize_norm

                self.transcript_recorder.record_step(
                    index=steps_done,
                    state_before=state_before,
                    optimizer_before=optimizer_before,
                    state_after=self.flatten_parameters(self.model),
                    grad_norm_quantized=quantize_norm(
                        step_grad_norm,
                        scale_log2=self.transcript_recorder.transcript.scale_log2,
                    ),
                    batch_indices=batch_indices,
                )

            step_loss = loss.item()
            total_loss += step_loss * batch_size
            total_samples += batch_size
            steps_done += 1

            if self.log_fn and self.config.log_interval > 0 and steps_done % self.config.log_interval == 0:
                self.log_fn(steps_done, step_loss)

        # Bind the public round statistic to all completed work, rather than
        # allowing the final batch alone to determine the committed norm.
        gradient_norm = total_grad_norm / steps_done

        avg_loss = total_loss / total_samples if total_samples > 0 else 0.0

        return TrainResult(
            gradient_norm=gradient_norm,
            loss=avg_loss,
            num_samples=total_samples,
            num_steps=steps_done,
        )

    # ------------------------------------------------------------------
    # Helpers
    # ------------------------------------------------------------------

    @staticmethod
    def flatten_parameters(model: nn.Module) -> list[float]:
        """Model parameters as one flat vector, in `named_parameters` order.

        Order is the binding: an auditor rebuilding `state_hash` must walk the
        same parameters in the same sequence. `named_parameters()` is
        registration-ordered and stable for a fixed architecture, which
        `model_root` already pins.
        """
        _require_torch()
        flat: list[float] = []
        for _name, param in model.named_parameters():
            flat.extend(param.detach().reshape(-1).tolist())
        return flat

    @staticmethod
    def flatten_optimizer_state(optimizer: torch.optim.Optimizer) -> list[float]:
        """Optimizer state as one flat vector, in parameter order.

        Without this an audit of `mnist-cnn` (SGD with momentum) or `lora`
        (AdamW) cannot re-execute a single step: the transition depends on
        buffers that live here, not in the parameters.

        Empty before the first step — every optimizer creates its buffers
        lazily — which is correct, not a gap: at step 0 there is no prior
        state, and `state_hash([])` is a well-defined value.

        Per-parameter entries are emitted with their keys sorted so the
        encoding does not depend on dict insertion order, and non-tensor
        scalars (AdamW's `step`) are included because they change the update.
        Each stateful parameter is prefixed with its position, so which
        parameters carried state is recoverable from the flattening rather
        than inferred from its length.
        """
        _require_torch()
        flat: list[float] = []
        position = 0
        for group in optimizer.param_groups:
            for param in group["params"]:
                state = optimizer.state.get(param)
                position += 1
                if not state:
                    continue
                flat.append(float(position))
                for key in sorted(state, key=str):
                    value = state[key]
                    if isinstance(value, torch.Tensor):
                        flat.extend(value.detach().reshape(-1).tolist())
                    elif isinstance(value, (int, float)):
                        flat.append(float(value))
        return flat

    @staticmethod
    def _infer_batch_size_from_dict(batch: dict[str, Any]) -> int:
        """Try to infer batch size from a dict batch."""
        _require_torch()
        for v in batch.values():
            if isinstance(v, torch.Tensor) and v.dim() > 0:
                return v.size(0)
        return 1


def _require_torch() -> None:
    if torch is None or nn is None:
        raise ImportError(
            "PyTorch is required for flchain_fl.trainer. Install it with: pip install torch"
        )
