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
    """Result of a local training run.

    ``gradient_norm`` is the arithmetic mean of the post-clipping gradient L2
    norm for each completed optimizer step. It is not sample-weighted and, once
    reported by a worker, is untrusted telemetry rather than training proof.
    """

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

    def __post_init__(self) -> None:
        if self.max_grad_norm is not None:
            if isinstance(self.max_grad_norm, bool) or not isinstance(
                self.max_grad_norm, (int, float)
            ):
                raise ValueError("max_grad_norm must be a positive finite value")
            try:
                self.max_grad_norm = float(self.max_grad_norm)
            except (OverflowError, TypeError, ValueError) as exc:
                raise ValueError(
                    "max_grad_norm must be a positive finite value"
                ) from exc
            if not math.isfinite(self.max_grad_norm) or self.max_grad_norm <= 0.0:
                raise ValueError("max_grad_norm must be a positive finite value")
        if (
            isinstance(self.log_interval, bool)
            or not isinstance(self.log_interval, int)
            or self.log_interval < 0
        ):
            raise ValueError("log_interval must be a non-negative integer")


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
        for name, param in model.named_parameters():
            if param.grad is not None:
                grad = param.grad.detach()
                finite_values = grad.coalesce().values() if grad.is_sparse else grad
                if not torch.isfinite(finite_values).all().item():
                    raise FloatingPointError(
                        f"gradient for parameter {name!r} is not finite"
                    )
                component_norm = finite_values.norm(2).item()
                if not math.isfinite(component_norm):
                    raise FloatingPointError(
                        f"gradient norm for parameter {name!r} is not finite"
                    )
                total_sq += component_norm**2
        norm = math.sqrt(total_sq)
        if not math.isfinite(norm):
            raise FloatingPointError("total gradient norm is not finite")
        return norm

    # ------------------------------------------------------------------
    # Training loop
    # ------------------------------------------------------------------

    def train_steps(self, num_steps: int) -> TrainResult:
        """Run *num_steps* SGD steps and return a :class:`TrainResult`.

        The data loader is cycled as many times as needed to reach
        *num_steps*. If *num_steps* is 0, no training is performed and a
        zero-valued result is returned. Negative values, non-integers, and
        values outside the protocol uint32 range are rejected.

        Gradient clipping (if configured) is applied before the
        optimizer step.
        """
        _require_torch()
        if (
            isinstance(num_steps, bool)
            or not isinstance(num_steps, int)
            or num_steps < 0
            or num_steps > (1 << 32) - 1
        ):
            raise ValueError("num_steps must be a uint32 integer")
        if num_steps == 0:
            return TrainResult(gradient_norm=0.0, loss=0.0, num_samples=0, num_steps=0)

        self.model.train()
        first_parameter = next(self.model.parameters(), None)
        if first_parameter is None:
            raise ValueError("model must have at least one trainable parameter")
        device = first_parameter.device

        total_loss = 0.0
        total_samples = 0
        total_grad_norm = 0.0
        steps_done = 0

        data_iter = iter(self.data_loader)
        #: PoTT v4 (ADR 0052) records trainable parameters only and the
        #: optimizer state in its typed, lossless layout. The committed hyper
        #: params decide, so recorder wrappers cannot silently fall back.
        pott_v4 = (
            self.transcript_recorder is not None
            and int(
                self.transcript_recorder.transcript.hyper_params.get("pott_version", 1)
            )
            >= 4
        )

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

            # Move tensors to model device for dict/list/tuple/tensor batches.
            if isinstance(batch, dict):
                batch = _move_batch_to_device(batch, device)
                batch_size = self._infer_batch_size_from_dict(batch)
            elif isinstance(batch, (list, tuple)):
                batch = _move_batch_to_device(batch, device)
                batch_size = (
                    len(batch[0])
                    if len(batch) > 0 and hasattr(batch[0], "__len__")
                    else 1
                )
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
                state_before = self.flatten_parameters(
                    self.model, trainable_only=pott_v4
                )
                optimizer_before = self.flatten_optimizer_state(
                    self.optimizer, typed=pott_v4
                )
                indices_for_step = getattr(self.data_loader, "indices_for_step", None)
                if callable(indices_for_step):
                    batch_indices = indices_for_step(steps_done)

            # Forward
            self.optimizer.zero_grad()
            output = (
                self.model(batch)
                if not isinstance(batch, dict)
                else self.model(**batch)
            )
            loss = self.loss_fn(output, batch)
            if not isinstance(loss, torch.Tensor):
                raise TypeError("loss_fn must return a torch.Tensor")
            if loss.ndim != 0:
                raise ValueError("loss_fn must return a scalar tensor")
            if not torch.isfinite(loss.detach()).all().item():
                raise FloatingPointError("training loss is not finite")

            # Backward
            loss.backward()
            # Reject a failed backward pass before clipping can turn an
            # infinite total norm into an apparently bounded value.
            self.compute_gradient_norm(self.model)

            # Gradient clipping
            if self.config.max_grad_norm is not None:
                nn.utils.clip_grad_norm_(
                    self.model.parameters(),
                    self.config.max_grad_norm,
                    error_if_nonfinite=True,
                )

            step_grad_norm = self.compute_gradient_norm(self.model)
            total_grad_norm += step_grad_norm

            # Step
            self.optimizer.step()
            self._ensure_finite_parameters(self.model)
            self._ensure_finite_optimizer_state(self.optimizer)

            if self.transcript_recorder is not None:
                from .pott import quantize_norm

                self.transcript_recorder.record_step(
                    index=steps_done,
                    state_before=state_before,
                    optimizer_before=optimizer_before,
                    state_after=self.flatten_parameters(
                        self.model, trainable_only=pott_v4
                    ),
                    grad_norm_quantized=quantize_norm(
                        step_grad_norm,
                        scale_log2=self.transcript_recorder.transcript.scale_log2,
                    ),
                    batch_indices=batch_indices,
                )

            step_loss = float(loss.detach().item())
            total_loss += step_loss * batch_size
            total_samples += batch_size
            steps_done += 1

            if (
                self.log_fn
                and self.config.log_interval > 0
                and steps_done % self.config.log_interval == 0
            ):
                self.log_fn(steps_done, step_loss)

        # Bind the public round statistic to all completed work, rather than
        # allowing the final batch alone to determine the committed norm.
        gradient_norm = total_grad_norm / steps_done

        avg_loss = total_loss / total_samples if total_samples > 0 else 0.0
        if not math.isfinite(gradient_norm):
            raise FloatingPointError("mean per-step gradient norm is not finite")
        if not math.isfinite(avg_loss):
            raise FloatingPointError("average training loss is not finite")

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
    def _ensure_finite_parameters(model: nn.Module) -> None:
        """Fail immediately if an optimizer step corrupts model state."""
        _require_torch()
        for name, value in model.state_dict().items():
            detached = value.detach()
            if (detached.is_floating_point() or detached.is_complex()) and not (
                torch.isfinite(detached).all().item()
            ):
                raise FloatingPointError(
                    f"model state {name!r} is not finite after optimizer step"
                )

    @staticmethod
    def _ensure_finite_optimizer_state(optimizer: Any) -> None:
        """Reject non-finite momentum/moment state before the next step."""
        _require_torch()

        def visit(value: Any, path: str) -> None:
            if isinstance(value, torch.Tensor):
                detached = value.detach()
                if (detached.is_floating_point() or detached.is_complex()) and not (
                    torch.isfinite(detached).all().item()
                ):
                    raise FloatingPointError(
                        f"optimizer state {path!r} is not finite after optimizer step"
                    )
                return
            if isinstance(value, float) and not math.isfinite(value):
                raise FloatingPointError(
                    f"optimizer state {path!r} is not finite after optimizer step"
                )
            if isinstance(value, dict):
                for key, nested in value.items():
                    visit(nested, f"{path}.{key}")
            elif isinstance(value, (list, tuple)):
                for index, nested in enumerate(value):
                    visit(nested, f"{path}[{index}]")

        for index, state in enumerate(optimizer.state.values()):
            visit(state, f"parameter[{index}]")

    @staticmethod
    def flatten_parameters(
        model: nn.Module, *, trainable_only: bool = False
    ) -> list[float]:
        """Model parameters as one flat vector, in `named_parameters` order.

        Order is the binding: an auditor rebuilding `state_hash` must walk the
        same parameters in the same sequence. `named_parameters()` is
        registration-ordered and stable for a fixed architecture, which
        `model_root` already pins.

        `trainable_only` (PoTT v4, ADR 0052) skips `requires_grad=False`
        parameters, keeping the same order for the rest. A frozen LoRA base
        is bound once per round by `frozen_parameters_root` instead of being
        copied into every step's state.
        """
        _require_torch()
        flat: list[float] = []
        for _name, param in model.named_parameters():
            if trainable_only and not param.requires_grad:
                continue
            flat.extend(param.detach().reshape(-1).tolist())
        return flat

    @staticmethod
    def frozen_parameters_root(model: nn.Module) -> bytes:
        """`frozen_root` of the model's `requires_grad=False` parameters.

        SHA-256 over each frozen parameter's name, dtype, shape and raw
        storage bytes, sorted by name (ADR 0052). A model with nothing frozen
        has a well-defined root too.
        """
        _require_torch()
        from .pott import frozen_root_digest

        frozen = sorted(
            (name, param)
            for name, param in model.named_parameters()
            if not param.requires_grad
        )
        return frozen_root_digest(
            (
                name,
                str(param.dtype),
                tuple(param.shape),
                _raw_storage_bytes(param),
            )
            for name, param in frozen
        )

    @staticmethod
    def flatten_optimizer_state(
        optimizer: torch.optim.Optimizer, *, typed: bool = False
    ) -> list[float]:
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

        `typed` (PoTT v4, ADR 0052) makes the layout self-describing so it can
        be hashed losslessly without the model: each stateful parameter is
        `position, entry_count`, and each entry `tag, length, values...`,
        where the tag names the stored dtype (`pott.OPTIMIZER_TAG_*`) and a
        `step` counter is an exact u64.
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
                if typed:
                    entries = [
                        (key, state[key])
                        for key in sorted(state, key=str)
                        if isinstance(state[key], (torch.Tensor, int, float))
                    ]
                    flat.append(float(len(entries)))
                    for key, value in entries:
                        tag, values = _typed_optimizer_entry(str(key), value)
                        flat.append(float(tag))
                        flat.append(float(len(values)))
                        flat.extend(values)
                    continue
                for key in sorted(state, key=str):
                    value = state[key]
                    if isinstance(value, torch.Tensor):
                        if value.dtype == torch.bool:
                            raise TypeError(f"optimizer state {key!r} is a bool tensor")
                        flat.extend(value.detach().reshape(-1).tolist())
                    elif isinstance(value, bool):
                        raise TypeError(f"optimizer state {key!r} is a bool")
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


def _move_batch_to_device(obj: Any, device: Any) -> Any:
    """Recursively move tensors inside dict/list/tuple batches to `device`."""
    if isinstance(obj, torch.Tensor):
        return obj.to(device)
    if isinstance(obj, dict):
        return {k: _move_batch_to_device(v, device) for k, v in obj.items()}
    if isinstance(obj, list):
        return [_move_batch_to_device(item, device) for item in obj]
    if isinstance(obj, tuple):
        moved = (_move_batch_to_device(item, device) for item in obj)
        return type(obj)(*moved) if hasattr(obj, "_fields") else tuple(moved)
    return obj


def _raw_storage_bytes(tensor: Any) -> bytes:
    """The tensor's values as raw native-endian bytes, without numpy.

    A fresh contiguous CPU clone owns exactly `numel · element_size` bytes
    from its data pointer; one memcpy reads them (iterating the storage in
    Python costs microseconds per byte, hours for a 1B base).
    """
    import ctypes

    owned = tensor.detach().cpu().clone(memory_format=torch.contiguous_format)
    nbytes = owned.numel() * owned.element_size()
    if nbytes == 0:
        return b""
    return ctypes.string_at(owned.data_ptr(), nbytes)


def _typed_optimizer_entry(key: str, value: Any) -> tuple[int, list[float]]:
    """`(tag, values)` of one optimizer-state entry in the v4 layout."""
    from .pott import (
        OPTIMIZER_TAG_BF16,
        OPTIMIZER_TAG_F16,
        OPTIMIZER_TAG_F32,
        OPTIMIZER_TAG_F64,
        OPTIMIZER_TAG_U64,
    )

    if isinstance(value, torch.Tensor):
        values = value.detach().reshape(-1).tolist()
        if key == "step":
            return OPTIMIZER_TAG_U64, [float(v) for v in values]
        tags = {
            torch.float32: OPTIMIZER_TAG_F32,
            torch.bfloat16: OPTIMIZER_TAG_BF16,
            torch.float16: OPTIMIZER_TAG_F16,
            torch.float64: OPTIMIZER_TAG_F64,
        }
        tag = tags.get(value.dtype)
        if tag is None:
            raise TypeError(
                f"optimizer state {key!r} has dtype {value.dtype}, which PoTT v4 "
                "cannot encode losslessly"
            )
        return tag, [float(v) for v in values]
    if isinstance(value, bool):
        raise TypeError(f"optimizer state {key!r} is a bool")
    if isinstance(value, int) or key == "step":
        return OPTIMIZER_TAG_U64, [float(value)]
    return OPTIMIZER_TAG_F64, [float(value)]


def _require_torch() -> None:
    if torch is None or nn is None:
        raise ImportError(
            "PyTorch is required for flchain_fl.trainer. Install it with: pip install torch"
        )
