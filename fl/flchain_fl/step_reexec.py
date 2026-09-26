"""Single-step re-execution for the P2b transcript audit.

Rebuilds the worker's model + optimizer from the task's declared
architecture, loads the *revealed* `θ_{i-1}` and `optimizer_{i-1}` into it,
runs exactly one forward/backward/step on the revealed batch, and hands back
the resulting parameter vector for the auditor's tolerance comparison.

**Cost is the entire point.** One step, not `k` — with `k = 500, m = 3` an
audit costs 0.6% of the round it audits, which is what makes a high audit
rate affordable at all (S8). A verifier that re-ran the whole round would
cost as much as the work it is checking, and the economics would never close.

Two things this module must get exactly right or the audit produces false
positives on honest workers:

* **Flatten order must match the worker's.** `LocalTrainer.flatten_parameters`
  walks `named_parameters()`; loading has to walk the same sequence, which is
  what `_load_flat` does. A mismatch is not a subtle bias — every coordinate
  lands in the wrong tensor.
* **The optimizer's buffers must be restored, not re-initialised.** For
  SGD-with-momentum and AdamW the update depends on state the reveal carries
  precisely because it is not recoverable from the parameters. Silently
  starting from a fresh optimizer would make every honest audited step look
  like a mismatch.
"""

from __future__ import annotations

from typing import Any, Sequence

__all__ = ["TorchStepReexecutor"]


class TorchStepReexecutor:
    """Re-executes one training step of a known model family.

    `model_factory()` must return a `(model, optimizer, loss_fn)` triple whose
    architecture matches what the worker committed as `model_root`. In the
    daemon this is the same `model_zoo.build_trainer` the worker uses, so the
    auditor and the audited run identical code — the difference is which
    states go in, not which model.
    """

    def __init__(self, model_factory: Any) -> None:
        self._factory = model_factory

    def step(
        self,
        *,
        state_before: Sequence[float],
        optimizer_before: Sequence[float],
        batch: Sequence[Any],
        hyper_params: dict[str, Any],
    ) -> list[float] | None:
        import torch

        model, optimizer, loss_fn = self._factory()
        _load_flat(model, state_before)
        _prime_optimizer_state(model, optimizer, optimizer_before)

        collated = _collate(batch)
        parameter = next(model.parameters(), None)
        if parameter is not None:
            collated = _move_to_device(collated, parameter.device)
        optimizer.zero_grad()
        output = model(**collated) if isinstance(collated, dict) else model(collated)
        loss = loss_fn(output, collated)
        loss.backward()

        clip_norm = float(hyper_params.get("clip_norm", 0.0) or 0.0)
        if clip_norm > 0:
            torch.nn.utils.clip_grad_norm_(model.parameters(), clip_norm)
        optimizer.step()

        from .trainer import LocalTrainer

        return LocalTrainer.flatten_parameters(model)

    def parameter_layouts(self) -> dict[str, Any]:
        """This verifier's own model layout, for the ADR 0045 update binding.

        Derived from the rebuilt architecture, never from the reveal: the
        mapping between update and state coordinates must not be something
        the audited worker gets to describe.
        """
        from .update_binding import model_layouts

        model, _optimizer, _loss_fn = self._factory()
        return model_layouts(model)


def _move_to_device(value: Any, device: Any) -> Any:
    """Recursively place a revealed batch on the reconstructed model device."""
    import torch

    if isinstance(value, torch.Tensor):
        return value.to(device)
    if isinstance(value, dict):
        return {key: _move_to_device(item, device) for key, item in value.items()}
    if isinstance(value, list):
        return [_move_to_device(item, device) for item in value]
    if isinstance(value, tuple):
        return tuple(_move_to_device(item, device) for item in value)
    return value


def _load_flat(model: Any, flat: Sequence[float]) -> None:
    """Write `flat` into the model in `named_parameters()` order.

    Same walk as `LocalTrainer.flatten_parameters`. A length mismatch raises
    rather than silently truncating: loading a partial state would produce a
    confident wrong answer, which in an audit means slashing an honest worker.
    """
    import torch

    values = [float(v) for v in flat]
    cursor = 0
    with torch.no_grad():
        for _name, param in model.named_parameters():
            count = param.numel()
            if cursor + count > len(values):
                raise ValueError(
                    f"revealed state has {len(values)} values but the model needs "
                    f"at least {cursor + count}"
                )
            chunk = torch.tensor(
                values[cursor : cursor + count], dtype=param.dtype
            ).reshape(param.shape)
            param.copy_(chunk)
            cursor += count
    if cursor != len(values):
        raise ValueError(
            f"revealed state has {len(values)} values but the model holds {cursor}"
        )


def _prime_optimizer_state(model: Any, optimizer: Any, flat: Sequence[float]) -> None:
    """Restore the optimizer's per-parameter buffers from the reveal.

    Layout mirrors `LocalTrainer.flatten_optimizer_state`: for each parameter
    that carried state, a 1-based position marker followed by that
    parameter's entries with their keys sorted, tensors flattened, scalars as
    single values.

    An EMPTY vector is the legitimate step-0 case — the optimizer had no
    buffers yet — and must leave the optimizer untouched rather than raise.
    """
    import torch

    values = [float(v) for v in flat]
    if not values:
        return

    params = [param for group in optimizer.param_groups for param in group["params"]]
    # The worker's own step created these buffers by running an update; the
    # auditor has to materialise the same keys before it can fill them, and
    # the only way to learn the key set for an arbitrary optimizer is to let
    # it take one throwaway step.
    _materialise_state(model, optimizer)

    cursor = 0
    while cursor < len(values):
        position = int(round(values[cursor]))
        cursor += 1
        if not 1 <= position <= len(params):
            raise ValueError(f"optimizer state names parameter {position}, out of range")
        param = params[position - 1]
        state = optimizer.state.get(param)
        if not state:
            raise ValueError(
                f"parameter {position} carries state in the reveal but this "
                "optimizer created none for it"
            )
        with torch.no_grad():
            for key in sorted(state, key=str):
                entry = state[key]
                if isinstance(entry, torch.Tensor):
                    count = entry.numel()
                    if cursor + count > len(values):
                        raise ValueError("optimizer state is shorter than the layout")
                    entry.copy_(
                        torch.tensor(
                            values[cursor : cursor + count], dtype=entry.dtype
                        ).reshape(entry.shape)
                    )
                    cursor += count
                elif isinstance(entry, (int, float)):
                    if cursor >= len(values):
                        raise ValueError("optimizer state is shorter than the layout")
                    state[key] = type(entry)(values[cursor])
                    cursor += 1


def _materialise_state(model: Any, optimizer: Any) -> None:
    """Create the optimizer's lazily-allocated buffers without moving θ.

    Runs one zero-gradient step — which allocates the buffers — then restores
    the parameters. `optimizer.step()` with all-zero grads still perturbs θ
    for optimizers with weight decay or bias correction, so the snapshot and
    restore are not optional.
    """
    import torch

    snapshot = [param.detach().clone() for param in model.parameters()]
    for param in model.parameters():
        param.grad = torch.zeros_like(param)
    optimizer.step()
    with torch.no_grad():
        for param, saved in zip(model.parameters(), snapshot):
            param.copy_(saved)
    optimizer.zero_grad()


def _collate(batch: Sequence[Any]) -> Any:
    """Stack revealed records the way the worker's loader did."""
    from .data_loader import _default_collate

    return _default_collate(list(batch))
