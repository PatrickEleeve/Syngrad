"""Single-step re-execution for the P2b transcript audit.

Rebuilds the worker's model + optimizer from the task's declared
architecture, loads the *revealed* `θ_{i-1}` and `optimizer_{i-1}` into it,
runs exactly one forward/backward/step on the revealed batch, and hands back
the resulting parameter vector (and, for PoTT v3, the optimizer state) for
the auditor's tolerance comparison.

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

__all__ = [
    "MAX_TIE_BRANCHES",
    "MAX_TIE_WINDOWS",
    "TIE_RELATIVE_GAP",
    "TieOverflowError",
    "TorchStepReexecutor",
]

#: A max-pool window is a *near-tie* when its runner-up is within this
#: fraction of the winner (2^-20, about 8 float32 ulps). Hosts with different
#: SIMD kernels (AVX-512 vs AVX2) sum convolutions in different orders, so a
#: window this close can pick a different winner on each host. That routes the
#: gradient to a different position and moves the parameters by a
#: learning-rate-sized amount, not a rounding-sized one: the first fleet
#: calibration saw exactly one such window (gap 1.3e-8) produce a 2.3e-4
#: deviation, against 1.8e-7 for every other step.
TIE_RELATIVE_GAP = 2.0**-20

#: Re-executing every winner assignment costs one step per combination of
#: near-tied positions. Honest steps almost never have more than one tied
#: window. Beyond this cap the honest branch cannot be determined, so the
#: step raises `TieOverflowError` (see there for how the auditor keeps that
#: from becoming an abstention a worker can buy).
MAX_TIE_WINDOWS = 4
MAX_TIE_BRANCHES = 16


class TieOverflowError(RuntimeError):
    """More near-tied max-pool branches than the auditor will enumerate.

    A max-pool winner decides only where the gradient flows *into* the pool,
    so the branch choice can move only parameters upstream of a tied pool.
    ``routed[i]`` is True for exactly those coordinates. Everything else in
    ``primary`` is branch-independent and still has to match: a worker that
    fabricated its step fails there, so a degenerate all-ties model cannot
    turn an audit into an abstention without doing the work.
    """

    def __init__(self, message: str, *, primary: list[float], routed: list[bool]):
        super().__init__(message)
        self.primary = primary
        self.routed = routed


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
        return self._run(state_before, optimizer_before, batch, hyper_params)

    @staticmethod
    def _execute(
        model: Any,
        optimizer: Any,
        loss_fn: Any,
        state_before: Sequence[float],
        optimizer_before: Sequence[float],
        batch: Sequence[Any],
        hyper_params: dict[str, Any],
        with_optimizer: bool = False,
    ) -> Any:
        import torch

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

        parameters = LocalTrainer.flatten_parameters(model)
        if with_optimizer:
            return (
                parameters,
                LocalTrainer.flatten_optimizer_state(optimizer),
                _optimizer_markers(optimizer),
            )
        return parameters

    def step_candidates(
        self,
        *,
        state_before: Sequence[float],
        optimizer_before: Sequence[float],
        batch: Sequence[Any],
        hyper_params: dict[str, Any],
    ) -> list[list[float]]:
        """Every honest parameter result of this step, primary first."""
        return [
            parameters
            for parameters, *_optimizer in self.step_candidates_with_optimizer(
                state_before=state_before,
                optimizer_before=optimizer_before,
                batch=batch,
                hyper_params=hyper_params,
            )
        ]

    def step_candidates_with_optimizer(
        self,
        *,
        state_before: Sequence[float],
        optimizer_before: Sequence[float],
        batch: Sequence[Any],
        hyper_params: dict[str, Any],
    ) -> list[tuple[list[float], list[float], tuple[int, ...]]]:
        """Every honest `(θ_i, o_i, markers)` result of this step, primary first.

        `markers` are the indices of `o_i` that hold parameter-position
        markers rather than buffer values. They encode the layout, so the
        auditor compares them exactly instead of within a tolerance.

        The optimizer state comes from the same execution as the parameters,
        so a near-tie branch (ADR 0048) yields one consistent pair: a worker
        cannot take θ from one branch and the momentum from another (ADR 0049).

        A max-pool window whose top two inputs are within `TIE_RELATIVE_GAP`
        has no host-independent winner. This re-executes the step once per
        winner assignment of those windows; an honest worker's state matches
        one of them. Each candidate is a genuine execution of the revealed
        step, so accepting the closest one lets a worker choose only among
        honest outcomes: a skipped or fabricated step matches none of them.
        """
        import itertools

        ties: list[tuple[int, int, tuple[int, ...]]] = []
        primary = self._run(
            state_before,
            optimizer_before,
            batch,
            hyper_params,
            record_ties=ties,
            with_optimizer=True,
        )
        if primary is None or not ties:
            return [] if primary is None else [primary]
        branches = 1
        for _layer, _window, positions in ties:
            branches *= len(positions)
        if len(ties) > MAX_TIE_WINDOWS or branches > MAX_TIE_BRANCHES:
            raise TieOverflowError(
                f"{len(ties)} near-tied max-pool windows ({branches} branches) "
                f"exceed the replay cap of {MAX_TIE_WINDOWS} windows / "
                f"{MAX_TIE_BRANCHES} branches",
                primary=primary[0],
                routed=self._routed_mask(
                    state_before, batch, sorted({layer for layer, *_ in ties})
                ),
            )
        # Force every combination of tied winners. Which position the pool
        # itself picks on a tie is an implementation detail, so the primary
        # run is kept as well rather than assumed to be one of the forced ones.
        candidates = [primary]
        for winners in itertools.product(*(positions for *_, positions in ties)):
            forced = [
                (layer, window, winner)
                for (layer, window, _positions), winner in zip(ties, winners, strict=True)
            ]
            candidate = self._run(
                state_before,
                optimizer_before,
                batch,
                hyper_params,
                flips=forced,
                with_optimizer=True,
            )
            if candidate is not None:
                candidates.append(candidate)
        return candidates

    def _run(
        self,
        state_before: Sequence[float],
        optimizer_before: Sequence[float],
        batch: Sequence[Any],
        hyper_params: dict[str, Any],
        *,
        record_ties: list[tuple[int, int, tuple[int, ...]]] | None = None,
        flips: Sequence[tuple[int, int, int]] = (),
        with_optimizer: bool = False,
    ) -> Any:
        import torch

        model, optimizer, loss_fn = self._factory()
        pools = [
            module
            for module in model.modules()
            if isinstance(module, torch.nn.MaxPool2d) and _tileable(module)
        ]
        handles = []
        for layer, pool in enumerate(pools):
            if record_ties is not None:
                handles.append(
                    pool.register_forward_pre_hook(
                        _tie_recorder(layer, pool, record_ties)
                    )
                )
            layer_flips = [(window, runner) for (lyr, window, runner) in flips if lyr == layer]
            if layer_flips:
                handles.append(
                    pool.register_forward_pre_hook(_tie_flipper(pool, layer_flips))
                )
        try:
            return self._execute(
                model,
                optimizer,
                loss_fn,
                state_before,
                optimizer_before,
                batch,
                hyper_params,
                with_optimizer,
            )
        finally:
            for handle in handles:
                handle.remove()

    def _routed_mask(
        self, state_before: Sequence[float], batch: Sequence[Any], layers: list[int]
    ) -> list[bool]:
        """Flat mask of the parameters that feed any of the given pools."""
        import torch

        model, _optimizer, _loss_fn = self._factory()
        _load_flat(model, state_before)
        pools = [
            module
            for module in model.modules()
            if isinstance(module, torch.nn.MaxPool2d) and _tileable(module)
        ]
        captured: list[Any] = []
        handles = [
            pools[layer].register_forward_pre_hook(
                lambda _m, args: captured.append(args[0])
            )
            for layer in layers
        ]
        try:
            collated = _collate(batch)
            model(**collated) if isinstance(collated, dict) else model(collated)
        finally:
            for handle in handles:
                handle.remove()
        params = [param for _name, param in model.named_parameters()]
        feeds = [False] * len(params)
        for pool_input in captured:
            grads = torch.autograd.grad(
                pool_input.sum(), params, retain_graph=True, allow_unused=True
            )
            feeds = [f or g is not None for f, g in zip(feeds, grads, strict=True)]
        return [
            flag
            for flag, param in zip(feeds, params, strict=True)
            for _ in range(param.numel())
        ]

    def parameter_layouts(self) -> dict[str, Any]:
        """This verifier's own model layout, for the ADR 0045 update binding.

        Derived from the rebuilt architecture, never from the reveal: the
        mapping between update and state coordinates must not be something
        the audited worker gets to describe.
        """
        from .update_binding import model_layouts

        model, _optimizer, _loss_fn = self._factory()
        return model_layouts(model)


def _tileable(pool: Any) -> bool:
    """Non-overlapping windows only (kernel == stride, no padding/dilation)."""

    def pair(value: Any) -> tuple[int, int]:
        return tuple(value) if isinstance(value, (tuple, list)) else (value, value)

    return (
        pair(pool.kernel_size) == pair(pool.stride or pool.kernel_size)
        and pair(pool.padding) == (0, 0)
        and pair(pool.dilation) == (1, 1)
        and not pool.ceil_mode
    )


def _windows(pool: Any, h: Any) -> Any:
    """View a pool input as (windows, kernel_area); None when it does not tile."""
    kh, kw = (
        tuple(pool.kernel_size)
        if isinstance(pool.kernel_size, (tuple, list))
        else (pool.kernel_size, pool.kernel_size)
    )
    if h.dim() != 4 or h.shape[2] % kh or h.shape[3] % kw:
        return None
    n, c, height, width = h.shape
    return (
        h.reshape(n, c, height // kh, kh, width // kw, kw)
        .permute(0, 1, 2, 4, 3, 5)
        .reshape(-1, kh * kw)
    )


def _unwindow(pool: Any, windows: Any, like: Any) -> Any:
    kh, kw = (
        tuple(pool.kernel_size)
        if isinstance(pool.kernel_size, (tuple, list))
        else (pool.kernel_size, pool.kernel_size)
    )
    n, c, height, width = like.shape
    return (
        windows.reshape(n, c, height // kh, width // kw, kh, kw)
        .permute(0, 1, 2, 4, 3, 5)
        .reshape(n, c, height, width)
    )


def _tie_recorder(
    layer: int, pool: Any, ties: list[tuple[int, int, tuple[int, ...]]]
) -> Any:
    """Forward pre-hook: note windows whose winner is not host-independent.

    A window is tied when positions within `TIE_RELATIVE_GAP` of its maximum
    lead to different branches. Two positions lead to the same branch only
    when they are the same point of the computation, which shows as equal
    values in *every* channel (flat image background). Bit-equality in the
    pooled channel alone is not enough: distinct patches can round to the
    same float32 value on one host and apart on another. One representative
    per distinct channel vector is recorded as a possible winner.
    """
    import torch

    def hook(_module: Any, args: tuple[Any, ...]) -> None:
        h = args[0]
        with torch.no_grad():
            windows = _windows(pool, h)
            if windows is None or windows.shape[1] < 2:
                return
            n, c = h.shape[0], h.shape[1]
            area = windows.shape[1]
            spatial = windows.shape[0] // (n * c)
            # (n, spatial, c, area): every channel of each window position.
            positions = windows.reshape(n, c, spatial, area).permute(0, 2, 1, 3)
            same = (
                positions.unsqueeze(-1) == positions.unsqueeze(-2)
            ).all(dim=2)  # (n, spatial, area, area): same point of the net
            same_rows = (
                same.unsqueeze(1).expand(n, c, spatial, area, area).reshape(-1, area, area)
            )
            top, arg = windows.max(dim=1)
            close = windows >= (top - TIE_RELATIVE_GAP * top.abs()).unsqueeze(1)
            differs = ~same_rows[torch.arange(windows.shape[0]), arg]
            # A window whose maximum is <= 0 sits behind a ReLU that passes no
            # gradient, so which position wins cannot change the update.
            tied = (top > 0) & (close & differs).any(dim=1)
            for window in tied.nonzero().flatten().tolist():
                chosen: list[int] = []
                for position in close[window].nonzero().flatten().tolist():
                    if not any(bool(same_rows[window, position, kept]) for kept in chosen):
                        chosen.append(position)
                ties.append((layer, int(window), tuple(chosen)))

    return hook


def _tie_flipper(pool: Any, flips: Sequence[tuple[int, int]]) -> Any:
    """Forward pre-hook: make a chosen tied position win its window.

    The position is raised just past the window maximum, a change no larger
    than the tie gap itself, so forward values move by float noise while the
    gradient takes that position's branch.
    """
    import torch

    def hook(_module: Any, args: tuple[Any, ...]) -> tuple[Any, ...]:
        h = args[0]
        with torch.no_grad():
            windows = _windows(pool, h)
            bump = torch.zeros_like(windows)
            for window, position in flips:
                top = windows[window].max()
                lift = top - windows[window, position]
                bump[window, position] = lift + TIE_RELATIVE_GAP * top.abs() / 4
        return (h + _unwindow(pool, bump, h),)

    return hook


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


def _optimizer_markers(optimizer: Any) -> tuple[int, ...]:
    """Indices of the position markers in `flatten_optimizer_state`'s output.

    Same walk as `LocalTrainer.flatten_optimizer_state`.
    """
    import torch

    markers: list[int] = []
    cursor = 0
    for group in optimizer.param_groups:
        for param in group["params"]:
            state = optimizer.state.get(param)
            if not state:
                continue
            markers.append(cursor)
            cursor += 1
            for key in sorted(state, key=str):
                value = state[key]
                if isinstance(value, torch.Tensor):
                    cursor += value.numel()
                elif isinstance(value, (int, float)):
                    cursor += 1
    return tuple(markers)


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
