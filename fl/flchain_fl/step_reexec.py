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
    "MAX_GUIDED_RUNS",
    "MAX_GUIDED_WINDOWS",
    "MAX_TIE_BRANCHES",
    "MAX_TIE_WINDOWS",
    "GATE_KEEP",
    "GATE_TOGGLE",
    "TIE_TOLERANCE",
    "TieOverflowError",
    "TorchStepReexecutor",
    "gate_open",
    "relu_layer",
]

#: A max-pool window is a *near-tie* when its runner-up is within this
#: fraction of the largest magnitude in the pool's input tensor. Hosts with
#: different SIMD kernels (AVX-512 vs AVX2) sum convolutions in different
#: orders, so a window this close can pick a different winner on each host.
#: That routes the gradient to a different position and moves the upstream
#: parameters by a learning-rate-sized amount, not a rounding-sized one.
#:
#: The tolerance is absolute (scaled to the tensor), not relative to the
#: window's own values: a convolution output sums products that largely
#: cancel, so its rounding error follows the size of the summands, not of the
#: result. Measured AVX-512 vs AVX2 differences reach 3.6e-7 of the tensor
#: maximum (up to 1.2e-4 relative to a small element); 2^-17 (7.6e-6) keeps a
#: 20x margin. A per-element 8-ulp rule (the first version of ADR 0048) missed
#: a flip with a 1.1e-3 deviation in the first fleet validation corpus.
TIE_TOLERANCE = 2.0**-17

#: Re-executing every winner assignment costs one step per combination of
#: near-tied positions. Honest steps almost never have more than one tied
#: window. Beyond this cap the honest branch cannot be determined, so the
#: step raises `TieOverflowError` (see there for how the auditor keeps that
#: from becoming an abstention a worker can buy).
MAX_TIE_WINDOWS = 4
MAX_TIE_BRANCHES = 16

#: Past the exhaustive cap, the auditor searches the branches guided by the
#: worker's claimed state: one tied window at a time, keep a winner when it
#: moves the replay closer (L2) to the claim. Cost is linear in the tied
#: positions, not exponential. The first portable-numerics probe hit an honest
#: step with 5 tied windows / 256 branches (round 900004, step 11). Both caps
#: count replays, not seconds, so every verifier reaches the same verdict.
MAX_GUIDED_WINDOWS = 16
MAX_GUIDED_RUNS = 96

#: Gate ties (ReLU feeding a max-pool). A pool window whose every input is a
#: ReLU-zeroed value passes no gradient on this host, so it is not a winner
#: tie. But when one of those ReLU inputs sits within `TIE_TOLERANCE` (of the
#: ReLU input's largest magnitude) of zero, another host's summation order can
#: put it on the positive side: there it passes the ReLU, wins the window and
#: routes the full upstream gradient into the layer below. The second fleet
#: calibration hit exactly this (cpu-v2, round 100246 step 46: pre-activation
#: +9.3e-8 on Intel, -7.5e-8 on AMD, deviation 1.97e-4 with every max-pool
#: branch replayed). Such a window is recorded with these position codes:
#: `GATE_KEEP` replays it as this host computed it (closed), and
#: `gate_open(p)` forces position `p` to pass its ReLU and win the window.
GATE_KEEP = -1

#: Standalone gate ties (a ReLU whose output no max-pool takes, e.g. the
#: hidden layer of a classifier). An element of the ReLU input within
#: `TIE_TOLERANCE` (of that input's largest magnitude) of zero is open on one
#: host and closed on another, and only the open side passes its gradient to
#: the layer below. cpu-v3 hit this (round 101109 step 25: classifier
#: pre-activation +4.8e-8 on Intel, -1.0e-7 on AMD, deviation 2.88e-4 with no
#: max-pool tie anywhere). Such an element is recorded at layer
#: `relu_layer(r)` (negative, so it never collides with a pool index) with
#: positions `(GATE_KEEP, GATE_TOGGLE)`: replay it as computed, or with the
#: gate on the other side of zero.
GATE_TOGGLE = -2


def relu_layer(index: int) -> int:
    """Tie layer code of the `index`-th standalone ReLU (see GATE_TOGGLE)."""
    return -1 - int(index)


def gate_open(position: int) -> int:
    """Position code that opens the ReLU gate at `position` (see GATE_KEEP)."""
    return -2 - int(position)


def _gate_position(code: int) -> int | None:
    """The window position a gate-open code forces, else None."""
    return -2 - code if code <= -2 else None


class TieOverflowError(RuntimeError):
    """More near-tied max-pool branches than the auditor will enumerate.

    A max-pool winner decides only where the gradient flows *into* the pool,
    so the branch choice can move only parameters upstream of a tied pool.
    ``routed[i]`` is True for exactly those coordinates. Everything else in
    ``primary`` is branch-independent and still has to match: a worker that
    fabricated its step fails there, so a degenerate all-ties model cannot
    turn an audit into an abstention without doing the work.

    ``candidates`` holds the genuine executions a guided search tried (see
    `MAX_GUIDED_WINDOWS`). The search can miss the honest branch, so a claim
    within epsilon of one of them passes, but a claim near none of them is
    still undecided on the routed coordinates, never a FAIL on its own.
    """

    def __init__(
        self,
        message: str,
        *,
        primary: list[float],
        routed: list[bool],
        candidates: Sequence[list[float]] = (),
    ):
        super().__init__(message)
        self.primary = primary
        self.routed = routed
        self.candidates = list(candidates)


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

        v4 = _pott_v4(hyper_params)
        _load_flat(model, state_before, trainable_only=v4)
        _prime_optimizer_state(model, optimizer, optimizer_before, typed=v4)

        collated = _collate_for_model(model, batch)
        optimizer.zero_grad()
        output = model(**collated) if isinstance(collated, dict) else model(collated)
        loss = loss_fn(output, collated)
        loss.backward()

        clip_norm = float(hyper_params.get("clip_norm", 0.0) or 0.0)
        if clip_norm > 0:
            torch.nn.utils.clip_grad_norm_(
                model.parameters(), clip_norm, error_if_nonfinite=True
            )
        optimizer.step()

        from .trainer import LocalTrainer

        parameters = LocalTrainer.flatten_parameters(model, trainable_only=v4)
        if with_optimizer:
            return (
                parameters,
                LocalTrainer.flatten_optimizer_state(optimizer, typed=v4),
                _optimizer_markers(optimizer, typed=v4),
            )
        return parameters

    def step_candidates(
        self,
        *,
        state_before: Sequence[float],
        optimizer_before: Sequence[float],
        batch: Sequence[Any],
        hyper_params: dict[str, Any],
        claimed: Sequence[float] | None = None,
    ) -> list[list[float]]:
        """Every honest parameter result of this step, primary first.

        A `TieOverflowError` carries bare parameter vectors here, like the
        candidates themselves.
        """
        try:
            candidates = self.step_candidates_with_optimizer(
                state_before=state_before,
                optimizer_before=optimizer_before,
                batch=batch,
                hyper_params=hyper_params,
                claimed=claimed,
            )
        except TieOverflowError as overflow:
            overflow.candidates = [parameters for parameters, *_ in overflow.candidates]
            raise
        return [parameters for parameters, *_optimizer in candidates]

    def step_candidates_with_optimizer(
        self,
        *,
        state_before: Sequence[float],
        optimizer_before: Sequence[float],
        batch: Sequence[Any],
        hyper_params: dict[str, Any],
        claimed: Sequence[float] | None = None,
    ) -> list[tuple[list[float], list[float], tuple[int, ...]]]:
        """Every honest `(θ_i, o_i, markers)` result of this step, primary first.

        `markers` are the indices of `o_i` that hold parameter-position
        markers rather than buffer values. They encode the layout, so the
        auditor compares them exactly instead of within a tolerance.

        The optimizer state comes from the same execution as the parameters,
        so a near-tie branch (ADR 0048) yields one consistent pair: a worker
        cannot take θ from one branch and the momentum from another (ADR 0049).

        A max-pool window whose top two inputs are within `TIE_TOLERANCE`
        has no host-independent winner. This re-executes the step once per
        winner assignment of those windows; an honest worker's state matches
        one of them. Each candidate is a genuine execution of the revealed
        step, so accepting the closest one lets a worker choose only among
        honest outcomes: a skipped or fabricated step matches none of them.

        Past the exhaustive cap, ``claimed`` (the worker's state_after)
        guides a bounded search whose tries ride on the `TieOverflowError`
        as `(θ_i, o_i, markers)` triples from one execution each.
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
            searched: list[Any] = []
            if claimed is not None and len(ties) <= MAX_GUIDED_WINDOWS:
                searched = self._guided_search(
                    state_before, optimizer_before, batch, hyper_params,
                    ties=ties, primary=primary, claimed=claimed,
                )
            raise TieOverflowError(
                f"{len(ties)} near-tied windows and gates ({branches} branches) "
                f"exceed the replay cap of {MAX_TIE_WINDOWS} windows / "
                f"{MAX_TIE_BRANCHES} branches",
                primary=primary[0],
                routed=self._routed_mask(
                    state_before,
                    batch,
                    sorted({layer for layer, *_ in ties}),
                    trainable_only=_pott_v4(hyper_params),
                ),
                candidates=searched,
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

    def _guided_search(
        self,
        state_before: Sequence[float],
        optimizer_before: Sequence[float],
        batch: Sequence[Any],
        hyper_params: dict[str, Any],
        *,
        ties: list[tuple[int, int, tuple[int, ...]]],
        primary: tuple[list[float], list[float], tuple[int, ...]],
        claimed: Sequence[float],
    ) -> list[tuple[list[float], list[float], tuple[int, ...]]]:
        """Coordinate search over tied winners toward the claimed state.

        Each tied window routes its gradient into its own positions, so the
        windows' effects on the update are close to additive: fixing one
        wrong winner brings the replay closer to the claim whatever the
        others are. L2, not L-inf, drives the search for that reason: L-inf
        ignores every window but the one at the largest coordinate. Returns
        every execution tried, primary first, each with its own optimizer
        state; the auditor applies epsilon. Only the parameters steer the
        search, since the claim being matched is `state_after`.
        """
        if len(claimed) != len(primary[0]):
            return [primary]

        def distance(state: Sequence[float]) -> float:
            return sum((float(a) - float(b)) ** 2 for a, b in zip(state, claimed, strict=True))

        tried = [primary]
        best = distance(primary[0])
        chosen: dict[int, int] = {}
        runs = 0
        improved = True
        while improved and best > 0.0 and runs < MAX_GUIDED_RUNS:
            improved = False
            for index, (_layer, _window, positions) in enumerate(ties):
                for position in positions:
                    if chosen.get(index, GATE_KEEP) == position or runs >= MAX_GUIDED_RUNS:
                        continue
                    trial = {**chosen, index: position}
                    forced = [
                        (ties[i][0], ties[i][1], winner) for i, winner in sorted(trial.items())
                    ]
                    runs += 1
                    candidate = self._run(
                        state_before,
                        optimizer_before,
                        batch,
                        hyper_params,
                        flips=forced,
                        with_optimizer=True,
                    )
                    if candidate is None or len(candidate[0]) != len(claimed):
                        continue
                    tried.append(candidate)
                    score = distance(candidate[0])
                    if score < best:
                        best, chosen, improved = score, trial, True
        return tried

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
        relus = [
            module
            for module in model.modules()
            if isinstance(module, torch.nn.ReLU) and not module.inplace
        ]
        handles = []
        # Standalone gate flips go first: forward hooks run in registration
        # order, so the recorder below then sees the output that flows on.
        for index, relu in enumerate(relus):
            toggles = [
                element
                for (layer, element, code) in flips
                if layer == relu_layer(index) and code == GATE_TOGGLE
            ]
            if toggles:
                handles.append(relu.register_forward_hook(_gate_toggler(toggles)))
        # ReLU output -> its input, so a pool can see whether a zero it pools
        # is a near-zero pre-activation (a gate tie). Holding the tensors keeps
        # their ids from being reused within this one execution.
        relu_inputs: dict[int, tuple[Any, Any]] = {}
        # Standalone gate candidates, kept only if no tileable pool takes the
        # ReLU output (a pool records its own gate ties).
        pending: list[tuple[int, Any, list[int]]] = []
        pooled: set[int] = set()
        if record_ties is not None or flips:
            for index, relu in enumerate(relus):
                handles.append(
                    relu.register_forward_hook(
                        lambda _m, args, output: relu_inputs.__setitem__(
                            id(output), (output, args[0])
                        )
                    )
                )
                if record_ties is not None:
                    handles.append(relu.register_forward_hook(_gate_recorder(index, pending)))
        for layer, pool in enumerate(pools):
            if record_ties is not None:
                handles.append(
                    pool.register_forward_pre_hook(
                        lambda _m, args: pooled.add(id(args[0]))
                    )
                )
                handles.append(
                    pool.register_forward_pre_hook(
                        _tie_recorder(layer, pool, record_ties, relu_inputs)
                    )
                )
            layer_flips = [(window, runner) for (lyr, window, runner) in flips if lyr == layer]
            if layer_flips:
                handles.append(
                    pool.register_forward_pre_hook(
                        _tie_flipper(pool, layer_flips, relu_inputs)
                    )
                )
        try:
            result = self._execute(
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
        if record_ties is not None:
            for index, output, elements in pending:
                if id(output) in pooled:
                    continue
                record_ties.extend(
                    (relu_layer(index), element, (GATE_KEEP, GATE_TOGGLE))
                    for element in elements
                )
        return result

    def _routed_mask(
        self,
        state_before: Sequence[float],
        batch: Sequence[Any],
        layers: list[int],
        *,
        trainable_only: bool = False,
    ) -> list[bool]:
        """Flat mask of the parameters that feed any of the given tie layers."""
        import torch

        model, _optimizer, _loss_fn = self._factory()
        _load_flat(model, state_before, trainable_only=trainable_only)
        pools = [
            module
            for module in model.modules()
            if isinstance(module, torch.nn.MaxPool2d) and _tileable(module)
        ]
        relus = [
            module
            for module in model.modules()
            if isinstance(module, torch.nn.ReLU) and not module.inplace
        ]
        captured: list[Any] = []
        # A standalone gate (negative layer, see GATE_TOGGLE) routes into
        # whatever feeds its ReLU input, as a pool routes into its own.
        handles = [
            (
                pools[layer].register_forward_pre_hook(
                    lambda _m, args: captured.append(args[0])
                )
                if layer >= 0
                else relus[-1 - layer].register_forward_pre_hook(
                    lambda _m, args: captured.append(args[0])
                )
            )
            for layer in layers
        ]
        try:
            collated = _collate_for_model(model, batch)
            model(**collated) if isinstance(collated, dict) else model(collated)
        finally:
            for handle in handles:
                handle.remove()
        params = [
            param
            for _name, param in model.named_parameters()
            if param.requires_grad or not trainable_only
        ]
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

    def frozen_root(self) -> bytes:
        """`frozen_root` of this verifier's own model (PoTT v4, ADR 0052).

        A v4 step is re-executed on the verifier's frozen parameters, never
        on revealed ones, so the auditor first checks they are the ones the
        worker committed. Computed once: the base can be large.
        """
        cached = getattr(self, "_frozen_root", None)
        if cached is None:
            from .trainer import LocalTrainer

            model, _optimizer, _loss_fn = self._factory()
            cached = LocalTrainer.frozen_parameters_root(model)
            self._frozen_root = cached
        return cached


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


def _relu_input(relu_inputs: dict[int, tuple[Any, Any]] | None, h: Any) -> Any:
    """The pre-activation of a pool input that is a ReLU output, else None."""
    if not relu_inputs:
        return None
    entry = relu_inputs.get(id(h))
    if entry is None or entry[0] is not h or entry[1].shape != h.shape:
        return None
    return entry[1]


def _tie_recorder(
    layer: int,
    pool: Any,
    ties: list[tuple[int, int, tuple[int, ...]]],
    relu_inputs: dict[int, tuple[Any, Any]] | None = None,
) -> Any:
    """Forward pre-hook: note windows whose winner is not host-independent.

    A window is tied when positions within `TIE_TOLERANCE` (times the
    largest magnitude in the pool input) of its maximum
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
            # Behind a ReLU the rounding error comes from the pre-activation,
            # whose magnitude can exceed what survives the ReLU; scale by it,
            # so a near-zero winner over dead positions on this host is the
            # same tie that a host on the other side of zero records as a
            # gate tie below.
            x = _relu_input(relu_inputs, h)
            scale = h.abs().max() if x is None else torch.maximum(h.abs().max(), x.abs().max())
            tolerance = TIE_TOLERANCE * scale
            close = windows >= (top - tolerance).unsqueeze(1)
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
            # Gate ties: an all-zero window behind a ReLU whose input is
            # within tolerance of zero at some position (see GATE_KEEP).
            if x is not None:
                gate_windows = _windows(pool, x)
                near = (gate_windows.abs() <= tolerance) & (gate_windows <= 0)
                gated = (top <= 0) & near.any(dim=1)
                for window in gated.nonzero().flatten().tolist():
                    opens = tuple(
                        gate_open(position)
                        for position in near[window].nonzero().flatten().tolist()
                    )
                    ties.append((layer, int(window), (GATE_KEEP, *opens)))

    return hook


def _tie_flipper(
    pool: Any,
    flips: Sequence[tuple[int, int]],
    relu_inputs: dict[int, tuple[Any, Any]] | None = None,
) -> Any:
    """Forward pre-hook: make a chosen tied position win its window.

    Give the selected position the original maximum and lower any competing
    maxima just enough to break the tie. The pooled value stays unchanged
    while the gradient takes the selected position's branch.

    A gate-open code (see `GATE_KEEP`) additionally lets the gradient through
    that position's ReLU: `x - x.detach()` is zero in value but carries the
    pre-activation's gradient, as on a host where it was positive.
    `GATE_KEEP` leaves the window as this host computed it.
    """
    import torch

    def hook(_module: Any, args: tuple[Any, ...]) -> tuple[Any, ...]:
        h = args[0]
        x = _relu_input(relu_inputs, h)
        gates = []
        with torch.no_grad():
            windows = _windows(pool, h)
            adjusted = windows.clone()
            gate_mask = torch.zeros_like(windows)
            neg_inf = h.new_tensor(float("-inf"))
            for window, code in flips:
                if code == GATE_KEEP:
                    continue
                position = _gate_position(code)
                if position is not None:
                    gates.append((window, position))
                else:
                    position = code
                top = windows[window].max()
                # Stepping down works even at the dtype's largest finite value.
                # At a zero ReLU gate, keep the gap on hosts flushing subnormals.
                below = torch.where(
                    top == 0, -torch.finfo(h.dtype).tiny, torch.nextafter(top, neg_inf)
                )
                adjusted[window] = torch.minimum(windows[window], below)
                adjusted[window, position] = top
            for window, position in gates:
                gate_mask[window, position] = 1.0
        # Use the adjusted values exactly, with the input's identity gradient.
        out = _unwindow(pool, adjusted, h) + (h - h.detach())
        if gates:
            if x is None:
                raise RuntimeError("gate tie replayed without its ReLU input")
            out = out + _unwindow(pool, gate_mask, h) * (x - x.detach())
        return (out,)

    return hook


def _gate_recorder(index: int, pending: list[tuple[int, Any, list[int]]]) -> Any:
    """ReLU forward hook: note input elements within tolerance of zero."""
    import torch

    def hook(_module: Any, args: tuple[Any, ...], output: Any) -> None:
        x = args[0]
        with torch.no_grad():
            scale = x.abs().max()
            if not scale > 0:
                return
            near = (x.abs() <= TIE_TOLERANCE * scale).flatten().nonzero().flatten().tolist()
        if near:
            pending.append((index, output, near))

    return hook


def _gate_toggler(elements: Sequence[int]) -> Any:
    """ReLU forward hook: put the given input elements' gates on the other side.

    A closed element (input <= 0 here) is opened: `x - x.detach()` adds zero
    to the value but lets the pre-activation's gradient through, as on a host
    where it was positive. An open element is closed: its tiny value and its
    gradient are dropped, as on a host where it was negative. Either way the
    forward value moves by at most the tolerance, while the backward pass
    takes the other host's branch.
    """
    import torch

    def hook(_module: Any, args: tuple[Any, ...], output: Any) -> Any:
        x = args[0]
        with torch.no_grad():
            mask = torch.zeros(x.numel(), dtype=x.dtype, device=x.device)
            mask[list(elements)] = 1.0
            mask = mask.view_as(x)
            opened = (x > 0).to(x.dtype)
            close = mask * opened
            open_ = mask * (1.0 - opened)
        return output * (1.0 - close) + open_ * (x - x.detach())

    return hook


def _collate_for_model(model: Any, batch: Sequence[Any]) -> Any:
    """Use the verifier's device for both replay and gradient routing probes."""
    collated = _collate(batch)
    parameter = next(model.parameters(), None)
    return collated if parameter is None else _move_to_device(collated, parameter.device)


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


def _pott_v4(hyper_params: dict[str, Any]) -> bool:
    """Whether the committed transcript uses the PoTT v4 state (ADR 0052)."""
    try:
        return int(hyper_params.get("pott_version", 1)) >= 4
    except (TypeError, ValueError):
        return False


def _load_flat(
    model: Any, flat: Sequence[float], *, trainable_only: bool = False
) -> None:
    """Write `flat` into the model in `named_parameters()` order.

    Same walk as `LocalTrainer.flatten_parameters`. A length mismatch raises
    rather than silently truncating: loading a partial state would produce a
    confident wrong answer, which in an audit means slashing an honest worker.
    With `trainable_only` (PoTT v4) frozen parameters keep the values the
    verifier's own model was built with; `frozen_root` binds those.
    """
    import torch

    values = [float(v) for v in flat]
    cursor = 0
    with torch.no_grad():
        for _name, param in model.named_parameters():
            if trainable_only and not param.requires_grad:
                continue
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


def _prime_optimizer_state(
    model: Any, optimizer: Any, flat: Sequence[float], *, typed: bool = False
) -> None:
    """Restore the optimizer's per-parameter buffers from the reveal.

    Layout mirrors `LocalTrainer.flatten_optimizer_state`: for each parameter
    that carried state, a 1-based position marker followed by that
    parameter's entries with their keys sorted, tensors flattened, scalars as
    single values. The `typed` (PoTT v4) layout adds an entry count after the
    marker and a `tag, length` header before each entry; both must equal what
    this verifier's own optimizer holds.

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
        keys = [
            key
            for key in sorted(state, key=str)
            if isinstance(state[key], (torch.Tensor, int, float))
        ]
        if typed:
            if cursor >= len(values) or values[cursor] != float(len(keys)):
                raise ValueError(
                    f"parameter {position} entry count differs from this optimizer"
                )
            cursor += 1
        with torch.no_grad():
            for key in keys:
                entry = state[key]
                if typed:
                    from .trainer import _typed_optimizer_entry

                    tag, own = _typed_optimizer_entry(str(key), entry)
                    if cursor + 2 > len(values) or (
                        values[cursor] != float(tag)
                        or values[cursor + 1] != float(len(own))
                    ):
                        raise ValueError(
                            f"optimizer entry {key!r} header differs from this optimizer"
                        )
                    cursor += 2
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


def _optimizer_markers(optimizer: Any, *, typed: bool = False) -> tuple[int, ...]:
    """Indices of the layout fields in `flatten_optimizer_state`'s output.

    Same walk as `LocalTrainer.flatten_optimizer_state`. Untyped: the
    position markers. Typed (PoTT v4): also each entry count and every
    `tag, length` header, so the whole layout is compared exactly.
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
            keys = [
                key
                for key in sorted(state, key=str)
                if isinstance(state[key], (torch.Tensor, int, float))
            ]
            if typed:
                markers.append(cursor)
                cursor += 1
            for key in keys:
                value = state[key]
                if typed:
                    markers.extend((cursor, cursor + 1))
                    cursor += 2
                if isinstance(value, torch.Tensor):
                    cursor += value.numel()
                else:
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
        if param.requires_grad:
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
