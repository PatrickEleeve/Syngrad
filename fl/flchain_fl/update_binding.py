"""Coordinate mapping between the submitted update and the PoTT state (ADR 0045).

The committed update vector and the PoTT parameter state list the same
numbers in different orders:

* the update is `flatten_state(model.state_dict())` of `after - before`,
  keys sorted by NAME, optionally cut to one shard's uniform window
  (`model_sharding.shard_slice`);
* the PoTT state is `LocalTrainer.flatten_parameters(model)`, walking
  `named_parameters()` in registration order (PoTT v4: trainable parameters
  only, ADR 0052).

An audit binds update coordinate `c` to the transcript's start/final state by
mapping `c` into state order. Both sides derive the mapping from the model
architecture itself. The auditor never takes a layout from the party under
audit.

Pure functions only; torch is touched solely by `model_layouts`.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

__all__ = [
    "CoordinateTarget",
    "layouts_have_no_buffers",
    "map_update_coordinate",
    "model_layouts",
]


def layouts_have_no_buffers(layouts: Any) -> bool:
    """True when `state_dict()` holds exactly the parameters.

    Only then is the update order also the trainable-parameter order the
    worker's global-model pull uses, so a global-model coordinate can be
    compared with a PoTT state coordinate (ADR 0046).
    """
    try:
        parameters = {str(n): int(k) for n, k in layouts["parameters"]}
        state = {str(n): int(k) for n, k in layouts["state"]}
    except (KeyError, TypeError, ValueError):
        return False
    return parameters == state


def model_layouts(model: Any) -> dict[str, list[Any]]:
    """`{"parameters": [[name, numel], ...], "state": [[name, numel], ...],
    "frozen": [name, ...]}`.

    `parameters` is in `named_parameters()` order (the PoTT v1-v3 state
    order); `state` is `state_dict()` sorted by name (the update order);
    `frozen` names the `requires_grad=False` parameters, which the PoTT v4
    state leaves out (ADR 0052).
    """
    parameters = [[name, int(p.numel())] for name, p in model.named_parameters()]
    state_dict = model.state_dict()
    state = [[name, int(state_dict[name].numel())] for name in sorted(state_dict)]
    frozen = [name for name, p in model.named_parameters() if not p.requires_grad]
    return {"parameters": parameters, "state": state, "frozen": frozen}


@dataclass(frozen=True, slots=True)
class CoordinateTarget:
    """Where update coordinate `c` lives in the PoTT parameter state.

    kind is one of:
      * ``"state"``   — `state_index` is the PoTT coordinate to open;
      * ``"padding"`` — beyond the model in a zero-padded last shard window;
        the committed value must be exactly 0;
      * ``"frozen"``  — a frozen parameter, outside the PoTT v4 state; it
        never changes, so the committed value must be exactly 0;
      * ``"unbound"`` — a non-parameter buffer, or a layout this binding does
        not model (unknown slicing, an ambiguous window); nothing can be
        checked.
    """

    kind: str
    state_index: int = -1
    #: Index in the full-length update order (`state_dict()` sorted by
    #: name); -1 for an adapter-only update, which has no full order.
    full_index: int = -1
    #: Index in the trainable-parameter order (`flatten_trainable_state`:
    #: trainable parameters sorted by name), the order of the global model
    #: the verifier rebuilds (ADR 0046); -1 where no trainable value lives.
    global_index: int = -1


def map_update_coordinate(
    layouts: Any,
    update_index: int,
    *,
    vector_len: int,
    num_shards: int,
    shard_index: int,
    trainable_only: bool = False,
) -> CoordinateTarget:
    """Map one committed update coordinate into PoTT state order.

    `trainable_only` selects the PoTT v4 state (ADR 0052): frozen parameters
    are not in it, so they occupy no state offset and map to ``"frozen"``.
    Under v4 an adapter-only update (the trainable parameters sorted by
    name, `flatten_trainable_state`, as the ``lora`` family commits) is
    mapped too, whole or as a shard window. A shard window whose length
    fits both the full and the adapter layout is ambiguous and ``"unbound"``.
    """
    try:
        parameters = [(str(n), int(k)) for n, k in layouts["parameters"]]
        state = [(str(n), int(k)) for n, k in layouts["state"]]
        frozen_names = {str(n) for n in layouts.get("frozen", [])}
    except (KeyError, TypeError, ValueError, AttributeError):
        return CoordinateTarget("unbound")
    if any(k < 0 for _, k in parameters + state):
        return CoordinateTarget("unbound")
    full_len = sum(k for _, k in state)
    if full_len <= 0 or not 0 <= update_index < vector_len:
        return CoordinateTarget("unbound")
    frozen = frozen_names if trainable_only else set()
    parameter_size = dict(parameters)

    # The PoTT state: parameters in registration order (v4: trainable only).
    parameter_offset: dict[str, int] = {}
    cursor = 0
    for name, count in parameters:
        if name in frozen:
            continue
        parameter_offset[name] = cursor
        cursor += count

    # The trainable-parameter update order (global model, adapter vector).
    trainable_sorted = sorted(
        (name, count) for name, count in parameters if name not in frozen_names
    )
    trainable_len = sum(count for _, count in trainable_sorted)

    def window_of(length: int) -> bool:
        return num_shards > 1 and vector_len == -(-length // num_shards)

    full_layout = vector_len == full_len or window_of(full_len)
    adapter_layout = (
        trainable_only
        and bool(frozen_names)
        and trainable_len > 0
        and (vector_len == trainable_len or window_of(trainable_len))
    )
    if full_layout and adapter_layout:
        return CoordinateTarget("unbound")

    if adapter_layout:
        adapter_index = (
            update_index
            if vector_len == trainable_len
            else int(shard_index) * vector_len + update_index
        )
        if adapter_index >= trainable_len:
            return CoordinateTarget("padding")
        cursor = 0
        for name, count in trainable_sorted:
            if adapter_index < cursor + count:
                inner = adapter_index - cursor
                return CoordinateTarget(
                    "state",
                    parameter_offset[name] + inner,
                    -1,
                    adapter_index,
                )
            cursor += count
        return CoordinateTarget("unbound")  # pragma: no cover

    if not full_layout:
        return CoordinateTarget("unbound")
    full_index = (
        update_index
        if vector_len == full_len
        else int(shard_index) * vector_len + update_index
    )
    if full_index >= full_len:
        return CoordinateTarget("padding")

    global_offset: dict[str, int] = {}
    cursor = 0
    for name, count in trainable_sorted:
        global_offset[name] = cursor
        cursor += count

    cursor = 0
    for name, count in state:
        if full_index < cursor + count:
            inner = full_index - cursor
            if name in frozen and parameter_size.get(name) == count:
                return CoordinateTarget("frozen", -1, full_index)
            if name not in parameter_offset or parameter_size[name] != count:
                return CoordinateTarget("unbound")
            return CoordinateTarget(
                "state",
                parameter_offset[name] + inner,
                full_index,
                global_offset[name] + inner if name in global_offset else -1,
            )
        cursor += count
    return CoordinateTarget("unbound")  # pragma: no cover - full_index < full_len
