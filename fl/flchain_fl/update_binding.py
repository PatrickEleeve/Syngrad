"""Coordinate mapping between the submitted update and the PoTT state (ADR 0045).

The committed update vector and the PoTT parameter state list the same
numbers in different orders:

* the update is `flatten_state(model.state_dict())` of `after - before`,
  keys sorted by NAME, optionally cut to one shard's uniform window
  (`model_sharding.shard_slice`);
* the PoTT state is `LocalTrainer.flatten_parameters(model)`, walking
  `named_parameters()` in registration order.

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


def model_layouts(model: Any) -> dict[str, list[list[Any]]]:
    """`{"parameters": [[name, numel], ...], "state": [[name, numel], ...]}`.

    `parameters` is in `named_parameters()` order (the PoTT state order);
    `state` is `state_dict()` sorted by name (the update order).
    """
    parameters = [[name, int(p.numel())] for name, p in model.named_parameters()]
    state_dict = model.state_dict()
    state = [[name, int(state_dict[name].numel())] for name in sorted(state_dict)]
    return {"parameters": parameters, "state": state}


@dataclass(frozen=True, slots=True)
class CoordinateTarget:
    """Where update coordinate `c` lives in the PoTT parameter state.

    kind is one of:
      * ``"state"``   — `state_index` is the PoTT coordinate to open;
      * ``"padding"`` — beyond the model in a zero-padded last shard window;
        the committed value must be exactly 0;
      * ``"unbound"`` — a non-parameter buffer, or a layout this binding does
        not model (adapter-only, unknown slicing); nothing can be checked.
    """

    kind: str
    state_index: int = -1
    #: Index in the full-length update order (`state_dict()` sorted by
    #: name) — the order the global model's `accumulated_delta` uses.
    full_index: int = -1


def map_update_coordinate(
    layouts: Any,
    update_index: int,
    *,
    vector_len: int,
    num_shards: int,
    shard_index: int,
) -> CoordinateTarget:
    """Map one committed update coordinate into PoTT state order."""
    try:
        parameters = [(str(n), int(k)) for n, k in layouts["parameters"]]
        state = [(str(n), int(k)) for n, k in layouts["state"]]
    except (KeyError, TypeError, ValueError):
        return CoordinateTarget("unbound")
    if any(k < 0 for _, k in parameters + state):
        return CoordinateTarget("unbound")
    full_len = sum(k for _, k in state)
    if full_len <= 0 or not 0 <= update_index < vector_len:
        return CoordinateTarget("unbound")

    if vector_len == full_len:
        full_index = update_index
    elif num_shards > 1 and vector_len == -(-full_len // num_shards):
        full_index = int(shard_index) * vector_len + update_index
    else:
        return CoordinateTarget("unbound")
    if full_index >= full_len:
        return CoordinateTarget("padding")

    parameter_offset: dict[str, int] = {}
    cursor = 0
    for name, count in parameters:
        parameter_offset[name] = cursor
        cursor += count
    parameter_size = dict(parameters)

    cursor = 0
    for name, count in state:
        if full_index < cursor + count:
            inner = full_index - cursor
            if name not in parameter_offset or parameter_size[name] != count:
                return CoordinateTarget("unbound")
            return CoordinateTarget("state", parameter_offset[name] + inner, full_index)
        cursor += count
    return CoordinateTarget("unbound")  # pragma: no cover - full_index < full_len
