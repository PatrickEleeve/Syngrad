"""Deterministic model <-> flat-vector conversion for V2 vector aggregation.

Workers train locally, compute the parameter delta ``post - pre``, flatten it to
a single ordered vector (parameters sorted by name so every worker and the
aggregator agree on the coordinate layout), quantize+mask it, and submit chunks.
The aggregator unmasks the summed vector, dequantizes, averages, and applies the
mean delta back onto the tracked global model.

Pure-Python: works on plain dict-of-lists state as well as ``torch`` state dicts
(via ``.detach().cpu().flatten().tolist()``), so tests and the demo model do not
require torch.
"""

from __future__ import annotations

from dataclasses import dataclass
import math
from typing import Any, Sequence


@dataclass(frozen=True)
class TensorSlot:
    name: str
    shape: tuple[int, ...]
    offset: int
    length: int


@dataclass(frozen=True)
class VectorManifest:
    """Ordered layout of a flattened model: how to cut a flat vector back into
    named tensors. Two models with the same manifest share a coordinate space."""

    slots: tuple[TensorSlot, ...]
    total: int

    def matches_length(self, n: int) -> bool:
        return n == self.total


def _to_flat_list(tensor: Any) -> tuple[list[float], tuple[int, ...]]:
    # torch.Tensor
    if hasattr(tensor, "detach") and hasattr(tensor, "flatten"):
        dtype = getattr(tensor, "dtype", None)
        if dtype is not None and str(dtype) == "torch.bool":
            raise TypeError("bool tensors are not supported")
        shape = tuple(int(d) for d in tensor.shape)
        flat = [float(x) for x in tensor.detach().cpu().flatten().tolist()]
        if any(not math.isfinite(x) for x in flat):
            raise ValueError("tensor contains non-finite values")
        return flat, shape
    # nested lists / plain numbers
    if isinstance(tensor, bool):
        raise TypeError("bool values are not supported")
    if isinstance(tensor, (int, float)):
        try:
            value = float(tensor)
        except OverflowError as exc:
            raise ValueError("tensor contains non-finite values") from exc
        if not math.isfinite(value):
            raise ValueError("tensor contains non-finite values")
        return [value], ()
    if isinstance(tensor, Sequence) and not isinstance(tensor, (str, bytes, bytearray)):
        flat: list[float] = []
        shape_first_dim = len(tensor)
        inner_shape: tuple[int, ...] | None = None
        for item in tensor:
            sub, sub_shape = _to_flat_list(item)
            if inner_shape is None:
                inner_shape = sub_shape
            elif sub_shape != inner_shape:
                raise ValueError(
                    f"ragged tensor sequence: expected inner shape {inner_shape}, "
                    f"got {sub_shape}"
                )
            flat.extend(sub)
        return flat, (shape_first_dim, *(inner_shape or ()))
    raise TypeError(f"unsupported tensor type: {type(tensor)!r}")


def flatten_state(state: dict[str, Any]) -> tuple[list[float], VectorManifest]:
    """Flatten a model state dict to (vector, manifest). Parameters are ordered
    by name so the layout is deterministic across peers."""
    slots: list[TensorSlot] = []
    vector: list[float] = []
    offset = 0
    for name in sorted(state.keys()):
        flat, shape = _to_flat_list(state[name])
        slots.append(TensorSlot(name=name, shape=shape, offset=offset, length=len(flat)))
        vector.extend(flat)
        offset += len(flat)
    return vector, VectorManifest(slots=tuple(slots), total=offset)


def flatten_trainable_state(model: Any) -> tuple[list[float], VectorManifest]:
    """Flatten ONLY the trainable parameters of a model (M6 adapter path).

    Deterministic LoRA/adapter flatten ordering — the byte-level contract
    replayed by workers and auditors alike:

    1. take ``model.named_parameters()`` and keep exactly the entries with
       ``requires_grad=True`` (for a PEFT-wrapped model these are the LoRA
       adapter tensors; the frozen base model is excluded);
    2. sort the kept entries by parameter NAME (Python string ordering,
       ascending) — never by traversal order;
    3. flatten each tensor row-major (C order, ``tensor.flatten()``) and
       concatenate in that name order.

    Only these coordinates enter the committed update vector, so a 7B base
    model contributes nothing to the data plane — the update is the adapter
    delta only. Falls back to plain dicts (``{name: tensor}``) for tests."""
    if hasattr(model, "named_parameters"):
        named = {
            name: param
            for name, param in model.named_parameters()
            if getattr(param, "requires_grad", True)
        }
    elif isinstance(model, dict):
        named = dict(model)
    else:
        raise TypeError("flatten_trainable_state expects a module or a state dict")
    return flatten_state(named)


def _reshape(flat: list[float], shape: tuple[int, ...]) -> Any:
    if not shape:
        return flat[0]
    if len(shape) == 1:
        return list(flat)
    stride = 1
    for d in shape[1:]:
        stride *= d
    return [_reshape(flat[i * stride : (i + 1) * stride], shape[1:]) for i in range(shape[0])]


def unflatten(vector: Sequence[float], manifest: VectorManifest) -> dict[str, Any]:
    """Inverse of :func:`flatten_state`: cut a flat vector into named nested lists."""
    if not manifest.matches_length(len(vector)):
        raise ValueError(
            f"vector length {len(vector)} does not match manifest total {manifest.total}"
        )
    out: dict[str, Any] = {}
    for slot in manifest.slots:
        chunk = list(vector[slot.offset : slot.offset + slot.length])
        out[slot.name] = _reshape(chunk, slot.shape)
    return out


def apply_mean_delta(
    state: dict[str, Any],
    mean_delta: Sequence[float],
    manifest: VectorManifest,
) -> dict[str, Any]:
    """Return a new flat-list state = flatten(state) + mean_delta, unflattened.

    ``state`` is flattened with the same ordering, so its layout must match
    ``manifest``. The returned dict has plain-list tensors (suitable for
    reloading into a torch model via ``torch.tensor``)."""
    base, base_manifest = flatten_state(state)
    if base_manifest != manifest:
        raise ValueError("state layout does not match manifest")
    if len(mean_delta) != manifest.total:
        raise ValueError("mean_delta length does not match manifest")
    updated: list[float] = []
    for i in range(manifest.total):
        entry = mean_delta[i]
        if isinstance(entry, bool) or not isinstance(entry, (int, float)):
            raise TypeError("mean_delta entries must be numeric")
        delta_val = float(entry)
        if not math.isfinite(delta_val):
            raise ValueError("mean_delta contains non-finite values")
        merged = base[i] + delta_val
        if not math.isfinite(merged):
            raise ValueError("updated state contains non-finite values")
        updated.append(merged)
    return unflatten(updated, manifest)
