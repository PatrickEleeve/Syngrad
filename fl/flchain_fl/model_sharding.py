"""Model sharding utilities for pipeline-parallel federated learning.

Provides:
  * :func:`assign_layers`        — original helper (preserved for backward compat)
  * :func:`plan_model_shards`    — deterministic layer/parameter shard planning
  * :class:`ShardConfig`         — configuration for a sharded model
  * :class:`ModelShard`          — descriptor for one shard (layer range, param count, CID)
  * :class:`PipelineParallelism` — partition a model and run per-shard forward/gradient ops
  * :func:`partition_model`      — build a list of :class:`ModelShard` from a spec + config
  * :func:`create_shard_assignments` — assign workers to shards by capability

torch is imported lazily so the module loads in test environments without PyTorch.
"""
from __future__ import annotations

import math
from dataclasses import dataclass, field
from typing import Any, Optional

# ---------------------------------------------------------------------------
# Optional torch import
# ---------------------------------------------------------------------------
try:
    import torch  # type: ignore[import-not-found]
    import torch.nn as nn

    _TORCH_AVAILABLE = True
except ImportError:
    _TORCH_AVAILABLE = False
    torch = None  # type: ignore[assignment]
    nn = None  # type: ignore[assignment]


# ---------------------------------------------------------------------------
# Original helper (preserved for backward compatibility)
# ---------------------------------------------------------------------------

def assign_layers(num_layers: int, num_shards: int) -> list[tuple[int, range]]:
    """Evenly distribute *num_layers* layers across *num_shards* shards.

    Returns a list of ``(shard_index, range(start, stop))`` pairs where the
    ranges are contiguous and cover ``range(0, num_layers)`` exactly.
    Remainder layers are distributed one-per-shard to the first shards.

    Examples
    --------
    >>> assign_layers(10, 3)
    [(0, range(0, 4)), (1, range(4, 7)), (2, range(7, 10))]
    """
    if num_layers <= 0 or num_shards <= 0:
        return []
    base, remainder = divmod(num_layers, num_shards)
    start = 0
    assignments: list[tuple[int, range]] = []
    for shard_index in range(num_shards):
        width = base + (1 if shard_index < remainder else 0)
        stop = start + width
        assignments.append((shard_index, range(start, stop)))
        start = stop
    return assignments


# ---------------------------------------------------------------------------
# M6 real-sharding groundwork: fixed coordinate ranges of the update vector
# ---------------------------------------------------------------------------

def shard_coordinate_range(
    vector_len: int, num_shards: int, shard_index: int
) -> tuple[int, int]:
    """Fixed coordinate range owned by ``shard_index`` (M6).

    Every shard owns a UNIFORM-width window ``[i * w, min((i + 1) * w, len))``
    with ``w = ceil(vector_len / num_shards)``. Uniform width matters: the
    aggregation pallet requires all openings of one round attempt to agree
    on ``vector_len``, so the LAST shard's committed slice is zero-padded to
    ``w`` (see :func:`shard_slice`)."""
    if vector_len <= 0:
        raise ValueError("vector_len must be positive")
    if num_shards <= 0:
        raise ValueError("num_shards must be positive")
    if not 0 <= shard_index < num_shards:
        raise ValueError(f"shard_index {shard_index} out of range [0, {num_shards})")
    width = -(-vector_len // num_shards)  # ceil
    start = shard_index * width
    return min(start, vector_len), min(start + width, vector_len)


def shard_slice(
    values: list, num_shards: int, shard_index: int, *, pad_value=0
) -> list:
    """The shard's committed slice of the full update vector, zero-padded to
    the uniform shard width ``ceil(len / num_shards)``.

    Workers train the full adapter but COMMIT (and upload) only their
    assigned shard range's coordinates; ``vector_meta.vector_len`` becomes
    this slice's length. Padding coordinates are exact zeros, so they are
    inert in aggregation and open trivially in the sketch audit."""
    width = -(-len(values) // max(1, num_shards))
    start, end = shard_coordinate_range(len(values), num_shards, shard_index)
    sliced = list(values[start:end])
    if len(sliced) < width:
        sliced.extend([pad_value] * (width - len(sliced)))
    return sliced


def scatter_shard_delta(
    global_delta: list[float], shard_delta: list[float], shard_start: int
) -> list[float]:
    """Fold a shard-range mean delta back into the full-length global delta
    (aggregator side). Padding coordinates beyond the vector end are
    dropped."""
    if (
        isinstance(shard_start, bool)
        or not isinstance(shard_start, int)
        or shard_start < 0
    ):
        raise ValueError(
            f"shard_start must be a non-negative integer, got {shard_start!r}"
        )
    out = list(global_delta)
    for offset, value in enumerate(shard_delta):
        index = shard_start + offset
        if index >= len(out):
            break
        out[index] += float(value)
    return out


# ---------------------------------------------------------------------------
# Data classes
# ---------------------------------------------------------------------------

@dataclass
class ShardConfig:
    """Configuration describing how a model is partitioned into shards.

    Parameters
    ----------
    total_params:
        Total number of trainable parameters in the full model
        (e.g. ``7_000_000_000`` for a 7B model).
    num_shards:
        Number of pipeline-parallel shards to create.
    layers_per_shard:
        Explicit per-shard layer ranges as ``[(start_layer, end_layer), ...]``.
        If empty the ranges are derived automatically from *total_params* /
        *num_shards* when :func:`partition_model` is called.
    activation_checkpointing:
        Whether to enable gradient checkpointing within each shard to reduce
        peak VRAM usage at the cost of an extra forward pass.
    micro_batch_size:
        Micro-batch size used during pipeline-parallel training.
    """

    total_params: int
    num_shards: int
    layers_per_shard: list[tuple[int, int]] = field(default_factory=list)
    activation_checkpointing: bool = True
    micro_batch_size: int = 4


@dataclass
class ModelShard:
    """Descriptor for a single model shard.

    ``layer_range``/``param_count``/``ipfs_cid`` are the canonical field names
    used by the richer pipeline-sharding path.  Compatibility properties expose
    the older scheduler API's ``start_layer``/``end_layer``/``parameter_count``/
    ``model_cid`` names.
    """

    shard_index: int
    layer_range: range
    param_count: int = 0
    ipfs_cid: Optional[str] = None

    @property
    def start_layer(self) -> int:
        return self.layer_range.start

    @property
    def end_layer(self) -> int:
        return self.layer_range.stop

    @property
    def parameter_count(self) -> int:
        return self.param_count

    @property
    def model_cid(self) -> str:
        return self.ipfs_cid or ""

    @property
    def num_layers(self) -> int:
        return max(0, self.end_layer - self.start_layer)


@dataclass
class WorkerShardAssignment:
    worker_id: str
    shard: ModelShard
    min_steps: int = 0


def plan_model_shards(
    num_layers: int,
    num_shards: int,
    *,
    parameter_count: int = 0,
    model_cid: str = "",
) -> list[ModelShard]:
    """Plan contiguous model shards with optional parameter/CID metadata."""
    if num_layers <= 0 or num_shards <= 0:
        return []

    base_layers, remainder = divmod(num_layers, num_shards)
    base_params, param_remainder = divmod(max(0, parameter_count), num_shards)

    shards: list[ModelShard] = []
    start_layer = 0
    for shard_index in range(num_shards):
        width = base_layers + (1 if shard_index < remainder else 0)
        end_layer = start_layer + width
        shard_params = base_params + (1 if shard_index < param_remainder else 0)
        shards.append(
            ModelShard(
                shard_index=shard_index,
                layer_range=range(start_layer, end_layer),
                param_count=shard_params,
                ipfs_cid=model_cid or None,
            )
        )
        start_layer = end_layer
    return shards


def validate_shards(shards: list[ModelShard], expected_layers: int) -> bool:
    """Return true when shards form a complete contiguous layer partition."""
    if not shards:
        return expected_layers <= 0

    ordered = sorted(shards, key=lambda shard: shard.shard_index)
    cursor = 0
    for expected_index, shard in enumerate(ordered):
        if shard.shard_index != expected_index:
            return False
        if shard.start_layer != cursor:
            return False
        if shard.end_layer < shard.start_layer:
            return False
        cursor = shard.end_layer
    return cursor == expected_layers


def bind_workers_to_shards(
    worker_ids: list[str],
    shards: list[ModelShard],
    *,
    min_steps: int = 0,
) -> list[WorkerShardAssignment]:
    """Bind each shard to a worker, wrapping when there are fewer workers."""
    if not worker_ids or not shards:
        return []

    assignments: list[WorkerShardAssignment] = []
    for shard in shards:
        worker_id = worker_ids[shard.shard_index % len(worker_ids)]
        assignments.append(
            WorkerShardAssignment(
                worker_id=worker_id,
                shard=shard,
                min_steps=min_steps,
            )
        )
    return assignments


def shard_for_index(
    num_layers: int,
    num_shards: int,
    shard_index: int,
    *,
    parameter_count: int = 0,
    model_cid: str = "",
) -> ModelShard | None:
    """Return the shard for an assignment index, wrapping across shards."""
    shards = plan_model_shards(
        num_layers,
        num_shards,
        parameter_count=parameter_count,
        model_cid=model_cid,
    )
    if not shards:
        return None
    return shards[shard_index % len(shards)]


# ---------------------------------------------------------------------------
# Pipeline parallelism
# ---------------------------------------------------------------------------

class PipelineParallelism:
    """Partition a PyTorch model into pipeline-parallel shards.

    Each shard holds a contiguous slice of the model's *named children*
    (top-level ``nn.Module`` sub-modules).  When torch is unavailable the
    class degrades gracefully -- ``create_shards`` returns descriptors only
    and the forward / gradient methods raise ``RuntimeError``.

    Parameters
    ----------
    model:
        Full model (``nn.Module``) to be partitioned.  May be ``None`` when
        torch is unavailable.
    shard_config:
        Sharding parameters.
    """

    def __init__(self, model: Any, shard_config: ShardConfig) -> None:
        self.model = model
        self.shard_config = shard_config
        self._shards: list[ModelShard] = []
        self._shard_modules: dict[int, Any] = {}

    # ------------------------------------------------------------------
    # Public API
    # ------------------------------------------------------------------

    def create_shards(self) -> list[ModelShard]:
        """Partition the model into shards and return their descriptors.

        When torch is available the method also populates an internal mapping
        from shard index to a ``nn.ModuleList`` containing the corresponding
        child modules.  This mapping is used by :meth:`forward_shard` and
        :meth:`get_shard_parameters`.

        Returns
        -------
        list[ModelShard]
            One :class:`ModelShard` per shard in ascending index order.
        """
        num_shards = self.shard_config.num_shards

        # Collect top-level named children (layers) from the model when torch
        # is available.  Fall back to an empty list of pseudo-layers based on
        # the explicit layer ranges in the config.
        if _TORCH_AVAILABLE and self.model is not None:
            children: list[tuple[str, Any]] = list(self.model.named_children())
            num_layers = len(children)
        else:
            # Derive number of layers from the config when torch is absent.
            if self.shard_config.layers_per_shard:
                num_layers = max(stop for _, stop in self.shard_config.layers_per_shard)
            else:
                # Fallback: treat params / 1e8 as approximate layer count.
                num_layers = max(1, self.shard_config.total_params // 100_000_000)
            children = []

        layer_assignments = assign_layers(num_layers, num_shards)

        self._shards = []
        self._shard_modules = {}

        for shard_index, layer_range in layer_assignments:
            # Estimate parameter count proportionally.
            shard_fraction = len(layer_range) / max(num_layers, 1)
            param_count = math.ceil(self.shard_config.total_params * shard_fraction)

            shard = ModelShard(
                shard_index=shard_index,
                layer_range=layer_range,
                param_count=param_count,
            )
            self._shards.append(shard)

            # Build torch module container when possible.
            if _TORCH_AVAILABLE and children:
                shard_children = [
                    module for _, module in children[layer_range.start:layer_range.stop]
                ]
                self._shard_modules[shard_index] = nn.ModuleList(shard_children)

        return self._shards

    def forward_shard(self, shard_index: int, inputs: Any) -> Any:
        """Run a forward pass through the layers belonging to *shard_index*.

        Parameters
        ----------
        shard_index:
            Index of the shard to execute.
        inputs:
            Activations (tensor or tuple of tensors) fed into the first layer
            of this shard.  The output of the last layer is returned.

        Raises
        ------
        RuntimeError
            If torch is not available.
        IndexError
            If *shard_index* is out of range.
        """
        if not _TORCH_AVAILABLE:
            raise RuntimeError(
                "torch is required for forward_shard but is not installed."
            )
        if shard_index not in self._shard_modules:
            raise IndexError(
                f"Shard {shard_index} not found. Call create_shards() first."
            )

        module_list = self._shard_modules[shard_index]
        x = inputs
        for layer in module_list:
            if self.shard_config.activation_checkpointing:
                x = torch.utils.checkpoint.checkpoint(layer, x, use_reentrant=False)
            else:
                x = layer(x)
        return x

    def get_shard_parameters(self, shard_index: int) -> list[Any]:
        """Return the trainable parameters for *shard_index*.

        Returns
        -------
        list[torch.nn.Parameter]
            All parameters belonging to the shard's layers.

        Raises
        ------
        RuntimeError
            If torch is not available.
        IndexError
            If *shard_index* is out of range.
        """
        if not _TORCH_AVAILABLE:
            raise RuntimeError(
                "torch is required for get_shard_parameters but is not installed."
            )
        if shard_index not in self._shard_modules:
            raise IndexError(
                f"Shard {shard_index} not found. Call create_shards() first."
            )
        return list(self._shard_modules[shard_index].parameters())

    def get_shard_gradient_norm(self, shard_index: int) -> float:
        """Compute the L2 norm of all gradients in *shard_index*.

        Only parameters whose ``.grad`` is not ``None`` are included.
        Returns ``0.0`` when no gradients exist (e.g. before backward pass).

        Raises
        ------
        RuntimeError
            If torch is not available.
        IndexError
            If *shard_index* is out of range.
        """
        if not _TORCH_AVAILABLE:
            raise RuntimeError(
                "torch is required for get_shard_gradient_norm but is not installed."
            )
        params = self.get_shard_parameters(shard_index)
        grad_tensors = [p.grad for p in params if p.grad is not None]
        if not grad_tensors:
            return 0.0
        flat = torch.cat([g.detach().flatten() for g in grad_tensors])
        return float(torch.norm(flat).item())

    # ------------------------------------------------------------------
    # Accessors
    # ------------------------------------------------------------------

    @property
    def shards(self) -> list[ModelShard]:
        """Shard descriptors (populated after :meth:`create_shards`)."""
        return list(self._shards)


# ---------------------------------------------------------------------------
# Module-level helpers
# ---------------------------------------------------------------------------

def partition_model(
    model_spec: Any,
    shard_config: ShardConfig,
) -> list[ModelShard]:
    """Build a list of :class:`ModelShard` objects from a *model_spec* and config.

    This function does not require a live torch model -- it derives shard
    descriptors purely from the numeric parameters in *shard_config*.  It is
    typically called by the task scheduler before model weights are downloaded.

    Parameters
    ----------
    model_spec:
        An arbitrary object whose ``num_layers`` attribute (int) and
        ``total_params`` attribute (int) are read when present.  Missing
        attributes fall back to the values in *shard_config*.
    shard_config:
        Sharding configuration.

    Returns
    -------
    list[ModelShard]
        Descriptors for each shard in ascending index order.
    """
    # Resolve total layer count.
    if hasattr(model_spec, "num_layers") and model_spec.num_layers:
        num_layers: int = int(model_spec.num_layers)
    elif shard_config.layers_per_shard:
        num_layers = max(stop for _, stop in shard_config.layers_per_shard)
    else:
        # Fallback heuristic: 1 layer per 100M parameters.
        num_layers = max(1, shard_config.total_params // 100_000_000)

    # Resolve total param count.
    total_params: int = (
        int(model_spec.total_params)
        if hasattr(model_spec, "total_params") and model_spec.total_params
        else shard_config.total_params
    )

    layer_assignments = assign_layers(num_layers, shard_config.num_shards)

    shards: list[ModelShard] = []
    for shard_index, layer_range in layer_assignments:
        shard_fraction = len(layer_range) / max(num_layers, 1)
        param_count = math.ceil(total_params * shard_fraction)
        shards.append(
            ModelShard(
                shard_index=shard_index,
                layer_range=layer_range,
                param_count=param_count,
            )
        )
    return shards


def create_shard_assignments(
    task_model_spec: Any,
    available_workers: list[Any],
) -> dict[int, Any]:
    """Assign workers to model shards based on hardware capability.

    Workers are sorted by ``gpu_memory_gb`` (descending) and then assigned
    to shards round-robin so that the most capable workers handle the most
    parameter-heavy shards.

    Parameters
    ----------
    task_model_spec:
        An object with at least a ``shard_config`` attribute
        (:class:`ShardConfig`).  Additional attributes ``num_layers`` and
        ``total_params`` are forwarded to :func:`partition_model`.
    available_workers:
        List of worker info objects.  Each must have:
        * ``id`` -- unique worker identifier
        * ``gpu_memory_gb`` (int/float, default 0) -- GPU VRAM in gigabytes
        * ``reputation_score`` (float, default 0.0) -- on-chain reputation
        * ``workers_per_shard`` is taken from ``task_model_spec`` when present
          (default 1)

    Returns
    -------
    dict[int, Any]
        Mapping from ``worker.id`` to a simple namespace / dict with keys:
        ``shard_index``, ``layer_range``, ``model_cid``, ``min_steps``.
    """
    shard_config: ShardConfig = task_model_spec.shard_config
    shards = partition_model(task_model_spec, shard_config)
    num_shards = len(shards)
    if num_shards == 0 or not available_workers:
        return {}

    min_steps: int = int(getattr(task_model_spec, "min_steps", 50))

    # Sort workers: highest GPU memory first, then by reputation as tie-break.
    ranked = sorted(
        available_workers,
        key=lambda w: (
            float(getattr(w, "gpu_memory_gb", 0)),
            float(getattr(w, "reputation_score", 0.0)),
        ),
        reverse=True,
    )

    assignments: dict[int, Any] = {}
    for position, worker in enumerate(ranked):
        shard_index = position % num_shards
        shard = shards[shard_index]
        assignments[worker.id] = _ShardAssignment(
            shard_index=shard_index,
            layer_range=shard.layer_range,
            model_cid=shard.ipfs_cid,
            min_steps=min_steps,
        )

    return assignments


# ---------------------------------------------------------------------------
# Internal lightweight assignment descriptor
# ---------------------------------------------------------------------------

@dataclass
class _ShardAssignment:
    """Internal descriptor returned by :func:`create_shard_assignments`."""

    shard_index: int
    layer_range: range
    model_cid: Optional[str]
    min_steps: int
