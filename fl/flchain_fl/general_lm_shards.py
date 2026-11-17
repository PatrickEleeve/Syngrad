"""Topology-pinned rank-local snapshots, without full FSDP state gathers.

FSDP use_orig_params exposes the local 1D parameter views between iterations.
Copy those views (including empty shards), replicated buffers and local Adam
state. Only plain containers/tensors are serialized: no ShardedTensor, DCP
pickle metadata, arbitrary classes or resharding. The exact installed wrapping
code, runtime, topology and initial model are bound by the outer manifest.
"""


def _module(model, spec):
    return model.module if spec["parallelism"] == "ddp" else model


def _layout(values):
    return {
        name: (list(value.shape), str(value.dtype)) for name, value in values.items()
    }


def local_state(model, optimizer, spec, step, rank):
    module = _module(model, spec)
    parameters = dict(module.named_parameters())
    buffers = dict(module.named_buffers())
    return {
        "spec": spec,
        "step": step,
        "rank": rank,
        "layout": {"parameters": _layout(parameters), "buffers": _layout(buffers)},
        "parameters": {k: v.detach().cpu().clone() for k, v in parameters.items()},
        "buffers": {k: v.detach().cpu().clone() for k, v in buffers.items()},
        "optimizer": optimizer.state_dict(),
    }


def restore_local(state, model, optimizer, spec, rank):
    import torch

    module = _module(model, spec)
    parameters = dict(module.named_parameters())
    buffers = dict(module.named_buffers())
    layout = {"parameters": _layout(parameters), "buffers": _layout(buffers)}
    if (
        set(state)
        != {"spec", "step", "rank", "layout", "parameters", "buffers", "optimizer"}
        or state["spec"] != spec
        or type(state["rank"]) is not int
        or state["rank"] != rank
        or state["layout"] != layout
    ):
        raise ValueError("rank-local checkpoint topology/layout mismatch")
    # Validate all tensors before mutating the live model. Loading must never
    # silently reshape or cast a shard from another layout/rank.
    for kind, target in (("parameters", parameters), ("buffers", buffers)):
        saved = state[kind]
        if not isinstance(saved, dict) or saved.keys() != target.keys():
            raise ValueError("rank-local checkpoint tensor set mismatch")
        for name, value in saved.items():
            original = target[name]
            if (
                not isinstance(value, torch.Tensor)
                or value.shape != original.shape
                or value.dtype != original.dtype
                or (value.is_floating_point() and not torch.isfinite(value).all())
            ):
                raise ValueError("rank-local checkpoint tensor mismatch")
    saved_optimizer = state["optimizer"]
    current_optimizer = optimizer.state_dict()
    if (
        set(saved_optimizer) != {"state", "param_groups"}
        or saved_optimizer["param_groups"] != current_optimizer["param_groups"]
    ):
        raise ValueError("rank-local optimizer contract mismatch")
    expected_ids = {}
    for group, serialized in zip(
        optimizer.param_groups, current_optimizer["param_groups"]
    ):
        for parameter, identifier in zip(group["params"], serialized["params"]):
            if parameter.requires_grad and parameter.numel():
                expected_ids[identifier] = parameter
    if saved_optimizer["state"].keys() != expected_ids.keys():
        raise ValueError("rank-local optimizer parameter set mismatch")
    for identifier, parameter in expected_ids.items():
        moments = saved_optimizer["state"][identifier]
        if set(moments) != {"step", "exp_avg", "exp_avg_sq"}:
            raise ValueError("rank-local Adam state mismatch")
        counter = moments["step"]
        if (
            not isinstance(counter, torch.Tensor)
            or counter.numel() != 1
            or counter.item() != state["step"]
        ):
            raise ValueError("rank-local optimizer step mismatch")
        for key in ("exp_avg", "exp_avg_sq"):
            value = moments[key]
            if (
                not isinstance(value, torch.Tensor)
                or value.shape != parameter.shape
                or value.dtype != parameter.dtype
                or not torch.isfinite(value).all()
            ):
                raise ValueError("rank-local optimizer moment mismatch")
    optimizer.load_state_dict(saved_optimizer)
    with torch.no_grad():
        for kind, target in (("parameters", parameters), ("buffers", buffers)):
            for name, value in target.items():
                value.copy_(state[kind][name])
