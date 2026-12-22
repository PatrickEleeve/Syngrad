from flchain_fl.model_sharding import (
    assign_layers,
    bind_workers_to_shards,
    plan_model_shards,
    shard_for_index,
    validate_shards,
)


def test_plan_model_shards_evenly_covers_layers():
    shards = plan_model_shards(24, 4, parameter_count=1200, model_cid="ipfs://model")

    assert len(shards) == 4
    assert validate_shards(shards, 24) is True
    assert [(shard.start_layer, shard.end_layer) for shard in shards] == [
        (0, 6),
        (6, 12),
        (12, 18),
        (18, 24),
    ]
    assert sum(shard.parameter_count for shard in shards) == 1200
    assert all(shard.model_cid == "ipfs://model" for shard in shards)


def test_assign_layers_preserves_legacy_range_shape():
    assignments = assign_layers(10, 3)
    assert assignments == [
        (0, range(0, 4)),
        (1, range(4, 7)),
        (2, range(7, 10)),
    ]


def test_bind_workers_to_shards_round_robins_when_workers_are_fewer():
    shards = plan_model_shards(8, 4)
    bound = bind_workers_to_shards(["worker-a", "worker-b"], shards, min_steps=50)

    assert [assignment.worker_id for assignment in bound] == [
        "worker-a",
        "worker-b",
        "worker-a",
        "worker-b",
    ]
    assert all(assignment.min_steps == 50 for assignment in bound)


def test_shard_for_index_wraps_across_available_shards():
    shard = shard_for_index(12, 4, 5, model_cid="cid-1")
    assert shard is not None
    assert shard.shard_index == 1
    assert (shard.start_layer, shard.end_layer) == (3, 6)
    assert shard.model_cid == "cid-1"


# --- M6: fixed shard coordinate ranges --------------------------------------


def test_shard_coordinate_range_uniform_width_covers_vector():
    from flchain_fl.model_sharding import shard_coordinate_range

    vector_len, num_shards = 10, 4  # width = ceil(10/4) = 3
    ranges = [shard_coordinate_range(vector_len, num_shards, i) for i in range(num_shards)]
    assert ranges == [(0, 3), (3, 6), (6, 9), (9, 10)]
    # Coverage without overlap.
    covered = [i for start, end in ranges for i in range(start, end)]
    assert covered == list(range(vector_len))


def test_shard_coordinate_range_validates_inputs():
    import pytest

    from flchain_fl.model_sharding import shard_coordinate_range

    with pytest.raises(ValueError):
        shard_coordinate_range(0, 2, 0)
    with pytest.raises(ValueError):
        shard_coordinate_range(10, 0, 0)
    with pytest.raises(ValueError):
        shard_coordinate_range(10, 2, 2)


def test_shard_slice_pads_last_shard_to_uniform_width():
    from flchain_fl.model_sharding import shard_slice

    values = list(range(1, 11))  # len 10, 4 shards -> width 3
    assert shard_slice(values, 4, 0) == [1, 2, 3]
    assert shard_slice(values, 4, 2) == [7, 8, 9]
    assert shard_slice(values, 4, 3) == [10, 0, 0]  # zero-padded
    # All slices have the SAME length (chain requires uniform vector_len).
    assert len({len(shard_slice(values, 4, i)) for i in range(4)}) == 1


def test_scatter_shard_delta_folds_into_window_and_drops_padding():
    from flchain_fl.model_sharding import scatter_shard_delta, shard_slice

    full = [0.0] * 10
    # Shard 3 of 4 (window start 9, width 3, 2 padding coords).
    out = scatter_shard_delta(full, [0.5, 0.1, 0.2], 9)
    assert out[9] == 0.5
    assert len(out) == 10  # padding beyond the vector end was dropped

    # Round trip: slicing then scattering every shard reconstructs the vector.
    values = [float(v) for v in range(1, 11)]
    rebuilt = [0.0] * 10
    for shard in range(4):
        window = shard_slice(values, 4, shard, pad_value=0.0)
        rebuilt = scatter_shard_delta(rebuilt, window, shard * len(window))
    assert rebuilt == values


def test_scatter_shard_delta_rejects_negative_and_bool_shard_start():
    import pytest

    from flchain_fl.model_sharding import scatter_shard_delta

    with pytest.raises(ValueError, match="non-negative"):
        scatter_shard_delta([0.0] * 4, [1.0, 2.0], -1)
    with pytest.raises(ValueError, match="non-negative"):
        scatter_shard_delta([0.0] * 4, [1.0], True)


def test_create_shard_assignments_handles_empty_shards():
    from types import SimpleNamespace

    from flchain_fl.model_sharding import ShardConfig, create_shard_assignments

    spec = SimpleNamespace(
        shard_config=ShardConfig(total_params=0, num_shards=0),
        num_layers=0,
        total_params=0,
    )
    workers = [SimpleNamespace(id=1, gpu_memory_gb=16, reputation_score=1.0)]
    assert create_shard_assignments(spec, workers) == {}
