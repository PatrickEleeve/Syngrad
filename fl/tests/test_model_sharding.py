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
