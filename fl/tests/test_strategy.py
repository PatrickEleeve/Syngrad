import math

import pytest

from flchain_fl.chain_client import InMemoryChainClient
from flchain_fl.strategy import FedAvgChain, FedAvgChainStrategy, FitResult


def test_strategy_matches_weighted_average():
    result = FedAvgChainStrategy.aggregate([(10, 1.0), (30, 2.0)])

    assert result == 1.75


def test_shapley_seed_makes_sampling_reproducible_for_simulation():
    results = [
        FitResult("a", num_samples=10, loss=1.0, model_update={}, verified=True),
        FitResult("b", num_samples=20, loss=0.8, model_update={}, verified=True),
        FitResult("c", num_samples=30, loss=0.7, model_update={}, verified=True),
    ]
    first = FedAvgChain(shapley_seed=123, shapley_permutations=8).compute_shapley_weights(results)
    second = FedAvgChain(shapley_seed=123, shapley_permutations=8).compute_shapley_weights(results)

    assert first == second


def test_shapley_permutations_are_clamped_positive():
    strategy = FedAvgChain(shapley_permutations=0)

    assert strategy.shapley_permutations == 1


def test_shapley_first_position_does_not_erase_the_better_worker():
    results = [
        FitResult("better", num_samples=10, loss=1.0, model_update={}),
        FitResult("worse", num_samples=10, loss=3.0, model_update={}),
    ]

    for seed in range(4):
        weights = FedAvgChain(
            shapley_seed=seed, shapley_permutations=1
        ).compute_shapley_weights(results)
        assert weights[0] > 0.99
        assert weights[1] < 0.01


def test_shapley_nonfinite_loss_cannot_poison_other_workers():
    results = [
        FitResult("better", num_samples=10, loss=1.0, model_update={}),
        FitResult("invalid", num_samples=10, loss=float("nan"), model_update={}),
        FitResult("worse", num_samples=10, loss=3.0, model_update={}),
    ]

    weights = FedAvgChain(
        shapley_seed=1, shapley_permutations=20
    ).compute_shapley_weights(results)

    assert all(math.isfinite(weight) for weight in weights)
    assert sum(weights) == pytest.approx(1.0)
    assert weights[0] > weights[2]
    assert weights[1] == pytest.approx(weights[2])


def test_chain_client_is_fail_closed_without_authoritative_lookup():
    class _NoLookup:
        pass

    strategy = FedAvgChain(chain_client=_NoLookup(), task_id=1)
    kept = strategy._filter_verified(
        [FitResult("w", num_samples=1, loss=0.0, model_update={"x": 1.0}, verified=True)],
        server_round=3,
    )
    assert kept == []


def test_chain_client_uses_task_epoch_shard_lookup():
    class _Chain:
        def __init__(self):
            self.calls: list[tuple] = []

        def is_commitment_verified(self, worker_id, task_id, epoch, shard_index=0):
            self.calls.append((worker_id, task_id, epoch, shard_index))
            return worker_id == "honest"

        def get_task_epoch(self, task_id):
            del task_id
            return 4

    chain = _Chain()
    strategy = FedAvgChain(chain_client=chain, task_id=7, shard_index=1)
    results = [
        FitResult(
            "honest",
            num_samples=1,
            loss=0.0,
            model_update={"x": 1.0},
            verified=False,
            metadata={"epoch": 4},
        ),
        FitResult(
            "liar",
            num_samples=1,
            loss=0.0,
            model_update={"x": 1.0},
            verified=True,
            metadata={"epoch": 4},
        ),
    ]
    kept = strategy._filter_verified(results, server_round=99)
    assert [item.worker_id for item in kept] == ["honest"]
    assert chain.calls == [("honest", 7, 4, 1), ("liar", 7, 4, 1)]


def test_in_memory_chain_lookup_keys_task_epoch_shard():
    client = InMemoryChainClient()
    client.create_task(1, "aa" * 32)
    client.submit_commitment(
        1,
        {
            "worker_id": "honest",
            "epoch": 2,
            "shard_index": 0,
            "model_hash": "aa" * 32,
            "num_samples": 1,
            "num_steps": 1,
            "dp_noise_commitment": "00" * 32,
            "vrf_output": "11" * 32,
            "quantized_norm": 1,
            "commitment": {},
        },
    )
    client.tasks[1].epoch = 2
    strategy = FedAvgChain(chain_client=client, task_id=1)
    kept = strategy._filter_verified(
        [
            FitResult(
                "honest",
                num_samples=1,
                loss=0.0,
                model_update={"x": 1.0},
                verified=False,
                metadata={"epoch": 99, "shard_index": 0},
            ),
        ],
        server_round=1,
    )
    assert [item.worker_id for item in kept] == ["honest"]


def test_chain_lookup_ignores_worker_supplied_epoch():
    client = InMemoryChainClient()
    client.create_task(1, "aa" * 32)
    client.submit_commitment(
        1,
        {
            "worker_id": "honest",
            "epoch": 2,
            "shard_index": 0,
            "model_hash": "aa" * 32,
            "num_samples": 1,
            "num_steps": 1,
            "dp_noise_commitment": "00" * 32,
            "vrf_output": "11" * 32,
            "quantized_norm": 1,
            "commitment": {},
        },
    )
    # Chain is still on epoch 1; worker metadata claims the old verified epoch.
    strategy = FedAvgChain(chain_client=client, task_id=1)
    kept = strategy._filter_verified(
        [
            FitResult(
                "honest",
                num_samples=1,
                loss=0.0,
                model_update={"x": 1.0},
                verified=True,
                metadata={"epoch": 2},
            )
        ],
        server_round=1,
    )
    assert kept == []


def test_chain_lookup_ignores_worker_supplied_shard_index():
    client = InMemoryChainClient()
    client.create_task(1, "aa" * 32)
    client.submit_commitment(
        1,
        {
            "worker_id": "honest",
            "epoch": 2,
            "shard_index": 0,
            "model_hash": "aa" * 32,
            "num_samples": 1,
            "num_steps": 1,
            "dp_noise_commitment": "00" * 32,
            "vrf_output": "11" * 32,
            "quantized_norm": 1,
            "commitment": {},
        },
    )
    strategy = FedAvgChain(chain_client=client, task_id=1, shard_index=1)
    kept = strategy._filter_verified(
        [
            FitResult(
                "honest",
                num_samples=1,
                loss=0.0,
                model_update={"x": 1.0},
                verified=True,
                metadata={"epoch": 2, "shard_index": 0},
            )
        ],
        server_round=1,
    )
    assert kept == []


def test_chain_lookup_maps_flower_cid_to_on_chain_account():
    class _Chain:
        def is_commitment_verified(self, worker_id, task_id, epoch, shard_index=0):
            del task_id, epoch, shard_index
            return worker_id == "5FHneW46xGXgs5mUiveU4sbTyGBzmstUspZC92UhjJM694ty"

        def get_task_epoch(self, task_id):
            del task_id
            return 1

    strategy = FedAvgChain(
        chain_client=_Chain(),
        task_id=1,
        worker_accounts={"flower-cid": "5FHneW46xGXgs5mUiveU4sbTyGBzmstUspZC92UhjJM694ty"},
    )
    kept = strategy._filter_verified(
        [FitResult("flower-cid", num_samples=1, loss=0.0, model_update={"x": 1.0})],
        server_round=1,
    )
    assert [item.worker_id for item in kept] == ["flower-cid"]
    missing = FedAvgChain(
        chain_client=_Chain(),
        task_id=1,
        worker_accounts={"other": "5FHneW46xGXgs5mUiveU4sbTyGBzmstUspZC92UhjJM694ty"},
    )._filter_verified(
        [FitResult("flower-cid", num_samples=1, loss=0.0, model_update={"x": 1.0})],
        server_round=1,
    )
    assert missing == []


def test_offline_strategy_still_uses_result_verified_flag():
    strategy = FedAvgChain()
    kept = strategy._filter_verified(
        [
            FitResult("a", num_samples=1, loss=0.0, model_update={"x": 1.0}, verified=True),
            FitResult("b", num_samples=1, loss=0.0, model_update={"x": 1.0}, verified=False),
        ],
        server_round=1,
    )
    assert [item.worker_id for item in kept] == ["a"]
