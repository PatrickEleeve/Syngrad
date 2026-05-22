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
