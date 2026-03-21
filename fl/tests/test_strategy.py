from flchain_fl.strategy import FedAvgChainStrategy


def test_strategy_matches_weighted_average():
    result = FedAvgChainStrategy.aggregate([(10, 1.0), (30, 2.0)])

    assert result == 1.75

