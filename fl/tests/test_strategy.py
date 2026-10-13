import math

import pytest
from flchain_fl.strategy import (
    _FLWR_AVAILABLE,
    FedAvgChain,
    FedAvgChainStrategy,
    FlowerContractError,
)


def test_legacy_scalar_helper_uses_strict_positive_finite_inputs():
    assert FedAvgChainStrategy.aggregate([(10, 1.0), (30, 2.0)]) == 1.75

    for values in (
        [],
        [(0, 1.0)],
        [(-1, 1.0)],
        [(True, 1.0)],
        [(1, float("nan"))],
        [(1, float("inf"))],
    ):
        with pytest.raises(FlowerContractError):
            FedAvgChainStrategy.aggregate(values)


def test_strategy_module_imports_without_optional_flower_dependency():
    if _FLWR_AVAILABLE:
        assert FedAvgChain.__name__ == "FedAvgChain"
        return

    with pytest.raises(RuntimeError, match="optional dependency"):
        FedAvgChain(
            initial_parameters=None,
            parameter_names=[],
            model_version_root="0" * 64,
        )


def test_scalar_helper_rejects_aggregation_overflow():
    almost_infinite = math.nextafter(float("inf"), 0.0)
    with pytest.raises(FlowerContractError, match="not finite"):
        FedAvgChainStrategy.aggregate([(1, almost_infinite), (1, almost_infinite)])
    with pytest.raises(FlowerContractError, match="not finite"):
        FedAvgChainStrategy.aggregate([(2, almost_infinite), (2, -almost_infinite)])
