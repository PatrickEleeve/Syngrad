from __future__ import annotations

from fractions import Fraction
from types import SimpleNamespace

import numpy as np
import pytest
from flchain_fl.ipfs_client import LocalFileStorage
from flchain_fl.strategy import (
    FedAvgChain,
    FlowerContractError,
    compute_model_version_root,
)
from flwr.common import (
    Code,
    EvaluateRes,
    FitRes,
    Status,
    ndarrays_to_parameters,
    parameters_to_ndarrays,
)
from flwr.server.strategy import FedAvg

STATUS = Status(code=Code.OK, message="ok")
NAMES = ("weight", "bias")


def _arrays(value: float = 0.0) -> list[np.ndarray]:
    return [
        np.full((2, 2), value, dtype=np.float32),
        np.full((2,), value, dtype=np.float32),
    ]


def _strategy(tmp_path, **overrides) -> FedAvgChain:
    initial = overrides.pop("initial_arrays", _arrays())
    names = overrides.pop("parameter_names", NAMES)
    parameters = ndarrays_to_parameters(initial)
    root = overrides.pop(
        "model_version_root", compute_model_version_root(initial, names)
    )
    with pytest.warns(DeprecationWarning, match="simulation-only"):
        return FedAvgChain(
            initial_parameters=parameters,
            parameter_names=names,
            model_version_root=root,
            storage=LocalFileStorage(str(tmp_path)),
            min_fit_clients=overrides.pop("min_fit_clients", 1),
            min_evaluate_clients=overrides.pop("min_evaluate_clients", 1),
            min_available_clients=overrides.pop("min_available_clients", 1),
            **overrides,
        )


def _fit_metrics(strategy: FedAvgChain, **extra) -> dict:
    return {
        "flchain_model_version_root": strategy.model_version_root,
        "flchain_parameter_schema_root": strategy.parameter_schema_root,
        **extra,
    }


def _fit(
    strategy: FedAvgChain,
    client_id: str,
    arrays: list[np.ndarray],
    *,
    num_examples: int = 1,
    metrics: dict | None = None,
):
    proxy = SimpleNamespace(cid=client_id)
    return (
        proxy,
        FitRes(
            status=STATUS,
            parameters=ndarrays_to_parameters(arrays),
            num_examples=num_examples,
            metrics=_fit_metrics(strategy) if metrics is None else metrics,
        ),
    )


def _evaluate(
    client_id: str,
    *,
    num_examples: int,
    loss: float,
    metrics: dict,
    strategy: FedAvgChain | None = None,
):
    """Build an evaluation result; ``strategy`` adds the echoed server roots."""
    return (
        SimpleNamespace(cid=client_id),
        EvaluateRes(
            status=STATUS,
            loss=loss,
            num_examples=num_examples,
            metrics=metrics if strategy is None else _fit_metrics(strategy, **metrics),
        ),
    )


def test_real_flower_127_strategy_is_concrete_and_returns_parameters(tmp_path):
    strategy = _strategy(tmp_path)
    assert isinstance(strategy, FedAvg)

    parameters, metrics = strategy.aggregate_fit(
        1,
        [
            _fit(strategy, "small", _arrays(1.0), num_examples=1),
            _fit(strategy, "large", _arrays(3.0), num_examples=10_000),
        ],
        [],
    )

    assert parameters is not None
    aggregated = parameters_to_ndarrays(parameters)
    assert all(np.array_equal(array, np.full_like(array, 2.0)) for array in aggregated)
    assert metrics["weight_source"] == "uniform"
    assert metrics["num_accepted"] == 2
    assert strategy.checkpoint_cid(1) == metrics["checkpoint_cid"]


def test_fit_config_publishes_server_owned_roots(tmp_path):
    strategy = _strategy(tmp_path)
    config = strategy.on_fit_config_fn(3)

    assert config == {
        "flchain_simulation_only": True,
        "flchain_model_version_root": strategy.model_version_root,
        "flchain_parameter_schema_root": strategy.parameter_schema_root,
    }


def test_fit_config_normalises_numbers_to_flower_scalars(tmp_path):
    strategy = _strategy(
        tmp_path,
        on_fit_config_fn=lambda _round: {
            "lr": Fraction(1, 4),
            "epochs": np.int64(2),
            "momentum": np.float32(0.5),
        },
    )
    config = strategy.on_fit_config_fn(1)

    assert type(config["lr"]) is float and config["lr"] == 0.25
    assert type(config["epochs"]) is int and config["epochs"] == 2
    assert type(config["momentum"]) is float and config["momentum"] == 0.5


def test_fit_config_rejects_integer_outside_sint64(tmp_path):
    strategy = _strategy(tmp_path, on_fit_config_fn=lambda _round: {"big": 2**63})
    with pytest.raises(FlowerContractError, match="sint64"):
        strategy.on_fit_config_fn(1)


def test_evaluate_config_validates_callback_and_publishes_roots(tmp_path):
    strategy = _strategy(
        tmp_path / "valid",
        on_evaluate_config_fn=lambda server_round: {"server_round": server_round},
    )

    assert strategy.on_evaluate_config_fn(3) == {
        "server_round": 3,
        "flchain_simulation_only": True,
        "flchain_model_version_root": strategy.model_version_root,
        "flchain_parameter_schema_root": strategy.parameter_schema_root,
    }

    invalid = _strategy(
        tmp_path / "invalid",
        on_evaluate_config_fn=lambda _server_round: {"invalid": object()},
    )
    with pytest.raises(FlowerContractError, match="not a Flower Scalar"):
        invalid.on_evaluate_config_fn(3)


def test_server_weight_map_not_worker_loss_or_sample_count_controls_fit(tmp_path):
    strategy = _strategy(tmp_path, server_weights={"a": 1.0, "b": 3.0})
    results = [
        _fit(
            strategy,
            "a",
            _arrays(1.0),
            num_examples=100_000,
            metrics=_fit_metrics(strategy, loss=-1e30),
        ),
        _fit(
            strategy,
            "b",
            _arrays(3.0),
            num_examples=1,
            metrics=_fit_metrics(strategy, loss=1e30),
        ),
    ]

    parameters, metrics = strategy.aggregate_fit(1, results, [])
    assert parameters is not None
    assert all(
        np.array_equal(array, np.full_like(array, 2.5))
        for array in parameters_to_ndarrays(parameters)
    )
    assert metrics["weight_source"] == "server-map"


def test_missing_server_weight_rejects_that_client_not_the_round(tmp_path):
    strategy = _strategy(tmp_path, server_weights={"known": 2.0})
    parameters, metrics = strategy.aggregate_fit(
        1,
        [
            _fit(strategy, "unknown", _arrays(99.0)),
            _fit(strategy, "known", _arrays(4.0)),
        ],
        [],
    )

    assert parameters is not None
    assert metrics["num_accepted"] == 1
    assert metrics["num_rejected"] == 1
    assert all(
        np.array_equal(array, np.full_like(array, 4.0))
        for array in parameters_to_ndarrays(parameters)
    )


def test_duplicate_client_ids_reject_every_duplicate_submission(tmp_path):
    strategy = _strategy(tmp_path)
    parameters, metrics = strategy.aggregate_fit(
        1,
        [
            _fit(strategy, "duplicate", _arrays(1.0)),
            _fit(strategy, "unique", _arrays(4.0)),
            _fit(strategy, "duplicate", _arrays(99.0)),
        ],
        [],
    )

    assert parameters is not None
    assert metrics["num_accepted"] == 1
    assert metrics["num_rejected"] == 2
    assert all(
        np.array_equal(array, np.full_like(array, 4.0))
        for array in parameters_to_ndarrays(parameters)
    )


def test_fit_aggregation_is_deterministic_across_result_arrival_order(tmp_path):
    forward = _strategy(tmp_path / "forward")
    reverse = _strategy(tmp_path / "reverse")
    values = {"a": 1e20, "b": -1e20, "c": 3.0}
    forward_results = [
        _fit(forward, client_id, _arrays(value)) for client_id, value in values.items()
    ]
    reverse_results = [
        _fit(reverse, client_id, _arrays(value))
        for client_id, value in reversed(tuple(values.items()))
    ]

    forward_parameters, forward_metrics = forward.aggregate_fit(1, forward_results, [])
    reverse_parameters, reverse_metrics = reverse.aggregate_fit(1, reverse_results, [])

    assert forward_parameters is not None
    assert reverse_parameters is not None
    assert (
        forward_metrics["model_version_root"] == reverse_metrics["model_version_root"]
    )
    assert all(
        np.array_equal(left, right)
        for left, right in zip(
            parameters_to_ndarrays(forward_parameters),
            parameters_to_ndarrays(reverse_parameters),
            strict=True,
        )
    )


def test_accept_failures_false_rejects_whole_fit_round(tmp_path):
    strategy = _strategy(tmp_path, accept_failures=False)

    parameters, metrics = strategy.aggregate_fit(
        1, [_fit(strategy, "valid", _arrays(2.0))], [RuntimeError("transport")]
    )

    assert parameters is None
    assert metrics["num_failures"] == 1


@pytest.mark.parametrize(
    ("field_name", "value"),
    [
        ("fraction_fit", -0.01),
        ("fraction_fit", float("nan")),
        ("fraction_evaluate", 1.01),
    ],
)
def test_sampling_fractions_must_be_finite_unit_interval(tmp_path, field_name, value):
    with pytest.raises(FlowerContractError, match=field_name):
        _strategy(tmp_path, **{field_name: value})


@pytest.mark.parametrize("client_id", [None, "", "   ", 123])
def test_fit_requires_raw_nonempty_string_client_id(tmp_path, client_id):
    strategy = _strategy(tmp_path)
    _proxy, fit_res = _fit(strategy, "placeholder", _arrays(1.0))

    parameters, metrics = strategy.aggregate_fit(
        1, [(SimpleNamespace(cid=client_id), fit_res)], []
    )
    assert parameters is None
    assert metrics["num_rejected"] == 1


@pytest.mark.parametrize(
    "legacy_name",
    [
        "chain_client",
        "task_id",
        "epoch",
        "shard_index",
        "worker_accounts",
        "shapley_permutations",
        "shapley_seed",
    ],
)
def test_legacy_pseudo_chain_and_shapley_arguments_are_rejected(tmp_path, legacy_name):
    with pytest.raises(FlowerContractError, match="pseudo-verification"):
        _strategy(tmp_path, **{legacy_name: object()})


def test_production_mode_is_rejected(tmp_path):
    with pytest.raises(FlowerContractError, match="disabled in production"):
        _strategy(tmp_path, deployment_mode="production")


def test_production_environment_is_rejected(tmp_path, monkeypatch):
    monkeypatch.setenv("FLCHAIN_DEPLOYMENT_MODE", "production")
    with pytest.raises(FlowerContractError, match="disabled in production"):
        _strategy(tmp_path)


def test_production_environment_overrides_explicit_local_mode(tmp_path, monkeypatch):
    monkeypatch.setenv("FLCHAIN_DEPLOYMENT_MODE", "production")
    with pytest.raises(FlowerContractError, match="disabled in production"):
        _strategy(tmp_path, deployment_mode="local")


def test_server_weight_total_must_be_finite(tmp_path):
    with pytest.raises(FlowerContractError, match="sum of server_weights"):
        _strategy(tmp_path, server_weights={"a": 1e308, "b": 1e308})


@pytest.mark.parametrize(
    "forbidden_key",
    ["model_update", "verified", "update_root", "commitment_ref"],
)
def test_pseudo_verification_and_payload_metrics_reject_whole_update(
    tmp_path, forbidden_key
):
    strategy = _strategy(tmp_path)
    forged = _fit(
        strategy,
        "forged",
        _arrays(99.0),
        metrics=_fit_metrics(strategy, **{forbidden_key: "forged"}),
    )
    valid = _fit(strategy, "valid", _arrays(2.0))

    parameters, metrics = strategy.aggregate_fit(1, [forged, valid], [])
    assert parameters is not None
    assert metrics["num_rejected"] == 1
    assert all(
        np.array_equal(array, np.full_like(array, 2.0))
        for array in parameters_to_ndarrays(parameters)
    )


@pytest.mark.parametrize(
    "bad_arrays",
    [
        [np.zeros((2, 2), dtype=np.float32)],
        [
            np.zeros((4,), dtype=np.float32),
            np.zeros((2,), dtype=np.float32),
        ],
        [
            np.zeros((2, 2), dtype=np.float64),
            np.zeros((2,), dtype=np.float32),
        ],
        [
            np.full((2, 2), np.nan, dtype=np.float32),
            np.zeros((2,), dtype=np.float32),
        ],
        [
            np.full((2, 2), np.inf, dtype=np.float32),
            np.zeros((2,), dtype=np.float32),
        ],
        [
            np.zeros((2, 2), dtype=np.float32),
            np.zeros((2,), dtype=np.float32),
            np.zeros((1,), dtype=np.float32),
        ],
    ],
)
def test_positional_schema_rejects_count_shape_dtype_and_nonfinite_updates(
    tmp_path, bad_arrays
):
    strategy = _strategy(tmp_path)
    parameters, metrics = strategy.aggregate_fit(
        1, [_fit(strategy, "bad", bad_arrays)], []
    )

    assert parameters is None
    assert metrics["num_accepted"] == 0
    assert metrics["num_rejected"] == 1


def test_weighted_average_rejects_length_weights_and_unsupported_values(tmp_path):
    strategy = _strategy(tmp_path)
    with pytest.raises(FlowerContractError, match="exactly match"):
        strategy.weighted_average([_arrays(1.0), _arrays(2.0)], [1.0])
    with pytest.raises(FlowerContractError, match="positive finite"):
        strategy.weighted_average([_arrays(1.0)], [float("nan")])
    with pytest.raises(FlowerContractError, match="unsupported dtype"):
        strategy.weighted_average(
            [
                [
                    np.array([["x", "y"], ["z", "w"]]),
                    np.array(["x", "y"]),
                ]
            ],
            [1.0],
        )


def test_stale_model_or_schema_root_is_rejected(tmp_path):
    strategy = _strategy(tmp_path)
    for metrics in (
        {
            "flchain_model_version_root": "0" * 64,
            "flchain_parameter_schema_root": strategy.parameter_schema_root,
        },
        {
            "flchain_model_version_root": strategy.model_version_root,
            "flchain_parameter_schema_root": "0" * 64,
        },
    ):
        parameters, result_metrics = strategy.aggregate_fit(
            1, [_fit(strategy, "stale", _arrays(1.0), metrics=metrics)], []
        )
        assert parameters is None
        assert result_metrics["num_rejected"] == 1


def test_aggregate_evaluate_requires_positive_finite_uniform_schema(tmp_path):
    strategy = _strategy(tmp_path, evaluation_metric_names=("accuracy",))
    loss, metrics = strategy.aggregate_evaluate(
        1,
        [
            _evaluate(
                "a", num_examples=1, loss=1.0, metrics={"accuracy": 0.5},
                strategy=strategy,
            ),
            _evaluate(
                "b", num_examples=3, loss=3.0, metrics={"accuracy": 0.75},
                strategy=strategy,
            ),
        ],
        [],
    )

    assert loss == pytest.approx(2.5)
    assert metrics["accuracy"] == pytest.approx(0.6875)
    assert metrics["num_accepted"] == 2


def test_duplicate_evaluation_client_ids_are_all_rejected(tmp_path):
    strategy = _strategy(tmp_path, evaluation_metric_names=("accuracy",))
    loss, metrics = strategy.aggregate_evaluate(
        1,
        [
            _evaluate(
                "duplicate", num_examples=1, loss=1.0, metrics={"accuracy": 0.1},
                strategy=strategy,
            ),
            _evaluate(
                "valid", num_examples=1, loss=2.0, metrics={"accuracy": 0.5},
                strategy=strategy,
            ),
            _evaluate(
                "duplicate", num_examples=1, loss=3.0, metrics={"accuracy": 0.9},
                strategy=strategy,
            ),
        ],
        [],
    )

    assert loss == 2.0
    assert metrics["accuracy"] == 0.5
    assert metrics["num_accepted"] == 1
    assert metrics["num_rejected"] == 2


def test_evaluate_opposite_overflow_is_a_contract_error(tmp_path):
    strategy = _strategy(tmp_path)
    largest = np.finfo(np.float64).max

    with pytest.raises(FlowerContractError, match="overflowed"):
        strategy.aggregate_evaluate(
            1,
            [
                _evaluate(
                    "a", num_examples=2, loss=largest, metrics={},
                    strategy=strategy,
                ),
                _evaluate(
                    "b", num_examples=2, loss=-largest, metrics={},
                    strategy=strategy,
                ),
            ],
            [],
        )


def test_evaluate_requires_raw_nonempty_string_client_id(tmp_path):
    strategy = _strategy(tmp_path, evaluation_metric_names=("accuracy",))
    _proxy, evaluate_res = _evaluate(
        "placeholder", num_examples=1, loss=1.0, metrics={"accuracy": 0.5},
        strategy=strategy,
    )

    loss, metrics = strategy.aggregate_evaluate(
        1, [(SimpleNamespace(cid=None), evaluate_res)], []
    )
    assert loss is None
    assert metrics["num_rejected"] == 1


@pytest.mark.parametrize(
    "bad_result",
    [
        _evaluate("bad", num_examples=0, loss=1.0, metrics={"accuracy": 0.5}),
        _evaluate("bad", num_examples=-1, loss=1.0, metrics={"accuracy": 0.5}),
        _evaluate("bad", num_examples=1, loss=float("nan"), metrics={"accuracy": 0.5}),
        _evaluate("bad", num_examples=1, loss=float("inf"), metrics={"accuracy": 0.5}),
        _evaluate("bad", num_examples=1, loss=1.0, metrics={"accuracy": float("nan")}),
        _evaluate("bad", num_examples=1, loss=1.0, metrics={}),
        _evaluate("bad", num_examples=1, loss=1.0, metrics={"accuracy": True}),
    ],
)
def test_malformed_evaluation_result_is_excluded(tmp_path, bad_result):
    strategy = _strategy(tmp_path, evaluation_metric_names=("accuracy",))
    valid = _evaluate(
        "valid", num_examples=2, loss=2.0, metrics={"accuracy": 0.75}, strategy=strategy
    )
    proxy, bad = bad_result
    echoed = EvaluateRes(
        status=bad.status,
        loss=bad.loss,
        num_examples=bad.num_examples,
        metrics=_fit_metrics(strategy, **bad.metrics),
    )

    loss, metrics = strategy.aggregate_evaluate(1, [(proxy, echoed), valid], [])
    assert loss == 2.0
    assert metrics["accuracy"] == 0.75
    assert metrics["num_rejected"] == 1


def test_model_root_must_match_initial_parameters_and_names(tmp_path):
    with pytest.raises(FlowerContractError, match="does not match"):
        _strategy(tmp_path, model_version_root="0" * 64)
    with pytest.raises(FlowerContractError, match="count"):
        _strategy(tmp_path, parameter_names=("only-one",))


def test_non_ok_fit_status_is_rejected(tmp_path):
    strategy = _strategy(tmp_path)
    proxy, fit_res = _fit(strategy, "not-ok", _arrays(1.0))
    fit_res.status = Status(code=Code.FIT_NOT_IMPLEMENTED, message="no fit")
    parameters, metrics = strategy.aggregate_fit(1, [(proxy, fit_res)], [])
    assert parameters is None
    assert metrics["num_rejected"] == 1


def test_non_ok_evaluate_status_is_excluded(tmp_path):
    strategy = _strategy(tmp_path, evaluation_metric_names=("accuracy",))
    proxy, evaluate_res = _evaluate(
        "not-ok", num_examples=1, loss=1.0, metrics={"accuracy": 0.5},
        strategy=strategy,
    )
    evaluate_res.status = Status(code=Code.EVALUATE_NOT_IMPLEMENTED, message="no")
    loss, metrics = strategy.aggregate_evaluate(1, [(proxy, evaluate_res)], [])
    assert loss is None
    assert metrics["num_rejected"] == 1


@pytest.mark.parametrize(
    "override",
    [
        {"flchain_model_version_root": "0" * 64},
        {"flchain_parameter_schema_root": "0" * 64},
    ],
)
def test_evaluation_must_echo_current_roots(tmp_path, override):
    strategy = _strategy(tmp_path, evaluation_metric_names=("accuracy",))
    stale = _evaluate(
        "stale", num_examples=1, loss=1.0, metrics={"accuracy": 0.5}, strategy=strategy
    )
    stale[1].metrics.update(override)
    missing = _evaluate("missing", num_examples=1, loss=1.0, metrics={"accuracy": 0.5})
    valid = _evaluate(
        "valid", num_examples=2, loss=2.0, metrics={"accuracy": 0.75}, strategy=strategy
    )

    loss, metrics = strategy.aggregate_evaluate(1, [stale, missing, valid], [])
    assert loss == 2.0
    assert metrics["num_rejected"] == 2


def test_evaluation_metric_names_cannot_shadow_root_keys(tmp_path):
    with pytest.raises(FlowerContractError, match="reserved"):
        _strategy(
            tmp_path, evaluation_metric_names=("flchain_model_version_root",)
        )
