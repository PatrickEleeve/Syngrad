"""Strict, simulation-only Flower compatibility adapter.

The production FLChain data plane is the authenticated gRPC aggregator in
``flchain_fl.aggregator``. A normal Flower ``FitRes`` does not carry the salts
and coordinate openings required to reconstruct FLChain's V2 update Merkle
root, so this module deliberately makes no chain-verification claim.

``FedAvgChain`` remains available as a deprecated compatibility name. It is a
concrete Flower 1.46 ``FedAvg`` subclass, reads model weights exclusively from
``FitRes.parameters``, and returns a Flower ``Parameters`` value. The adapter
uses uniform aggregation by default (or an explicit server-owned weight map),
never worker-reported loss or sample counts. Its server-owned positional model
schema rejects malformed client updates as whole submissions.
"""

from __future__ import annotations

import hashlib
import logging
import math
import os
import re
import warnings
from collections import Counter
from collections.abc import Mapping, Sequence
from importlib.metadata import PackageNotFoundError
from importlib.metadata import version as distribution_version
from numbers import Integral, Real
from typing import Any

from .config import normalize_deployment_mode
from .ipfs_client import LocalFileStorage

log = logging.getLogger(__name__)

_OPTIONAL_EXTRA_MESSAGE = (
    "FedAvgChain requires Flower 1.46; install the optional dependency with "
    "`pip install -e 'fl[flower]'` (or `pip install 'flchain-fl[flower]'`)."
)
_ROOT_RE = re.compile(r"^[0-9a-f]{64}$")
_FORBIDDEN_RESULT_METRICS = frozenset(
    {"model_update", "verified", "update_root", "commitment_ref"}
)
_LEGACY_CHAIN_KWARGS = frozenset(
    {
        "chain_client",
        "task_id",
        "epoch",
        "shard_index",
        "worker_accounts",
        "shapley_permutations",
        "shapley_seed",
    }
)
_FIT_MODEL_ROOT_KEY = "flchain_model_version_root"
_FIT_SCHEMA_ROOT_KEY = "flchain_parameter_schema_root"
_RESERVED_CONFIG_KEYS = frozenset(
    {_FIT_MODEL_ROOT_KEY, _FIT_SCHEMA_ROOT_KEY, "flchain_simulation_only"}
)
_SINT64_MIN = -(2**63)
_SINT64_MAX = 2**63 - 1
_RESERVED_AGGREGATE_METRICS = frozenset(
    {"num_received", "num_accepted", "num_rejected", "num_failures"}
)

try:
    import numpy as np
    from flwr.common import Code, ndarrays_to_parameters, parameters_to_ndarrays
    from flwr.server.strategy import FedAvg as _FlowerFedAvg

    _FLWR_AVAILABLE = True
    _FLWR_IMPORT_ERROR: ImportError | None = None
    try:
        _FLWR_VERSION = distribution_version("flwr")
    except PackageNotFoundError:
        _FLWR_VERSION = "unknown"
    _FLWR_VERSION_SUPPORTED = bool(re.match(r"^1\.46(?:\.|$)", _FLWR_VERSION))
except ImportError as exc:  # pragma: no cover - exercised in torch-free CI
    np = None  # type: ignore[assignment]
    Code = None  # type: ignore[assignment]
    ndarrays_to_parameters = None  # type: ignore[assignment]
    parameters_to_ndarrays = None  # type: ignore[assignment]
    _FLWR_AVAILABLE = False
    _FLWR_IMPORT_ERROR = exc
    _FLWR_VERSION = None
    _FLWR_VERSION_SUPPORTED = False

    class _FlowerFedAvg:  # type: ignore[no-redef]
        """Import-only placeholder; construction is rejected below."""


class FlowerContractError(ValueError):
    """A Flower submission violates the simulation adapter contract."""


def _require_ok_status(response: Any, *, context: str) -> None:
    """Reject a Flower response whose ``status.code`` is not ``Code.OK``.

    Flower can place a completed but unsuccessful RPC (for example
    ``FIT_NOT_IMPLEMENTED``) in ``results``; its payload must never reach the
    aggregate or the evaluation metrics."""
    status = getattr(response, "status", None)
    if Code is None or getattr(status, "code", None) != Code.OK:
        raise FlowerContractError(f"{context}.status must be Code.OK")


class _ArraySchema:
    """Immutable positional contract for one Flower parameter tensor."""

    __slots__ = ("dtype", "name", "shape", "size")

    def __init__(self, *, name: str, shape: tuple[int, ...], dtype: str, size: int):
        self.name = name
        self.shape = shape
        self.dtype = dtype
        self.size = size


def _require_flower() -> None:
    if _FLWR_AVAILABLE and _FLWR_VERSION_SUPPORTED:
        return
    if _FLWR_AVAILABLE:
        raise RuntimeError(
            "FedAvgChain supports Flower >=1.46,<1.47 only; found "
            f"{_FLWR_VERSION!r}. Install the flchain-fl[flower] extra."
        )
    raise RuntimeError(_OPTIONAL_EXTRA_MESSAGE) from _FLWR_IMPORT_ERROR


def _validate_root(value: str, *, field_name: str) -> str:
    if not isinstance(value, str) or not _ROOT_RE.fullmatch(value):
        raise FlowerContractError(
            f"{field_name} must be 64 lowercase hexadecimal characters"
        )
    return value


def _validate_positive_int(value: Any, *, field_name: str) -> int:
    if isinstance(value, bool) or not isinstance(value, Integral) or int(value) <= 0:
        raise FlowerContractError(f"{field_name} must be a positive integer")
    return int(value)


def _validate_positive_weight(value: Any, *, field_name: str) -> float:
    if isinstance(value, bool) or not isinstance(value, Real):
        raise FlowerContractError(f"{field_name} must be a positive finite number")
    try:
        weight = float(value)
    except (OverflowError, ValueError) as exc:
        raise FlowerContractError(
            f"{field_name} must be a positive finite number"
        ) from exc
    if not math.isfinite(weight) or weight <= 0.0:
        raise FlowerContractError(f"{field_name} must be a positive finite number")
    return weight


def _validate_fraction(value: Any, *, field_name: str) -> float:
    if isinstance(value, bool) or not isinstance(value, Real):
        raise FlowerContractError(f"{field_name} must be finite and within [0, 1]")
    try:
        fraction = float(value)
    except (OverflowError, ValueError) as exc:
        raise FlowerContractError(
            f"{field_name} must be finite and within [0, 1]"
        ) from exc
    if not math.isfinite(fraction) or not 0.0 <= fraction <= 1.0:
        raise FlowerContractError(f"{field_name} must be finite and within [0, 1]")
    return fraction


def _validate_scalar_metrics(metrics: Any, *, context: str) -> dict[str, Any]:
    if metrics is None:
        return {}
    if not isinstance(metrics, Mapping):
        raise FlowerContractError(f"{context} metrics must be a mapping")
    validated: dict[str, Any] = {}
    for raw_key, value in metrics.items():
        if not isinstance(raw_key, str) or not raw_key:
            raise FlowerContractError(
                f"{context} metric names must be non-empty strings"
            )
        if isinstance(value, bool):
            validated[raw_key] = value
        elif isinstance(value, Integral):
            # Flower serialises int scalars as protobuf sint64.
            integer = int(value)
            if not _SINT64_MIN <= integer <= _SINT64_MAX:
                raise FlowerContractError(
                    f"{context} metric {raw_key!r} is outside the sint64 range"
                )
            validated[raw_key] = integer
        elif isinstance(value, Real):
            try:
                numeric = float(value)
            except (OverflowError, ValueError) as exc:
                raise FlowerContractError(
                    f"{context} metric {raw_key!r} must be finite"
                ) from exc
            if not math.isfinite(numeric):
                raise FlowerContractError(
                    f"{context} metric {raw_key!r} must be finite"
                )
            validated[raw_key] = numeric
        elif isinstance(value, (bytes, str)):
            validated[raw_key] = value
        else:
            raise FlowerContractError(
                f"{context} metric {raw_key!r} is not a Flower Scalar"
            )
    return validated


def _normalise_parameter_names(
    parameter_names: Sequence[str], *, expected_count: int
) -> tuple[str, ...]:
    if isinstance(parameter_names, (str, bytes)) or not isinstance(
        parameter_names, Sequence
    ):
        raise FlowerContractError("parameter_names must be a sequence of names")
    names = tuple(parameter_names)
    if len(names) != expected_count:
        raise FlowerContractError(
            "parameter_names count must match initial_parameters tensor count"
        )
    if any(not isinstance(name, str) or not name for name in names):
        raise FlowerContractError("parameter_names must contain non-empty strings")
    if len(set(names)) != len(names):
        raise FlowerContractError("parameter_names must be unique and ordered")
    return names


def _validated_array(value: Any, *, context: str) -> Any:
    _require_flower()
    array = np.asarray(value)
    if array.dtype.kind != "f" or array.dtype.itemsize not in {2, 4, 8}:
        raise FlowerContractError(
            f"{context} has unsupported dtype {array.dtype}; only float16, "
            "float32, and float64 model parameters are accepted"
        )
    if not np.isfinite(array).all():
        raise FlowerContractError(f"{context} contains NaN or infinity")
    return array


def _schema_for_arrays(
    arrays: Sequence[Any], names: Sequence[str]
) -> tuple[_ArraySchema, ...]:
    if not arrays:
        raise FlowerContractError("initial_parameters must contain at least one tensor")
    schemas: list[_ArraySchema] = []
    total_size = 0
    for index, (name, value) in enumerate(zip(names, arrays, strict=True)):
        array = _validated_array(
            value, context=f"initial parameter {name!r} at {index}"
        )
        size = int(array.size)
        total_size += size
        schemas.append(
            _ArraySchema(
                name=name,
                shape=tuple(int(part) for part in array.shape),
                dtype=array.dtype.str,
                size=size,
            )
        )
    if total_size <= 0:
        raise FlowerContractError(
            "initial_parameters must have a positive vector length"
        )
    return tuple(schemas)


def _schema_digest(schemas: Sequence[_ArraySchema]) -> str:
    digest = hashlib.sha256()
    digest.update(b"FLOWER-SIMULATION-PARAMETER-SCHEMA-V1\x00")
    digest.update(len(schemas).to_bytes(8, "big"))
    for schema in schemas:
        name = schema.name.encode("utf-8")
        dtype = schema.dtype.encode("ascii")
        digest.update(len(name).to_bytes(8, "big"))
        digest.update(name)
        digest.update(len(dtype).to_bytes(8, "big"))
        digest.update(dtype)
        digest.update(len(schema.shape).to_bytes(8, "big"))
        for dimension in schema.shape:
            digest.update(dimension.to_bytes(8, "big"))
    return digest.hexdigest()


def compute_model_version_root(
    arrays: Sequence[Any], parameter_names: Sequence[str]
) -> str:
    """Return the adapter's canonical root for one ordered model version.

    This root prevents accidental stale-model aggregation inside the simulation
    adapter. It is not the salted V2 ``update_root`` and is not chain evidence.
    """

    _require_flower()
    names = _normalise_parameter_names(parameter_names, expected_count=len(arrays))
    schemas = _schema_for_arrays(arrays, names)
    digest = hashlib.sha256()
    digest.update(b"FLOWER-SIMULATION-MODEL-VERSION-V1\x00")
    digest.update(bytes.fromhex(_schema_digest(schemas)))
    for index, (schema, value) in enumerate(zip(schemas, arrays, strict=True)):
        array = _validated_array(value, context=f"parameter {schema.name!r} at {index}")
        digest.update(array.tobytes(order="C"))
    return digest.hexdigest()


class FedAvgChain(_FlowerFedAvg):
    """Deprecated, simulation-only compatibility facade for Flower 1.46.

    ``initial_parameters`` and ordered ``parameter_names`` establish the only
    accepted tensor schema. Each client must echo the server-provided
    model/schema roots in ``FitRes.metrics``. Use the dedicated gRPC aggregator
    for every security- or reward-bearing round.
    """

    def __init__(
        self,
        *,
        initial_parameters: Any,
        parameter_names: Sequence[str],
        model_version_root: str,
        storage: LocalFileStorage | None = None,
        deployment_mode: str | None = None,
        server_weights: Mapping[str, float] | None = None,
        evaluation_metric_names: Sequence[str] = (),
        fraction_fit: float = 1.0,
        fraction_evaluate: float = 1.0,
        min_fit_clients: int = 2,
        min_evaluate_clients: int = 2,
        min_available_clients: int = 2,
        evaluate_fn: Any = None,
        on_fit_config_fn: Any = None,
        on_evaluate_config_fn: Any = None,
        accept_failures: bool = True,
        **compatibility_kwargs: Any,
    ) -> None:
        _require_flower()
        warnings.warn(
            "FedAvgChain is deprecated and simulation-only; production FLChain "
            "rounds must use the authenticated gRPC aggregator.",
            DeprecationWarning,
            stacklevel=2,
        )
        legacy = sorted(_LEGACY_CHAIN_KWARGS.intersection(compatibility_kwargs))
        if legacy:
            raise FlowerContractError(
                "Flower results cannot be bound to salted V2 commitments; remove "
                f"legacy pseudo-verification argument(s): {', '.join(legacy)}"
            )
        if compatibility_kwargs:
            unknown = ", ".join(sorted(compatibility_kwargs))
            raise TypeError(f"unexpected FedAvgChain argument(s): {unknown}")

        # The process environment is authoritative: an explicit non-production
        # argument cannot override FLCHAIN_DEPLOYMENT_MODE=production.
        environment_mode = normalize_deployment_mode(
            os.getenv("FLCHAIN_DEPLOYMENT_MODE", "local")
        )
        mode = (
            normalize_deployment_mode(deployment_mode)
            if deployment_mode is not None
            else environment_mode
        )
        if "production" in (mode, environment_mode):
            raise FlowerContractError(
                "FedAvgChain is simulation-only and is disabled in production; "
                "use flchain_fl.aggregator.AggregatorGrpcServer"
            )
        if initial_parameters is None:
            raise FlowerContractError(
                "initial_parameters is required to freeze the positional model schema"
            )

        try:
            initial_arrays = list(parameters_to_ndarrays(initial_parameters))
        except Exception as exc:
            raise FlowerContractError(
                "initial_parameters is not a decodable Flower Parameters value"
            ) from exc
        names = _normalise_parameter_names(
            parameter_names, expected_count=len(initial_arrays)
        )
        schemas = _schema_for_arrays(initial_arrays, names)
        declared_root = _validate_root(
            model_version_root, field_name="model_version_root"
        )
        computed_root = compute_model_version_root(initial_arrays, names)
        if declared_root != computed_root:
            raise FlowerContractError(
                "model_version_root does not match initial_parameters and "
                "parameter_names"
            )

        if isinstance(evaluation_metric_names, (str, bytes)) or not isinstance(
            evaluation_metric_names, Sequence
        ):
            raise FlowerContractError(
                "evaluation_metric_names must be a sequence of names"
            )
        metric_names = tuple(evaluation_metric_names)
        if any(not isinstance(name, str) or not name for name in metric_names):
            raise FlowerContractError(
                "evaluation_metric_names must contain non-empty strings"
            )
        if len(set(metric_names)) != len(metric_names):
            raise FlowerContractError("evaluation_metric_names must be unique")
        collisions = sorted(
            (_RESERVED_AGGREGATE_METRICS | _RESERVED_CONFIG_KEYS).intersection(
                metric_names
            )
        )
        if collisions:
            raise FlowerContractError(
                "evaluation_metric_names contains reserved key(s): "
                + ", ".join(collisions)
            )
        if not isinstance(accept_failures, bool):
            raise FlowerContractError("accept_failures must be a boolean")
        for field_name, callback in (
            ("evaluate_fn", evaluate_fn),
            ("on_fit_config_fn", on_fit_config_fn),
            ("on_evaluate_config_fn", on_evaluate_config_fn),
        ):
            if callback is not None and not callable(callback):
                raise FlowerContractError(f"{field_name} must be callable or None")
        fit_fraction = _validate_fraction(fraction_fit, field_name="fraction_fit")
        evaluate_fraction = _validate_fraction(
            fraction_evaluate, field_name="fraction_evaluate"
        )
        minimum_fit = _validate_positive_int(
            min_fit_clients, field_name="min_fit_clients"
        )
        minimum_evaluate = _validate_positive_int(
            min_evaluate_clients, field_name="min_evaluate_clients"
        )
        minimum_available = _validate_positive_int(
            min_available_clients, field_name="min_available_clients"
        )
        if minimum_available < max(minimum_fit, minimum_evaluate):
            raise FlowerContractError(
                "min_available_clients must be at least min_fit_clients and "
                "min_evaluate_clients"
            )

        self.storage = storage or LocalFileStorage()
        self.deployment_mode = mode
        self.parameter_names = names
        self._parameter_schema = schemas
        self.parameter_schema_root = _schema_digest(schemas)
        self.model_version_root = declared_root
        self.vector_length = sum(schema.size for schema in schemas)
        self.evaluation_metric_names = metric_names
        self._server_weights = self._validate_server_weights(server_weights)
        self._caller_on_fit_config_fn = on_fit_config_fn
        self._caller_on_evaluate_config_fn = on_evaluate_config_fn
        self._checkpoint_cids: dict[int, str] = {}

        super().__init__(
            fraction_fit=fit_fraction,
            fraction_evaluate=evaluate_fraction,
            min_fit_clients=minimum_fit,
            min_evaluate_clients=minimum_evaluate,
            min_available_clients=minimum_available,
            evaluate_fn=evaluate_fn,
            on_fit_config_fn=self._fit_config,
            on_evaluate_config_fn=self._evaluate_config,
            accept_failures=accept_failures,
            initial_parameters=initial_parameters,
            fit_metrics_aggregation_fn=None,
            evaluate_metrics_aggregation_fn=None,
            inplace=False,
        )

    def aggregate_fit(
        self,
        server_round: int,
        results: list[tuple[Any, Any]],
        failures: list[Any],
    ) -> tuple[Any | None, dict[str, Any]]:
        """Aggregate schema-valid ``FitRes.parameters`` with server weights."""

        if not results:
            return None, {}
        if failures and not self.accept_failures:
            return None, {
                "num_received": len(results),
                "num_rejected": 0,
                "num_failures": len(failures),
            }

        accepted: list[tuple[str, list[Any]]] = []
        rejected = 0
        duplicate_clients = self._duplicate_client_ids(results)
        for result in results:
            try:
                client_id, arrays = self._normalise_fit_result(result)
                if client_id in duplicate_clients:
                    raise FlowerContractError(
                        f"duplicate Flower client id in one round: {client_id!r}"
                    )
                accepted.append((client_id, arrays))
            except (FlowerContractError, TypeError, ValueError) as exc:
                rejected += 1
                log.warning(
                    "Round %d: rejected malformed Flower fit result: %s",
                    server_round,
                    exc,
                )

        accepted.sort(key=lambda item: item[0])

        if len(accepted) < self.min_fit_clients:
            return None, {
                "num_received": len(results),
                "num_accepted": len(accepted),
                "num_rejected": rejected,
                "num_failures": len(failures),
            }

        weights = self._weights_for_clients([client_id for client_id, _ in accepted])
        aggregated_arrays = self.weighted_average(
            [arrays for _, arrays in accepted], weights
        )
        next_root = compute_model_version_root(aggregated_arrays, self.parameter_names)
        cid = self.storage.upload_checkpoint(
            self._checkpoint_payload(
                server_round=server_round,
                arrays=aggregated_arrays,
                model_version_root=next_root,
            )
        )
        self._checkpoint_cids[server_round] = cid
        self.model_version_root = next_root
        return ndarrays_to_parameters(aggregated_arrays), {
            "simulation_only": True,
            "num_received": len(results),
            "num_accepted": len(accepted),
            "num_rejected": rejected,
            "num_failures": len(failures),
            "checkpoint_cid": cid,
            "model_version_root": next_root,
            "parameter_schema_root": self.parameter_schema_root,
            "vector_length": self.vector_length,
            "weight_source": "server-map"
            if self._server_weights is not None
            else "uniform",
        }

    def aggregate_evaluate(
        self,
        server_round: int,
        results: list[tuple[Any, Any]],
        failures: list[Any],
    ) -> tuple[float | None, dict[str, Any]]:
        """Aggregate positive-count, finite, server-schema evaluation data."""

        if not results:
            return None, {}
        if failures and not self.accept_failures:
            return None, {
                "num_received": len(results),
                "num_rejected": 0,
                "num_failures": len(failures),
            }
        accepted: list[tuple[str, int, float, dict[str, float]]] = []
        rejected = 0
        duplicate_clients = self._duplicate_client_ids(results)
        for result in results:
            try:
                client_id, sample_count, loss, metrics = (
                    self._normalise_evaluate_result(result)
                )
                if client_id in duplicate_clients:
                    raise FlowerContractError(
                        f"duplicate Flower client id in one round: {client_id!r}"
                    )
                accepted.append((client_id, sample_count, loss, metrics))
            except (FlowerContractError, TypeError, ValueError) as exc:
                rejected += 1
                log.warning(
                    "Round %d: rejected malformed Flower evaluation result: %s",
                    server_round,
                    exc,
                )

        accepted.sort(key=lambda item: item[0])
        if len(accepted) < self.min_evaluate_clients:
            return None, {
                "num_received": len(results),
                "num_accepted": len(accepted),
                "num_rejected": rejected,
                "num_failures": len(failures),
            }

        total_examples = sum(sample_count for _, sample_count, _, _ in accepted)
        try:
            loss = (
                math.fsum(
                    sample_count * item_loss
                    for _, sample_count, item_loss, _ in accepted
                )
                / total_examples
            )
        except (OverflowError, ValueError) as exc:
            raise FlowerContractError("aggregated evaluation loss overflowed") from exc
        if not math.isfinite(loss):
            raise FlowerContractError("aggregated evaluation loss is not finite")
        aggregated_metrics: dict[str, Any] = {}
        for name in self.evaluation_metric_names:
            try:
                value = (
                    math.fsum(
                        sample_count * metrics[name]
                        for _, sample_count, _, metrics in accepted
                    )
                    / total_examples
                )
            except (OverflowError, ValueError) as exc:
                raise FlowerContractError(
                    f"aggregated evaluation metric {name!r} overflowed"
                ) from exc
            if not math.isfinite(value):
                raise FlowerContractError(
                    f"aggregated evaluation metric {name!r} is not finite"
                )
            aggregated_metrics[name] = value
        aggregated_metrics.update(
            {
                "num_received": len(results),
                "num_accepted": len(accepted),
                "num_rejected": rejected,
                "num_failures": len(failures),
            }
        )
        return loss, aggregated_metrics

    def weighted_average(
        self, updates: Sequence[Sequence[Any]], weights: Sequence[float]
    ) -> list[Any]:
        """Strictly aggregate complete updates against the frozen schema."""

        if not updates:
            raise FlowerContractError("weighted_average requires at least one update")
        if len(updates) != len(weights):
            raise FlowerContractError(
                "weights length must exactly match the number of updates"
            )
        validated_weights = [
            _validate_positive_weight(weight, field_name=f"weights[{index}]")
            for index, weight in enumerate(weights)
        ]
        try:
            total_weight = math.fsum(validated_weights)
        except OverflowError as exc:
            raise FlowerContractError("sum of weights overflowed") from exc
        if not math.isfinite(total_weight) or total_weight <= 0.0:
            raise FlowerContractError("sum of weights must be positive and finite")
        validated_updates = [
            self._validate_update(update, context=f"update[{index}]")
            for index, update in enumerate(updates)
        ]
        output: list[Any] = []
        for parameter_index, schema in enumerate(self._parameter_schema):
            accumulator_dtype = np.float64
            accumulator = np.zeros(schema.shape, dtype=accumulator_dtype)
            for update, weight in zip(
                validated_updates, validated_weights, strict=True
            ):
                accumulator += update[parameter_index].astype(
                    accumulator_dtype, copy=False
                ) * (weight / total_weight)
            if not np.isfinite(accumulator).all():
                raise FlowerContractError(
                    f"aggregation overflowed parameter {schema.name!r}"
                )
            cast = accumulator.astype(np.dtype(schema.dtype), copy=False)
            if not np.isfinite(cast).all():
                raise FlowerContractError(
                    f"aggregation cast overflowed parameter {schema.name!r}"
                )
            output.append(cast)
        return output

    def checkpoint_cid(self, server_round: int) -> str | None:
        """Return the simulation checkpoint CID produced in ``server_round``."""

        return self._checkpoint_cids.get(server_round)

    def _fit_config(self, server_round: int) -> dict[str, Any]:
        config: dict[str, Any] = {}
        if self._caller_on_fit_config_fn is not None:
            candidate = self._caller_on_fit_config_fn(server_round)
            if not isinstance(candidate, Mapping):
                raise FlowerContractError("on_fit_config_fn must return a mapping")
            config = _validate_scalar_metrics(candidate, context="fit config")
        collision = sorted(_RESERVED_CONFIG_KEYS.intersection(config))
        if collision:
            raise FlowerContractError(
                "on_fit_config_fn attempted to override reserved key(s): "
                + ", ".join(collision)
            )
        config.update(
            {
                "flchain_simulation_only": True,
                _FIT_MODEL_ROOT_KEY: self.model_version_root,
                _FIT_SCHEMA_ROOT_KEY: self.parameter_schema_root,
            }
        )
        return config

    def _evaluate_config(self, server_round: int) -> dict[str, Any]:
        config: dict[str, Any] = {}
        if self._caller_on_evaluate_config_fn is not None:
            candidate = self._caller_on_evaluate_config_fn(server_round)
            if not isinstance(candidate, Mapping):
                raise FlowerContractError("on_evaluate_config_fn must return a mapping")
            config = _validate_scalar_metrics(candidate, context="evaluate config")
        collision = sorted(_RESERVED_CONFIG_KEYS.intersection(config))
        if collision:
            raise FlowerContractError(
                "on_evaluate_config_fn attempted to override reserved key(s): "
                + ", ".join(collision)
            )
        config.update(
            {
                "flchain_simulation_only": True,
                _FIT_MODEL_ROOT_KEY: self.model_version_root,
                _FIT_SCHEMA_ROOT_KEY: self.parameter_schema_root,
            }
        )
        return config

    @staticmethod
    def _duplicate_client_ids(results: Sequence[Any]) -> frozenset[str]:
        client_ids: list[str] = []
        for result in results:
            if not isinstance(result, (tuple, list)) or len(result) != 2:
                continue
            client_id = getattr(result[0], "cid", None)
            if isinstance(client_id, str) and client_id.strip():
                client_ids.append(client_id)
        counts = Counter(client_ids)
        return frozenset(client_id for client_id, count in counts.items() if count > 1)

    def _validate_server_weights(
        self, server_weights: Mapping[str, float] | None
    ) -> dict[str, float] | None:
        if server_weights is None:
            return None
        if not isinstance(server_weights, Mapping) or not server_weights:
            raise FlowerContractError("server_weights must be a non-empty mapping")
        output: dict[str, float] = {}
        for client_id, weight in server_weights.items():
            if not isinstance(client_id, str) or not client_id.strip():
                raise FlowerContractError(
                    "server_weights keys must be non-empty Flower client ids"
                )
            output[client_id] = _validate_positive_weight(
                weight, field_name=f"server_weights[{client_id!r}]"
            )
        try:
            total = math.fsum(output.values())
        except OverflowError as exc:
            raise FlowerContractError("sum of server_weights must be finite") from exc
        if not math.isfinite(total):
            raise FlowerContractError("sum of server_weights must be finite")
        return output

    def _weights_for_clients(self, client_ids: Sequence[str]) -> list[float]:
        if self._server_weights is None:
            return [1.0] * len(client_ids)
        missing = [
            client_id
            for client_id in client_ids
            if client_id not in self._server_weights
        ]
        if missing:
            raise FlowerContractError(
                "server_weights has no weight for accepted client(s): "
                + ", ".join(sorted(missing))
            )
        return [self._server_weights[client_id] for client_id in client_ids]

    def _validate_update(self, arrays: Sequence[Any], *, context: str) -> list[Any]:
        if isinstance(arrays, (bytes, str)) or not isinstance(arrays, Sequence):
            raise FlowerContractError(f"{context} must be an ordered tensor sequence")
        if len(arrays) != len(self._parameter_schema):
            raise FlowerContractError(
                f"{context} tensor count does not match the frozen schema"
            )
        validated: list[Any] = []
        vector_length = 0
        for index, (schema, value) in enumerate(
            zip(self._parameter_schema, arrays, strict=True)
        ):
            array = _validated_array(
                value, context=f"{context} parameter {schema.name!r} at {index}"
            )
            shape = tuple(int(part) for part in array.shape)
            if shape != schema.shape:
                raise FlowerContractError(
                    f"{context} parameter {schema.name!r} shape {shape} does not "
                    f"match {schema.shape}"
                )
            if array.dtype.str != schema.dtype:
                raise FlowerContractError(
                    f"{context} parameter {schema.name!r} dtype {array.dtype.str} "
                    f"does not match {schema.dtype}"
                )
            vector_length += int(array.size)
            validated.append(array)
        if vector_length != self.vector_length:
            raise FlowerContractError(
                f"{context} vector length does not match the frozen schema"
            )
        return validated

    def _normalise_fit_result(self, result: Any) -> tuple[str, list[Any]]:
        if not isinstance(result, (tuple, list)) or len(result) != 2:
            raise FlowerContractError("fit result must be a (ClientProxy, FitRes) pair")
        client_proxy, fit_res = result
        client_id = getattr(client_proxy, "cid", None)
        if not isinstance(client_id, str) or not client_id.strip():
            raise FlowerContractError("Flower client id must be a non-empty string")
        if self._server_weights is not None and client_id not in self._server_weights:
            raise FlowerContractError(
                f"server_weights has no weight for Flower client {client_id!r}"
            )
        _require_ok_status(fit_res, context="FitRes")
        if not hasattr(fit_res, "parameters"):
            raise FlowerContractError("FitRes.parameters is required")
        _validate_positive_int(
            getattr(fit_res, "num_examples", None), field_name="FitRes.num_examples"
        )
        metrics = _validate_scalar_metrics(
            getattr(fit_res, "metrics", None), context="FitRes"
        )
        forbidden = sorted(
            key for key in metrics if key.strip().lower() in _FORBIDDEN_RESULT_METRICS
        )
        if forbidden:
            raise FlowerContractError(
                "FitRes.metrics contains forbidden pseudo-verification/payload key(s): "
                + ", ".join(forbidden)
            )
        if metrics.get(_FIT_MODEL_ROOT_KEY) != self.model_version_root:
            raise FlowerContractError(
                f"FitRes.metrics[{_FIT_MODEL_ROOT_KEY!r}] must echo the current "
                "server root"
            )
        if metrics.get(_FIT_SCHEMA_ROOT_KEY) != self.parameter_schema_root:
            raise FlowerContractError(
                f"FitRes.metrics[{_FIT_SCHEMA_ROOT_KEY!r}] must echo the server "
                "schema root"
            )
        try:
            arrays = list(parameters_to_ndarrays(fit_res.parameters))
        except Exception as exc:
            raise FlowerContractError("FitRes.parameters cannot be decoded") from exc
        return client_id, self._validate_update(arrays, context=f"client {client_id!r}")

    def _normalise_evaluate_result(
        self, result: Any
    ) -> tuple[str, int, float, dict[str, float]]:
        if not isinstance(result, (tuple, list)) or len(result) != 2:
            raise FlowerContractError(
                "evaluation result must be a (ClientProxy, EvaluateRes) pair"
            )
        client_proxy, evaluate_res = result
        client_id = getattr(client_proxy, "cid", None)
        if not isinstance(client_id, str) or not client_id.strip():
            raise FlowerContractError("Flower client id must be a non-empty string")
        _require_ok_status(evaluate_res, context="EvaluateRes")
        sample_count = _validate_positive_int(
            getattr(evaluate_res, "num_examples", None),
            field_name="EvaluateRes.num_examples",
        )
        raw_loss = getattr(evaluate_res, "loss", None)
        if isinstance(raw_loss, bool) or not isinstance(raw_loss, Real):
            raise FlowerContractError("EvaluateRes.loss must be a finite number")
        try:
            loss = float(raw_loss)
        except (OverflowError, ValueError) as exc:
            raise FlowerContractError(
                "EvaluateRes.loss must be a finite number"
            ) from exc
        if not math.isfinite(loss):
            raise FlowerContractError("EvaluateRes.loss must be a finite number")
        raw_metrics = getattr(evaluate_res, "metrics", None)
        if not isinstance(raw_metrics, Mapping):
            raise FlowerContractError("EvaluateRes.metrics must be a mapping")
        if raw_metrics.get(_FIT_MODEL_ROOT_KEY) != self.model_version_root:
            raise FlowerContractError(
                f"EvaluateRes.metrics[{_FIT_MODEL_ROOT_KEY!r}] must echo the current "
                "server root"
            )
        if raw_metrics.get(_FIT_SCHEMA_ROOT_KEY) != self.parameter_schema_root:
            raise FlowerContractError(
                f"EvaluateRes.metrics[{_FIT_SCHEMA_ROOT_KEY!r}] must echo the server "
                "schema root"
            )
        declared = set(raw_metrics) - {_FIT_MODEL_ROOT_KEY, _FIT_SCHEMA_ROOT_KEY}
        if declared != set(self.evaluation_metric_names):
            raise FlowerContractError(
                "EvaluateRes.metrics keys do not match evaluation_metric_names"
            )
        metrics: dict[str, float] = {}
        for name in self.evaluation_metric_names:
            value = raw_metrics[name]
            if isinstance(value, bool) or not isinstance(value, Real):
                raise FlowerContractError(
                    f"EvaluateRes metric {name!r} must be numeric"
                )
            try:
                numeric = float(value)
            except (OverflowError, ValueError) as exc:
                raise FlowerContractError(
                    f"EvaluateRes metric {name!r} must be finite"
                ) from exc
            if not math.isfinite(numeric):
                raise FlowerContractError(f"EvaluateRes metric {name!r} must be finite")
            metrics[name] = numeric
        return client_id, sample_count, loss, metrics

    def _checkpoint_payload(
        self, *, server_round: int, arrays: Sequence[Any], model_version_root: str
    ) -> dict[str, Any]:
        tensors = [
            {
                "name": schema.name,
                "shape": list(schema.shape),
                "dtype": schema.dtype,
                "values": array.tolist(),
            }
            for schema, array in zip(self._parameter_schema, arrays, strict=True)
        ]
        return {
            "format": "flchain-flower-simulation-v1",
            "simulation_only": True,
            "server_round": int(server_round),
            "model_version_root": model_version_root,
            "parameter_schema_root": self.parameter_schema_root,
            "vector_length": self.vector_length,
            "tensors": tensors,
        }


class FedAvgChainStrategy:
    """Deprecated strict scalar-average helper retained for compatibility."""

    @staticmethod
    def aggregate(weighted_metrics: list[tuple[int, float]]) -> float:
        """Return a positive-count weighted average of finite metrics."""

        if not weighted_metrics:
            raise FlowerContractError("weighted_metrics must not be empty")
        validated: list[tuple[int, float]] = []
        for index, pair in enumerate(weighted_metrics):
            if not isinstance(pair, (tuple, list)) or len(pair) != 2:
                raise FlowerContractError(
                    f"weighted_metrics[{index}] must be a (count, value) pair"
                )
            count = _validate_positive_int(
                pair[0], field_name=f"weighted_metrics[{index}].count"
            )
            value = pair[1]
            if isinstance(value, bool) or not isinstance(value, Real):
                raise FlowerContractError(
                    f"weighted_metrics[{index}].value must be finite"
                )
            try:
                numeric = float(value)
            except (OverflowError, ValueError) as exc:
                raise FlowerContractError(
                    f"weighted_metrics[{index}].value must be finite"
                ) from exc
            if not math.isfinite(numeric):
                raise FlowerContractError(
                    f"weighted_metrics[{index}].value must be finite"
                )
            validated.append((count, numeric))
        total = sum(count for count, _ in validated)
        try:
            result = math.fsum(count * value for count, value in validated) / total
        except (OverflowError, ValueError) as exc:
            raise FlowerContractError(
                "weighted metric aggregation is not finite"
            ) from exc
        if not math.isfinite(result):
            raise FlowerContractError("weighted metric aggregation is not finite")
        return result
