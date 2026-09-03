"""Legacy Flower integration with an on-chain commitment-admission lookup,
worker-reported-loss permutation weighting, and checkpoint upload.

Flower (flwr) is used when available; if not installed the module falls back to an
internal base-class so that the rest of the codebase can import this file without
requiring Flower in the environment. This module is not the production secure-
aggregation path. Its admission lookup does not prove that a delivered update
matches the payload committed on chain, and its weighting is not model-update
Shapley valuation.
"""

from __future__ import annotations

import logging
import math
import random
from dataclasses import dataclass, field
from typing import Any

from .ipfs_client import LocalFileStorage

log = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# Optional Flower dependency
# ---------------------------------------------------------------------------
try:
    from flwr.server.strategy import Strategy as _FlwrStrategy  # type: ignore[import-untyped]

    _BASE_STRATEGY = _FlwrStrategy
    _FLWR_AVAILABLE = True
except ImportError:
    _FLWR_AVAILABLE = False

    class _BaseStrategy:  # type: ignore[no-redef]
        """Minimal stand-in for flwr.server.strategy.Strategy."""

        def initialize_parameters(self, client_manager: Any) -> Any:
            return None

        def configure_fit(
            self, server_round: int, parameters: Any, client_manager: Any
        ) -> list:
            return []

        def configure_evaluate(
            self, server_round: int, parameters: Any, client_manager: Any
        ) -> list:
            return []

        def evaluate(self, server_round: int, parameters: Any) -> Any:
            return None

        def aggregate_fit(
            self, server_round: int, results: list, failures: list
        ) -> tuple:
            raise NotImplementedError

        def aggregate_evaluate(
            self, server_round: int, results: list, failures: list
        ) -> tuple:
            raise NotImplementedError

    _BASE_STRATEGY = _BaseStrategy  # type: ignore[misc,assignment]


# ---------------------------------------------------------------------------
# Internal data containers
# ---------------------------------------------------------------------------


@dataclass
class FitResult:
    """Lightweight wrapper around a worker's training result.

    When Flower is available *raw_result* is the ``FitRes`` proto; without
    Flower callers pass a plain ``dict`` with the same keys.
    """

    worker_id: str
    num_samples: int
    loss: float  # Training loss reported by the worker
    model_update: dict[str, Any]  # {param_name: value} — the gradient/weight update
    verified: bool = False  # Compatibility flag for admission; not payload provenance
    metadata: dict[str, Any] = field(default_factory=dict)

    # ------------------------------------------------------------------
    # Convenience constructors
    # ------------------------------------------------------------------

    @classmethod
    def from_dict(cls, d: dict[str, Any]) -> "FitResult":
        return cls(
            worker_id=d["worker_id"],
            num_samples=int(d.get("num_samples", 0)),
            loss=float(d.get("loss", 0.0)),
            model_update=d.get("model_update", {}),
            verified=bool(d.get("verified", False)),
            metadata=d.get("metadata", {}),
        )


@dataclass
class EvalResult:
    worker_id: str
    num_samples: int
    loss: float
    metrics: dict[str, float] = field(default_factory=dict)


# ---------------------------------------------------------------------------
# FedAvgChain strategy
# ---------------------------------------------------------------------------


class FedAvgChain(_BASE_STRATEGY):
    """Federated averaging strategy extended for FLChain.

    Key differences from vanilla FedAvg:

    * Only results with ``verified=True`` are accepted (a commitment-admission
      gate, not proof that the delivered payload matches the commitment).
    * Aggregation uses a worker-reported-loss permutation heuristic. It is not
      validation-set/model-update Shapley valuation.
    * The aggregated model is uploaded to IPFS/LocalFileStorage after every
      round and the resulting CID is emitted as a log message.
    * ``aggregate_evaluate`` computes a weighted-average loss and returns
      it alongside per-metric averages.

    Parameters
    ----------
    storage:
        Checkpoint storage backend (default: ``LocalFileStorage``).
    shapley_permutations:
        Number of permutations for the worker-loss heuristic.
        Higher numbers give better estimates at linear cost.  Defaults to 20.
    shapley_seed:
        Optional deterministic seed for tests/simulations or a chain-derived
        epoch seed.  When omitted, production sampling uses ``SystemRandom``.
    min_fit_clients:
        Minimum number of admitted results required for aggregation to
        proceed.  Raises ``RuntimeError`` when the threshold is not met.
    chain_client:
        Optional chain client used for on-chain commitment lookups.  When
        *None* the ``verified`` flag on each ``FitResult`` is used (offline
        / simulation). When a client is configured, worker-supplied
        ``verified`` is ignored and missing authoritative lookups fail closed.
    task_id:
        On-chain task used to key verified-commitment lookups.
    epoch:
        Training epoch used to key lookups. When omitted, the chain
        client's ``get_task_epoch`` is used. Worker metadata is ignored.
    shard_index:
        Shard used to key verified-commitment lookups (default 0).
    worker_accounts:
        Optional mapping from Flower transport CIDs to on-chain worker
        accounts. Required when the chain client resolves SS58/hex
        identities and Flower CIDs differ from those accounts.
    """

    def __init__(
        self,
        *,
        storage: LocalFileStorage | None = None,
        shapley_permutations: int = 20,
        shapley_seed: int | bytes | str | None = None,
        min_fit_clients: int = 1,
        chain_client: Any = None,
        task_id: int | None = None,
        epoch: int | None = None,
        shard_index: int = 0,
        worker_accounts: dict[str, str] | None = None,
    ) -> None:
        if _FLWR_AVAILABLE:
            super().__init__()
        self.storage = storage or LocalFileStorage()
        self.shapley_permutations = max(1, int(shapley_permutations))
        self.shapley_seed = shapley_seed
        self.min_fit_clients = min_fit_clients
        self.chain_client = chain_client
        self.task_id = None if task_id is None else int(task_id)
        self.epoch = None if epoch is None else int(epoch)
        self.shard_index = int(shard_index)
        self.worker_accounts = (
            None
            if worker_accounts is None
            else {str(cid): str(account) for cid, account in worker_accounts.items()}
        )

        # Checkpoints: round → CID
        self._checkpoint_cids: dict[int, str] = {}

    # ------------------------------------------------------------------
    # Public API
    # ------------------------------------------------------------------

    def aggregate_fit(
        self,
        server_round: int,
        results: list[FitResult | tuple | dict],
        failures: list,
    ) -> tuple[dict[str, Any] | None, dict[str, Any]]:
        """Aggregate training results from workers.

        Steps:
        1. Normalise inputs to ``FitResult`` objects.
        2. Filter: only accept results with an on-chain admitted commitment
           (or ``verified=True`` when no chain client is configured). This does
           not bind ``model_update`` to that commitment.
        3. Guard: abort if fewer than ``min_fit_clients`` remain.
        4. Compute worker-reported-loss heuristic weights.
        5. Produce weighted-average model update.
        6. Upload checkpoint to storage.

        Returns
        -------
        (aggregated_params, metrics_dict)
            *aggregated_params* is a ``dict`` mapping parameter names to
            their aggregated values, or ``None`` if aggregation failed.
        """
        fit_results = [self._normalise_fit(r) for r in results]

        # Step 2 — filter results without the configured admission signal
        verified = self._filter_verified(fit_results, server_round)

        if len(verified) < self.min_fit_clients:
            log.warning(
                "Round %d: only %d verified result(s) — need %d; skipping aggregation.",
                server_round,
                len(verified),
                self.min_fit_clients,
            )
            return None, {"num_verified": len(verified), "num_total": len(fit_results)}

        # Step 4 — worker-reported-loss permutation weights
        weights = self.compute_shapley_weights(verified)

        # Step 5 — weighted average
        aggregated = self.weighted_average(verified, weights)

        # Step 6 — persist checkpoint
        cid = self.storage.upload_checkpoint(aggregated)
        self._checkpoint_cids[server_round] = cid
        log.info("Round %d: checkpoint uploaded — CID=%s", server_round, cid)

        metrics = {
            "num_verified": len(verified),
            "num_total": len(fit_results),
            "num_failures": len(failures),
            "checkpoint_cid": cid,
            "weights_sum": sum(weights),
        }
        return aggregated, metrics

    def aggregate_evaluate(
        self,
        server_round: int,
        results: list[EvalResult | tuple | dict],
        failures: list,
    ) -> tuple[float | None, dict[str, float]]:
        """Aggregate evaluation metrics from workers.

        Returns a sample-count-weighted average loss and per-metric averages.
        """
        eval_results = [self._normalise_eval(r) for r in results]

        if not eval_results:
            return None, {}

        total_samples = sum(r.num_samples for r in eval_results)
        if total_samples == 0:
            return None, {}

        # Weighted average loss
        weighted_loss = (
            sum(r.loss * r.num_samples for r in eval_results) / total_samples
        )

        # Weighted average of each reported metric
        all_metric_keys: set[str] = set()
        for r in eval_results:
            all_metric_keys.update(r.metrics.keys())

        aggregated_metrics: dict[str, float] = {}
        for key in all_metric_keys:
            values = [
                (r.metrics[key], r.num_samples)
                for r in eval_results
                if key in r.metrics
            ]
            key_total_samples = sum(n for _, n in values)
            if key_total_samples > 0:
                aggregated_metrics[key] = (
                    sum(v * n for v, n in values) / key_total_samples
                )

        aggregated_metrics["loss"] = weighted_loss
        aggregated_metrics["num_workers"] = float(len(eval_results))
        aggregated_metrics["num_failures"] = float(len(failures))

        return weighted_loss, aggregated_metrics

    def compute_shapley_weights(self, results: list[FitResult]) -> list[float]:
        """Compute a permutation heuristic from worker-reported training loss.

        For each permutation of the worker set, each worker's marginal
        change in the sample-weighted average of reported losses is recorded.
        This neither evaluates coalition models on a fixed validation set nor
        measures the submitted update's true marginal utility.

        A lower loss is *better*, so marginal contribution is defined as
        the *reduction* in loss when a worker is added to the coalition
        (positive = helpful, zero = neutral, can be negative = harmful).

        The raw heuristic values are normalised to a probability simplex
        (non-negative, sum to 1) so they can be used directly as
        aggregation weights. Any worker with a non-positive heuristic value
        receives a small floor weight (``1e-6``) so it is not
        completely excluded. Treat these as simulation weights, not security or
        reward evidence.

        Parameters
        ----------
        results:
            Admission-filtered ``FitResult`` objects (at least one required).

        Returns
        -------
        list[float]
            Weight for each element of *results*, in the same order.
        """
        n = len(results)
        if n == 0:
            return []
        if n == 1:
            return [1.0]

        valid_losses = [
            result.loss
            for result in results
            if result.num_samples > 0 and math.isfinite(result.loss)
        ]
        # The empty coalition needs a finite value. Using the worst valid
        # individual loss makes the first sampled worker comparable without
        # granting an arbitrary position bonus.
        baseline_loss = max(valid_losses, default=0.0)

        # Cumulative loss model: average loss of valid coalition members,
        # weighted by sample count. Invalid worker-reported losses are neutral
        # here and later receive only the floor weight.
        def coalition_loss(members: list[FitResult]) -> float:
            valid_members = [
                member
                for member in members
                if member.num_samples > 0 and math.isfinite(member.loss)
            ]
            total_samples = sum(member.num_samples for member in valid_members)
            if total_samples == 0:
                return baseline_loss
            return (
                sum(member.loss * member.num_samples for member in valid_members)
                / total_samples
            )

        marginals: list[float] = [0.0] * n
        rng: random.Random = (
            random.Random(self.shapley_seed)
            if self.shapley_seed is not None
            else random.SystemRandom()
        )

        for _ in range(self.shapley_permutations):
            perm = list(range(n))
            rng.shuffle(perm)

            prev_loss = baseline_loss
            coalition: list[FitResult] = []
            for idx in perm:
                coalition.append(results[idx])
                cur_loss = coalition_loss(coalition)
                # Contribution = how much loss *decreased* by adding this worker
                contribution = prev_loss - cur_loss
                if math.isfinite(contribution):
                    marginals[idx] += contribution
                prev_loss = cur_loss

        # Average over permutations
        marginals = [m / self.shapley_permutations for m in marginals]

        # Normalise to [0, 1] weight simplex with a small floor
        floor = 1e-6
        shifted = [max(m, floor) for m in marginals]
        total = sum(shifted)
        return [s / total for s in shifted]

    def weighted_average(
        self,
        results: list[FitResult],
        weights: list[float],
    ) -> dict[str, Any]:
        """Produce a weighted average of all model updates.

        Each entry in *result.model_update* can be a numeric scalar, a list
        of scalars, or a torch.Tensor — all three representations are handled.
        Unknown parameter types are passed through from the *first* result
        unchanged.

        Parameters
        ----------
        results:
            Admission-filtered ``FitResult`` objects.
        weights:
            Corresponding aggregation weights (must sum > 0).

        Returns
        -------
        dict[str, Any]
            Aggregated model update in the same format as ``FitResult.model_update``.
        """
        if not results:
            raise ValueError("weighted_average requires at least one result")

        weight_sum = sum(weights)
        if weight_sum == 0.0:
            weights = [1.0 / len(results)] * len(results)
            weight_sum = 1.0

        # Collect all parameter names from the union of all updates
        all_keys: list[str] = list(results[0].model_update.keys())
        for r in results[1:]:
            for k in r.model_update:
                if k not in all_keys:
                    all_keys.append(k)

        aggregated: dict[str, Any] = {}
        for key in all_keys:
            # HIGH-3: a key absent from some workers must not be diluted by the
            # FULL global weight sum — renormalise over the workers that DID
            # report it, so a missing parameter keeps its true weighted mean
            # instead of being silently shrunk.
            values_and_weights = [
                (r.model_update[key], w)
                for r, w in zip(results, weights)
                if key in r.model_update
            ]
            if not values_and_weights:
                continue
            present_weight_sum = sum(w for _, w in values_and_weights)
            if present_weight_sum == 0.0:
                continue

            first_val, _ = values_and_weights[0]

            try:
                # Try torch.Tensor aggregation
                import torch  # type: ignore[import-not-found]

                if isinstance(first_val, torch.Tensor):
                    for val, _w in values_and_weights[1:]:
                        if val.shape != first_val.shape:
                            raise ValueError(
                                f"shape mismatch for parameter {key!r}: expected "
                                f"{tuple(first_val.shape)}, got {tuple(val.shape)}"
                            )
                    agg = sum(v * w for v, w in values_and_weights)  # type: ignore[assignment]
                    aggregated[key] = agg / present_weight_sum
                    continue
            except ImportError:
                pass

            # Numeric scalar
            if isinstance(first_val, (int, float)):
                agg_scalar = sum(v * w for v, w in values_and_weights)
                aggregated[key] = agg_scalar / present_weight_sum
                continue

            # List of numerics (e.g. flattened tensor)
            if (
                isinstance(first_val, list)
                and first_val
                and isinstance(first_val[0], (int, float))
            ):
                length = len(first_val)
                for val, _w in values_and_weights[1:]:
                    if (
                        not isinstance(val, list)
                        or not val
                        or not isinstance(val[0], (int, float))
                    ):
                        raise ValueError(
                            f"shape mismatch for parameter {key!r}: expected a list "
                            f"of numerics, got {type(val).__name__}"
                        )
                    if len(val) != length:
                        raise ValueError(
                            f"shape mismatch for parameter {key!r}: expected length "
                            f"{length}, got {len(val)}"
                        )
                agg_list = [0.0] * length
                for val, w in values_and_weights:
                    for i, v in enumerate(val):
                        agg_list[i] += v * w
                aggregated[key] = [x / present_weight_sum for x in agg_list]
                continue

            # Fallback: use value from first result
            aggregated[key] = first_val

        # LOW-14: an all-empty aggregate is almost always a caller bug (every
        # worker reported an empty model_update). Reject it loudly instead of
        # returning an empty dict that callers would upload as a checkpoint.
        if not aggregated:
            raise ValueError(
                "weighted_average produced an empty aggregate: every result's "
                "model_update was empty"
            )

        return aggregated

    # ------------------------------------------------------------------
    # Accessors
    # ------------------------------------------------------------------

    def checkpoint_cid(self, server_round: int) -> str | None:
        """Return the IPFS CID for the checkpoint produced in *server_round*."""
        return self._checkpoint_cids.get(server_round)

    # ------------------------------------------------------------------
    # Normalisation helpers
    # ------------------------------------------------------------------

    def _normalise_fit(self, result: Any) -> FitResult:
        """Convert various result representations to ``FitResult``."""
        if isinstance(result, FitResult):
            return result
        if isinstance(result, dict):
            return FitResult.from_dict(result)
        # Flower (ClientProxy, FitRes) tuple
        if isinstance(result, (tuple, list)) and len(result) == 2:
            _proxy, fit_res = result
            if hasattr(fit_res, "metrics") and hasattr(fit_res, "num_examples"):
                metrics = dict(fit_res.metrics) if fit_res.metrics else {}
                return FitResult(
                    worker_id=str(getattr(_proxy, "cid", id(_proxy))),
                    num_samples=int(fit_res.num_examples),
                    loss=float(metrics.get("loss", 0.0)),
                    model_update=metrics.get("model_update", {}),
                    verified=bool(metrics.get("verified", False)),
                    metadata=metrics,
                )
            # Generic 2-tuple (proxy, dict)
            if isinstance(fit_res, dict):
                fit_res["worker_id"] = fit_res.get(
                    "worker_id", str(getattr(_proxy, "cid", id(_proxy)))
                )
                return FitResult.from_dict(fit_res)
        raise TypeError(
            f"Cannot convert {type(result).__name__} to FitResult. "
            "Pass a FitResult, dict, or (ClientProxy, FitRes) tuple."
        )

    def _normalise_eval(self, result: Any) -> EvalResult:
        """Convert various result representations to ``EvalResult``."""
        if isinstance(result, EvalResult):
            return result
        if isinstance(result, dict):
            return EvalResult(
                worker_id=result.get("worker_id", "unknown"),
                num_samples=int(result.get("num_samples", 0)),
                loss=float(result.get("loss", 0.0)),
                metrics={k: float(v) for k, v in result.get("metrics", {}).items()},
            )
        # Flower (ClientProxy, EvaluateRes) tuple
        if isinstance(result, (tuple, list)) and len(result) == 2:
            _proxy, eval_res = result
            if hasattr(eval_res, "metrics") and hasattr(eval_res, "num_examples"):
                return EvalResult(
                    worker_id=str(getattr(_proxy, "cid", id(_proxy))),
                    num_samples=int(eval_res.num_examples),
                    loss=float(eval_res.loss),
                    metrics={k: float(v) for k, v in (eval_res.metrics or {}).items()},
                )
            if isinstance(eval_res, dict):
                eval_res["worker_id"] = eval_res.get(
                    "worker_id", str(getattr(_proxy, "cid", id(_proxy)))
                )
                return self._normalise_eval(eval_res)
        raise TypeError(f"Cannot convert {type(result).__name__} to EvalResult.")

    def _filter_verified(
        self,
        results: list[FitResult],
        server_round: int,
    ) -> list[FitResult]:
        """Return only results with the configured commitment-admission signal.

        A configured ``chain_client`` is the only authoritative source. The
        worker-supplied ``verified`` flag is used only when no chain client
        is attached; missing task/epoch context or a missing lookup fails
        closed. Admission does not bind the delivered ``model_update`` to the
        stored commitment.
        """
        verified: list[FitResult] = []
        for r in results:
            if self.chain_client is None:
                is_ok = r.verified
            else:
                is_ok = self._chain_commitment_verified(r)
            if is_ok:
                verified.append(r)
            else:
                log.warning(
                    "Round %d: worker %s commitment not verified — excluded from aggregation.",
                    server_round,
                    r.worker_id,
                )
        return verified

    def _resolve_task_id(self, result: FitResult) -> int | None:
        del result
        if self.task_id is not None:
            return int(self.task_id)
        return None

    def _resolve_epoch(self, result: FitResult, task_id: int) -> int | None:
        del result
        if self.epoch is not None:
            return int(self.epoch)
        reader = getattr(self.chain_client, "get_task_epoch", None)
        if not callable(reader):
            return None
        try:
            return int(reader(int(task_id)))
        except Exception:  # noqa: BLE001 - missing epoch is fail-closed
            return None

    def _resolve_shard(self, result: FitResult) -> int:
        del result
        # Worker-supplied shard_index is not authoritative (Codex P1).
        return int(self.shard_index)

    def _resolve_worker_account(self, result: FitResult) -> str | None:
        cid = str(result.worker_id)
        if self.worker_accounts is not None:
            mapped = self.worker_accounts.get(cid)
            return str(mapped) if mapped else None
        return cid

    def _chain_commitment_verified(self, result: FitResult) -> bool:
        task_id = self._resolve_task_id(result)
        if task_id is None:
            return False
        epoch = self._resolve_epoch(result, task_id)
        if epoch is None:
            return False
        shard_index = self._resolve_shard(result)
        account = self._resolve_worker_account(result)
        if not account:
            return False
        checker = getattr(self.chain_client, "is_commitment_verified", None)
        if callable(checker):
            try:
                return bool(
                    checker(
                        account,
                        int(task_id),
                        int(epoch),
                        int(shard_index),
                    )
                )
            except TypeError:
                return False
            except Exception:  # noqa: BLE001 - lookup failure is fail-closed
                return False
        lister = getattr(self.chain_client, "list_commitments", None)
        if not callable(lister):
            return False
        try:
            from .chain_client import _commitment_is_verified

            return _commitment_is_verified(
                lister(int(task_id)) or [],
                worker_id=account,
                epoch=int(epoch),
                shard_index=int(shard_index),
            )
        except Exception:  # noqa: BLE001 - lookup failure is fail-closed
            return False


# ---------------------------------------------------------------------------
# Backward-compatible static helper (original stub interface)
# ---------------------------------------------------------------------------


class FedAvgChainStrategy:
    """Backward-compatible class preserved from the original stub.

    New code should use :class:`FedAvgChain` directly.
    """

    @staticmethod
    def aggregate(weighted_metrics: list[tuple[int, float]]) -> float:
        """Sample-count-weighted average of scalar metrics.

        Parameters
        ----------
        weighted_metrics:
            List of ``(sample_count, metric_value)`` pairs.
        """
        total_weight = sum(weight for weight, _ in weighted_metrics)
        if total_weight == 0:
            return 0.0
        return sum(weight * value for weight, value in weighted_metrics) / total_weight
