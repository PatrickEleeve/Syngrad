"""Worker-side on-chain V2.1 coordinate openings (spec 12).

Until this module only the demo driver (``run_experiment._submit_chain_openings``)
submitted the spec-12 on-chain openings, so daemon deployments could never
reach ``OpeningsVerified`` — a round leader had nothing to close over and
V2.1 rounds only progressed when the experiment script drove them.

The submitter closes that gap on the worker side of the state machine:

* ``retain(epoch, v2_update)`` keeps the committed vector (quantized values
  + salts — the exact leaves under the on-chain ``update_root``) for the
  epochs the worker committed;
* ``poll()`` watches the task's aggregation round and, whenever it sits in
  ``SeedFinalized`` for a retained epoch, derives the chain-side signed
  coordinates (``derive_opening_seed(seed, RoundContext::hash)`` →
  ``derive_signed_coordinates``) and submits the Merkle-proved openings
  with the worker's own signer — once per round attempt (a timed-out
  attempt re-finalizes a NEW seed, so a new attempt resubmits).

The chain fully re-verifies every opening (Merkle path against the
worker's committed root, norm bound), so submission is best-effort: the
caller treats failures as retryable and ``DuplicateOpening`` as done.

Import policy: standard library + the dependency-light ``sketch`` module
only, so the module unit-tests on hosts without torch / grpc /
substrate-interface. The chain client is injected by the caller.
"""

from __future__ import annotations

import inspect
import time
from typing import Any, Callable, Sequence

from .sketch import (
    _hash_leaf,
    _hash_node,
    coordinate_leaf_payload,
    derive_opening_seed,
    derive_signed_coordinates,
)

__all__ = ["ChainOpeningsSubmitter"]

#: Chain methods the submitter drives; ``for_chain`` returns ``None`` when
#: any is missing (e.g. an in-memory client without the round-context
#: surface, or a pre-spec-12 node).
_REQUIRED_CHAIN_METHODS = (
    "get_round",
    "get_round_context_hash",
    "get_task_epoch",
    "submit_openings",
)


def _accepts_kwarg(fn: Any, name: str) -> bool:
    try:
        params = inspect.signature(fn).parameters
    except (TypeError, ValueError):
        return False
    if any(p.kind is inspect.Parameter.VAR_KEYWORD for p in params.values()):
        return True
    param = params.get(name)
    return param is not None and param.kind in (
        inspect.Parameter.POSITIONAL_OR_KEYWORD,
        inspect.Parameter.KEYWORD_ONLY,
    )


def _build_coordinate_merkle_levels(
    values: Sequence[int], salts: Sequence[bytes]
) -> list[list[bytes]]:
    """Build the coordinate Merkle tree once so every opened coordinate proof
    is an O(log N) slice instead of rebuilding all N leaves ``count`` times."""
    level = [
        _hash_leaf(coordinate_leaf_payload(index, value, salts[index]))
        for index, value in enumerate(values)
    ]
    levels: list[list[bytes]] = [level]
    while len(level) > 1:
        next_level: list[bytes] = []
        for pair_index in range(0, len(level), 2):
            left = level[pair_index]
            right = level[pair_index + 1] if pair_index + 1 < len(level) else left
            next_level.append(_hash_node(left, right))
        level = next_level
        levels.append(level)
    return levels


def _proof_from_levels(levels: list[list[bytes]], coordinate_index: int) -> list[bytes]:
    if not levels or coordinate_index < 0 or coordinate_index >= len(levels[0]):
        raise IndexError("coordinate_index out of range")
    proof: list[bytes] = []
    index = coordinate_index
    for level in levels[:-1]:
        sibling_index = index ^ 1
        if sibling_index >= len(level):
            sibling_index = index
        proof.append(level[sibling_index])
        index //= 2
    return proof


class ChainOpeningsSubmitter:
    """Submits one opening set per (round, attempt) for retained epochs."""

    def __init__(
        self,
        chain: Any,
        task_id: int,
        *,
        sketch_dim: int,
        retain_epochs: int = 4,
        max_poll_seconds: float | None = 15.0,
        initial_backoff_seconds: float = 1.0,
        max_backoff_seconds: float = 30.0,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        if int(sketch_dim) <= 0:
            raise ValueError("sketch_dim must be positive")
        self._chain = chain
        self._task_id = int(task_id)
        self._sketch_dim = int(sketch_dim)
        self._retain_epochs = max(1, int(retain_epochs))
        self._max_poll_seconds = (
            max(0.0, float(max_poll_seconds))
            if max_poll_seconds is not None
            else None
        )
        self._initial_backoff = max(0.0, float(initial_backoff_seconds))
        self._max_backoff = max(self._initial_backoff, float(max_backoff_seconds))
        self._clock = clock
        self._backoff = 0.0
        self._next_poll_at = 0.0
        #: epoch -> (quantized_values, salts)
        self._retained: dict[int, tuple[list[int], list[bytes]]] = {}
        #: epoch -> cached Merkle tree levels for the retained vector.
        self._merkle_trees: dict[int, list[list[bytes]]] = {}
        #: (round_id, attempt) already submitted (or deterministically dup).
        self._submitted: set[tuple[int, int]] = set()

    @classmethod
    def for_chain(
        cls, chain: Any, task_id: int, *, sketch_dim: int
    ) -> "ChainOpeningsSubmitter | None":
        """Build a submitter, or ``None`` when the chain client lacks the
        spec-12 opening surface (callers then skip the feature silently)."""
        if not all(hasattr(chain, method) for method in _REQUIRED_CHAIN_METHODS):
            return None
        return cls(chain, task_id, sketch_dim=sketch_dim)

    def retain(self, epoch: int, v2_update: dict[str, Any]) -> None:
        """Keep this epoch's committed vector for later opening submission.

        ``v2_update`` is the worker's V2.1 update metadata
        (``_build_v2_update_metadata``): the retained ``quantized_values``
        and ``salts`` are the leaves the on-chain ``update_root`` commits
        to, so proofs derived from them verify against the commitment."""
        values = [int(value) for value in v2_update.get("quantized_values") or []]
        salts = [bytes(salt) for salt in v2_update.get("salts") or []]
        if not values or len(values) != len(salts):
            return  # not a V2.1 update (or malformed) — nothing to open later
        epoch_int = int(epoch)
        self._retained[epoch_int] = (values, salts)
        # Drop any cached tree for an overwritten epoch so it rebuilds cleanly.
        self._merkle_trees.pop(epoch_int, None)
        for stale in sorted(self._retained):
            if len(self._retained) <= self._retain_epochs:
                break
            del self._retained[stale]
            self._merkle_trees.pop(stale, None)

    def _record_backoff(self, now: float) -> None:
        if self._initial_backoff <= 0.0:
            return
        self._backoff = (
            self._initial_backoff
            if self._backoff <= 0.0
            else min(self._max_backoff, self._backoff * 2.0)
        )
        self._next_poll_at = now + self._backoff

    def _clear_backoff(self) -> None:
        self._backoff = 0.0
        self._next_poll_at = 0.0

    def _read_pinned_state(self) -> tuple[dict[str, Any] | None, str | None]:
        """Read round state pinned to one GRANDPA-finalized head when available."""
        finalized_reader = getattr(self._chain, "get_finalized_round", None)
        if callable(finalized_reader):
            state = finalized_reader(self._task_id)
        else:
            state = self._chain.get_round(self._task_id)
        if not state:
            return None, None
        finalized_head = (
            state.get("finalized_head") if isinstance(state, dict) else None
        )
        return state, str(finalized_head) if finalized_head else None

    def _read_pinned_epoch(self, finalized_head: str | None) -> int:
        if finalized_head is not None and _accepts_kwarg(
            self._chain.get_task_epoch, "block_hash"
        ):
            return int(
                self._chain.get_task_epoch(self._task_id, block_hash=finalized_head)
            )
        finalized_epoch_reader = getattr(
            self._chain, "get_finalized_task_epoch", None
        )
        if finalized_head is None and callable(finalized_epoch_reader):
            return int(finalized_epoch_reader(self._task_id))
        return int(self._chain.get_task_epoch(self._task_id))

    def _read_pinned_context_hash(self, finalized_head: str | None) -> bytes:
        if finalized_head is not None and _accepts_kwarg(
            self._chain.get_round_context_hash, "block_hash"
        ):
            return bytes(
                self._chain.get_round_context_hash(
                    self._task_id, block_hash=finalized_head
                )
            )
        return bytes(self._chain.get_round_context_hash(self._task_id))

    def _merkle_levels_for(
        self, epoch: int, values: list[int], salts: list[bytes]
    ) -> list[list[bytes]]:
        levels = self._merkle_trees.get(epoch)
        if levels is None:
            levels = _build_coordinate_merkle_levels(values, salts)
            self._merkle_trees[epoch] = levels
        return levels

    def poll(self, *, timeout: float | None = None) -> dict[str, Any] | None:
        """One idempotent pass: submit this worker's openings when the round
        is ``SeedFinalized`` for a retained epoch. Returns a loggable event
        dict on submission, ``None`` when there is nothing to do or while
        backing off / out of budget. Raises on transport/chain errors EXCEPT
        ``DuplicateOpening``, which marks the attempt done (a restarted worker
        re-submitting is expected)."""
        started = self._clock()
        if self._next_poll_at and started < self._next_poll_at:
            return None
        budget = self._max_poll_seconds if timeout is None else max(0.0, float(timeout))
        deadline = None if budget is None else started + budget

        try:
            state, finalized_head = self._read_pinned_state()
            if not state or state.get("phase") != "SeedFinalized":
                self._clear_backoff()
                return None
            if deadline is not None and self._clock() > deadline:
                self._record_backoff(self._clock())
                return None
            epoch = self._read_pinned_epoch(finalized_head)
            retained = self._retained.get(epoch)
            if retained is None:
                self._clear_backoff()
                return None
            round_id = int(state["round_id"])
            attempt = int(state["attempt"])
            key = (round_id, attempt)
            if key in self._submitted:
                self._clear_backoff()
                return None
            seed = _normalize_seed(state.get("seed"))
            if len(seed) != 32:
                return None  # seed not readable yet — retry next pass
            if deadline is not None and self._clock() > deadline:
                self._record_backoff(self._clock())
                return None

            values, salts = retained
            ctx_hash = self._read_pinned_context_hash(finalized_head)
            if deadline is not None and self._clock() > deadline:
                self._record_backoff(self._clock())
                return None
            opening_seed = derive_opening_seed(seed, ctx_hash)
            count = min(self._sketch_dim, len(values))
            coords = derive_signed_coordinates(opening_seed, len(values), count)
            levels = self._merkle_levels_for(epoch, values, salts)
            openings: list[dict[str, Any]] = []
            for coord in coords:
                if deadline is not None and self._clock() > deadline:
                    self._record_backoff(self._clock())
                    return None
                openings.append(
                    {
                        "value": values[coord.index],
                        "salt": salts[coord.index],
                        "siblings": _proof_from_levels(levels, coord.index),
                    }
                )
            self._chain.submit_openings(self._task_id, openings)
        except Exception as exc:
            if "duplicateopening" in str(exc).replace(" ", "").lower():
                self._submitted.add((int(state["round_id"]), int(state["attempt"])))
                self._clear_backoff()
                return None
            self._record_backoff(self._clock())
            raise

        self._clear_backoff()
        self._submitted.add(key)
        if len(self._submitted) > 1024:
            self._submitted = set(sorted(self._submitted)[-512:])
        return {
            "event": "chain_openings_submitted",
            "task_id": self._task_id,
            "round_id": round_id,
            "attempt": attempt,
            "epoch": epoch,
            "opened_coordinates": count,
        }


def _normalize_seed(raw: Any) -> bytes:
    """The round seed arrives as hex (RPC) or bytes (in-memory)."""
    if raw is None:
        return b""
    if isinstance(raw, str):
        try:
            return bytes.fromhex(raw.removeprefix("0x"))
        except ValueError:
            return b""
    return bytes(raw)
