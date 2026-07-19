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

from typing import Any

from .sketch import (
    coordinate_merkle_proof,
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


class ChainOpeningsSubmitter:
    """Submits one opening set per (round, attempt) for retained epochs."""

    def __init__(
        self,
        chain: Any,
        task_id: int,
        *,
        sketch_dim: int,
        retain_epochs: int = 4,
    ) -> None:
        if int(sketch_dim) <= 0:
            raise ValueError("sketch_dim must be positive")
        self._chain = chain
        self._task_id = int(task_id)
        self._sketch_dim = int(sketch_dim)
        self._retain_epochs = max(1, int(retain_epochs))
        #: epoch -> (quantized_values, salts)
        self._retained: dict[int, tuple[list[int], list[bytes]]] = {}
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
        self._retained[int(epoch)] = (values, salts)
        for stale in sorted(self._retained):
            if len(self._retained) <= self._retain_epochs:
                break
            del self._retained[stale]

    def poll(self) -> dict[str, Any] | None:
        """One idempotent pass: submit this worker's openings when the round
        is ``SeedFinalized`` for a retained epoch. Returns a loggable event
        dict on submission, ``None`` when there is nothing to do. Raises on
        transport/chain errors EXCEPT ``DuplicateOpening``, which marks the
        attempt done (a restarted worker re-submitting is expected)."""
        state = self._chain.get_round(self._task_id)
        if not state or state.get("phase") != "SeedFinalized":
            return None
        epoch = int(self._chain.get_task_epoch(self._task_id))
        retained = self._retained.get(epoch)
        if retained is None:
            return None
        round_id = int(state["round_id"])
        attempt = int(state["attempt"])
        key = (round_id, attempt)
        if key in self._submitted:
            return None
        seed = _normalize_seed(state.get("seed"))
        if len(seed) != 32:
            return None  # seed not readable yet — retry next pass

        values, salts = retained
        ctx_hash = bytes(self._chain.get_round_context_hash(self._task_id, 0))
        opening_seed = derive_opening_seed(seed, ctx_hash)
        count = min(self._sketch_dim, len(values))
        coords = derive_signed_coordinates(opening_seed, len(values), count)
        openings = [
            {
                "value": values[coord.index],
                "salt": salts[coord.index],
                "siblings": coordinate_merkle_proof(values, salts, coord.index),
            }
            for coord in coords
        ]
        try:
            self._chain.submit_openings(self._task_id, openings)
        except Exception as exc:
            if "duplicateopening" in str(exc).replace(" ", "").lower():
                self._submitted.add(key)
                return None
            raise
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
