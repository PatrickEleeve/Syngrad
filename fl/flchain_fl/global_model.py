"""The chain-canonical global model a round must start from (ADR 0046).

The global-model contract everywhere in the pipeline is
``deterministic init + accumulated_delta``. Until ADR 0046 a worker took
``accumulated_delta`` from the aggregator's ``GetGlobalModel`` RPC on trust,
and fell back to whatever it last trained on when the pull failed. So
neither the worker nor an auditor could say which model a round *should*
have started from.

This module derives it from the chain alone:

1. V2 task epochs advance only when every active shard finalizes, and that
   barrier writes ``Aggregation.FinalizedEpochRounds[(task, e-1)] =
   [(shard, round), ...]``. The key is never removed.
2. Each listed round's archived outcome gives the finalized attempt and the
   proposal's ``da_manifest_hash``. The checkpoint is fetched through the
   same manifest → entry hash chain the verifier committee checks
   (``verifier.fetch_verified_checkpoint``).
3. Each shard's checkpoint is authoritative for its own coordinate window;
   a single unwindowed shard-0 checkpoint covers the whole vector.

An absent key means epoch ``e`` is the task's first epoch, so the delta is
zero. Anything else that cannot be fetched or verified raises
`GlobalModelUnavailable`: callers abstain or refuse to train, and never
guess.

Stdlib only.
"""

from __future__ import annotations

from array import array
import math
from typing import Any, Sequence

from .verifier import fetch_verified_checkpoint

__all__ = [
    "GlobalModelUnavailable",
    "canonical_global_delta",
    "global_start_state",
]


class GlobalModelUnavailable(RuntimeError):
    """The canonical global model for an epoch cannot be established."""


def _field(record: Any, *names: str) -> Any:
    for name in names:
        if isinstance(record, dict) and name in record:
            return record[name]
        if hasattr(record, name):
            return getattr(record, name)
    return None


def _hash32(value: Any) -> bytes:
    if isinstance(value, (bytes, bytearray)):
        raw = bytes(value)
    elif isinstance(value, str):
        raw = bytes.fromhex(value[2:] if value.startswith("0x") else value)
    elif isinstance(value, (list, tuple)):
        raw = bytes(int(b) for b in value)
    else:
        raise GlobalModelUnavailable("proposal da_manifest_hash has an unknown shape")
    if len(raw) != 32:
        raise GlobalModelUnavailable("proposal da_manifest_hash is not 32 bytes")
    return raw


def canonical_global_delta(
    chain: Any,
    fetcher: Any,
    *,
    task_id: int,
    epoch: int,
    length: int,
) -> list[float]:
    """``accumulated_delta`` a round of `epoch` must start from, length `length`."""
    if isinstance(length, bool) or not isinstance(length, int) or length <= 0:
        raise GlobalModelUnavailable("model length must be positive")
    if isinstance(epoch, bool) or not isinstance(epoch, int) or epoch < 0:
        raise GlobalModelUnavailable("epoch must be a non-negative integer")
    reader = getattr(chain, "get_finalized_epoch_rounds", None)
    if not callable(reader):
        raise GlobalModelUnavailable("chain client cannot read FinalizedEpochRounds")
    # ADR 0057: an empty epoch advances without writing FinalizedEpochRounds,
    # so walk back to the most recent finalized epoch before `epoch` rather
    # than resetting trained weights to zeros.
    source_epoch: int | None = None
    rounds = None
    for candidate_epoch in range(int(epoch) - 1, -1, -1):
        try:
            candidate_rounds = reader(int(task_id), candidate_epoch)
        except Exception as exc:  # noqa: BLE001 - RPC failure is unavailability
            raise GlobalModelUnavailable(f"FinalizedEpochRounds: {exc}") from exc
        if candidate_rounds is not None:
            source_epoch = candidate_epoch
            rounds = candidate_rounds
            break
    if rounds is None or source_epoch is None:
        # No prior epoch ever finalized: start from deterministic init.
        return [0.0] * int(length)
    if not rounds:
        raise GlobalModelUnavailable(
            f"epoch {source_epoch} rounds were pruned; its checkpoint is gone"
        )
    if fetcher is None:
        raise GlobalModelUnavailable("no DA store configured for checkpoint reads")

    num_shards = len(rounds)
    delta = [0.0] * int(length)
    seen_shards: set[int] = set()
    intervals: list[tuple[int, int]] = []
    for raw_shard_index, round_id in rounds:
        if (
            isinstance(raw_shard_index, bool)
            or not isinstance(raw_shard_index, int)
            or raw_shard_index < 0
        ):
            raise GlobalModelUnavailable("shard index must be a non-negative integer")
        shard_index = int(raw_shard_index)
        if shard_index in seen_shards:
            raise GlobalModelUnavailable(
                f"duplicate shard {shard_index} in FinalizedEpochRounds"
            )
        seen_shards.add(shard_index)
        try:
            outcome = chain.get_finalized_round_outcome(
                int(task_id), int(round_id), shard_index=shard_index
            )
        except Exception as exc:  # noqa: BLE001
            raise GlobalModelUnavailable(f"round outcome: {exc}") from exc
        if not outcome:
            raise GlobalModelUnavailable(f"no archived outcome for round {round_id}")
        if str(_field(outcome, "phase")) not in {"Finalized", "Settled"}:
            raise GlobalModelUnavailable(f"round {round_id} did not finalize")
        task_epoch = _field(outcome, "task_epoch")
        if task_epoch is not None and int(task_epoch) != source_epoch:
            raise GlobalModelUnavailable(f"round {round_id} belongs to another epoch")
        proposal = _field(outcome, "proposal")
        if not proposal:
            raise GlobalModelUnavailable(f"round {round_id} has no proposal")
        manifest_hash = _hash32(_field(proposal, "da_manifest_hash"))
        checkpoint = fetch_verified_checkpoint(
            fetcher,
            task_id=int(task_id),
            round_id=int(round_id),
            attempt=int(_field(outcome, "attempt")),
            shard_index=shard_index,
            manifest_hash=manifest_hash,
            num_shards=num_shards if num_shards > 1 else 0,
        )
        if checkpoint is None:
            raise GlobalModelUnavailable(
                f"round {round_id} checkpoint is unavailable or fails its hash chain"
            )
        accumulated = checkpoint.accumulated_delta
        if accumulated is None:
            raise GlobalModelUnavailable(
                f"round {round_id} checkpoint carries no accumulated_delta"
            )
        if int(checkpoint.epoch) != source_epoch:
            raise GlobalModelUnavailable(f"round {round_id} checkpoint epoch differs")
        if num_shards == 1 and checkpoint.window_length is None:
            if shard_index != 0:
                raise GlobalModelUnavailable(
                    "single unwindowed checkpoint must belong to shard 0"
                )
            if len(accumulated) < length:
                raise GlobalModelUnavailable("checkpoint is shorter than the model")
            out: list[float] = []
            for v in accumulated[: int(length)]:
                fv = float(v)
                if not math.isfinite(fv):
                    raise GlobalModelUnavailable("checkpoint contains non-finite delta")
                out.append(fv)
            return out
        if checkpoint.window_length is None:
            raise GlobalModelUnavailable(
                "a multi-shard epoch needs every checkpoint to declare its window"
            )
        raw_offset = checkpoint.window_offset
        raw_win_len = checkpoint.window_length
        if (
            isinstance(raw_offset, bool)
            or not isinstance(raw_offset, int)
            or raw_offset < 0
        ):
            raise GlobalModelUnavailable(
                "shard window offset must be a non-negative integer"
            )
        if (
            isinstance(raw_win_len, bool)
            or not isinstance(raw_win_len, int)
            or raw_win_len <= 0
        ):
            raise GlobalModelUnavailable(
                "shard window length must be a positive integer"
            )
        start = int(raw_offset)
        if start >= int(length):
            raise GlobalModelUnavailable("shard window starts beyond model length")
        end = min(start + int(raw_win_len), int(length))
        if end > len(accumulated):
            raise GlobalModelUnavailable(
                "checkpoint is shorter than its declared window"
            )
        for prev_start, prev_end in intervals:
            if start < prev_end and prev_start < end:
                raise GlobalModelUnavailable("shard windows overlap")
        intervals.append((start, end))
        for index in range(start, end):
            fv = float(accumulated[index])
            if not math.isfinite(fv):
                raise GlobalModelUnavailable("checkpoint contains non-finite delta")
            delta[index] = fv
    if 0 not in seen_shards:
        raise GlobalModelUnavailable("finalized epoch is missing shard 0")
    intervals.sort()
    cursor = 0
    for start, end in intervals:
        if start != cursor:
            raise GlobalModelUnavailable("shard windows do not cover the whole model")
        cursor = end
    if cursor != int(length):
        raise GlobalModelUnavailable("shard windows do not cover the whole model")
    return delta


def global_start_state(init: Sequence[float], delta: Sequence[float]) -> list[float]:
    """``float32(init + delta)`` element-wise.

    This is exactly what the worker loads: it adds in Python floats, then
    ``torch.tensor(list)`` stores float32 (round-to-nearest-even), which is
    what ``array('f')`` does too.
    """
    if len(init) != len(delta):
        raise ValueError("init and delta differ in length")
    return list(array("f", [float(a) + float(b) for a, b in zip(init, delta)]))
