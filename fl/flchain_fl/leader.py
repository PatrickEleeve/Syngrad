"""Round-leader daemon logic — the bonded aggregator's side of the V2 loop.

The aggregation pallet's leader-only transitions (``close_commits`` →
``finalize_seed`` → ``close_openings`` → ``propose_aggregate``) were only
ever driven by the demo script (``run_experiment.py``); the operator loop
deliberately runs just the PERMISSIONLESS side (crank/settle), and the
verifier sidecars only vote. This module gives the bonded aggregator a
daemon (``scripts/leader_loop.py``) that drives its own transitions, so a
deployed stack progresses V2 rounds without the experiment driver:

* ``Open``              → ``close_commits`` once the epoch's on-chain V2.1
  commitment set for this shard has gone QUIESCENT (no new committer for
  ``commit_grace_seconds``), or the hard ``commit_deadline_seconds`` cap
  elapsed. This gate used to wait on the aggregator's round anchor, which
  made the fold happen BEFORE the chain could compute S6a's exclusion —
  and S6b needs the exclusion first (see ``S6b`` below);
* ``CommitClosed``      → ``finalize_seed`` immediately;
* ``SeedFinalized``     → wait for the workers' spec-12 on-chain openings
  (``flchain_fl.chain_openings`` submits them); close as soon as every
  verified V2.1 committer of the epoch has opened, or after a grace window
  with the laggards in ``dropped`` — never before at least one opening;
* ``OpeningsVerified``  → recompute the chain-side aggregate sketch hash
  (wrapping-i128 sum over the frozen participants' ``RoundOpenings`` — the
  same computation the chain and the verifier perform), derive the
  canonical participant root, publish the round DA objects (v2 checkpoint
  via ``da_publisher``) and ``propose_aggregate`` binding the real
  ``da_manifest_hash``.

Attestation/finalization stays with the verifier committee; settlement
stays with the operator loop.

**S6b — why the phase gates are ordered this way.** Excluding a flagged
worker from a MASKED aggregate is not "skip a term in the sum": pairwise
masks cancel only over the exact survivor set, so removing a worker means
every survivor must reveal its pairwise mask stream against it. That is
precisely the existing dropout path, so exclusion is implemented as a
RETROACTIVE DROP — and a drop can only be applied while the aggregator is
still assembling the round, i.e. BEFORE it fixes the sketch seed.

That forces the chain to reach ``OpeningsVerified`` (where ``close_openings``
computes ``RoundExcluded``) BEFORE the aggregator folds. The old
``Open``-phase anchor gate made that impossible: it waited for the fold to
finish before closing commits, so the exclusion was always computed one full
phase too late to act on. Moving the anchor-readiness requirement to
``_propose`` — where it is actually needed, since the proposal binds the
aggregator's transcript hash — breaks the cycle without losing the check.

Import policy: standard library + the dependency-light ``sketch`` /
``verifier`` / ``da_publisher`` / ``da_checkpoint`` sibling modules, so the
logic unit-tests against ``InMemoryChainClient`` without torch / grpc /
substrate-interface. The chain client, aggregator anchor provider and
object store are injected by the caller.
"""

from __future__ import annotations

import inspect
import time
from typing import Any

_PRIOR_PHASE_UNREADABLE = object()

from .da_publisher import (
    TRANSCRIPT_BINDING,
    build_round_checkpoint,
    publish_round_da,
    transcript_root_of,
)
from .ops_report import OpsReportWriter
from .sketch import aggregate_sketch_hash, wrap_i128
from .verifier import participant_root_from_accounts

__all__ = ["RoundLeader"]

_ZERO32 = b"\x00" * 32


def _field(record: Any, name: str, default: Any = None) -> Any:
    """Read ``name`` from an attr-style (gRPC response) or dict record."""
    if isinstance(record, dict):
        return record.get(name, default)
    return getattr(record, name, default)


def _as_hash32(value: Any) -> bytes:
    raw = bytes(value or b"")
    return raw if len(raw) == 32 else _ZERO32


def _same_account(left: Any, right: Any) -> bool:
    """Whether two account renderings name the same key.

    The chain returns the runtime's ss58 format while the client renders
    its default prefix — the SAME public key under two different strings
    (found live: round leader ``15oF4…`` vs client ``5Grwv…``, both
    //Alice). Compare decoded public keys when the codec is available;
    plain string equality otherwise (in-memory clients)."""
    if str(left) == str(right):
        return True
    try:
        from flchain_fl._substrate.utils.ss58 import ss58_decode
    except ImportError:  # pragma: no cover - substrate-interface not installed
        return False
    try:
        return ss58_decode(str(left)).lower() == ss58_decode(str(right)).lower()
    except Exception:
        return False


class RoundLeader:
    """Drives one task's leader-only round transitions, one pass at a time.

    ``chain`` must provide ``get_round`` / ``get_task_epoch`` /
    ``list_commitments`` / ``get_round_openings`` /
    ``get_round_participants`` and the leader extrinsics ``close_commits`` /
    ``finalize_seed`` / ``close_openings`` / ``propose_aggregate`` (both
    ``SubstrateRPCClient`` and ``InMemoryChainClient`` do). ``anchor``
    must provide ``get_round_anchor(task_id, epoch)`` (ready +
    transcript_hash) and ``get_global_model(task_id)`` →
    ``(rounds_aggregated, accumulated_delta)``."""

    def __init__(
        self,
        chain: Any,
        task_id: int,
        *,
        anchor: Any,
        store: Any | None = None,
        checkpoint_model: str = "demo-v2",
        openings_grace_seconds: float = 60.0,
        commit_grace_seconds: float = 20.0,
        commit_deadline_seconds: float = 180.0,
        clock: Any = time.monotonic,
        ops_report: OpsReportWriter | None = None,
        shard_index: int = 0,
    ) -> None:
        if int(shard_index):
            from .chain_client import ShardScopedChain

            chain = ShardScopedChain(chain, int(shard_index))
        self._shard_index = int(shard_index)
        self._chain = chain
        self._task_id = int(task_id)
        self._anchor = anchor
        self._store = store
        self._checkpoint_model = str(checkpoint_model)
        self._openings_grace = float(openings_grace_seconds)
        self._commit_grace = float(commit_grace_seconds)
        self._commit_deadline_seconds = float(commit_deadline_seconds)
        self._clock = clock
        self._ops_report = ops_report or OpsReportWriter.from_env("leader")
        #: (round_id, attempt) -> grace deadline for closing openings.
        self._openings_deadline: dict[tuple[int, int], float] = {}
        #: (round_id, attempt) -> (committer_count, quiescent_since,
        #: hard_deadline) for the Open-phase commit-quiescence gate.
        self._commit_watch: dict[tuple[int, int], tuple[int, float, float]] = {}
        #: Accumulated global delta at the last SUCCESSFUL proposal (for the
        #: next checkpoint's round_delta); recovered from the DA store on
        #: restart (``_recover_previous_delta``).
        self._previous_delta: list[float] | None = None
        #: Baseline proposed but not yet known-finalized, keyed by the
        #: (round_id, attempt) that proposed it. Promoted to
        #: ``_previous_delta`` only once that attempt is observed
        #: Finalized/Settled — a CHALLENGED or timed-out attempt must not
        #: move the baseline, or the re-proposal (and every later round)
        #: publishes a round_delta measured from an aggregate the chain
        #: rejected.
        self._pending_delta: tuple[tuple[int, int], list[float]] | None = None

    def run_once(self) -> dict[str, Any] | None:
        """One idempotent pass; returns a loggable event dict when a
        transition fired, ``None`` when there was nothing to do."""
        state = self._chain.get_round(self._task_id)
        if not state:
            return None  # the operator's permissionless crank opens rounds
        self._promote_pending_delta(state)
        me = getattr(self._chain, "account_id", None)
        leader = state.get("leader")
        if me is not None and leader is not None and not _same_account(leader, me):
            return None  # another aggregator's slot — never race its calls
        phase = state.get("phase")
        round_id = int(state.get("round_id", 0))
        attempt = int(state.get("attempt", 0))
        epoch = int(self._chain.get_task_epoch(self._task_id))

        if phase == "Open":
            return self._maybe_close_commits(round_id, attempt, epoch)

        if phase == "CommitClosed":
            self._chain.finalize_seed(self._task_id)
            return self._event("leader_seed_finalized", round_id, attempt, epoch)

        if phase == "SeedFinalized":
            return self._maybe_close_openings(round_id, attempt, epoch)

        if phase == "OpeningsVerified":
            return self._propose(round_id, attempt, epoch)

        return None  # Attesting/Finalized/...: not the leader's move

    # ------------------------------------------------------------------

    def _maybe_close_commits(
        self, round_id: int, attempt: int, epoch: int
    ) -> dict[str, Any] | None:
        """Close the commit window once this shard's committer set is stable.

        Replaces the old anchor-ready gate (see the S6b note in the module
        docstring). The leader cannot know who *will* commit, so it waits for
        QUIESCENCE — the committer count stops growing for
        ``commit_grace_seconds`` — with a hard
        ``commit_deadline_seconds`` cap so one worker that never commits
        cannot stall the round forever.

        Never closes on an EMPTY set: a round with no committers has nothing
        to open, and closing it would walk the phase machine into a
        ``close_openings`` that can never fire."""
        committers = self._expected_openers(epoch)
        if not committers:
            return None  # nobody committed yet — the window stays open
        now = self._clock()
        key = (round_id, attempt)
        seen, quiescent_since, hard_deadline = self._commit_watch.get(
            key, (0, now, now + self._commit_deadline_seconds)
        )
        if len(committers) > seen:
            # Still growing: restart the quiescence window, keep the cap.
            quiescent_since = now
            seen = len(committers)
        self._commit_watch[key] = (seen, quiescent_since, hard_deadline)
        stable = now - quiescent_since >= self._commit_grace
        expired = now >= hard_deadline
        if not stable and not expired:
            return None
        if len(self._commit_watch) > 64:  # abandoned attempts, bounded
            for stale in sorted(self._commit_watch)[:-32]:
                del self._commit_watch[stale]
        self._chain.close_commits(self._task_id)
        self._commit_watch.pop(key, None)
        if expired and not stable:
            self._ops_report.increment("leader_commit_window_expired", 1)
        event = self._event("leader_commits_closed", round_id, attempt, epoch)
        event["committers"] = len(committers)
        event["reason"] = "deadline" if expired and not stable else "quiescent"
        return event

    def _maybe_close_openings(
        self, round_id: int, attempt: int, epoch: int
    ) -> dict[str, Any] | None:
        opened = self._opened_accounts(round_id, attempt)
        if not opened:
            return None  # never close a round nobody opened
        expected = self._expected_openers(epoch)
        if expected is None:
            return None  # RPC error reading commitments — defer rather than drop honest workers
        missing = expected - opened
        key = (round_id, attempt)
        if missing:
            deadline = self._openings_deadline.setdefault(
                key, self._clock() + self._openings_grace
            )
            if self._clock() < deadline:
                return None  # grace window: give laggards time to open
        if len(self._openings_deadline) > 64:  # abandoned attempts, bounded
            for stale in sorted(self._openings_deadline)[:-32]:
                del self._openings_deadline[stale]
        self._chain.close_openings(self._task_id, dropped=sorted(missing))
        self._openings_deadline.pop(key, None)
        if missing:
            self._ops_report.increment("leader_dropped_openers", len(missing))
        event = self._event("leader_openings_closed", round_id, attempt, epoch)
        event["opened"] = len(opened)
        event["dropped"] = sorted(missing)
        return event

    def _fetch_round_anchor(self, epoch: int, round_id: int, attempt: int) -> Any:
        """Query the aggregator anchor, forwarding shard/round/attempt when supported."""
        getter = self._anchor.get_round_anchor
        extra: dict[str, int] = {
            "shard_index": self._shard_index,
            "round_id": round_id,
            "attempt": attempt,
        }
        try:
            params = inspect.signature(getter).parameters
        except (TypeError, ValueError):
            params = {}
        if any(p.kind is inspect.Parameter.VAR_KEYWORD for p in params.values()):
            kwargs = extra
        else:
            kwargs = {
                name: value
                for name, value in extra.items()
                if name in params
                and params[name].kind
                in (
                    inspect.Parameter.POSITIONAL_OR_KEYWORD,
                    inspect.Parameter.KEYWORD_ONLY,
                )
            }
        return getter(self._task_id, epoch, **kwargs)

    def _propose(
        self, round_id: int, attempt: int, epoch: int
    ) -> dict[str, Any] | None:
        # Anchor-readiness gate — moved here from the ``Open`` phase (S6b).
        # The proposal BINDS the aggregator's transcript hash, so proposing
        # against an unready anchor previously fell back to a zero hash and
        # published an aggregate the data plane had not actually produced.
        # Gating here is both where the requirement really is and what lets
        # the exclusion be computed before the fold.
        anchor = self._fetch_round_anchor(epoch, round_id, attempt)
        if not anchor or not _field(anchor, "ready", False):
            return None  # data-plane aggregation still running
        participants = [
            str(p) for p in self._chain.get_round_participants(self._task_id)
        ]
        if not participants:
            return None
        openings = dict(self._chain.get_round_openings(self._task_id))
        total: list[int] | None = None
        for account in participants:
            record = openings.get(account)
            if record is None or (
                int(record.get("round_id", round_id)) != round_id
                or int(record.get("attempt", attempt)) != attempt
            ):
                return None  # storage race — retry next pass
            sketch = [int(value) for value in record.get("sketch", [])]
            if total is None:
                total = list(sketch)
            elif len(total) != len(sketch):
                return None
            else:
                total = [wrap_i128(a + b) for a, b in zip(total, sketch)]
        if not total:
            return None
        sketch_hash = aggregate_sketch_hash(total)

        # The anchor was gated ready at the top of this method, so the
        # transcript hash is always the real one — no zero fallback.
        aggregator_transcript_hash = _as_hash32(_field(anchor, "transcript_hash"))
        transcript_root = aggregator_transcript_hash
        checkpoint_cid = f"round-{round_id}-attempt-{attempt}"

        da_manifest_hash = _ZERO32
        accumulated: list[float] | None = None
        if self._store is not None:
            rounds_aggregated, accumulated = self._anchor.get_global_model(
                self._task_id
            )
            previous = (
                self._previous_delta
                if self._previous_delta is not None
                else self._recover_previous_delta(round_id)
            )
            # Per-shard rounds (phase 5): with a shard-partitioned data
            # plane the anchor advertises the per-shard slice length, and
            # this shard's window in the full-length vector is
            # (shard * slice, slice) — the same arithmetic as the
            # aggregator's scatter fold. The checkpoint declares it so
            # verifiers hold this round's delta to the window.
            window: tuple[int, int] | None = None
            slice_length = int(_field(anchor, "vector_length", 0) or 0)
            if bool(_field(anchor, "shard_ranges", False)) and slice_length > 0:
                offset = self._shard_index * slice_length
                # CLAMP the tail instead of dropping it: the worker slices
                # with a uniform width and a short (not padded) last shard,
                # so when the full vector length is not a multiple of the
                # slice width the last shard's window ran past the end and
                # was silently dropped — publishing an UNWINDOWED checkpoint
                # for exactly the shard whose confinement matters most.
                length = min(slice_length, max(0, len(accumulated) - offset))
                if length > 0:
                    window = (offset, length)
            checkpoint = build_round_checkpoint(
                task_id=self._task_id,
                epoch=epoch,
                checkpoint_cid=checkpoint_cid,
                rounds_aggregated=int(rounds_aggregated),
                model=self._checkpoint_model,
                accumulated_delta=[float(x) for x in accumulated],
                previous_delta=previous,
                shard_index=self._shard_index,
                window=window,
            )
            transcript = {
                # Declares that the proposal's transcript_root is the
                # blake2b-256 of THIS payload's canonical bytes, so the
                # verifier can recompute the dimension instead of taking
                # the aggregator's internal hash on faith. The anchor hash
                # stays committed as a field.
                "binding": TRANSCRIPT_BINDING,
                "task_id": self._task_id,
                "epoch": epoch,
                "round_id": round_id,
                "attempt": attempt,
                "participant_root": participant_root_from_accounts(participants).hex(),
                "aggregate_sketch_hash": sketch_hash.hex(),
                "aggregator_transcript_hash": aggregator_transcript_hash.hex(),
                "num_workers": len(participants),
            }
            # Shard rounds declare their shard in the byte-bound transcript;
            # shard 0 omits it so legacy transcripts stay byte-identical.
            if self._shard_index:
                transcript["shard_index"] = self._shard_index
            transcript_root = transcript_root_of(transcript)
            _manifest, da_manifest_hash = publish_round_da(
                self._store,
                task_id=self._task_id,
                round_id=round_id,
                attempt=attempt,
                epoch=epoch,
                transcript=transcript,
                checkpoint=checkpoint,
                shard_index=self._shard_index,
            )

        self._chain.propose_aggregate(
            self._task_id,
            participant_root=participant_root_from_accounts(participants),
            transcript_root=transcript_root,
            aggregate_sketch_hash=sketch_hash,
            checkpoint_cid=checkpoint_cid,
            da_manifest_hash=da_manifest_hash,
        )
        # Only advance the delta baseline once the proposal actually landed
        # AND the chain finalized it: a failed propose retries next pass and
        # must re-derive the SAME round_delta, and a challenged/timed-out
        # attempt must not move the baseline at all (see _promote_pending).
        if accumulated is not None:
            self._pending_delta = (
                (int(round_id), int(attempt)),
                [float(x) for x in accumulated],
            )
        self._ops_report.increment("leader_rounds_proposed")
        event = self._event("leader_proposed", round_id, attempt, epoch)
        event["participants"] = len(participants)
        event["da_manifest_hash"] = da_manifest_hash.hex()
        return event

    # ------------------------------------------------------------------

    def _opened_accounts(self, round_id: int, attempt: int) -> set[str]:
        openings = dict(self._chain.get_round_openings(self._task_id))
        return {
            str(account)
            for account, record in openings.items()
            if int(record.get("round_id", round_id)) == round_id
            and int(record.get("attempt", attempt)) == attempt
        }

    def _expected_openers(self, epoch: int) -> set[str] | None:
        """Accounts of the epoch's verified V2.1 commitments FOR THIS SHARD
        (the set ``close_openings`` requires to be opened-or-dropped —
        spec 21 scopes a shard round's participants to commitments with the
        matching ``shard_index``, so listing another shard's worker in
        ``dropped`` would be rejected as ``UnknownDroppedWorker``).
        Returns ``None`` on an RPC error so callers defer instead of closing
        openings prematurely and excluding honest workers."""
        try:
            commitments = self._chain.list_commitments(self._task_id)
        except Exception:  # noqa: BLE001 - transient RPC failure must defer
            return None
        expected: set[str] = set()
        for raw in commitments or []:
            entry = dict(raw)
            if int(entry.get("epoch", -1)) != int(epoch):
                continue
            if not entry.get("vector_meta"):
                continue  # legacy V2.0 commitment: no opening obligation
            if int(entry.get("shard_index", 0)) != self._shard_index:
                continue  # another shard's round covers this commitment
            account = str(entry.get("worker") or entry.get("worker_id") or "")
            if account:
                expected.add(account)
        return expected

    def _recover_from_chunks(self, keys: list[str]) -> list[float]:
        """Reassemble a chunked previous-round checkpoint (parts in cid
        order, the same reassembly the verifier performs). Returns the
        accumulated delta, or ``[]`` when nothing usable is stored."""
        from .da_checkpoint import RoundCheckpoint

        parts = sorted(key for key in keys if "/checkpoint.json.part-" in key)
        if not parts:
            return []

        def _attempt_of(key: str) -> int:
            try:
                return int(key.split("attempt-")[1].split("/")[0])
            except (IndexError, ValueError):
                return 0

        latest_attempt = max(_attempt_of(key) for key in parts)
        payload = b"".join(
            self._store.get(key) for key in parts if _attempt_of(key) == latest_attempt
        )
        try:
            checkpoint = RoundCheckpoint.from_json(payload)
        except Exception:  # noqa: BLE001 - a corrupt store must not wedge the leader
            return []
        return [float(x) for x in (checkpoint.accumulated_delta or [])]

    def _promote_pending_delta(self, state: dict[str, Any]) -> None:
        """Adopt a proposed baseline once its attempt is known finalized.

        Discards it when the chain moved past that attempt WITHOUT
        finalizing it (challenge / timeout / leader rotation), so the next
        proposal re-derives its round_delta from the last ACCEPTED
        aggregate. Preserves ``_pending_delta`` across transient RPC errors
        so a later pass can still confirm finalization."""
        if self._pending_delta is None:
            return
        (pending_round, pending_attempt), delta = self._pending_delta
        round_id = int(state.get("round_id", 0))
        attempt = int(state.get("attempt", 0))
        phase = state.get("phase")
        if (round_id, attempt) == (pending_round, pending_attempt):
            if phase in ("Finalized", "Settled"):
                self._previous_delta = delta
                self._pending_delta = None
            return
        if int(round_id) > int(pending_round):
            # Missed the Finalized/Settled window: a permissionless crank
            # already opened the next round. Promote only if THAT round's
            # outcome actually finalized (Codex P2). A Closed prior round
            # is a rejection — keep the last accepted baseline. On a transient
            # RPC error reading the outcome, retain _pending_delta and retry
            # on the next pass.
            prior = self._prior_round_phase(int(pending_round))
            if prior is _PRIOR_PHASE_UNREADABLE:
                return
            if prior in ("Finalized", "Settled"):
                self._previous_delta = delta
            self._pending_delta = None
            return
        # Same round, later attempt: challenge / timeout / leader rotation.
        # Do NOT advance the baseline — a re-proposal must re-derive its
        # round_delta from the last ACCEPTED aggregate.
        self._pending_delta = None

    def _prior_round_phase(self, round_id: int) -> Any:
        """Phase of an archived round outcome, ``None`` if absent, or
        ``_PRIOR_PHASE_UNREADABLE`` on a transient RPC error."""
        getter = getattr(self._chain, "get_round_outcome", None)
        if getter is None:
            return None
        try:
            try:
                outcome = getter(self._task_id, round_id, shard_index=self._shard_index)
            except TypeError:
                # ShardScopedChain already binds shard_index.
                outcome = getter(self._task_id, round_id)
        except Exception:  # noqa: BLE001 - transient RPC error: preserve pending baseline
            return _PRIOR_PHASE_UNREADABLE
        if not outcome:
            return None
        if isinstance(outcome, dict):
            phase = outcome.get("phase")
        else:
            phase = getattr(outcome, "phase", None)
        return str(phase) if phase is not None else None

    def _recover_previous_delta(self, round_id: int) -> list[float]:
        """Restart recovery: read the PREVIOUS round's published checkpoint
        from our own DA store so the next round_delta stays post − pre even
        across a leader restart. Best-effort; empty = first round."""
        if (
            round_id <= 1
            or self._store is None
            or not hasattr(self._store, "list_keys")
        ):
            return []
        from .da_checkpoint import RoundCheckpoint

        shard_segment = f"shard-{self._shard_index}/" if self._shard_index else ""
        prefix = f"da/task-{self._task_id}/{shard_segment}round-{round_id - 1}/"
        try:
            all_keys = list(self._store.list_keys(prefix))
            keys = [key for key in all_keys if key.endswith("/checkpoint.json")]
            if not keys:
                # Chunked rounds store ONLY checkpoint.json.part-NNNN
                # objects, so a restart after a large round found nothing
                # and started from a zero baseline — making the next
                # published round_delta the whole accumulated history.
                return self._recover_from_chunks(all_keys)

            def _attempt_of(key: str) -> int:
                try:
                    return int(key.split("attempt-")[1].split("/")[0])
                except (IndexError, ValueError):
                    return 0

            latest = max(keys, key=_attempt_of)
            checkpoint = RoundCheckpoint.from_json(self._store.get(latest))
            return [float(x) for x in checkpoint.accumulated_delta or []]
        except Exception:
            return []

    def _event(
        self, name: str, round_id: int, attempt: int, epoch: int
    ) -> dict[str, Any]:
        return {
            "event": name,
            "task_id": self._task_id,
            "round_id": round_id,
            "attempt": attempt,
            "epoch": epoch,
        }
