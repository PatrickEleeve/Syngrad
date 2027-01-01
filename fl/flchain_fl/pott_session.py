"""Worker-side PoTT round setup (P2a of docs/FLPOW_SECURITY.md S1/S2).

Owns the three things a worker must do differently once Proof of Training
Transcript is on, so `worker.py` gains a seam rather than 150 more lines:

1. **Commit the dataset once per task** (`commit_task_dataset`). The salt is
   worker-chosen, persisted, and revealed only under audit — so the committed
   record hashes cannot be dictionary-attacked against a public dataset, and
   an audited worker can still prove the records predate its selection.
2. **Swap the loader** for `PrfIndexLoader`. The stock path shuffles with
   torch's RNG, so no auditor can rebuild step *i*'s batch and the seed inside
   `training_commitment` would commit to nothing.
3. **Record the transcript** and hand the round's `transcript_meta` back for
   the on-chain commitment.

Everything is gated on `FLCHAIN_POTT=1`. With it off this module is inert and
the worker behaves exactly as before — at the cost that its rounds are
unauditable, which is the state P2b's audit path must score as a failure
rather than a pass.
"""

from __future__ import annotations

import json
import os
import secrets
from dataclasses import dataclass
from typing import Any, Sequence

from .update_binding import map_update_coordinate, model_layouts
from .pott import (
    AUDIT_REVEAL_VERSION,
    DEFAULT_SCALE_LOG2,
    POTT_VERSION_CURRENT,
    MAX_AUDIT_RECORDS_PER_ROUND,
    RoundStateStore,
    TranscriptRecorder,
    TranscriptStateStore,
    dataset_leaf,
    dataset_root,
    derive_batch_indices,
    derive_round_seed,
    hyper_hash,
    merkle_path_from_levels,
    merkle_tree_levels,
    state_chunk_opening,
    state_hash,
    trajectory_skeleton,
)

__all__ = [
    "AuditDisclosureBudgetExceeded",
    "PottSession",
    "PottConfig",
    "pott_enabled",
]


class AuditDisclosureBudgetExceeded(ValueError):
    """A round whose audit reveal could never fit the T1 disclosure bound.

    The audit re-executes ``AuditedStepsPerRound`` transcript steps and each
    step opening discloses the WHOLE batch that produced it, so one audited
    round reveals ``audited_steps_per_round * batch_size`` records. When that
    product exceeds ``MAX_AUDIT_RECORDS_PER_ROUND`` the round is statically
    undefendable and must be refused at claim time — not trained, committed
    and only then discovered by the reveal-time check.
    """


def pott_enabled() -> bool:
    return os.getenv("FLCHAIN_POTT", "").strip().lower() in {"1", "true", "yes", "on"}


@dataclass(slots=True)
class PottConfig:
    task_id: int
    shard_index: int
    worker_id: str
    state_dir: str
    scale_log2: int = DEFAULT_SCALE_LOG2
    #: Rounds of transcript history to keep on disk. Must cover the audit
    #: horizon: a pruned transcript is an audit the worker cannot answer, and
    #: an unanswered audit is a failed one.
    keep_rounds: int = 8
    #: Ceiling on retained per-step state for ONE round. An audit's check 1
    #: is an exact hash match, so the worker must keep the very vectors it
    #: hashed — `k · (2|θ| + |opt|)` floats. A round that would exceed this
    #: retains nothing and is therefore UNAUDITABLE; the session refuses to
    #: claim a transcript for it rather than committing to one it cannot
    #: defend. 512 MiB fits the demo and mnist-cnn families comfortably.
    max_state_bytes: int = 512 * 1024 * 1024


class PottSession:
    """One worker's PoTT state for one task.

    Constructed once and reused across rounds: the dataset commitment and its
    salt are per-task, only the seed and the transcript are per-round.
    """

    def __init__(self, config: PottConfig) -> None:
        self._config = config
        os.makedirs(config.state_dir, exist_ok=True)
        self._store = TranscriptStateStore(config.state_dir)
        self._states = RoundStateStore(config.state_dir)
        self._salt: bytes | None = None
        self._data_root: bytes | None = None
        self._n_records: int = 0
        self._records: list[Any] | None = None
        self._recent_epochs: list[int] = []
        self._layouts: dict[int, dict[str, Any]] = {}
        #: Set by `begin_round` when the round's states exceed
        #: `max_state_bytes`. Such a round is unauditable and must not carry a
        #: transcript binding.
        self.last_round_retained_states = True

    # -- dataset commitment ---------------------------------------------

    @property
    def salt_path(self) -> str:
        return os.path.join(
            self._config.state_dir, f"dataset-salt-t{int(self._config.task_id)}.json"
        )

    def _load_or_create_salt(self) -> bytes:
        """The salt MUST survive restarts: it is an input to `data_root`, so a
        regenerated salt silently invalidates the on-chain commitment and every
        audit served against it.

        A missing file creates a fresh salt; a PRESENT but corrupted file
        (unreadable JSON, malformed hex, or a width other than 32 bytes) is a
        loud error, never a silent regeneration (LOW-14) — the new salt would
        break the already-committed dataset root.
        """
        if self._salt is not None:
            return self._salt
        try:
            with open(self.salt_path, "rb") as handle:
                salt_hex = json.loads(handle.read().decode())["salt"]
        except FileNotFoundError:
            pass
        except (KeyError, TypeError, ValueError) as exc:
            raise ValueError(
                f"dataset salt file {self.salt_path} is unreadable ({exc}); "
                "refusing to regenerate a salt that would invalidate the "
                "on-chain dataset commitment"
            ) from exc
        else:
            try:
                salt = bytes.fromhex(salt_hex)
            except (TypeError, ValueError) as exc:
                raise ValueError(
                    f"dataset salt file {self.salt_path} holds malformed hex "
                    f"({exc}); refusing to regenerate the salt"
                ) from exc
            if len(salt) != 32:
                raise ValueError(
                    f"dataset salt file {self.salt_path} holds a "
                    f"{len(salt)}-byte salt, not 32; refusing to regenerate "
                    "a salt that would invalidate the on-chain commitment"
                )
            self._salt = salt
            return salt
        salt = secrets.token_bytes(32)
        tmp = f"{self.salt_path}.tmp"
        with open(tmp, "wb") as handle:
            handle.write(json.dumps({"salt": salt.hex()}).encode())
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp, self.salt_path)
        self._salt = salt
        return salt

    def compute_data_root(self, loader: Any) -> tuple[bytes, int]:
        """`(data_root, n_records)` for the loader's shard.

        Requires a loader exposing `.records` (`TorchDataLoader` and
        `PrfIndexLoader` both do). A loader that cannot enumerate its records
        cannot be committed to, and PoTT must fail loudly rather than commit to
        something else.
        """
        records = getattr(loader, "records", None)
        if records is None:
            raise TypeError(
                f"{type(loader).__name__} cannot enumerate its records, so its "
                "dataset cannot be committed; PoTT needs a loader exposing "
                "`.records`"
            )
        salt = self._load_or_create_salt()
        self._records = list(records)
        self._data_root = dataset_root(self._records, salt=salt)
        self._n_records = len(self._records)
        return self._data_root, self._n_records

    def dataset_wait_reason(self, entry: Any, epoch: int, steps: int, loader: Any) -> str | None:
        """Check the immutable dataset and PRF sample count before spending DP budget."""
        if not isinstance(entry, dict):
            return "dataset commitment absent at finalized head"
        effective = entry.get("effective_from_epoch")
        if type(effective) is not int or effective <= 0:
            return "invalid finalized dataset activation epoch"
        if self._data_root is None or entry.get("data_root") != self._data_root:
            return "finalized dataset root differs from local records or salt"
        count = entry.get("n_records")
        if type(count) is not int or count <= 0 or count != self._n_records:
            return "finalized dataset size differs from local records"
        if epoch < effective:
            return f"dataset becomes eligible in epoch {effective}"
        # Every PRF batch draws min(batch_size, count) distinct records.
        # The chain also caps total reported samples across all steps.
        samples = steps * min(_infer_batch_size(loader), count)
        if samples > count:
            return (
                f"PoTT round needs {samples} samples but committed dataset has {count}; "
                "use a compatible batch size and policy or assign a larger dataset on a new task"
            )
        return None

    def ensure_dataset_committed(self, chain_client: Any, loader: Any) -> dict[str, Any]:
        """Publish `data_root` on-chain unless it is already the live value.

        Idempotent by comparison, not by a local flag: a local flag would lie
        after a chain reset. A task's first dataset commitment is immutable so
        an in-flight base audit or fraud challenge can always resolve the same
        root; changed data must be assigned a new task.
        """
        data_root, n_records = self.compute_data_root(loader)
        existing = None
        reader = getattr(chain_client, "get_dataset_commitment", None)
        if callable(reader):
            try:
                existing = reader(self._config.task_id, None)
            except Exception:  # noqa: BLE001 - a read failure must not skip the write
                existing = None
        if existing:
            if (
                bytes(existing.get("data_root", b"")) == data_root
                and int(existing.get("n_records", -1)) == n_records
            ):
                return {
                    "event": "pott_dataset_already_committed",
                    "data_root": data_root.hex(),
                    "n_records": n_records,
                }
            raise RuntimeError(
                "dataset commitment is immutable for this task; changed data "
                "requires a new task"
            )
        chain_client.commit_task_dataset(self._config.task_id, data_root, n_records)
        return {
            "event": "pott_dataset_committed",
            "data_root": data_root.hex(),
            "n_records": n_records,
        }

    # -- per-round -------------------------------------------------------

    def begin_round(
        self,
        trainer: Any,
        *,
        epoch: int,
        beacon: bytes,
        num_steps: int,
        dp_sigma: float,
        audited_steps_per_round: int | None = None,
    ) -> TranscriptRecorder:
        """Attach a recorder and a PRF loader to `trainer` for this round.

        Mutates the trainer: `data_loader` becomes a `PrfIndexLoader` over the
        same dataset and `transcript_recorder` is set. Both are round-scoped,
        so this must be called again for the next epoch — a stale seed would
        train on a repeated batch sequence AND bind the transcript to the wrong
        round.

        ``audited_steps_per_round`` is the chain's ``AuditedStepsPerRound``
        constant when the caller can read it. When provided, a round whose
        ``audited_steps_per_round * batch_size`` would exceed
        ``MAX_AUDIT_RECORDS_PER_ROUND`` is refused BEFORE the trainer is
        mutated — such a round could never open an audit inside the T1
        disclosure bound, so training it would only spend DP budget and
        compute on a contribution that cannot defend itself. ``None`` defers
        to the reveal-time check in `build_audit_reveal`, which remains the
        authoritative gate.
        """
        from .data_loader import PrfIndexLoader
        from .trainer import LocalTrainer

        if self._data_root is None:
            self.compute_data_root(trainer.data_loader)
        data_root = self._data_root
        if data_root is None:  # pragma: no cover - compute_data_root raises first
            raise RuntimeError("dataset root is unavailable")

        seed = derive_round_seed(
            beacon, self._config.task_id, epoch, self._config.shard_index
        )
        dataset = getattr(trainer.data_loader, "dataset", None)
        if dataset is None:
            raise TypeError(
                f"{type(trainer.data_loader).__name__} exposes no `.dataset`, so "
                "batch selection cannot be made reproducible"
            )
        batch_size = _infer_batch_size(trainer.data_loader)
        if audited_steps_per_round is not None:
            # The T1 bound is per audited ROUND, not per step: an audit
            # re-executes `audited_steps_per_round` transcript steps and each
            # step opening reveals the whole batch that produced it. A round
            # that cannot fit inside it can never be defended — refuse it
            # here, before the recorder/loader mutation, rather than letting
            # `build_audit_reveal` discover the same overflow after training.
            disclosed = int(audited_steps_per_round) * batch_size
            if disclosed > MAX_AUDIT_RECORDS_PER_ROUND:
                raise AuditDisclosureBudgetExceeded(
                    "audit reveal would disclose "
                    f"{disclosed} records ({audited_steps_per_round} audited "
                    f"steps x batch_size {batch_size}) which exceeds "
                    f"MAX_AUDIT_RECORDS_PER_ROUND={MAX_AUDIT_RECORDS_PER_ROUND}; "
                    "reduce batch_size before claiming this round"
                )
        version = POTT_VERSION_CURRENT
        #: PoTT v4 (ADR 0052): the per-step state is the trainable parameters
        #: only; the frozen ones are bound once, through `frozen_root` below.
        v4 = version >= 4
        initial_state = LocalTrainer.flatten_parameters(
            trainer.model, trainable_only=v4
        )
        model_root = state_hash(
            initial_state,
            scale_log2=self._config.scale_log2,
            version=version,
        )

        # Decide retention BEFORE training. An audit's check 1 is an exact
        # hash match, so a round whose states we cannot keep is one we cannot
        # defend — and the honest response is to skip the transcript binding
        # entirely, not to advertise one and fail the audit.
        optimizer_len = len(
            LocalTrainer.flatten_optimizer_state(trainer.optimizer, typed=v4)
        )
        self.last_round_retained_states = not RoundStateStore.would_exceed_budget(
            num_steps=int(num_steps),
            state_len=len(initial_state),
            # The optimizer's buffers do not exist before the first step, so
            # measuring now would read 0. Assume they will match the parameter
            # vector (true for SGD-momentum; AdamW is 2x, covered by the
            # margin the caller sets) rather than under-count the budget.
            optimizer_len=max(optimizer_len, len(initial_state)),
            budget_bytes=self._config.max_state_bytes,
        )
        # The PREIMAGE is retained as well as the hash: an audit reveal must
        # carry it so the auditor can recompute `hyper_hash` (and through it
        # `training_commitment`) instead of taking `batch_size` on trust from
        # the party under audit.
        hyper_params = {
            "learning_rate": _lr(trainer.optimizer),
            "batch_size": batch_size,
            "num_steps": int(num_steps),
            "optimizer": type(trainer.optimizer).__name__,
            "clip_norm": float(getattr(trainer.config, "max_grad_norm", 0.0) or 0.0),
            "dp_sigma": float(dp_sigma),
            "dtype": _dtype(trainer.model),
            "scale_log2": self._config.scale_log2,
            # Bound through `hyper_hash`: selects the v2 coordinate-openable
            # state commitment (ADR 0045), makes the v3 optimizer-state
            # openings mandatory (ADR 0049) and the v4 trainable-only state
            # with a lossless optimizer section (ADR 0052).
            "pott_version": version,
        }
        if v4:
            # The leaves no longer carry frozen parameters, so this is the
            # only binding of the base model (ADR 0052).
            hyper_params["frozen_root"] = LocalTrainer.frozen_parameters_root(
                trainer.model
            ).hex()
        hyper = hyper_hash(**hyper_params)
        # The update vector is flattened from `state_dict()` sorted by name,
        # the PoTT state from `named_parameters()`; the reveal needs both
        # layouts to open the same coordinate in each.
        self._layouts[int(epoch)] = model_layouts(trainer.model)
        recorder = TranscriptRecorder(
            task_id=self._config.task_id,
            epoch=epoch,
            shard_index=self._config.shard_index,
            seed=seed,
            data_root=data_root,
            model_root=model_root,
            hyper=hyper,
            scale_log2=self._config.scale_log2,
            state_sink=self._states if self.last_round_retained_states else None,
            hyper_params=hyper_params,
            beacon=beacon,
        )
        # Mutate the trainer LAST, after everything that can raise. A partial
        # swap would leave the loader on a seed the recorder never saw.
        #
        # ADR 0049: every round starts from an empty optimizer state. The
        # auditor cannot rebuild a state carried over from earlier rounds, so
        # a v3+ transcript must show `optimizer_before == H([])` at step 0;
        # momentum warms up again within each round.
        # Clear any in-memory states retained from an earlier round on this
        # reused session so a shorter round cannot inherit trailing steps.
        self._states.clear()
        optimizer_state = getattr(trainer.optimizer, "state", None)
        if optimizer_state is not None:
            optimizer_state.clear()
        trainer.data_loader = PrfIndexLoader(
            dataset, seed=seed, batch_size=batch_size, max_steps=None
        )
        trainer.transcript_recorder = recorder
        return recorder

    def finish_round(self, recorder: TranscriptRecorder) -> dict[str, Any] | None:
        """Persist the round and return the on-chain `transcript_meta`.

        Returns `None` — no binding claimed — when the round's per-step states
        were not retained. Advertising a `transcript_root` the worker cannot
        open is strictly worse than advertising nothing: it promises an audit
        answer that will never come, and an unanswered audit is a FAILED one.

        Persisting before returning is deliberate: the meta is what an audit
        is served against, so a transcript that reached the chain but not the
        disk is an audit this worker cannot answer either.
        """
        transcript = recorder.transcript
        if not recorder.retains_states:
            return None
        self._store.put(transcript)
        self._states.flush(
            transcript.task_id, transcript.epoch, transcript.shard_index
        )
        self._remember_epoch(transcript.epoch)
        return {
            "training_commitment": transcript.commitment(),
            "transcript_root": transcript.root(),
            "num_leaves": len(transcript.leaves),
            "scale_log2": transcript.scale_log2,
        }

    # -- the submitted update (ADR 0045) ---------------------------------

    def _update_path(self, epoch: int) -> str:
        return os.path.join(
            self._config.state_dir,
            f"update-t{int(self._config.task_id)}-e{int(epoch)}"
            f"-s{int(self._config.shard_index)}.json",
        )

    def record_update(
        self,
        epoch: int,
        *,
        quantized_values: Sequence[int],
        salts: Sequence[bytes],
        clip_scale: float,
        num_shards: int,
    ) -> None:
        """Persist what an audit needs to open the committed update.

        Must run before the commitment is submitted: an audit of a round
        whose update cannot be opened is one the worker cannot answer. The
        quantized values and salts are the exact preimages of `update_root`;
        `clip_scale` is the L2-clip factor `min(1, C/‖Δ‖)` the quantizer
        applied, revealed so the auditor can compare coordinates.
        """
        if len(quantized_values) != len(salts):
            raise ValueError("quantized_values and salts differ in length")
        layouts = self._layouts.get(int(epoch))
        if layouts is None:
            raise LookupError(f"no model layout recorded for epoch {epoch}")
        record = {
            "quantized_values": [int(v) for v in quantized_values],
            "salts": [bytes(salt).hex() for salt in salts],
            "clip_scale": float(clip_scale),
            "num_shards": int(num_shards),
            "layouts": layouts,
        }
        path = self._update_path(epoch)
        tmp = f"{path}.tmp"
        with open(tmp, "wb") as handle:
            handle.write(json.dumps(record, sort_keys=True).encode())
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp, path)

    def update_vector_len(self, epoch: int) -> int | None:
        """Length of the committed update recorded for `epoch`, if any."""
        try:
            with open(self._update_path(epoch), "rb") as handle:
                return len(json.loads(handle.read().decode())["quantized_values"])
        except (FileNotFoundError, KeyError, ValueError):
            return None

    def _update_binding(
        self,
        epoch: int,
        coordinates: Sequence[int],
        states: dict[int, Any],
        *,
        num_leaves: int,
        trainable_only: bool = False,
    ) -> dict[str, Any] | None:
        from .sketch import coordinate_merkle_proof

        try:
            with open(self._update_path(epoch), "rb") as handle:
                record = json.loads(handle.read().decode())
        except FileNotFoundError:
            return None
        if int(num_leaves) <= 0:
            raise LookupError(f"transcript for epoch {epoch} has no steps")
        final_index = int(num_leaves) - 1
        if 0 not in states or final_index not in states:
            raise LookupError(
                f"epoch {epoch} boundary states (0, {final_index}) were not retained"
            )
        values = [int(v) for v in record["quantized_values"]]
        salts = [bytes.fromhex(salt) for salt in record["salts"]]
        start_state = states[0]["state_before"]
        final_state = states[final_index]["state_after"]
        scale = self._config.scale_log2
        entries = []
        for coordinate in coordinates:
            coordinate = int(coordinate)
            if not 0 <= coordinate < len(values):
                raise LookupError(f"update coordinate {coordinate} is out of range")
            target = map_update_coordinate(
                record["layouts"],
                coordinate,
                vector_len=len(values),
                num_shards=int(record["num_shards"]),
                shard_index=self._config.shard_index,
                trainable_only=trainable_only,
            )
            entry: dict[str, Any] = {
                "index": coordinate,
                "value": values[coordinate],
                "salt": salts[coordinate].hex(),
                "proof": [
                    node.hex()
                    for node in coordinate_merkle_proof(values, salts, coordinate)
                ],
            }
            if target.kind == "state":
                entry["start"] = state_chunk_opening(
                    start_state, target.state_index, scale_log2=scale
                )
                entry["final"] = state_chunk_opening(
                    final_state, target.state_index, scale_log2=scale
                )
            entries.append(entry)
        return {"clip_scale": float(record["clip_scale"]), "coordinates": entries}

    # -- answering an audit ----------------------------------------------

    def build_audit_reveal(
        self,
        epoch: int,
        steps: Sequence[int],
        *,
        update_coordinates: Sequence[int] | None = None,
    ) -> dict[str, Any]:
        """The payload a committee needs to re-execute `steps` of this round.

        Everything here is what check 0–4 of docs/FLPOW_SECURITY.md S1
        consume. Two things it deliberately does NOT do:

        * It does not include `data_root`. The auditor reads that from
          `TaskRegistry.WorkerDatasetCommitments`, never from this payload —
          otherwise the S1↔S2 link is an existence check, not a binding.
        * It does not re-derive the states. They are the exact vectors that
          were hashed during training, loaded from disk, because check 1 is
          an exact hash match.

        Raises `LookupError` when the round or a step is not retained: the
        worker must report that it cannot answer rather than send a partial
        reveal that reads as an admission.
        """
        transcript = self._store.get(
            self._config.task_id, epoch, self._config.shard_index
        )
        if transcript is None:
            raise LookupError(
                f"no transcript retained for epoch {epoch}; this round cannot "
                "answer an audit"
            )
        states = self._states.load(
            self._config.task_id, epoch, self._config.shard_index
        )
        if self._records is None:
            raise LookupError(
                "dataset records are not loaded; cannot open the batch records "
                "this round trained on"
            )
        salt = self._load_or_create_salt()
        batch_size = int(transcript.hyper_params.get("batch_size", 0))
        if batch_size <= 0:
            raise LookupError(
                "the retained transcript carries no hyperparameter preimage, so "
                "the audited batch composition cannot be proven"
            )

        # T1 privacy budget (S7). This is the ONLY point at which the leak
        # can be prevented — after publication the records are out and the
        # auditor's matching check can merely make over-disclosure count as a
        # failed audit. Refusing here surfaces a misconfiguration (too many
        # audited steps, or a batch far larger than the tier was sized for)
        # as a loud error at reveal time rather than as a quiet, permanent
        # privacy regression that nobody notices.
        disclosed = len(steps) * batch_size
        if disclosed > MAX_AUDIT_RECORDS_PER_ROUND:
            raise ValueError(
                f"audit reveal would disclose {disclosed} raw records "
                f"({len(steps)} steps x batch {batch_size}), over the T1 "
                f"budget of {MAX_AUDIT_RECORDS_PER_ROUND}; lower "
                "AuditedStepsPerRound or the training batch size"
            )

        # Built before any record is touched: a transcript whose retained
        # hashes cannot rebuild its own leaves is unanswerable, and must not
        # half-publish batch records on the way to finding that out.
        trajectory = trajectory_skeleton(transcript)
        version = int(transcript.hyper_params.get("pott_version", 1))

        # Precompute both Merkle trees once so opening all disclosed steps and
        # batch records is O(N + disclosed * log N) instead of O(disclosed * N).
        transcript_levels = merkle_tree_levels(transcript.leaves)
        record_leaves = [dataset_leaf(record, salt=salt) for record in self._records]
        record_levels = merkle_tree_levels(record_leaves)

        revealed: list[dict[str, Any]] = []
        for step in steps:
            step = int(step)
            if step < 0 or step >= len(transcript.leaves):
                raise LookupError(f"step {step} is beyond the transcript")
            material = states.get(step)
            if material is None:
                raise LookupError(f"step {step} state was not retained")
            indices = derive_batch_indices(
                transcript.seed, step, batch_size, len(self._records)
            )
            # ADR 0049: the optimizer state this step produced is committed
            # as the NEXT leaf's `optimizer_before`. Opening its preimage
            # lets the auditor compare it with the re-executed state. The
            # last step has no successor leaf, so nothing is opened for it.
            optimizer_after = None
            if version >= 3 and step + 1 < len(transcript.leaves):
                successor = states.get(step + 1)
                if successor is None:
                    raise LookupError(f"step {step + 1} state was not retained")
                optimizer_after = successor["optimizer_before"]
            revealed.append(
                {
                    "index": step,
                    "state_before": material["state_before"],
                    "optimizer_before": material["optimizer_before"],
                    "optimizer_after": optimizer_after,
                    "state_after": material["state_after"],
                    "grad_norm_quantized": transcript.steps[step][
                        "grad_norm_quantized"
                    ],
                    "leaf_path": [
                        node.hex()
                        for node in merkle_path_from_levels(transcript_levels, step)
                    ],
                    "batch": [
                        {
                            "index": record_index,
                            "record": self._records[record_index],
                            "path": [
                                node.hex()
                                for node in merkle_path_from_levels(
                                    record_levels, record_index
                                )
                            ],
                        }
                        for record_index in indices
                    ],
                }
            )

        update_binding = (
            self._update_binding(
                epoch,
                update_coordinates,
                states,
                num_leaves=len(transcript.leaves),
                trainable_only=version >= 4,
            )
            if update_coordinates is not None
            else None
        )

        return {
            "update_binding": update_binding,
            "version": AUDIT_REVEAL_VERSION,
            "task_id": self._config.task_id,
            "epoch": int(epoch),
            "shard_index": self._config.shard_index,
            "scale_log2": transcript.scale_log2,
            # Revealed only under audit — this is what lets the auditor
            # recompute the committed record hashes.
            "dataset_salt": salt.hex(),
            "seed": transcript.seed.hex(),
            # The seed's preimage (ADR 0043): the auditor recomputes
            # `derive_round_seed(beacon, task, epoch, shard)`, so an old
            # round's transcript cannot be re-committed for a new epoch.
            "training_beacon": (
                transcript.beacon.hex() if transcript.beacon is not None else None
            ),
            "model_root": transcript.model_root.hex(),
            # The PREIMAGE, not the hash: the auditor recomputes `hyper_hash`
            # from this and folds it into `training_commitment`, so a worker
            # that lies about `batch_size` here fails the recomputation
            # instead of getting check 4 evaluated on its own terms.
            "hyper_params": dict(transcript.hyper_params),
            "transcript_root": transcript.root().hex(),
            "batch_size": batch_size,
            "n_records": len(self._records),
            "steps": revealed,
            # Hash-only preimage of EVERY leaf (v2). The auditor rebuilds
            # `transcript_root` from it and checks that each step starts
            # where the previous one ended, which the m re-executed steps
            # alone cannot establish (ADR 0042).
            "trajectory": trajectory,
        }

    def _remember_epoch(self, epoch: int) -> None:
        if epoch not in self._recent_epochs:
            self._recent_epochs.append(int(epoch))
        keep = self._recent_epochs[-self._config.keep_rounds :]
        if len(keep) != len(self._recent_epochs):
            self._store.prune(keep, self._config.task_id, self._config.shard_index)
            for old in set(self._recent_epochs) - set(keep):
                self._layouts.pop(int(old), None)
                try:
                    os.remove(self._update_path(old))
                except FileNotFoundError:
                    pass
            self._recent_epochs = keep

    def transcript_for(self, epoch: int):
        """The stored transcript for a round, for answering an audit."""
        return self._store.get(self._config.task_id, epoch, self._config.shard_index)

    @property
    def dataset_salt(self) -> bytes:
        """Revealed only under audit — it is what lets the auditor recompute
        the committed record hashes."""
        return self._load_or_create_salt()


def _infer_batch_size(loader: Any) -> int:
    for attr in ("_batch_size", "batch_size"):
        value = getattr(loader, attr, None)
        if isinstance(value, int) and value > 0:
            return value
    inner = getattr(loader, "_loader", None)
    value = getattr(inner, "batch_size", None)
    if isinstance(value, int) and value > 0:
        return value
    return 8


def _lr(optimizer: Any) -> float:
    for group in getattr(optimizer, "param_groups", None) or []:
        if "lr" in group:
            return float(group["lr"])
    return 0.0


def _dtype(model: Any) -> str:
    for param in model.parameters():
        return str(param.dtype)
    return "unknown"
