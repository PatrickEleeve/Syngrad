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
from typing import Any

from .pott import (
    DEFAULT_SCALE_LOG2,
    TranscriptRecorder,
    TranscriptStateStore,
    dataset_root,
    derive_round_seed,
    hyper_hash,
    state_hash,
)

__all__ = ["PottSession", "PottConfig", "pott_enabled"]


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


class PottSession:
    """One worker's PoTT state for one task.

    Constructed once and reused across rounds: the dataset commitment and its
    salt are per-task, only the seed and the transcript are per-round.
    """

    def __init__(self, config: PottConfig) -> None:
        self._config = config
        os.makedirs(config.state_dir, exist_ok=True)
        self._store = TranscriptStateStore(config.state_dir)
        self._salt: bytes | None = None
        self._data_root: bytes | None = None
        self._n_records: int = 0
        self._recent_epochs: list[int] = []

    # -- dataset commitment ---------------------------------------------

    @property
    def salt_path(self) -> str:
        return os.path.join(
            self._config.state_dir, f"dataset-salt-t{int(self._config.task_id)}.json"
        )

    def _load_or_create_salt(self) -> bytes:
        """The salt MUST survive restarts: it is an input to `data_root`, so a
        regenerated salt silently invalidates the on-chain commitment and every
        audit served against it."""
        if self._salt is not None:
            return self._salt
        try:
            with open(self.salt_path, "rb") as handle:
                self._salt = bytes.fromhex(json.loads(handle.read().decode())["salt"])
                return self._salt
        except (FileNotFoundError, KeyError, ValueError):
            pass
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
        self._data_root = dataset_root(records, salt=salt)
        self._n_records = len(records)
        return self._data_root, self._n_records

    def ensure_dataset_committed(self, chain_client: Any, loader: Any) -> dict[str, Any]:
        """Publish `data_root` on-chain unless it is already the live value.

        Idempotent by comparison, not by a local flag: a local flag would lie
        after a chain reset, and re-committing needlessly supersedes the entry
        an in-flight audit still needs.
        """
        data_root, n_records = self.compute_data_root(loader)
        existing = None
        reader = getattr(chain_client, "get_dataset_commitment", None)
        if callable(reader):
            try:
                existing = reader(self._config.task_id, None)
            except Exception:  # noqa: BLE001 - a read failure must not skip the write
                existing = None
        if existing and bytes(existing.get("data_root", b"")) == data_root:
            return {
                "event": "pott_dataset_already_committed",
                "data_root": data_root.hex(),
                "n_records": n_records,
            }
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
    ) -> TranscriptRecorder:
        """Attach a recorder and a PRF loader to `trainer` for this round.

        Mutates the trainer: `data_loader` becomes a `PrfIndexLoader` over the
        same dataset and `transcript_recorder` is set. Both are round-scoped,
        so this must be called again for the next epoch — a stale seed would
        train on a repeated batch sequence AND bind the transcript to the wrong
        round.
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
        model_root = state_hash(
            LocalTrainer.flatten_parameters(trainer.model),
            scale_log2=self._config.scale_log2,
        )
        hyper = hyper_hash(
            learning_rate=_lr(trainer.optimizer),
            batch_size=batch_size,
            num_steps=int(num_steps),
            optimizer=type(trainer.optimizer).__name__,
            clip_norm=float(getattr(trainer.config, "max_grad_norm", 0.0) or 0.0),
            dp_sigma=float(dp_sigma),
            dtype=_dtype(trainer.model),
            scale_log2=self._config.scale_log2,
        )
        recorder = TranscriptRecorder(
            task_id=self._config.task_id,
            epoch=epoch,
            shard_index=self._config.shard_index,
            seed=seed,
            data_root=data_root,
            model_root=model_root,
            hyper=hyper,
            scale_log2=self._config.scale_log2,
        )
        # Mutate the trainer LAST, after everything that can raise. A partial
        # swap would leave the loader on a seed the recorder never saw.
        trainer.data_loader = PrfIndexLoader(
            dataset, seed=seed, batch_size=batch_size, max_steps=None
        )
        trainer.transcript_recorder = recorder
        return recorder

    def finish_round(self, recorder: TranscriptRecorder) -> dict[str, Any]:
        """Persist the transcript and return the on-chain `transcript_meta`.

        Persisting FIRST is deliberate: the commitment is what an audit is
        served against, so a transcript that reached the chain but not the disk
        is an audit this worker cannot answer.
        """
        transcript = recorder.transcript
        self._store.put(transcript)
        self._remember_epoch(transcript.epoch)
        return {
            "training_commitment": transcript.commitment(),
            "transcript_root": transcript.root(),
            "num_leaves": len(transcript.leaves),
            "scale_log2": transcript.scale_log2,
        }

    def _remember_epoch(self, epoch: int) -> None:
        if epoch not in self._recent_epochs:
            self._recent_epochs.append(int(epoch))
        keep = self._recent_epochs[-self._config.keep_rounds :]
        if len(keep) != len(self._recent_epochs):
            self._store.prune(keep, self._config.task_id, self._config.shard_index)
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
