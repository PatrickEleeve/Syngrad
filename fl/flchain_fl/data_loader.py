from __future__ import annotations

from typing import Any


class LocalBatchLoader:
    """Simple batch iterator over a list of records (no PyTorch dependency)."""

    def __init__(self, records: list[dict], batch_size: int) -> None:
        self.records = records
        self.batch_size = max(1, batch_size)

    def __iter__(self):
        for start in range(0, len(self.records), self.batch_size):
            yield self.records[start : start + self.batch_size]


class TorchDataLoader:
    """Wraps local data into a PyTorch :class:`torch.utils.data.DataLoader`.

    This is a convenience wrapper that accepts raw data (list of dicts,
    list of tensors, or an existing :class:`torch.utils.data.Dataset`)
    and produces a standard PyTorch ``DataLoader`` that can be consumed
    by :class:`~flchain_fl.trainer.LocalTrainer`.

    Requires ``torch`` to be installed.  If it is not available an
    ``ImportError`` is raised at construction time.

    Parameters
    ----------
    data:
        One of:
        - A ``torch.utils.data.Dataset`` instance (used directly).
        - A list of dicts -- each dict is treated as one sample and is
          collated into a batch of tensors automatically.
        - A list of tensors (or numpy arrays) -- wrapped in a
          ``TensorDataset``.
    batch_size:
        Batch size for the underlying ``DataLoader``.
    shuffle:
        Whether to shuffle at each epoch.
    num_workers:
        Number of data-loading worker processes.
    drop_last:
        Whether to drop the last incomplete batch.
    **kwargs:
        Additional keyword arguments forwarded to ``DataLoader``.
    """

    def __init__(
        self,
        data: Any,
        batch_size: int = 8,
        shuffle: bool = True,
        num_workers: int = 0,
        drop_last: bool = False,
        **kwargs: Any,
    ) -> None:
        try:
            import torch
            from torch.utils.data import DataLoader, Dataset, TensorDataset
        except ImportError as exc:
            raise ImportError(
                "PyTorch is required for TorchDataLoader. "
                "Install it with:  pip install torch"
            ) from exc

        self._torch = torch

        if isinstance(data, Dataset):
            dataset = data
        elif isinstance(data, list) and len(data) > 0 and isinstance(data[0], dict):
            dataset = _DictListDataset(data)
        elif isinstance(data, list):
            tensors = [
                t if isinstance(t, torch.Tensor) else torch.tensor(t) for t in data
            ]
            dataset = TensorDataset(*tensors)
        else:
            raise TypeError(
                f"Unsupported data type {type(data).__name__}. "
                "Pass a Dataset, list of dicts, or list of tensors."
            )

        self._loader = DataLoader(
            dataset,
            batch_size=max(1, batch_size),
            shuffle=shuffle,
            num_workers=num_workers,
            drop_last=drop_last,
            **kwargs,
        )

        self._dataset = dataset

    def __iter__(self):
        return iter(self._loader)

    def __len__(self) -> int:
        return len(self._loader)

    @property
    def dataset(self) -> Any:
        """The underlying dataset, whatever form it was constructed from."""
        return self._dataset

    @property
    def records(self) -> list[Any]:
        """Every record, in index order — the input to a PoTT `data_root`.

        Materialises the whole shard. That is unavoidable: committing to a
        dataset means hashing all of it. The result is not cached, because a
        commitment computed from a stale snapshot would silently disagree with
        what training actually reads.
        """
        return [self._dataset[index] for index in range(len(self._dataset))]


class PrfIndexLoader:
    """Deterministic batch loader driven by a PRF, for PoTT rounds.

    The stock path is `TorchDataLoader(..., shuffle=True)` cycled by
    `LocalTrainer.train_steps`, so batch composition comes from torch's RNG
    and is unreproducible. An auditor re-executing one step must be able to
    rebuild that step's exact batch, so PoTT mode swaps this in: step `i`
    reads `derive_batch_indices(seed, i, batch_size, len(dataset))`.

    The seed is derived PER ROUND from the chain beacon (see
    `pott.derive_round_seed`). A process-lifetime seed would not only commit
    to nothing across rounds, it would train every epoch on an identical batch
    sequence — a training-quality regression, not just an audit one.

    Iteration is unbounded by design: `train_steps` stops at `num_steps`, and
    each step must map to its own index, so there is no "epoch" to exhaust.
    """

    DEFAULT_MAX_RECORDED_STEPS = 100_000

    def __init__(
        self,
        dataset: Any,
        *,
        seed: bytes,
        batch_size: int = 8,
        collate: Any = None,
        max_steps: int | None = None,
        max_recorded_steps: int | None = None,
    ) -> None:
        from .pott import derive_batch_indices

        self._dataset = dataset
        self._seed = bytes(seed)
        self._batch_size = max(1, int(batch_size))
        self._max_steps = max_steps
        if max_recorded_steps is not None:
            if isinstance(max_recorded_steps, bool) or not isinstance(
                max_recorded_steps, int
            ) or max_recorded_steps < 0:
                raise ValueError("max_recorded_steps must be a non-negative integer")
            self._max_recorded_steps = max_recorded_steps
        elif max_steps is not None:
            self._max_recorded_steps = max(0, int(max_steps))
        else:
            self._max_recorded_steps = self.DEFAULT_MAX_RECORDED_STEPS
        self._derive = derive_batch_indices
        self._collate = collate or _default_collate
        #: `step -> indices`, recorded as training runs so the transcript can
        #: carry the batch each step actually used.
        self.step_indices: list[list[int]] = []

    def __len__(self) -> int:
        return len(self._dataset)

    @property
    def dataset(self) -> Any:
        return self._dataset

    @property
    def records(self) -> list[Any]:
        return [self._dataset[index] for index in range(len(self._dataset))]

    def indices_for_step(self, step: int) -> list[int]:
        return self._derive(self._seed, step, self._batch_size, len(self._dataset))

    def __iter__(self):
        self.step_indices.clear()
        step = 0
        while self._max_steps is None or step < self._max_steps:
            indices = self.indices_for_step(step)
            if not indices:
                return
            if len(self.step_indices) < self._max_recorded_steps:
                self.step_indices.append(indices)
            yield self._collate([self._dataset[index] for index in indices])
            step += 1


def _default_collate(samples: list[Any]) -> Any:
    """Stack a list of samples the way torch's default collate would.

    Kept local (rather than importing `torch.utils.data.default_collate`) so
    `PrfIndexLoader` stays importable without torch for the dict/scalar cases
    the tests exercise.
    """
    if not samples:
        return samples
    first = samples[0]
    try:
        import torch
    except ImportError:
        return samples
    if isinstance(first, dict):
        out: dict = {}
        for key in first:
            values = [sample[key] for sample in samples]
            if isinstance(values[0], torch.Tensor):
                out[key] = torch.stack(values)
            elif isinstance(values[0], (int, float)):
                out[key] = torch.tensor(values)
            else:
                out[key] = values
        return out
    if isinstance(first, torch.Tensor):
        return torch.stack(samples)
    if isinstance(first, (list, tuple)):
        return type(first)(
            torch.stack(list(column)) if isinstance(column[0], torch.Tensor) else list(column)
            for column in zip(*samples)
        )
    return samples


class _DictListDataset:
    """Minimal ``Dataset`` wrapping a list of dicts.

    Each dict's values are converted to tensors on access.  String values
    are left as-is and skipped during automatic collation; numeric
    scalars are wrapped in ``torch.tensor``.
    """

    def __init__(self, records: list[dict]) -> None:
        import torch

        self._records = records
        self._torch = torch

    def __len__(self) -> int:
        return len(self._records)

    def __getitem__(self, idx: int) -> dict:
        record = self._records[idx]
        out: dict = {}
        for k, v in record.items():
            if isinstance(v, self._torch.Tensor):
                out[k] = v
            elif isinstance(v, (int, float)):
                out[k] = self._torch.tensor(v)
            else:
                # Leave non-numeric values as-is (strings, etc.).
                out[k] = v
        return out
