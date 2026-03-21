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

    def __iter__(self):
        return iter(self._loader)

    def __len__(self) -> int:
        return len(self._loader)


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
