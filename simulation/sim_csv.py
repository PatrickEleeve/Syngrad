"""Shared CSV output helper for the FLChain simulation scripts.

Each simulation keeps its human-readable console summary and, when ``--csv PATH``
is passed, also writes its per-step records here so the whitepaper evaluation
tables can be regenerated mechanically from reproducible data
(``scripts/make_whitepaper_tables.py``).
"""

from __future__ import annotations

import csv
from dataclasses import asdict, is_dataclass
from typing import Any, Iterable, Mapping, Sequence


def _row_to_dict(row: Any) -> Mapping[str, Any]:
    if is_dataclass(row) and not isinstance(row, type):
        return asdict(row)
    if isinstance(row, Mapping):
        return row
    raise TypeError(f"unsupported CSV row type: {type(row)!r}")


def write_rows(path: str, rows: Sequence[Any], fieldnames: Iterable[str] | None = None) -> None:
    """Write ``rows`` (dataclasses or dicts) to ``path`` as CSV.

    ``fieldnames`` defaults to the keys of the first row.
    """
    dict_rows = [_row_to_dict(r) for r in rows]
    if not dict_rows:
        # Still emit a header-less empty file so downstream tooling sees the path.
        open(path, "w", encoding="utf-8").close()
        return
    names = list(fieldnames) if fieldnames is not None else list(dict_rows[0].keys())
    with open(path, "w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=names, extrasaction="ignore")
        writer.writeheader()
        for row in dict_rows:
            writer.writerow(row)
