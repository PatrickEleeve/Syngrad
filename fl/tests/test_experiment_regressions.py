"""Offline controls for rental reconciliation and analytic paper tables."""

import csv
import json
from pathlib import Path
import sys
from types import SimpleNamespace

import pytest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from experiments.general_gpu_service import rental  # noqa: E402
from scripts import make_whitepaper_tables as paper  # noqa: E402
from simulation import sim_secagg_overhead as overhead  # noqa: E402


@pytest.mark.parametrize("unexpected", [
    {"label": "planned", "id": 42, "num_gpus": 1, "machine_id": 20},
    {"label": "planned", "id": 42, "num_gpus": 2, "machine_id": 10},
    {"label": "planned", "num_gpus": 1, "machine_id": 10},
    None,
])
def test_watch_requires_clean_poll_after_mismatch(tmp_path, monkeypatch, unexpected):
    plan = tmp_path / "plan.json"
    plan.write_text(json.dumps({
        "key_file": "unused", "labels": ["planned"], "machines": [10],
        "creation_done": True, "deadline": 1, "release": True,
    }))
    ours = {"label": "planned", "id": 7, "num_gpus": 1, "machine_id": 10}
    inventory = [[unexpected, ours], [unexpected], []]
    deleted = []

    def request(method, path, key_file):
        if method == "GET":
            if not inventory:
                pytest.fail("watch did not finish on a clean empty poll")
            return {"instances": inventory.pop(0)}
        assert method == "DELETE"
        deleted.append(path)

    monkeypatch.setattr(rental, "api", request)
    monkeypatch.setattr(rental, "time", SimpleNamespace(time=lambda: 2, sleep=lambda _: None))
    rental.watch(plan)
    assert deleted == ["/instances/7/"]
    assert inventory == []
    events = [json.loads(row)["event"] for row in plan.with_suffix(".watchdog.jsonl").read_text().splitlines()]
    assert events.count("instance_mismatch") == 2
    assert events.count("poll") == 3
    assert events[-1] == "absence_verified"


def test_signed_share_costs_and_published_tables(tmp_path, monkeypatch):
    rows = overhead.build_rows([10, 25, 50], 1_000_000, 16)
    for row in rows:
        share_bytes = 2 * (row["workers"] - 1) * (32 + 1 + 64)
        assert row["semi_honest_control_bytes"] == 32 + share_bytes + 41
        assert row["malicious_control_bytes"] == 64 + share_bytes + 41 + 64
    with (paper.DATA_DIR / "sim_secagg_overhead.csv").open(newline="") as stream:
        assert list(csv.DictReader(stream)) == [
            {k: str(v) for k, v in row.items()} for row in rows
        ]
    published = paper.OUT_DIR
    monkeypatch.setattr(paper, "OUT_DIR", tmp_path)
    paper.gen_secagg()
    paper.gen_consensus()
    paper.gen_convergence()
    for name in ("secagg_overhead.tex", "consensus_perf.tex", "convergence.tex"):
        assert (tmp_path / name).read_text(encoding="utf-8") == (
            published / name
        ).read_text(encoding="utf-8")
