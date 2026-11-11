"""Actual subprocess death validates the injector, not a live paid workflow."""

import json
import os
import signal
import subprocess
import sys
from pathlib import Path

import pytest

SCRIPT = Path(__file__).resolve().parents[2] / "scripts" / "compute_fault_worker.py"
pytestmark = pytest.mark.skipif(
    os.name != "posix", reason="requires POSIX SIGKILL and directory fsync"
)


@pytest.mark.parametrize(
    "cut",
    [
        "executed",
        "output",
        "receipt_pending",
        "receipt_finalized",
        "verified",
        "signed",
        "delivered",
    ],
)
def test_durable_cut_kills_only_once(tmp_path, cut):
    marker = tmp_path / "cut.json"
    effects = tmp_path / "effects"
    code = """
import importlib.util, pathlib, sys
from types import SimpleNamespace
spec = importlib.util.spec_from_file_location("fault_worker", sys.argv[1])
m = importlib.util.module_from_spec(spec); spec.loader.exec_module(m)
cut, marker, effects = sys.argv[2:]
def effect(*a, **kw):
    with open(effects, "a") as f: f.write("effect\\n")
    return True
loop = SimpleNamespace(_phase=effect)
port = SimpleNamespace(execute=effect, verify=effect, receipt_intent=effect, deliver_receipt=effect)
m.arm_cut(loop, port, cut=cut, marker=marker, job="job", unit="unit")
if cut in ("output", "receipt_pending", "receipt_finalized"):
    loop._phase(1, "job", "unit", cut)
else:
    method = {"executed":"execute", "verified":"verify", "signed":"receipt_intent", "delivered":"deliver_receipt"}[cut]
    getattr(port, method)("job", "unit")
"""
    argv = [sys.executable, "-c", code, str(SCRIPT), cut, str(marker), str(effects)]
    first = subprocess.run(argv, capture_output=True, timeout=10, check=False)
    assert first.returncode == -signal.SIGKILL, first.stderr.decode()
    record = json.loads(marker.read_text())
    assert (record["job"], record["unit"], record["cut"]) == ("job", "unit", cut)
    second = subprocess.run(argv, capture_output=True, timeout=10, check=False)
    assert second.returncode == 0, second.stderr.decode()
    assert json.loads(marker.read_text()) == record
    expected = 1 if cut in ("output", "receipt_pending", "receipt_finalized") else 2
    assert effects.read_text().splitlines() == ["effect"] * expected
