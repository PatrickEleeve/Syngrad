"""Exercise the README demo and distinguish a rejected opening from a failed RPC."""

import argparse
import sys
from pathlib import Path

import grpc
import pytest

from flchain_fl.worker import AggregatorClient

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from scripts.phase4_chaos import run_chaos


def _demo():
    return run_chaos(
        argparse.Namespace(workers=4, dropouts=1, task_id=404, epoch=4, tolerance=1e-9)
    )["summary"]


def test_local_dropout_demo():
    result = _demo()
    assert result["success"]
    assert result["tamper_rejected"]
    assert result["survivors"] == 3
    assert result["aggregate_error"] <= 1e-9


@pytest.mark.parametrize("code", [grpc.StatusCode.UNAVAILABLE, grpc.StatusCode.INVALID_ARGUMENT])
def test_unrelated_rpc_failure_is_not_tamper_evidence(monkeypatch, code):
    class UnrelatedError(grpc.RpcError):
        def code(self):
            return code

        def details(self):
            return "unrelated RPC failure"

    original = AggregatorClient.reveal_unmask_shares
    first = True

    def fail_once(self, **kwargs):
        nonlocal first
        if first:
            first = False
            raise UnrelatedError()
        return original(self, **kwargs)

    monkeypatch.setattr(AggregatorClient, "reveal_unmask_shares", fail_once)
    with pytest.raises(UnrelatedError):
        _demo()
