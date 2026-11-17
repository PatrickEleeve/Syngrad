"""Acceptance-driver evidence must survive later development-state pruning."""

import copy
import importlib.util
from pathlib import Path
from types import SimpleNamespace

import pytest

SPEC = importlib.util.spec_from_file_location(
    "compute_cluster_smoke_evidence",
    Path(__file__).resolve().parents[2] / "scripts" / "compute_cluster_smoke.py",
)
MODULE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MODULE)


@pytest.mark.parametrize("success", [True, False])
def test_finalized_events_are_archived_before_state_is_pruned(success):
    receipt = SimpleNamespace(
        extrinsic_hash="tx",
        block_hash="block",
        is_success=success,
        error_message="InvalidState",
    )
    pruned = [False]
    events = [{"event": "Claimed" if success else "ExtrinsicFailed"}]

    def submit(_, **options):
        assert options == {"wait_for_inclusion": True, "wait_for_finalization": True}
        return receipt

    def query(module, storage, *, block_hash):
        assert (module, storage, block_hash) == ("System", "Events", "block")
        if pruned[0]:
            raise RuntimeError("state already discarded")
        return SimpleNamespace(value=events)

    rpc = SimpleNamespace(
        submit_extrinsic=submit,
        query=query,
        rpc_request=lambda method, args: {"result": {"number": "0x12"}},
    )
    records, saves = [], []
    adapter = MODULE.FinalizingTransport(
        rpc, records, lambda: saves.append(copy.deepcopy(records))
    )
    if success:
        assert adapter.submit_extrinsic("payload") is receipt
    else:
        with pytest.raises(RuntimeError, match="finalized dispatch failure"):
            adapter.submit_extrinsic("payload")
    pruned[0] = True
    with pytest.raises(RuntimeError, match="discarded"):
        query("System", "Events", block_hash="block")
    assert saves[-1][0]["finalized_events"] == events
    assert saves[-1][0]["finalized_header"] == {"number": "0x12"}
    assert saves[-1][0]["success"] is success


def test_evidence_read_failure_preserves_known_transaction_outcome():
    records, saves = [], []
    receipt = SimpleNamespace(extrinsic_hash="tx", block_hash="block", is_success=True)

    def unavailable(*args, **kwargs):
        raise ConnectionError("private endpoint detail must not be archived")

    rpc = SimpleNamespace(
        submit_extrinsic=lambda *a, **kw: receipt, rpc_request=unavailable
    )
    adapter = MODULE.FinalizingTransport(
        rpc, records, lambda: saves.append(copy.deepcopy(records))
    )
    with pytest.raises(ConnectionError):
        adapter.submit_extrinsic("payload")
    assert saves[-1] == [
        {
            "extrinsic_hash": "tx",
            "block_hash": "block",
            "success": True,
            "error": None,
            "archive_error": "ConnectionError",
        }
    ]
