"""Unit tests for InsufficientCommitmentCollateral dispatch error messaging."""

from types import SimpleNamespace

from flchain_fl.chain_client import _describe_dispatch_error


def _fake_substrate(error_name: str):
    def get_module_error(module_index: int, error_index: int):
        return {"name": error_name}

    return SimpleNamespace(metadata=SimpleNamespace(get_module_error=get_module_error))


def test_insufficient_commitment_collateral_surfaces_actionable_hint():
    substrate = _fake_substrate("InsufficientCommitmentCollateral")
    raw = {"Module": {"index": 7, "error": "0x0a000000"}}

    msg = _describe_dispatch_error(substrate, raw)

    assert "name=InsufficientCommitmentCollateral" in msg
    assert "free balance" in msg
    assert "collateral" in msg
    assert "System.Account" in msg


def test_other_module_error_keeps_compact_format():
    substrate = _fake_substrate("InvalidRound")
    raw = {"Module": {"index": 7, "error": "0x01000000"}}

    msg = _describe_dispatch_error(substrate, raw)

    assert msg.startswith("Module(index=7, error=1, name=InvalidRound); raw=")
    assert "System.Account" not in msg
