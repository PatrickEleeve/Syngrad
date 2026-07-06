"""Phase A round anchoring: in-memory chain client semantics mirror the
task-registry pallet (bond gate, one record per epoch, future-epoch reject)."""

from __future__ import annotations

import pytest

from flchain_fl.chain_client import InMemoryChainClient


def _client() -> InMemoryChainClient:
    client = InMemoryChainClient()
    client.create_task(7, "ab" * 32)
    return client


def _anchor(client, epoch=1, **overrides):
    kwargs = {
        "participant_set_hash": b"\x01" * 32,
        "transcript_hash": b"\x02" * 32,
        "aggregate_sketch_hash": b"\x03" * 32,
        "checkpoint_cid": "bafy-demo",
    }
    kwargs.update(overrides)
    return client.record_round(7, epoch, **kwargs)


def test_record_round_requires_bond():
    client = _client()
    with pytest.raises(PermissionError, match="not bonded"):
        _anchor(client)


def test_bond_is_once_and_record_roundtrips():
    client = _client()
    assert client.bond_aggregator() == "bonded"
    with pytest.raises(ValueError, match="already bonded"):
        client.bond_aggregator()

    assert _anchor(client) == "recorded"
    record = client.get_round_record(7, 1)
    assert record["participant_set_hash"] == b"\x01" * 32
    assert record["transcript_hash"] == b"\x02" * 32
    assert record["aggregate_sketch_hash"] == b"\x03" * 32
    assert record["checkpoint_cid"] == b"bafy-demo"
    assert client.get_round_record(7, 2) is None


def test_one_record_per_epoch_and_no_future_epochs():
    client = _client()
    client.bond_aggregator()
    _anchor(client)
    with pytest.raises(ValueError, match="already recorded"):
        _anchor(client, participant_set_hash=b"\x09" * 32)
    with pytest.raises(ValueError, match="future"):
        _anchor(client, epoch=5)
    with pytest.raises(KeyError):
        client.record_round(
            99,
            1,
            participant_set_hash=b"\x01" * 32,
            transcript_hash=b"\x02" * 32,
            aggregate_sketch_hash=b"\x03" * 32,
        )
