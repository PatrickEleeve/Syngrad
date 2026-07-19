"""DA checkpoint payload v2 (import-light: no torch/grpc)."""

import json

import pytest

from flchain_fl.da_checkpoint import CHECKPOINT_VERSION, RoundCheckpoint


def _v2_checkpoint() -> RoundCheckpoint:
    return RoundCheckpoint(
        task_id=7,
        epoch=3,
        checkpoint_cid="local-round-3",
        rounds_aggregated=3,
        vector_length=4,
        model="demo",
        accumulated_delta=[0.5, -1.25, 0.0, 2.0],
        round_delta=[0.25, -0.25, 0.0, 1.0],
    )


def test_v2_round_trip_preserves_vectors():
    checkpoint = _v2_checkpoint()
    parsed = RoundCheckpoint.from_json(checkpoint.to_canonical_json())
    assert parsed == checkpoint
    assert parsed.version == CHECKPOINT_VERSION
    assert parsed.accumulated_delta == [0.5, -1.25, 0.0, 2.0]
    assert parsed.round_delta == [0.25, -0.25, 0.0, 1.0]


def test_canonical_bytes_are_sorted_and_stable():
    raw = _v2_checkpoint().to_canonical_json()
    obj = json.loads(raw)
    assert list(obj.keys()) == sorted(obj.keys())
    # Same value re-encodes byte-identically (what the manifest sha256 pins).
    assert RoundCheckpoint.from_json(raw).to_canonical_json() == raw


def test_v1_metadata_only_payload_still_parses():
    # The pre-M7 inline payload: no version key, no delta vectors.
    legacy = json.dumps(
        {
            "task_id": 0,
            "epoch": 2,
            "checkpoint_cid": "local-round-2",
            "rounds_aggregated": 2,
            "vector_length": 9,
        },
        sort_keys=True,
        separators=(",", ":"),
    ).encode()
    parsed = RoundCheckpoint.from_json(legacy)
    assert parsed.version == 1
    assert parsed.accumulated_delta is None
    assert parsed.round_delta is None
    assert parsed.vector_length == 9
    assert parsed.model == ""


def test_delta_length_mismatch_rejected():
    checkpoint = _v2_checkpoint()
    checkpoint.round_delta = [1.0]
    with pytest.raises(ValueError, match="round_delta length"):
        checkpoint.to_canonical_json()


def test_lone_delta_vector_rejected():
    checkpoint = _v2_checkpoint()
    checkpoint.round_delta = None
    with pytest.raises(ValueError, match="present together"):
        checkpoint.to_canonical_json()


def test_future_version_rejected():
    raw = json.dumps(
        {
            "version": CHECKPOINT_VERSION + 1,
            "task_id": 0,
            "epoch": 0,
            "rounds_aggregated": 0,
            "vector_length": 0,
        }
    )
    with pytest.raises(ValueError, match="unsupported DA checkpoint version"):
        RoundCheckpoint.from_json(raw)
