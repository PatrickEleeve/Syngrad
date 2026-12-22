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


def test_shard0_unwindowed_payload_bytes_are_unchanged():
    # Phase 5 fields are emitted only when a shard/window is declared, so
    # legacy shard-0 payloads keep their canonical bytes (and manifest
    # sha256) across the upgrade.
    payload = _v2_checkpoint().to_canonical_json()
    assert b"shard_index" not in payload
    assert b"window_offset" not in payload


def test_windowed_shard_checkpoint_roundtrips():
    checkpoint = _v2_checkpoint()
    checkpoint.shard_index = 1
    checkpoint.window_offset = 2
    checkpoint.window_length = 2
    checkpoint.round_delta = [0.0, 0.0, 0.5, 1.0]
    parsed = RoundCheckpoint.from_json(checkpoint.to_canonical_json())
    assert parsed.shard_index == 1
    assert (parsed.window_offset, parsed.window_length) == (2, 2)
    assert parsed.round_delta == [0.0, 0.0, 0.5, 1.0]


def test_round_delta_outside_declared_window_is_rejected():
    checkpoint = _v2_checkpoint()
    checkpoint.shard_index = 1
    checkpoint.window_offset = 2
    checkpoint.window_length = 2
    # round_delta[0] != 0 but the window is [2, 4): a shard round moved
    # coordinates it does not own.
    with pytest.raises(ValueError, match="outside"):
        checkpoint.to_canonical_json()
    # The SAME invariant guards the parse path (what verifiers rely on).
    good = _v2_checkpoint()
    obj = json.loads(good.to_canonical_json())
    obj.update({"shard_index": 1, "window_offset": 2, "window_length": 2})
    with pytest.raises(ValueError, match="outside"):
        RoundCheckpoint.from_json(json.dumps(obj))


def test_window_bounds_validated():
    checkpoint = _v2_checkpoint()
    checkpoint.window_offset = 3
    checkpoint.window_length = 2  # [3, 5) exceeds vector_length 4
    checkpoint.round_delta = [0.0, 0.0, 0.0, 1.0]
    with pytest.raises(ValueError, match="exceeds"):
        checkpoint.to_canonical_json()


def _zeros_gzip(total_bytes: int) -> bytes:
    import zlib

    compressor = zlib.compressobj(9, zlib.DEFLATED, 31)
    block = b"\x00" * (1 << 20)
    parts = [compressor.compress(block) for _ in range(total_bytes // len(block))]
    parts.append(compressor.flush())
    return b"".join(parts)


def test_gzip_bomb_is_rejected_with_bounded_memory(monkeypatch):
    import time
    import tracemalloc

    from flchain_fl import da_checkpoint

    monkeypatch.setattr(da_checkpoint, "MAX_CHECKPOINT_BYTES", 1 << 20)
    bomb = _zeros_gzip(256 << 20)
    assert len(bomb) < 1 << 20
    tracemalloc.start()
    started = time.monotonic()
    try:
        with pytest.raises(ValueError, match="decompresses beyond"):
            RoundCheckpoint.from_json(bomb)
        _current, peak = tracemalloc.get_traced_memory()
    finally:
        tracemalloc.stop()
    assert time.monotonic() - started < 5.0
    assert peak < 8 << 20


def test_gzip_checkpoint_at_the_limit_still_parses(monkeypatch):
    import gzip

    from flchain_fl import da_checkpoint

    raw = _v2_checkpoint().to_canonical_json()
    monkeypatch.setattr(da_checkpoint, "MAX_CHECKPOINT_BYTES", len(raw))
    assert RoundCheckpoint.from_json(gzip.compress(raw, mtime=0)) == _v2_checkpoint()
    monkeypatch.setattr(da_checkpoint, "MAX_CHECKPOINT_BYTES", len(raw) - 1)
    with pytest.raises(ValueError):
        RoundCheckpoint.from_json(gzip.compress(raw, mtime=0))


def test_oversized_plain_checkpoint_is_rejected(monkeypatch):
    from flchain_fl import da_checkpoint

    raw = _v2_checkpoint().to_canonical_json()
    monkeypatch.setattr(da_checkpoint, "MAX_CHECKPOINT_BYTES", len(raw) - 1)
    with pytest.raises(ValueError, match="exceeds"):
        RoundCheckpoint.from_json(raw)


def test_multi_member_gzip_matches_stdlib():
    import gzip

    raw = _v2_checkpoint().to_canonical_json()
    half = len(raw) // 2
    data = gzip.compress(raw[:half], mtime=0) + gzip.compress(raw[half:], mtime=0)
    assert gzip.decompress(data) == raw
    assert RoundCheckpoint.from_json(data) == _v2_checkpoint()


def test_truncated_or_corrupt_gzip_is_a_value_error():
    import gzip

    data = gzip.compress(_v2_checkpoint().to_canonical_json(), mtime=0)
    with pytest.raises(ValueError):
        RoundCheckpoint.from_json(data[:-12])
    with pytest.raises(ValueError):
        RoundCheckpoint.from_json(data[:10] + b"\xff" * (len(data) - 10))


@pytest.mark.parametrize("bad_max", [0, -1, True, False])
def test_decompress_checkpoint_bytes_guards_max_bytes(bad_max):
    import gzip
    from flchain_fl.da_checkpoint import decompress_checkpoint_bytes

    data = gzip.compress(b"{}", mtime=0)
    with pytest.raises(ValueError, match="max_bytes"):
        decompress_checkpoint_bytes(data, max_bytes=bad_max)
