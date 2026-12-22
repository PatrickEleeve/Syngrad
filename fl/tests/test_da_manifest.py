"""M6 DA manifest: canonical JSON encoding + blake2b-256 hash stability."""

from __future__ import annotations

import hashlib

import pytest

from flchain_fl.da_manifest import (
    DAEntry,
    DataAvailabilityManifest,
    build_round_manifest,
    entry_key,
    manifest_key,
)


def _manifest() -> DataAvailabilityManifest:
    return DataAvailabilityManifest(
        task_id=7,
        round_id=3,
        attempt=1,
        epoch=12,
        entries=[
            DAEntry(
                kind="checkpoint",
                cid="bafy-check",
                size=10,
                sha256="aa" * 32,
                replicas=["s3://replica-b", "ipfs"],
            ),
            DAEntry(
                kind="transcript",
                cid="transcript.json",
                size=5,
                sha256="bb" * 32,
                replicas=["ipfs", "s3://replica-b"],
            ),
        ],
    )


def test_canonical_json_is_sorted_and_stable():
    manifest = _manifest()
    encoded = manifest.to_canonical_json()
    # entries sorted by (kind, cid); replicas sorted; compact separators.
    assert encoded.index(b'"checkpoint"') < encoded.index(b'"transcript"')
    assert b'": ' not in encoded  # compact separators
    # Reordering entries/replicas must not change the canonical bytes.
    reordered = DataAvailabilityManifest(
        task_id=7,
        round_id=3,
        attempt=1,
        epoch=12,
        entries=list(reversed(manifest.entries)),
    )
    assert reordered.to_canonical_json() == encoded
    assert reordered.manifest_hash() == manifest.manifest_hash()


def test_manifest_hash_is_blake2b_256_of_canonical_json():
    manifest = _manifest()
    expected = hashlib.blake2b(manifest.to_canonical_json(), digest_size=32).digest()
    assert manifest.manifest_hash() == expected
    assert len(expected) == 32


def test_roundtrip_from_json():
    manifest = _manifest()
    decoded = DataAvailabilityManifest.from_json(manifest.to_canonical_json())
    assert decoded.manifest_hash() == manifest.manifest_hash()
    assert decoded.entry("transcript").sha256 == "bb" * 32


def test_entry_validation_accepts_local_sha256_checkpoint_cid():
    digest = "ab" * 32
    entry = DAEntry(
        kind="checkpoint",
        cid=f"sha256:{digest}",
        size=4,
        sha256=digest,
    )
    entry.validate()
    with pytest.raises(ValueError, match="safe object key"):
        DAEntry(
            kind="checkpoint",
            cid="../escape",
            size=4,
            sha256=digest,
        ).validate()


def test_entry_validation_rejects_credential_bearing_replicas():
    entry = DAEntry(
        kind="transcript",
        cid="t",
        size=1,
        sha256="cc" * 32,
        replicas=["s3://bucket?X-Amz-Signature=abc"],
    )
    with pytest.raises(ValueError):
        entry.validate()
    with pytest.raises(ValueError):
        DAEntry(kind="bogus", cid="t", size=1, sha256="cc" * 32).validate()


def test_build_round_manifest_publishes_objects_with_matching_hashes():
    transcript = b'{"t":1}'
    checkpoint = b'{"c":2}'
    manifest, objects = build_round_manifest(
        task_id=1,
        round_id=2,
        attempt=1,
        epoch=9,
        transcript_bytes=transcript,
        checkpoint_bytes=checkpoint,
        # Local DA fallback uses ``sha256:<digest>``; colons are allowed in
        # the cid, path separators / traversal are not (Codex P1).
        checkpoint_cid="bafy-checkpoint-cid",
        replicas=["s3://replica-a"],
    )
    assert manifest_key(1, 2, 1) in objects
    assert objects[entry_key(1, 2, 1, "transcript", "transcript.json")] == transcript
    assert objects[entry_key(1, 2, 1, "checkpoint", "checkpoint.json")] == checkpoint
    assert manifest.entry("transcript").sha256 == hashlib.sha256(transcript).hexdigest()
    assert manifest.entry("checkpoint").sha256 == hashlib.sha256(checkpoint).hexdigest()
    # The published manifest bytes hash to the on-chain value.
    published = objects[manifest_key(1, 2, 1)]
    assert (
        hashlib.blake2b(published, digest_size=32).digest() == manifest.manifest_hash()
    )


def test_shard_keys_gain_a_shard_segment_and_shard0_stays_legacy():
    # Per-shard rounds phase 5: shard 0 keeps the pre-phase-5 layout
    # byte-for-byte; shard > 0 inserts the shard segment.
    assert manifest_key(1, 2, 3) == "da/task-1/round-2/attempt-3/manifest.json"
    assert manifest_key(1, 2, 3, shard_index=0) == manifest_key(1, 2, 3)
    assert (
        manifest_key(1, 2, 3, shard_index=4)
        == "da/task-1/shard-4/round-2/attempt-3/manifest.json"
    )
    assert (
        entry_key(1, 2, 3, "checkpoint", "checkpoint.json", shard_index=4)
        == "da/task-1/shard-4/round-2/attempt-3/checkpoint.json"
    )


def test_manifest_shard_index_roundtrips_and_shard0_bytes_are_unchanged():
    base = DataAvailabilityManifest(task_id=1, round_id=2, attempt=1, epoch=9)
    # Shard 0 emits NO shard_index key: canonical bytes (and therefore the
    # on-chain manifest hash) are identical to pre-phase-5 manifests.
    assert b"shard_index" not in base.to_canonical_json()

    sharded = DataAvailabilityManifest(
        task_id=1, round_id=2, attempt=1, epoch=9, shard_index=3
    )
    assert b'"shard_index":3' in sharded.to_canonical_json()
    parsed = DataAvailabilityManifest.from_json(sharded.to_canonical_json())
    assert parsed.shard_index == 3
    assert DataAvailabilityManifest.from_json(base.to_canonical_json()).shard_index == 0
    assert sharded.manifest_hash() != base.manifest_hash()


def test_build_round_manifest_shard_layout():
    transcript = b'{"round": 7}'
    manifest, objects = build_round_manifest(
        task_id=1,
        round_id=2,
        attempt=1,
        epoch=9,
        transcript_bytes=transcript,
        checkpoint_bytes=b"{}",
        checkpoint_cid="cid",
        replicas=["s3://replica-a"],
        shard_index=2,
    )
    assert manifest.shard_index == 2
    assert set(objects) == {
        "da/task-1/shard-2/round-2/attempt-1/manifest.json",
        "da/task-1/shard-2/round-2/attempt-1/transcript.json",
        "da/task-1/shard-2/round-2/attempt-1/checkpoint.json",
    }


def test_manifest_rejects_duplicate_kind_uppercase_sha256_and_caps(monkeypatch):
    from flchain_fl import da_manifest

    with pytest.raises(ValueError, match="lowercase hex"):
        DAEntry(kind="transcript", cid="t", size=1, sha256="AA" * 32).validate()

    dup = DataAvailabilityManifest(
        task_id=1,
        round_id=1,
        attempt=1,
        epoch=1,
        entries=[
            DAEntry(kind="transcript", cid="t1", size=1, sha256="aa" * 32),
            DAEntry(kind="transcript", cid="t2", size=1, sha256="bb" * 32),
        ],
    )
    with pytest.raises(ValueError, match="duplicate"):
        dup.to_canonical_json()

    valid_bytes = _manifest().to_canonical_json()
    monkeypatch.setattr(da_manifest, "MAX_MANIFEST_BYTES", 16)
    with pytest.raises(ValueError, match="exceeds"):
        DataAvailabilityManifest.from_json(valid_bytes)

    monkeypatch.setattr(da_manifest, "MAX_MANIFEST_BYTES", 1024 * 1024)
    monkeypatch.setattr(da_manifest, "MAX_MANIFEST_ENTRIES", 1)
    with pytest.raises(ValueError, match="entry count"):
        DataAvailabilityManifest.from_json(valid_bytes)
