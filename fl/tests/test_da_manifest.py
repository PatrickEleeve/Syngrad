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
        checkpoint_cid="sha256:deadbeef",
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
