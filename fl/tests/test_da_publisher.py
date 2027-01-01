"""Shared round DA publisher (import-light: no torch/grpc)."""

import hashlib

import pytest

from flchain_fl.da_manifest import DataAvailabilityManifest, entry_key, manifest_key
from flchain_fl.da_publisher import (
    build_round_checkpoint,
    canonical_json_bytes,
    publish_round_da,
)
from flchain_fl.object_store import LocalDirObjectStore


def _checkpoint(accumulated, previous=None):
    return build_round_checkpoint(
        task_id=0,
        epoch=1,
        checkpoint_cid="bafy-checkpoint",
        rounds_aggregated=1,
        model="demo",
        accumulated_delta=accumulated,
        previous_delta=previous,
    )


def test_build_round_checkpoint_first_round_delta_equals_accumulated():
    checkpoint = _checkpoint([0.5, -1.0])
    assert checkpoint.round_delta == [0.5, -1.0]
    assert checkpoint.vector_length == 2


def test_build_round_checkpoint_pads_grown_vector_with_zeros():
    # Shard-range scatter can grow the tracked vector between rounds.
    checkpoint = _checkpoint([1.0, 2.0, 3.0], previous=[1.0])
    assert checkpoint.round_delta == [0.0, 2.0, 3.0]


def test_build_round_checkpoint_rejects_shrunk_vector():
    with pytest.raises(ValueError, match="exceeds current"):
        _checkpoint([1.0], previous=[1.0, 2.0])


def test_publish_round_da_writes_hash_consistent_objects(tmp_path):
    store = LocalDirObjectStore(tmp_path, label="s3://test-replica")
    transcript = {"task_id": 0, "round_id": 3, "attempt": 1}
    manifest, digest = publish_round_da(
        store,
        task_id=0,
        round_id=3,
        attempt=1,
        epoch=2,
        transcript=transcript,
        checkpoint=_checkpoint([0.25, 0.75]),
    )
    # The manifest object's blake2b IS the returned on-chain hash.
    raw = store.get(manifest_key(0, 3, 1))
    assert hashlib.blake2b(raw, digest_size=32).digest() == digest
    parsed = DataAvailabilityManifest.from_json(raw)
    assert [e.kind for e in parsed.entries] == ["checkpoint", "transcript"]
    assert parsed.entries[0].replicas == ["s3://test-replica"]
    # Every entry's sha256/size matches the stored payload.
    names = {"transcript": "transcript.json", "checkpoint": "checkpoint.json"}
    for entry in parsed.entries:
        payload = store.get(entry_key(0, 3, 1, entry.kind, names[entry.kind]))
        assert hashlib.sha256(payload).hexdigest() == entry.sha256
        assert len(payload) == entry.size
    assert store.get(entry_key(0, 3, 1, "transcript", "transcript.json")) == (
        canonical_json_bytes(transcript)
    )


def test_published_round_verifies_end_to_end_through_the_verifier(tmp_path):
    """Cross-module contract: what publish_round_da writes, the verifier
    sidecar fetches, hash-verifies (da dimension "ok") and evaluates."""
    from flchain_fl.chain_client import InMemoryChainClient
    from flchain_fl.sketch import aggregate_sketch_hash, wrap_i128
    from flchain_fl.verifier import (
        DAFetcher,
        RoundVerifier,
        participant_root_from_accounts,
    )

    client = InMemoryChainClient()
    client.create_task(0, "aa" * 32)
    client.bond_aggregator()
    client.crank_round(0)
    client.submit_commitment(0, {"epoch": client.get_task_epoch(0), "worker_id": "w1"})
    client.close_commits(0)
    client.finalize_seed(0)
    client.submit_openings(0, [{"value": 3}, {"value": -2}], worker_id="w1")
    client.close_openings(0)
    state = client.get_round(0)

    store = LocalDirObjectStore(tmp_path)
    _manifest, digest = publish_round_da(
        store,
        task_id=0,
        round_id=int(state["round_id"]),
        attempt=int(state["attempt"]),
        epoch=1,
        transcript={"round_id": int(state["round_id"])},
        checkpoint=_checkpoint([0.5, -0.25]),
    )
    client.propose_aggregate(
        0,
        participant_root=participant_root_from_accounts(["w1"]),
        transcript_root=b"\x02" * 32,
        aggregate_sketch_hash=aggregate_sketch_hash([wrap_i128(3), wrap_i128(-2)]),
        checkpoint_cid=b"bafy-checkpoint",
        da_manifest_hash=digest,
    )

    class _Evaluator:
        def evaluate(self, checkpoint):
            assert checkpoint.accumulated_delta == [0.5, -0.25]
            return (10, b"\x11" * 32)

    verifier = RoundVerifier(
        client,
        0,
        da_fetcher=DAFetcher(base_dir=str(tmp_path)),
        loss_evaluator=_Evaluator(),
    )
    verdict = verifier.run_once()
    assert verdict.dimensions["da"] == "ok"
    assert verdict.approve is True
    round_id = int(verdict.round_id)
    assert client.round_loss_reports[(0, 0, round_id)] == {"in-memory-verifier": 10}


def test_publish_round_da_gzips_large_checkpoints_transparently(tmp_path):
    import gzip

    from flchain_fl.da_checkpoint import RoundCheckpoint

    store = LocalDirObjectStore(tmp_path)
    checkpoint = _checkpoint([0.125 * i for i in range(64)])
    manifest, _digest = publish_round_da(
        store,
        task_id=0,
        round_id=3,
        attempt=1,
        epoch=2,
        transcript={"round_id": 3},
        checkpoint=checkpoint,
        compress_threshold=0,  # force compression regardless of size
    )
    stored = store.get(entry_key(0, 3, 1, "checkpoint", "checkpoint.json"))
    assert stored[:2] == b"\x1f\x8b"  # gzip magic
    # The manifest sha256 commits to the COMPRESSED bytes the store serves.
    entry = next(e for e in manifest.entries if e.kind == "checkpoint")
    assert hashlib.sha256(stored).hexdigest() == entry.sha256
    assert entry.size == len(stored)
    # Deterministic bytes (mtime=0): republish produces the identical object.
    assert gzip.compress(checkpoint.to_canonical_json(), mtime=0) == stored
    # from_json sniffs the magic; the round-trip is lossless.
    parsed = RoundCheckpoint.from_json(stored)
    assert parsed.accumulated_delta == checkpoint.accumulated_delta
    assert parsed.round_delta == checkpoint.round_delta


def test_publish_round_da_negative_threshold_disables_compression(tmp_path):
    store = LocalDirObjectStore(tmp_path)
    checkpoint = _checkpoint([1.0, 2.0])
    publish_round_da(
        store,
        task_id=0,
        round_id=3,
        attempt=1,
        epoch=2,
        transcript={"round_id": 3},
        checkpoint=checkpoint,
        compress_threshold=-1,
    )
    stored = store.get(entry_key(0, 3, 1, "checkpoint", "checkpoint.json"))
    assert stored == checkpoint.to_canonical_json()


def test_compressed_checkpoint_verifies_end_to_end_through_the_verifier(tmp_path):
    """The verifier needs no configuration for gzip DA checkpoints: the
    manifest hash chain covers the compressed bytes and from_json sniffs
    the magic before evaluation."""
    from flchain_fl.chain_client import InMemoryChainClient
    from flchain_fl.sketch import aggregate_sketch_hash, wrap_i128
    from flchain_fl.verifier import (
        DAFetcher,
        RoundVerifier,
        participant_root_from_accounts,
    )

    client = InMemoryChainClient()
    client.create_task(0, "aa" * 32)
    client.bond_aggregator()
    client.crank_round(0)
    client.submit_commitment(0, {"epoch": client.get_task_epoch(0), "worker_id": "w1"})
    client.close_commits(0)
    client.finalize_seed(0)
    client.submit_openings(0, [{"value": 3}, {"value": -2}], worker_id="w1")
    client.close_openings(0)
    state = client.get_round(0)

    store = LocalDirObjectStore(tmp_path)
    _manifest, digest = publish_round_da(
        store,
        task_id=0,
        round_id=int(state["round_id"]),
        attempt=int(state["attempt"]),
        epoch=1,
        transcript={"round_id": int(state["round_id"])},
        checkpoint=_checkpoint([0.5, -0.25]),
        compress_threshold=0,
    )
    client.propose_aggregate(
        0,
        participant_root=participant_root_from_accounts(["w1"]),
        transcript_root=b"\x02" * 32,
        aggregate_sketch_hash=aggregate_sketch_hash([wrap_i128(3), wrap_i128(-2)]),
        checkpoint_cid=b"bafy-checkpoint",
        da_manifest_hash=digest,
    )

    class _Evaluator:
        def evaluate(self, checkpoint):
            assert checkpoint.accumulated_delta == [0.5, -0.25]
            return (10, b"\x11" * 32)

    verifier = RoundVerifier(
        client,
        0,
        da_fetcher=DAFetcher(base_dir=str(tmp_path)),
        loss_evaluator=_Evaluator(),
    )
    verdict = verifier.run_once()
    assert verdict.dimensions["da"] == "ok"
    assert verdict.approve is True


# === Chunk-level DA =======================================================


def _publish_chunked(tmp_path, *, chunk_size, delta_len=64, compress=-1):
    """Publish a round whose checkpoint is split into chunk objects."""
    store = LocalDirObjectStore(tmp_path)
    checkpoint = _checkpoint([0.125 * i for i in range(delta_len)])
    manifest, digest = publish_round_da(
        store,
        task_id=0,
        round_id=3,
        attempt=1,
        epoch=2,
        transcript={"round_id": 3},
        checkpoint=checkpoint,
        compress_threshold=compress,
        chunk_size=chunk_size,
    )
    return store, checkpoint, manifest, digest


def test_publish_round_da_chunks_large_checkpoints(tmp_path):
    store, checkpoint, manifest, _digest = _publish_chunked(tmp_path, chunk_size=100)
    payload = checkpoint.to_canonical_json()
    chunk_entries = sorted(
        (e for e in manifest.entries if e.kind == "chunks"), key=lambda e: e.cid
    )
    assert len(chunk_entries) == (len(payload) + 99) // 100
    # No single checkpoint.json object is stored...
    with pytest.raises(Exception):
        store.get(entry_key(0, 3, 1, "checkpoint", "checkpoint.json"))
    # ...but the "checkpoint" entry still commits to the FULL payload.
    entry = manifest.entry("checkpoint")
    assert entry.size == len(payload)
    assert hashlib.sha256(payload).hexdigest() == entry.sha256
    # Each part's stored bytes match its manifest entry, and cid-order
    # concatenation reproduces the payload byte-for-byte.
    parts = []
    for chunk in chunk_entries:
        part = store.get(entry_key(0, 3, 1, "chunks", chunk.cid))
        assert hashlib.sha256(part).hexdigest() == chunk.sha256
        assert len(part) == chunk.size
        parts.append(part)
    assert b"".join(parts) == payload


def test_publish_round_da_small_checkpoint_stays_single_object(tmp_path):
    store, checkpoint, manifest, _digest = _publish_chunked(
        tmp_path, chunk_size=10_000_000, delta_len=4
    )
    assert not [e for e in manifest.entries if e.kind == "chunks"]
    assert store.get(entry_key(0, 3, 1, "checkpoint", "checkpoint.json")) == (
        checkpoint.to_canonical_json()
    )


def _verifier_for(tmp_path, digest_setup):
    from flchain_fl.chain_client import InMemoryChainClient
    from flchain_fl.sketch import aggregate_sketch_hash, wrap_i128
    from flchain_fl.verifier import (
        DAFetcher,
        RoundVerifier,
        participant_root_from_accounts,
    )

    client = InMemoryChainClient()
    client.create_task(0, "aa" * 32)
    client.bond_aggregator()
    client.crank_round(0)
    client.submit_commitment(0, {"epoch": client.get_task_epoch(0), "worker_id": "w1"})
    client.close_commits(0)
    client.finalize_seed(0)
    client.submit_openings(0, [{"value": 3}, {"value": -2}], worker_id="w1")
    client.close_openings(0)
    state = client.get_round(0)
    digest = digest_setup(int(state["round_id"]), int(state["attempt"]))
    client.propose_aggregate(
        0,
        participant_root=participant_root_from_accounts(["w1"]),
        transcript_root=b"\x02" * 32,
        aggregate_sketch_hash=aggregate_sketch_hash([wrap_i128(3), wrap_i128(-2)]),
        checkpoint_cid=b"bafy-checkpoint",
        da_manifest_hash=digest,
    )

    class _Evaluator:
        def evaluate(self, checkpoint):
            return (10, b"\x11" * 32)

    return RoundVerifier(
        client,
        0,
        da_fetcher=DAFetcher(base_dir=str(tmp_path)),
        loss_evaluator=_Evaluator(),
    )


def test_chunked_gzip_checkpoint_verifies_end_to_end(tmp_path):
    store = LocalDirObjectStore(tmp_path)

    def _setup(round_id, attempt):
        _manifest, digest = publish_round_da(
            store,
            task_id=0,
            round_id=round_id,
            attempt=attempt,
            epoch=1,
            transcript={"round_id": round_id},
            checkpoint=_checkpoint([0.5] * 200),
            compress_threshold=0,  # gzip THEN chunk — both stack
            chunk_size=64,
        )
        return digest

    verdict = _verifier_for(tmp_path, _setup).run_once()
    assert verdict.dimensions["da"] == "ok"
    assert verdict.approve is True


def test_corrupted_chunk_is_a_da_mismatch(tmp_path):
    store = LocalDirObjectStore(tmp_path)
    holder = {}

    def _setup(round_id, attempt):
        _manifest, digest = publish_round_da(
            store,
            task_id=0,
            round_id=round_id,
            attempt=attempt,
            epoch=1,
            transcript={"round_id": round_id},
            checkpoint=_checkpoint([0.5] * 200),
            chunk_size=64,
        )
        holder["key"] = entry_key(
            0, round_id, attempt, "chunks", "checkpoint.json.part-0001"
        )
        return digest

    verifier = _verifier_for(tmp_path, _setup)
    (tmp_path / holder["key"]).write_bytes(b"tampered bytes")
    verdict = verifier.run_once()
    assert verdict.dimensions["da"] == "mismatch"
    assert verdict.approve is False


def test_missing_chunk_makes_da_unverified_abstain(tmp_path):
    store = LocalDirObjectStore(tmp_path)
    holder = {}

    def _setup(round_id, attempt):
        _manifest, digest = publish_round_da(
            store,
            task_id=0,
            round_id=round_id,
            attempt=attempt,
            epoch=1,
            transcript={"round_id": round_id},
            checkpoint=_checkpoint([0.5] * 200),
            chunk_size=64,
        )
        holder["key"] = entry_key(
            0, round_id, attempt, "chunks", "checkpoint.json.part-0000"
        )
        return digest

    verifier = _verifier_for(tmp_path, _setup)
    (tmp_path / holder["key"]).unlink()
    verdict = verifier.run_once()
    # A syncing/incomplete store is NOT proof of a DA fault: abstain.
    assert verdict.dimensions["da"] == "unverified"
    assert verdict.approve is None


def test_build_round_checkpoint_confines_round_delta_to_the_window():
    # Phase 5: a shard round's delta is zeroed outside its window even when
    # concurrent other-shard folds moved those coordinates between this
    # leader's proposals — their rounds account for them.
    checkpoint = build_round_checkpoint(
        task_id=0,
        epoch=1,
        checkpoint_cid="cid",
        rounds_aggregated=2,
        model="demo",
        accumulated_delta=[1.0, 2.0, 3.0, 4.0],
        previous_delta=[1.0, 1.0, 1.0, 1.0],
        shard_index=1,
        window=(2, 2),
    )
    assert checkpoint.shard_index == 1
    assert (checkpoint.window_offset, checkpoint.window_length) == (2, 2)
    assert checkpoint.round_delta == [0.0, 0.0, 2.0, 3.0]
    # The global-model contract is untouched: the accumulated vector stays
    # full-length.
    assert checkpoint.accumulated_delta == [1.0, 2.0, 3.0, 4.0]


def test_publish_round_da_shard_layout_and_verifier_shard_crosscheck(tmp_path):
    """A shard-1 publish lands under the shard segment; a shard-0 verifier
    handed a shard-1 manifest at ITS key (hash intact) flags a DA mismatch
    instead of trusting a foreign shard's object set."""
    from flchain_fl.chain_client import InMemoryChainClient
    from flchain_fl.sketch import aggregate_sketch_hash, wrap_i128
    from flchain_fl.verifier import (
        DAFetcher,
        RoundVerifier,
        participant_root_from_accounts,
    )

    store = LocalDirObjectStore(tmp_path)
    checkpoint = build_round_checkpoint(
        task_id=0,
        epoch=1,
        checkpoint_cid="cid",
        rounds_aggregated=1,
        model="demo",
        accumulated_delta=[0.5, -0.25],
        shard_index=1,
        window=(0, 2),
    )
    manifest, digest = publish_round_da(
        store,
        task_id=0,
        round_id=1,
        attempt=1,
        epoch=1,
        transcript={"round_id": 1},
        checkpoint=checkpoint,
        shard_index=1,
    )
    assert manifest.shard_index == 1
    shard_prefix = "da/task-0/shard-1/round-1/attempt-1"
    assert store.get(f"{shard_prefix}/manifest.json")
    assert store.get(f"{shard_prefix}/checkpoint.json")
    assert not store.list_keys("da/task-0/round-1/")

    # Replay the shard-1 object set under the LEGACY shard-0 keys and bind
    # its (valid) hash into a shard-0 round: the shard cross-check trips.
    for name in ("manifest.json", "transcript.json", "checkpoint.json"):
        store.put(
            f"da/task-0/round-1/attempt-1/{name}",
            store.get(f"{shard_prefix}/{name}"),
        )
    client = InMemoryChainClient()
    client.create_task(0, "aa" * 32)
    client.bond_aggregator()
    client.crank_round(0)
    client.submit_commitment(0, {"epoch": client.get_task_epoch(0), "worker_id": "w1"})
    client.close_commits(0)
    client.finalize_seed(0)
    client.submit_openings(0, [{"value": 3}, {"value": -2}], worker_id="w1")
    client.close_openings(0)
    client.propose_aggregate(
        0,
        participant_root=participant_root_from_accounts(["w1"]),
        transcript_root=b"\x02" * 32,
        aggregate_sketch_hash=aggregate_sketch_hash([wrap_i128(3), wrap_i128(-2)]),
        checkpoint_cid=b"cid",
        da_manifest_hash=digest,
    )
    verifier = RoundVerifier(client, 0, da_fetcher=DAFetcher(base_dir=str(tmp_path)))
    verdict = verifier.run_once()
    assert verdict.dimensions["da"] == "mismatch"
    assert verdict.approve is False


def test_checkpoint_over_the_size_cap_makes_da_unverified_without_fetch(
    tmp_path, monkeypatch
):
    from flchain_fl import da_checkpoint

    store = LocalDirObjectStore(tmp_path)

    def _setup(round_id, attempt):
        _manifest, digest = publish_round_da(
            store,
            task_id=0,
            round_id=round_id,
            attempt=attempt,
            epoch=1,
            transcript={"round_id": round_id},
            checkpoint=_checkpoint([0.5] * 200),
        )
        return digest

    verifier = _verifier_for(tmp_path, _setup)
    monkeypatch.setattr(da_checkpoint, "MAX_CHECKPOINT_BYTES", 16)
    fetched = []
    original_fetch = verifier._da_fetcher.fetch

    def _tracking_fetch(key):
        fetched.append(key)
        return original_fetch(key)

    monkeypatch.setattr(verifier._da_fetcher, "fetch", _tracking_fetch)
    verdict = verifier.run_once()
    # An over-cap checkpoint is a local resource refusal: abstain, never FAIL.
    assert verdict.dimensions["da"] == "unverified"
    assert verdict.approve is None
    assert not any("checkpoint.json" in key for key in fetched)


def test_da_publisher_rejects_nan_and_validates_checkpoint():
    with pytest.raises(ValueError):
        canonical_json_bytes({"loss": float("nan")})
    with pytest.raises(ValueError, match="finite"):
        _checkpoint([float("nan")])


def test_object_store_rejects_negative_retention_bad_endpoint_and_oversized_s3_get(
    tmp_path,
):
    from flchain_fl.object_store import (
        LocalDirObjectStore,
        S3ObjectStore,
        _validate_s3_endpoint,
    )

    with pytest.raises(ValueError, match="non-negative"):
        LocalDirObjectStore(tmp_path, retention_seconds=-1)
    with pytest.raises(ValueError, match="http:// or https://"):
        _validate_s3_endpoint("file:///etc/passwd")
    with pytest.raises(ValueError, match="credentials"):
        _validate_s3_endpoint("https://user:pass@s3.example.com")
    assert _validate_s3_endpoint("https://s3.example.com") == "https://s3.example.com"

    class _StreamBody:
        def __init__(self, payload: bytes) -> None:
            self._payload = payload
            self._pos = 0
            self.closed = False

        def read(self, n: int = -1) -> bytes:
            if n < 0:
                out = self._payload[self._pos :]
                self._pos = len(self._payload)
                return out
            out = self._payload[self._pos : self._pos + n]
            self._pos += len(out)
            return out

        def close(self) -> None:
            self.closed = True

    class _FakeNoSuchKey(Exception):
        pass

    class _FakeClient:
        exceptions = type("_Exc", (), {"NoSuchKey": _FakeNoSuchKey})

        def __init__(self, payload: bytes) -> None:
            self.body = _StreamBody(payload)

        def get_object(self, **_kwargs):
            return {"Body": self.body}

    s3 = object.__new__(S3ObjectStore)
    s3.bucket = "test"
    s3.prefix = ""
    s3.max_object_bytes = 16
    s3._client = _FakeClient(b"x" * 64)
    with pytest.raises(ValueError, match="exceeds maximum size"):
        s3.get("k")
    assert s3._client.body.closed


def test_ipfs_client_fail_closed_and_local_integrity_and_size_cap(
    tmp_path, monkeypatch
):
    from flchain_fl import ipfs_client
    from flchain_fl.ipfs_client import IPFSClient, LocalFileStorage

    monkeypatch.setenv("CHECKPOINT_BACKEND", "ipfs")
    with pytest.raises(RuntimeError, match="CHECKPOINT_BACKEND=ipfs"):
        IPFSClient(api_url="/ip4/127.0.0.1/tcp/1", fallback_path=str(tmp_path))

    storage = LocalFileStorage(str(tmp_path / "local-ckpts"))
    cid = storage.upload_checkpoint({"step": 1})
    assert storage.download_checkpoint(cid) == {"step": 1}

    # Tampering with stored bytes fails sha256 verification against CID.
    digest = cid.removeprefix("sha256:")
    (tmp_path / "local-ckpts" / digest).write_bytes(b'{"step":2}')
    with pytest.raises(ValueError, match="sha256 does not match"):
        storage.download_checkpoint(cid)

    # Pre-read size check rejects oversized files before reading full bytes.
    monkeypatch.setattr(ipfs_client, "MAX_CHECKPOINT_BYTES", 4)
    with pytest.raises(ValueError, match="byte limit"):
        storage.download_checkpoint(cid)
