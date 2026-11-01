from dataclasses import asdict, replace
import hashlib
import json
from pathlib import Path
import tracemalloc
import threading

import pytest

from flchain_fl.compute_artifacts import LocalArtifactStore
from flchain_fl.compute_checkpoint_store import (
    CHECKPOINT_FORMAT,
    CheckpointMetadata,
    MAX_INDEX_BYTES,
    checkpoint_from_bytes,
    checkpoint_path,
    publish_checkpoint,
    materialize_file,
    materialize_checkpoint,
    close_checkpoint_obligation,
    pin_checkpoint_obligations,
)


def metadata(kind="model", **extra):
    return CheckpointMetadata(
        kind, "a" * 64, "b" * 64, 12, "application/octet-stream", **extra
    )


def publish(store, files, **kwargs):
    return publish_checkpoint(
        store,
        files,
        metadata=kwargs.pop("metadata", metadata()),
        tenant="tenant",
        readers=("worker",),
        obligations=("job", "audit"),
        retain_until=100,
        safety_period=10,
        **kwargs,
    )


def fetcher(store, calls):
    def fetch(manifest, out):
        calls.append(manifest.manifest_hash)
        with (store.root / manifest.manifest_hash).open("rb") as source:
            while part := source.read(64 * 1024):
                out.write(part)

    return fetch


def test_70_mib_streaming_checkpoint_restart_dedup_and_atomic_publish(
    tmp_path, monkeypatch
):
    source = tmp_path / "model.bin"
    with source.open("wb") as file:
        file.truncate(70 * 1024 * 1024 + 123)
        file.seek(0)
        file.write(b"model-state" * 4096)
        file.seek(69 * 1024 * 1024)
        file.write(b"rankcursor" * 100)
    original = Path.read_bytes

    def reject_monolithic(path):
        assert path.stat().st_size <= 64 * 1024 * 1024, "monolithic large artifact read"
        return original(path)

    monkeypatch.setattr(Path, "read_bytes", reject_monolithic)
    store = LocalArtifactStore(tmp_path / "store")
    tracemalloc.start()
    manifest, root = publish(store, {"models/model.bin": source})
    _, peak = tracemalloc.get_traced_memory()
    tracemalloc.stop()
    assert peak < 40 * 1024 * 1024
    assert root.format == CHECKPOINT_FORMAT and root.size < 64 * 1024
    assert manifest.file("models/model.bin").size > 64 * 1024 * 1024
    assert all(
        s.size <= 64 * 1024 * 1024 for s in manifest.file("models/model.bin").shards
    )
    assert checkpoint_from_bytes(manifest.canonical_bytes()) == manifest
    calls = []
    normal = fetcher(store, calls)
    attempts = [0]

    def interrupted(shard, out):
        attempts[0] += 1
        if attempts[0] == 2:
            out.write(b"interrupted")
            raise ConnectionError("lost worker connection")
        normal(shard, out)

    destination = tmp_path / "recovered.bin"
    cache = tmp_path / "resume"
    with pytest.raises(ConnectionError):
        materialize_file(
            manifest.files[0], destination, fetch_shard=interrupted, resume_dir=cache
        )
    assert not destination.exists() and len(list(cache.iterdir())) == 1
    first = calls[0]
    calls.clear()
    materialize_file(
        manifest.files[0], destination, fetch_shard=normal, resume_dir=cache
    )
    assert first not in calls
    assert (
        len(calls) < len(manifest.files[0].shards) - 1
    )  # repeated zero chunks reuse same immutable shard
    with destination.open("rb") as result:
        hasher = hashlib.sha256()
        while data := result.read(64 * 1024):
            hasher.update(data)
    assert hasher.hexdigest() == manifest.files[0].content_sha256
    before = len(calls)
    materialize_file(
        manifest.files[0], destination, fetch_shard=normal, resume_dir=cache
    )
    assert len(calls) == before
    # Repeated snapshot produces identical roots, not a new logical checkpoint.
    repeated, again = publish(store, {"models/model.bin": source})
    assert repeated == manifest and again == root
    store.db.close()


def test_whole_file_hash_and_shard_tamper_never_publish(tmp_path):
    source = tmp_path / "source"
    source.write_bytes(b"abcdefgh" * 1000)
    store = LocalArtifactStore(tmp_path / "store")
    manifest, _ = publish(store, {"state": source}, shard_size=1024)
    calls = []
    fetch = fetcher(store, calls)
    destination = tmp_path / "recovered"
    wrong = replace(manifest.files[0], content_sha256="0" * 64)
    with pytest.raises(ValueError):
        materialize_file(
            wrong, destination, fetch_shard=fetch, resume_dir=tmp_path / "cache"
        )
    assert not destination.exists()
    cached = next((tmp_path / "cache").iterdir())
    cached.chmod(0o600)
    cached.write_bytes(b"bad")
    calls.clear()
    materialize_file(
        manifest.files[0], destination, fetch_shard=fetch, resume_dir=tmp_path / "cache"
    )
    assert cached.name in calls
    assert destination.read_bytes() == source.read_bytes()
    other = tmp_path / "bad-download"

    def malicious(shard, out):
        out.write(b"x" * shard.size)

    with pytest.raises(ValueError):
        materialize_file(
            manifest.files[0],
            other,
            fetch_shard=malicious,
            resume_dir=tmp_path / "other-cache",
        )
    assert not other.exists()
    store.db.close()


def test_checkpoint_tree_is_atomic_metadata_typed_and_idempotent(tmp_path):
    names = ("config.json", "model/weights", "optimizer/state", "rng/state")
    files = {}
    for i, name in enumerate(names):
        path = tmp_path / f"source-{i}"
        path.write_bytes(bytes([i]) * 2048)
        files[name] = path
    meta = metadata(
        "checkpoint",
        world_size=2,
        rank_cursors=(15, 18),
        epoch=3,
        model_files=("model/weights",),
        optimizer_files=("optimizer/state",),
        rng_files=("rng/state",),
        config_files=("config.json",),
    )
    store = LocalArtifactStore(tmp_path / "store")
    manifest, _ = publish(store, files, metadata=meta, shard_size=1024)
    destination = tmp_path / "checkpoint"
    calls = []
    materialize_checkpoint(
        manifest,
        destination,
        fetch_shard=fetcher(store, calls),
        resume_dir=tmp_path / "cache",
    )
    for name, path in files.items():
        assert (destination / name).read_bytes() == path.read_bytes()
    assert (
        checkpoint_from_bytes(
            (destination / ".flchain-checkpoint-v2.json").read_bytes()
        )
        == manifest
    )
    before = len(calls)
    materialize_checkpoint(
        manifest,
        destination,
        fetch_shard=fetcher(store, calls),
        resume_dir=tmp_path / "cache",
    )
    assert len(calls) == before
    (destination / "unexpected").write_text("bad")
    with pytest.raises(FileExistsError):
        materialize_checkpoint(
            manifest,
            destination,
            fetch_shard=fetcher(store, calls),
            resume_dir=tmp_path / "cache",
        )
    with pytest.raises(ValueError):
        metadata("checkpoint")
    store.db.close()


def test_root_pins_all_shared_shards_until_every_root_liability_closes(tmp_path):
    source = tmp_path / "source"
    source.write_bytes(b"state" * 1000)
    store = LocalArtifactStore(tmp_path / "store")
    first, root = publish(store, {"state": source}, shard_size=1024)
    second, other = publish(store, {"other": source}, shard_size=1024)
    shard_ids = {s.manifest_hash for s in first.shard_manifests()}
    assert shard_ids == {s.manifest_hash for s in second.shard_manifests()}
    close_checkpoint_obligation(
        store, root.manifest_hash, "job", tenant="tenant", principal="worker", now=200
    )
    for identifier in shard_ids:
        assert not store.cleanup(identifier, now=10000)
    close_checkpoint_obligation(
        store, root.manifest_hash, "audit", tenant="tenant", principal="worker", now=210
    )
    for identifier in shard_ids:
        assert not store.cleanup(
            identifier, now=10000
        )  # second root still owns same chunks
    close_checkpoint_obligation(
        store, other.manifest_hash, "job", tenant="tenant", principal="worker", now=220
    )
    close_checkpoint_obligation(
        store,
        other.manifest_hash,
        "audit",
        tenant="tenant",
        principal="worker",
        now=230,
    )
    for identifier in shard_ids:
        assert not store.cleanup(identifier, now=239)
        assert store.cleanup(identifier, now=240)
    assert store.cleanup(root.manifest_hash, now=240)
    assert store.cleanup(other.manifest_hash, now=240)
    store.db.close()


def test_checkpoint_rejects_traversal_symlinks_and_noncanonical_indices(tmp_path):
    for name in (
        "../escape",
        "/absolute",
        "a/../../escape",
        "a//b",
        "a/./b",
        "a\\b",
        ".flchain-checkpoint-v2.json",
    ):
        with pytest.raises(ValueError):
            checkpoint_path(name)
    source = tmp_path / "file"
    source.write_bytes(b"state")
    link = tmp_path / "link"
    link.symlink_to(source)
    store = LocalArtifactStore(tmp_path / "store")
    with pytest.raises((OSError, ValueError)):
        publish(store, {"state": link})
    manifest, _ = publish(store, {"state": source})
    value = asdict(manifest)
    value["files"][0]["shards"][0]["offset"] = 1
    with pytest.raises(ValueError):
        checkpoint_from_bytes(
            json.dumps(value, sort_keys=True, separators=(",", ":")).encode()
        )
    with pytest.raises(ValueError):
        checkpoint_from_bytes(json.dumps(asdict(manifest), indent=2).encode())
    with pytest.raises(ValueError):
        checkpoint_from_bytes(b" " * (MAX_INDEX_BYTES + 1))
    symlink = tmp_path / "destination"
    symlink.symlink_to(source)
    with pytest.raises((OSError, ValueError)):
        materialize_file(
            manifest.files[0],
            symlink,
            fetch_shard=fetcher(store, []),
            resume_dir=tmp_path / "cache",
        )
    store.db.close()


def test_root_reopening_and_last_closure_are_serialized_across_all_shards(tmp_path):
    source = tmp_path / "source"
    source.write_bytes(b"state" * 1000)
    store = LocalArtifactStore(tmp_path / "store")
    manifest, root = publish(store, {"state": source}, shard_size=1024)
    close_checkpoint_obligation(
        store, root.manifest_hash, "job", tenant="tenant", principal="worker", now=200
    )
    pending = threading.Event()
    release = threading.Event()
    done = threading.Event()
    errors = []

    def close():
        connection = LocalArtifactStore(store.root)

        def pause(sql):
            if sql.startswith("SELECT 1 FROM obligations WHERE artifact="):
                pending.set()
                assert release.wait(5)

        connection.db.set_trace_callback(pause)
        try:
            close_checkpoint_obligation(
                connection,
                root.manifest_hash,
                "audit",
                tenant="tenant",
                principal="worker",
                now=210,
            )
        except BaseException as exc:
            errors.append(exc)
        finally:
            connection.db.close()

    def reopen():
        connection = LocalArtifactStore(store.root)
        try:
            pin_checkpoint_obligations(
                connection,
                root.manifest_hash,
                ("new-liability",),
                tenant="tenant",
                principal="worker",
            )
        except BaseException as exc:
            errors.append(exc)
        finally:
            connection.db.close()
            done.set()

    first = threading.Thread(target=close)
    first.start()
    assert pending.wait(5)
    second = threading.Thread(target=reopen)
    second.start()
    assert not done.wait(0.1)
    release.set()
    first.join(5)
    second.join(5)
    assert not errors and done.is_set()
    for shard in manifest.shard_manifests():
        assert not store.cleanup(shard.manifest_hash, now=10000)
    assert not store.cleanup(root.manifest_hash, now=10000)
    store.db.close()


def test_reopened_root_cannot_pin_missing_children_as_complete(tmp_path):
    source = tmp_path / "source"
    source.write_bytes(b"state" * 1000)
    store = LocalArtifactStore(tmp_path / "store")
    manifest, root = publish(store, {"state": source}, shard_size=1024)
    for obligation in ("job", "audit"):
        close_checkpoint_obligation(
            store,
            root.manifest_hash,
            obligation,
            tenant="tenant",
            principal="worker",
            now=200,
        )
    child = manifest.shard_manifests()[0]
    assert store.cleanup(child.manifest_hash, now=211)
    with pytest.raises(FileNotFoundError):
        pin_checkpoint_obligations(
            store, root.manifest_hash, ("new",), tenant="tenant", principal="worker"
        )
    assert not store.db.execute(
        "SELECT 1 FROM obligations WHERE artifact=? AND obligation='new'",
        (root.manifest_hash,),
    ).fetchone()
    store.db.close()


def test_metadata_rejects_mutable_cursors_and_conflicting_environment(tmp_path):
    with pytest.raises(ValueError):
        metadata(rank_cursors=[0])
    source = tmp_path / "source"
    source.write_bytes(b"state")
    store = LocalArtifactStore(tmp_path / "store")
    manifest, _ = publish(store, {"state": source})
    value = asdict(manifest)
    value["files"][0]["shards"][0]["manifest"]["environment_digest"] = "c" * 64
    raw = json.dumps(value, sort_keys=True, separators=(",", ":")).encode()
    with pytest.raises(ValueError):
        checkpoint_from_bytes(raw)
    store.db.close()


def test_unpublished_root_plan_closes_future_pins_and_partial_uploaded_children(
    tmp_path,
):
    from flchain_fl.compute_checkpoint_store import (
        pin_checkpoint_manifest,
        close_checkpoint_manifest_obligation,
    )

    source = tmp_path / "source"
    source.write_bytes(b"first-state" * 100 + b"second-state" * 100)
    local = LocalArtifactStore(tmp_path / "local")
    index, root = publish(local, {"state": source}, shard_size=1024)
    remote = LocalArtifactStore(tmp_path / "remote")
    pin_checkpoint_manifest(remote, index, root.manifest_hash, ("job", "audit"))
    shard = index.shard_manifests()[0]
    data = local.read(shard.manifest_hash, tenant="tenant", principal="worker")
    uploaded = remote.publish(
        data,
        tenant="tenant",
        readers=("worker",),
        obligations=("job", "audit"),
        retain_until=100,
        safety_period=10,
        environment_digest=index.metadata.environment_digest,
    )
    assert uploaded == shard
    with pytest.raises(FileNotFoundError):
        remote.manifest(root.manifest_hash)
    close_checkpoint_manifest_obligation(
        remote, index, root.manifest_hash, "job", now=200
    )
    assert not remote.cleanup(shard.manifest_hash, now=10000)
    close_checkpoint_manifest_obligation(
        remote, index, root.manifest_hash, "audit", now=210
    )
    assert not remote.db.execute("SELECT 1 FROM obligations").fetchone()
    assert not remote.cleanup(shard.manifest_hash, now=219)
    assert remote.cleanup(shard.manifest_hash, now=220)
    close_checkpoint_manifest_obligation(
        remote, index, root.manifest_hash, "audit", now=230
    )  # Exact repeat harmless after child cleanup.
    assert not remote.db.execute("SELECT 1 FROM obligations").fetchone()
    local.db.close()
    remote.db.close()
