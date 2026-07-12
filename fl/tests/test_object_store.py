"""M6 object store: LocalDir backend, retention window, keep-last pruning,
and the env factory. S3 paths are covered where boto3 is importable."""

from __future__ import annotations

import os
import time

import pytest

from flchain_fl.object_store import (
    LocalDirObjectStore,
    RetentionError,
    build_object_store,
)


def test_put_get_exists_list(tmp_path):
    store = LocalDirObjectStore(tmp_path, retention_seconds=0)
    store.put("da/task-1/round-2/attempt-1/manifest.json", b"{}")
    assert store.exists("da/task-1/round-2/attempt-1/manifest.json")
    assert store.get("da/task-1/round-2/attempt-1/manifest.json") == b"{}"
    assert store.list_keys("da/task-1/") == ["da/task-1/round-2/attempt-1/manifest.json"]
    with pytest.raises(FileNotFoundError):
        store.get("da/missing.json")


def test_key_validation_blocks_traversal(tmp_path):
    store = LocalDirObjectStore(tmp_path)
    for bad in ("../evil", "/abs", "a//../../b", ""):
        with pytest.raises(ValueError):
            store.put(bad, b"x")


def test_delete_respects_retention_window(tmp_path):
    store = LocalDirObjectStore(tmp_path, retention_seconds=3600)
    store.put("k", b"x")
    with pytest.raises(RetentionError):
        store.delete("k")
    assert store.exists("k")
    store.delete("k", force=True)
    assert not store.exists("k")

    # Past the window: age the file artificially, then delete succeeds.
    store.put("old", b"x")
    old_path = store._path("old")
    past = time.time() - 7200
    os.utime(old_path, (past, past))
    store.delete("old")
    assert not store.exists("old")


def test_prune_keep_last_honours_retention(tmp_path):
    store = LocalDirObjectStore(tmp_path, retention_seconds=0)
    for epoch in range(5):
        store.put(f"checkpoints/task-1/epoch-{epoch:010d}.json", b"x")
        path = store._path(f"checkpoints/task-1/epoch-{epoch:010d}.json")
        stamp = time.time() - (100 - epoch)
        os.utime(path, (stamp, stamp))
    deleted = store.prune_prefix_keep_last("checkpoints/task-1/", 2)
    assert len(deleted) == 3
    remaining = store.list_keys("checkpoints/task-1/")
    assert remaining == [
        "checkpoints/task-1/epoch-0000000003.json",
        "checkpoints/task-1/epoch-0000000004.json",
    ]


def test_presigned_url_is_local_uri(tmp_path):
    store = LocalDirObjectStore(tmp_path)
    store.put("k", b"x")
    assert store.presigned_url("k").startswith("file://")


def test_factory_from_env(tmp_path):
    assert build_object_store({}) is None
    assert build_object_store({"FLCHAIN_OBJECT_STORE": "none"}) is None
    store = build_object_store(
        {"FLCHAIN_OBJECT_STORE": "local", "FLCHAIN_DA_DIR": str(tmp_path)}
    )
    assert isinstance(store, LocalDirObjectStore)
    with pytest.raises(ValueError):
        build_object_store({"FLCHAIN_OBJECT_STORE": "local"})
    with pytest.raises(ValueError):
        build_object_store({"FLCHAIN_OBJECT_STORE": "bogus"})
    with pytest.raises(ValueError):
        build_object_store({"FLCHAIN_OBJECT_STORE": "s3"})  # bucket required


def test_s3_store_rejects_credential_bearing_bucket():
    boto3 = pytest.importorskip("boto3")
    del boto3
    from flchain_fl.object_store import S3ObjectStore

    with pytest.raises(ValueError):
        S3ObjectStore("bucket:with@stuff")


def test_s3_store_requires_boto3_when_missing(monkeypatch):
    try:
        import boto3  # noqa: F401

        pytest.skip("boto3 installed; missing-dependency path not reachable")
    except ImportError:
        pass
    from flchain_fl.object_store import S3ObjectStore

    with pytest.raises(ImportError):
        S3ObjectStore("bucket")
