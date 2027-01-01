import pytest
from flchain_fl.compute_artifacts import LocalArtifactStore


def publish(store, data=b"abcdef"):
    return store.publish(
        data,
        tenant="tenant",
        readers=("verifier", "worker"),
        obligations=("payment", "challenge"),
        retain_until=100,
        safety_period=10,
        chunk_size=2,
    )


def test_immutable_chunk_manifest_access_and_retention(tmp_path):
    store = LocalArtifactStore(tmp_path)
    manifest = publish(store)
    assert len(manifest.chunks) == 3
    assert publish(store) == manifest
    assert (
        store.read(manifest.manifest_hash, tenant="tenant", principal="verifier")
        == b"abcdef"
    )
    with pytest.raises(PermissionError):
        store.read(manifest.manifest_hash, tenant="other", principal="verifier")
    assert not store.cleanup(manifest.manifest_hash, now=1000)
    store.close_obligation(manifest.manifest_hash, "payment", now=101)
    assert not store.cleanup(manifest.manifest_hash, now=1000)
    store.close_obligation(manifest.manifest_hash, "challenge", now=102)
    assert not store.cleanup(manifest.manifest_hash, now=111)
    assert store.cleanup(manifest.manifest_hash, now=112)


def test_restart_corruption_and_paths(tmp_path):
    manifest = publish(LocalArtifactStore(tmp_path))
    store = LocalArtifactStore(tmp_path)
    assert store.manifest(manifest.manifest_hash) == manifest
    path = tmp_path / manifest.manifest_hash
    path.chmod(0o600)
    path.write_bytes(b"abcdeg")
    with pytest.raises(ValueError, match="integrity"):
        store.read(manifest.manifest_hash, tenant="tenant", principal="verifier")
    with pytest.raises(ValueError, match="unsafe"):
        store.manifest("../catalog.sqlite")


def test_no_obligations_requires_explicit_closure(tmp_path):
    with LocalArtifactStore(tmp_path) as store:
        assert store.db.execute("PRAGMA journal_mode").fetchone()[0].lower() == "wal"
        assert store.db.execute("PRAGMA busy_timeout").fetchone()[0] >= 10000
        manifest = store.publish(
            b"", tenant="t", readers=("v",), obligations=(), retain_until=0, safety_period=7
        )
        assert not store.cleanup(manifest.manifest_hash, now=100)
        store.close_obligation(manifest.manifest_hash, "closed", now=100)
        assert not store.cleanup(manifest.manifest_hash, now=106)
        assert store.cleanup(manifest.manifest_hash, now=107)


def test_interrupted_upload_and_reopened_obligation(tmp_path, monkeypatch):
    import os

    store = LocalArtifactStore(tmp_path)
    original = os.link

    def interrupted(*args):
        raise OSError("injected interruption")

    monkeypatch.setattr(os, "link", interrupted)
    with pytest.raises(OSError):
        publish(store)
    monkeypatch.setattr(os, "link", original)
    manifest = publish(store)
    store.close_obligation(manifest.manifest_hash, "payment", now=100)
    store.close_obligation(manifest.manifest_hash, "challenge", now=100)
    publish(LocalArtifactStore(tmp_path))
    assert not store.cleanup(manifest.manifest_hash, now=1000)
    with pytest.raises(ValueError):
        store.close_obligation(manifest.manifest_hash, "payment", now=-1)
