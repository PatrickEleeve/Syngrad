"""Tests for LocalFileStorage in flchain_fl.ipfs_client."""

import os
import tempfile

import pytest

from flchain_fl.ipfs_client import LocalFileStorage


@pytest.fixture
def storage(tmp_path):
    """Create a LocalFileStorage instance using a temporary directory."""
    return LocalFileStorage(base_path=str(tmp_path / "checkpoints"))


class TestUploadDownloadRoundtrip:
    """Upload a state dict, download it by CID, and verify equality."""

    def test_upload_download_roundtrip(self, storage):
        state_dict = {"layer1.weight": [1.0, 2.0, 3.0], "layer1.bias": [0.5]}

        cid = storage.upload_checkpoint(state_dict)
        assert cid.startswith("sha256:")
        assert len(cid) > len("sha256:")

        recovered = storage.download_checkpoint(cid)
        assert recovered == state_dict

    def test_upload_returns_deterministic_cid(self, storage):
        state_dict = {"w": [1, 2, 3]}
        cid1 = storage.upload_checkpoint(state_dict)
        cid2 = storage.upload_checkpoint(state_dict)
        assert cid1 == cid2

    def test_different_data_different_cid(self, storage):
        cid1 = storage.upload_checkpoint({"a": 1})
        cid2 = storage.upload_checkpoint({"b": 2})
        assert cid1 != cid2

    def test_upload_download_roundtrip_supports_binary_payloads(self, storage):
        checkpoint = {
            "weights": b"\x00\x01\x02",
            "metadata": {"epoch": 3, "loss": 0.25},
        }

        cid = storage.upload_checkpoint(checkpoint)
        recovered = storage.download_checkpoint(cid)
        assert recovered == checkpoint


class TestPinUnpin:
    """Pin and unpin operations should not crash."""

    def test_pin_unpin(self, storage):
        state_dict = {"w": [1.0]}
        cid = storage.upload_checkpoint(state_dict)

        # pin is a no-op for local storage -- should not raise.
        storage.pin(cid)

        # unpin deletes the file -- should not raise.
        storage.unpin(cid)

    def test_unpin_removes_file(self, storage):
        state_dict = {"w": [1.0]}
        cid = storage.upload_checkpoint(state_dict)

        storage.unpin(cid)

        # After unpin, the file is gone so download should fail.
        with pytest.raises(FileNotFoundError):
            storage.download_checkpoint(cid)

    def test_unpin_nonexistent_is_safe(self, storage):
        # Unpinning a CID that was never uploaded should not raise.
        storage.unpin("sha256:0000000000000000000000000000000000000000000000000000000000000000")


class TestDownloadMissingCID:
    """Downloading a nonexistent CID should raise an appropriate error."""

    def test_download_missing_cid(self, storage):
        with pytest.raises(FileNotFoundError):
            storage.download_checkpoint("sha256:" + "d" * 64)

    def test_rejects_path_traversal_cid(self, storage):
        with pytest.raises(ValueError):
            storage.download_checkpoint("sha256:../../outside")

        with pytest.raises(ValueError):
            storage.unpin("sha256:../../outside")
