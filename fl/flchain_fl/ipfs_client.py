from __future__ import annotations

import hashlib
import io
import json
import os
import pickle
from pathlib import Path
from typing import Any


class LocalFileStorage:
    """Filesystem-backed checkpoint store used when IPFS is unavailable.

    Checkpoints are serialised with :mod:`pickle` and stored under
    *base_path*.  The SHA-256 hex digest of the serialised bytes serves
    as a deterministic stand-in for an IPFS CID.

    This class implements the same interface as :class:`IPFSClient` so
    that callers can use either backend transparently.
    """

    def __init__(self, base_path: str = "/tmp/flchain_checkpoints") -> None:
        self.base_path = Path(base_path)
        self.base_path.mkdir(parents=True, exist_ok=True)

    # ------------------------------------------------------------------
    # Upload / download
    # ------------------------------------------------------------------

    def upload_checkpoint(self, model_state_dict: dict[str, Any]) -> str:
        """Serialize *model_state_dict*, write to disk, return a CID-like hash.

        The "CID" is ``sha256:<hex_digest>`` of the pickled bytes.
        """
        data = pickle.dumps(model_state_dict, protocol=pickle.HIGHEST_PROTOCOL)
        digest = hashlib.sha256(data).hexdigest()
        cid = f"sha256:{digest}"

        file_path = self.base_path / digest
        file_path.write_bytes(data)
        return cid

    def download_checkpoint(self, cid: str) -> dict[str, Any]:
        """Load a previously uploaded checkpoint by its CID.

        Raises :class:`FileNotFoundError` if the CID is unknown.
        """
        digest = cid.removeprefix("sha256:")
        file_path = self.base_path / digest
        if not file_path.exists():
            raise FileNotFoundError(f"No checkpoint found for CID {cid}")
        data = file_path.read_bytes()
        return pickle.loads(data)  # noqa: S301  -- trusted local data

    # ------------------------------------------------------------------
    # Pin / unpin (no-ops for local storage)
    # ------------------------------------------------------------------

    def pin(self, cid: str) -> None:
        """No-op -- local files are always "pinned"."""

    def unpin(self, cid: str) -> None:
        """Delete the local file associated with *cid*.

        Does nothing if the file does not exist.
        """
        digest = cid.removeprefix("sha256:")
        file_path = self.base_path / digest
        if file_path.exists():
            file_path.unlink()


class IPFSClient:
    """IPFS-backed checkpoint store using ``ipfshttpclient``.

    If the ``ipfshttpclient`` package is not installed, instantiation
    falls back to :class:`LocalFileStorage` transparently and a warning
    is emitted.  Callers can check :attr:`is_ipfs` to determine which
    backend is active.

    Parameters
    ----------
    api_url:
        IPFS HTTP API multi-address (default: ``/ip4/127.0.0.1/tcp/5001``).
    fallback_path:
        Path used by the :class:`LocalFileStorage` fallback.
    """

    def __init__(
        self,
        api_url: str = "/ip4/127.0.0.1/tcp/5001",
        fallback_path: str = "/tmp/flchain_checkpoints",
    ) -> None:
        self._client: Any = None
        self._fallback: LocalFileStorage | None = None
        self.is_ipfs: bool = False

        try:
            import ipfshttpclient  # type: ignore[import-untyped]

            self._client = ipfshttpclient.connect(api_url)
            self.is_ipfs = True
        except ImportError:
            import warnings

            warnings.warn(
                "ipfshttpclient is not installed -- falling back to LocalFileStorage. "
                "Install it with:  pip install ipfshttpclient",
                stacklevel=2,
            )
            self._fallback = LocalFileStorage(fallback_path)
        except Exception:
            import warnings

            warnings.warn(
                f"Could not connect to IPFS at {api_url} -- falling back to LocalFileStorage.",
                stacklevel=2,
            )
            self._fallback = LocalFileStorage(fallback_path)

    # ------------------------------------------------------------------
    # Upload / download
    # ------------------------------------------------------------------

    def upload_checkpoint(self, model_state_dict: dict[str, Any]) -> str:
        """Serialize *model_state_dict* and upload to IPFS.

        Returns the IPFS CID (content identifier) of the uploaded object.
        When running in fallback mode, returns a ``sha256:...`` pseudo-CID.
        """
        if self._fallback is not None:
            return self._fallback.upload_checkpoint(model_state_dict)

        data = pickle.dumps(model_state_dict, protocol=pickle.HIGHEST_PROTOCOL)
        result = self._client.add_bytes(data)
        # ipfshttpclient.add_bytes returns the CID string directly.
        return str(result)

    def download_checkpoint(self, cid: str) -> dict[str, Any]:
        """Download and deserialize a checkpoint from IPFS by its CID.

        Raises :class:`FileNotFoundError` (fallback) or an IPFS error
        if the CID cannot be resolved.
        """
        if self._fallback is not None:
            return self._fallback.download_checkpoint(cid)

        data: bytes = self._client.cat(cid)
        return pickle.loads(data)  # noqa: S301  -- trusted IPFS data

    # ------------------------------------------------------------------
    # Pin / unpin
    # ------------------------------------------------------------------

    def pin(self, cid: str) -> None:
        """Pin *cid* so the IPFS node retains it across garbage collection."""
        if self._fallback is not None:
            self._fallback.pin(cid)
            return
        self._client.pin.add(cid)

    def unpin(self, cid: str) -> None:
        """Unpin *cid*, allowing the IPFS node to garbage-collect it."""
        if self._fallback is not None:
            self._fallback.unpin(cid)
            return
        try:
            self._client.pin.rm(cid)
        except Exception:
            # Tolerate "not pinned" errors.
            pass
