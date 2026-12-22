from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import re
import stat
import tempfile
from pathlib import Path
from typing import Any


_BYTES_TYPE = "__flchain_type__"
_BYTES_DATA = "data"
_BYTES_VALUE = "bytes"
_SHA256_HEX_RE = re.compile(r"^[0-9a-f]{64}$")
MAX_CHECKPOINT_BYTES = int(os.getenv("FLCHAIN_MAX_CHECKPOINT_BYTES", str(100 * 1024 * 1024)))
_STREAM_CHUNK_BYTES = 1024 * 1024


class LocalFileStorage:
    """Filesystem-backed checkpoint store used when IPFS is unavailable.

    Checkpoints are serialised as canonical JSON and stored under
    *base_path*. The SHA-256 hex digest of the serialised bytes serves
    as a deterministic stand-in for an IPFS CID.

    This class implements the same interface as :class:`IPFSClient` so
    that callers can use either backend transparently.
    """

    def __init__(self, base_path: str = "/tmp/flchain_checkpoints") -> None:
        self.base_path = Path(base_path).expanduser().resolve()
        existed = self.base_path.exists()
        self.base_path.mkdir(mode=0o700, parents=True, exist_ok=True)
        if not existed and os.name == "posix":
            os.chmod(self.base_path, 0o700)

    @property
    def backend_name(self) -> str:
        return "local"

    def healthcheck(self) -> bool:
        """Return whether the checkpoint directory is currently usable."""
        return self.base_path.is_dir() and os.access(self.base_path, os.R_OK | os.W_OK)

    # ------------------------------------------------------------------
    # Upload / download
    # ------------------------------------------------------------------

    def upload_checkpoint(self, checkpoint: dict[str, Any]) -> str:
        """Serialize *checkpoint*, write atomically to disk, return a CID-like hash.

        The "CID" is ``sha256:<hex_digest>`` of the JSON bytes.
        """
        data = _encode_checkpoint(checkpoint)
        _ensure_checkpoint_size(data)
        digest = hashlib.sha256(data).hexdigest()
        cid = f"sha256:{digest}"

        file_path = self._path_for_digest(digest)
        fd, tmp_name = tempfile.mkstemp(
            dir=self.base_path,
            prefix=".checkpoint-",
            suffix=".tmp",
        )
        try:
            if hasattr(os, "fchmod"):
                os.fchmod(fd, 0o600)
            with os.fdopen(fd, "wb") as handle:
                fd = -1
                handle.write(data)
                handle.flush()
                os.fsync(handle.fileno())
            os.replace(tmp_name, file_path)
            tmp_name = ""
            if os.name == "posix":
                dir_flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0)
                dir_fd = os.open(self.base_path, dir_flags)
                try:
                    os.fsync(dir_fd)
                finally:
                    os.close(dir_fd)
        finally:
            if fd >= 0:
                os.close(fd)
            if tmp_name:
                try:
                    os.unlink(tmp_name)
                except FileNotFoundError:
                    pass
        return cid

    def download_checkpoint(self, cid: str) -> dict[str, Any]:
        """Load a previously uploaded checkpoint by its CID.

        Raises :class:`FileNotFoundError` if the CID is unknown.
        """
        digest = _local_digest_from_cid(cid)
        file_path = self._path_for_digest(digest)
        flags = os.O_RDONLY | getattr(os, "O_BINARY", 0)
        if hasattr(os, "O_NOFOLLOW"):
            flags |= os.O_NOFOLLOW
        try:
            fd = os.open(file_path, flags)
        except FileNotFoundError as exc:
            raise FileNotFoundError(f"No checkpoint found for CID {cid}") from exc
        try:
            info = os.fstat(fd)
            if not stat.S_ISREG(info.st_mode):
                raise ValueError(f"checkpoint path for CID {cid} is not a regular file")
            if info.st_size > MAX_CHECKPOINT_BYTES:
                raise ValueError(
                    f"checkpoint payload exceeds {MAX_CHECKPOINT_BYTES} byte limit"
                )
            with os.fdopen(fd, "rb") as handle:
                fd = -1
                data = handle.read(MAX_CHECKPOINT_BYTES + 1)
        finally:
            if fd >= 0:
                os.close(fd)
        _ensure_checkpoint_size(data)
        actual_digest = hashlib.sha256(data).hexdigest()
        if not hmac.compare_digest(actual_digest, digest):
            raise ValueError("checkpoint payload sha256 does not match CID")
        return _decode_checkpoint(data)

    # ------------------------------------------------------------------
    # Pin / unpin (no-ops for local storage)
    # ------------------------------------------------------------------

    def pin(self, cid: str) -> None:
        """No-op -- local files are always "pinned"."""

    def unpin(self, cid: str) -> None:
        """Delete the local file associated with *cid*.

        Does nothing if the file does not exist.
        """
        digest = _local_digest_from_cid(cid)
        file_path = self._path_for_digest(digest)
        if file_path.exists():
            file_path.unlink()

    def _path_for_digest(self, digest: str) -> Path:
        if not _SHA256_HEX_RE.fullmatch(digest):
            raise ValueError("local checkpoint CID must be sha256:<64 lowercase hex chars>")
        file_path = (self.base_path / digest).resolve()
        if file_path.parent != self.base_path:
            raise ValueError("checkpoint path escapes storage directory")
        return file_path


class IPFSClient:
    """IPFS-backed checkpoint store using ``ipfshttpclient``.

    When ``CHECKPOINT_BACKEND=ipfs`` is explicitly requested (or
    ``allow_fallback=False``), initialization fails closed instead of
    silently falling back to :class:`LocalFileStorage`. In ``auto`` mode
    (the default), unavailable IPFS falls back with a warning.

    Parameters
    ----------
    api_url:
        IPFS HTTP API multi-address (default: ``/ip4/127.0.0.1/tcp/5001``).
    fallback_path:
        Path used by the :class:`LocalFileStorage` fallback.
    allow_fallback:
        Explicit override for fallback behavior. When ``None``, falls back
        unless ``CHECKPOINT_BACKEND=ipfs``.
    """

    def __init__(
        self,
        api_url: str = "/ip4/127.0.0.1/tcp/5001",
        fallback_path: str = "/tmp/flchain_checkpoints",
        *,
        allow_fallback: bool | None = None,
    ) -> None:
        self._client: Any = None
        self._fallback: LocalFileStorage | None = None
        self.is_ipfs: bool = False

        if allow_fallback is None:
            backend = os.getenv("CHECKPOINT_BACKEND", "auto").strip().lower()
            allow_fallback = backend != "ipfs"

        try:
            import ipfshttpclient  # type: ignore[import-untyped]

            self._client = ipfshttpclient.connect(api_url)
            self.is_ipfs = True
        except ImportError as exc:
            if not allow_fallback:
                raise RuntimeError(
                    "CHECKPOINT_BACKEND=ipfs was explicitly requested but "
                    "ipfshttpclient is not installed"
                ) from exc
            import warnings

            warnings.warn(
                "ipfshttpclient is not installed -- falling back to LocalFileStorage. "
                "Install it with:  pip install ipfshttpclient",
                stacklevel=2,
            )
            self._fallback = LocalFileStorage(fallback_path)
        except Exception as exc:
            if not allow_fallback:
                raise RuntimeError(
                    f"CHECKPOINT_BACKEND=ipfs was explicitly requested but could not "
                    f"connect to IPFS at {api_url}: {exc}"
                ) from exc
            import warnings

            warnings.warn(
                f"Could not connect to IPFS at {api_url} -- falling back to LocalFileStorage.",
                stacklevel=2,
            )
            self._fallback = LocalFileStorage(fallback_path)

    @property
    def backend_name(self) -> str:
        return "ipfs" if self.is_ipfs else "local"

    def healthcheck(self) -> bool:
        """Probe the active IPFS client, or its explicitly selected fallback."""
        if self._fallback is not None:
            return self._fallback.healthcheck()
        try:
            self._client.id()
            return True
        except Exception:
            return False

    # ------------------------------------------------------------------
    # Upload / download
    # ------------------------------------------------------------------

    def upload_checkpoint(self, checkpoint: dict[str, Any]) -> str:
        """Serialize *checkpoint* and upload to IPFS.

        Returns the IPFS CID (content identifier) of the uploaded object.
        When running in fallback mode, returns a ``sha256:...`` pseudo-CID.
        """
        if self._fallback is not None:
            return self._fallback.upload_checkpoint(checkpoint)

        data = _encode_checkpoint(checkpoint)
        _ensure_checkpoint_size(data)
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

        try:
            result = self._client.cat(cid, length=MAX_CHECKPOINT_BYTES + 1)
        except TypeError:
            result = self._client.cat(cid)

        if isinstance(result, (bytes, bytearray, memoryview)):
            size = result.nbytes if isinstance(result, memoryview) else len(result)
            if size > MAX_CHECKPOINT_BYTES:
                raise ValueError(
                    f"checkpoint payload exceeds {MAX_CHECKPOINT_BYTES} byte limit"
                )
            data = bytes(result)
        elif hasattr(result, "read"):
            chunks = bytearray()
            remaining = MAX_CHECKPOINT_BYTES + 1
            try:
                while remaining > 0:
                    chunk = result.read(min(_STREAM_CHUNK_BYTES, remaining))
                    if not chunk:
                        break
                    chunks.extend(chunk)
                    remaining -= len(chunk)
                    if len(chunks) > MAX_CHECKPOINT_BYTES:
                        raise ValueError(
                            f"checkpoint payload exceeds {MAX_CHECKPOINT_BYTES} byte limit"
                        )
            finally:
                close = getattr(result, "close", None)
                if callable(close):
                    close()
            data = bytes(chunks)
        else:
            chunks = bytearray()
            for chunk in result:
                chunks.extend(chunk)
                if len(chunks) > MAX_CHECKPOINT_BYTES:
                    raise ValueError(
                        f"checkpoint payload exceeds {MAX_CHECKPOINT_BYTES} byte limit"
                    )
            data = bytes(chunks)

        _ensure_checkpoint_size(data)
        if cid.startswith("sha256:"):
            digest = _local_digest_from_cid(cid)
            if not _SHA256_HEX_RE.fullmatch(digest):
                raise ValueError(
                    "local checkpoint CID must be sha256:<64 lowercase hex chars>"
                )
            if not hmac.compare_digest(hashlib.sha256(data).hexdigest(), digest):
                raise ValueError("checkpoint payload sha256 does not match CID")
        return _decode_checkpoint(data)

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


def _encode_checkpoint(checkpoint: dict[str, Any]) -> bytes:
    data = json.dumps(
        _to_json_safe(checkpoint),
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    ).encode("utf-8")
    _ensure_checkpoint_size(data)
    return data


def _decode_checkpoint(data: bytes) -> dict[str, Any]:
    _ensure_checkpoint_size(data)
    decoded = _from_json_safe(json.loads(data.decode("utf-8")))
    if not isinstance(decoded, dict):
        raise ValueError("checkpoint payload must be a JSON object")
    return decoded


def _local_digest_from_cid(cid: str) -> str:
    if not cid.startswith("sha256:"):
        raise ValueError("local checkpoint CID must use sha256: prefix")
    return cid.removeprefix("sha256:")


def _ensure_checkpoint_size(data: bytes) -> None:
    if len(data) > MAX_CHECKPOINT_BYTES:
        raise ValueError(
            f"checkpoint payload exceeds {MAX_CHECKPOINT_BYTES} byte limit"
        )


def _to_json_safe(value: Any) -> Any:
    if isinstance(value, bytes):
        return {
            _BYTES_TYPE: _BYTES_VALUE,
            _BYTES_DATA: base64.b64encode(value).decode("ascii"),
        }
    if isinstance(value, dict):
        return {str(key): _to_json_safe(item) for key, item in value.items()}
    if isinstance(value, (list, tuple)):
        return [_to_json_safe(item) for item in value]
    return value


def _from_json_safe(value: Any) -> Any:
    if isinstance(value, dict):
        if set(value) == {_BYTES_TYPE, _BYTES_DATA} and value[_BYTES_TYPE] == _BYTES_VALUE:
            return base64.b64decode(value[_BYTES_DATA].encode("ascii"))
        return {key: _from_json_safe(item) for key, item in value.items()}
    if isinstance(value, list):
        return [_from_json_safe(item) for item in value]
    return value
