"""S3-compatible + local-directory object stores for the M6 DA layer.

Two backends behind one small interface (``put``/``get``/``exists``/
``delete``/``list_keys``/``presigned_url``):

* :class:`S3ObjectStore` — any S3-compatible endpoint (AWS, MinIO, R2).
  ``boto3`` is an OPTIONAL dependency (``pip install flchain-fl[s3]``).
  **Credentials come ONLY from the environment / instance profile** (the
  standard boto3 chain: ``AWS_ACCESS_KEY_ID`` / ``AWS_SECRET_ACCESS_KEY``
  / ``AWS_PROFILE`` ...). The constructor deliberately accepts no
  credential parameters, and nothing chain- or log-bound (bucket labels,
  manifest replicas, storage keys) may carry them. Short-lived access for
  third parties is granted via presigned GET URLs
  (``FLCHAIN_S3_PRESIGN_SECONDS``, default 300s).
* :class:`LocalDirObjectStore` — filesystem fallback for tests/devnet.

Retention: ``delete`` refuses objects younger than the store's
``retention_seconds`` (``FLCHAIN_DA_RETENTION_SECONDS``, default 7 days) —
DA payloads must stay fetchable through the challenge window.
``prune_prefix_keep_last`` keeps the newest N objects of a prefix (used
for canonical checkpoints, ``FLCHAIN_CHECKPOINT_KEEP_LAST``) while still
honouring the retention window.
"""

from __future__ import annotations

import os
import re
import time
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

__all__ = [
    "RetentionError",
    "LocalDirObjectStore",
    "S3ObjectStore",
    "build_object_store",
]

_SAFE_KEY_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._/\-]*$")
#: Default DA retention window. The env var is read at CONSTRUCTION time
#: (``retention_seconds=None`` resolves it), not at import time, so a process
#: that changes the environment before building a store sees the new value.
DEFAULT_RETENTION_SECONDS = 7 * 24 * 3600
DEFAULT_MAX_OBJECT_BYTES = int(
    os.getenv("FLCHAIN_DA_MAX_OBJECT_BYTES", str(512 * 1024 * 1024))
)
_STREAM_CHUNK_BYTES = 1024 * 1024


class RetentionError(RuntimeError):
    """Raised when a delete would violate the DA retention window."""


def _validate_key(key: str) -> str:
    if not isinstance(key, str) or not _SAFE_KEY_RE.fullmatch(key) or ".." in key:
        raise ValueError(f"invalid object key: {key!r}")
    return key


def _validate_retention_seconds(value: int) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValueError("retention_seconds must be a non-negative integer")
    if value < 0:
        raise ValueError("retention_seconds must be non-negative")
    return value


def _validate_s3_endpoint(endpoint_url: str | None) -> str | None:
    if endpoint_url is None:
        return None
    cleaned = str(endpoint_url).strip()
    if not cleaned:
        return None
    parsed = urlsplit(cleaned)
    if parsed.scheme not in {"http", "https"} or not parsed.netloc:
        raise ValueError(
            "FLCHAIN_S3_ENDPOINT must be a valid http:// or https:// URL"
        )
    if parsed.username or parsed.password:
        raise ValueError("FLCHAIN_S3_ENDPOINT must not embed credentials")
    return cleaned


class LocalDirObjectStore:
    """Directory-backed object store (tests, devnet, verifier fixtures)."""

    def __init__(
        self,
        base_dir: str | Path,
        *,
        retention_seconds: int | None = None,
        label: str = "localdir",
    ) -> None:
        self.base_dir = Path(base_dir).expanduser().resolve()
        self.base_dir.mkdir(parents=True, exist_ok=True)
        if retention_seconds is None:
            retention_seconds = int(
                os.getenv("FLCHAIN_DA_RETENTION_SECONDS", str(DEFAULT_RETENTION_SECONDS))
            )
        self.retention_seconds = _validate_retention_seconds(retention_seconds)
        self.label = label

    @property
    def backend_name(self) -> str:
        return "local"

    def healthcheck(self) -> bool:
        return self.base_dir.is_dir() and os.access(self.base_dir, os.R_OK | os.W_OK)

    def _path(self, key: str) -> Path:
        path = (self.base_dir / _validate_key(key)).resolve()
        if self.base_dir not in path.parents and path != self.base_dir:
            raise ValueError("object key escapes the store directory")
        return path

    def put(self, key: str, data: bytes) -> None:
        path = self._path(key)
        path.parent.mkdir(parents=True, exist_ok=True)
        # Atomic write: a concurrent reader must never observe a partially
        # written object (MED-3). fsync before the rename so the bytes are
        # durable, then os.replace swaps the name in place.
        # A UNIQUE temp name per write: two publishers retrying the same key
        # concurrently must not share one `<name>.tmp` — one os.replace would
        # unlink the other writer's temp file (Codex P2).
        temporary = path.with_name(
            f"{path.name}.{os.getpid()}.{time.monotonic_ns()}.tmp"
        )
        try:
            with temporary.open("wb") as handle:
                handle.write(bytes(data))
                handle.flush()
                os.fsync(handle.fileno())
            os.replace(temporary, path)
        finally:
            temporary.unlink(missing_ok=True)

    def get(self, key: str) -> bytes:
        path = self._path(key)
        if not path.is_file():
            raise FileNotFoundError(key)
        return path.read_bytes()

    def exists(self, key: str) -> bool:
        return self._path(key).is_file()

    def object_age_seconds(self, key: str) -> float:
        path = self._path(key)
        if not path.is_file():
            raise FileNotFoundError(key)
        return max(0.0, time.time() - path.stat().st_mtime)

    def delete(self, key: str, *, force: bool = False) -> None:
        path = self._path(key)
        if not path.is_file():
            return
        if not force and self.object_age_seconds(key) < self.retention_seconds:
            raise RetentionError(
                f"object {key} is inside the {self.retention_seconds}s retention window"
            )
        path.unlink()

    def list_keys(self, prefix: str = "") -> list[str]:
        keys: list[str] = []
        for path in self.base_dir.rglob("*"):
            if path.is_file():
                key = path.relative_to(self.base_dir).as_posix()
                if key.startswith(prefix):
                    keys.append(key)
        return sorted(keys)

    def presigned_url(self, key: str, *, expires_seconds: int = 300) -> str:
        del expires_seconds  # local files carry no credentials to scope
        return self._path(key).as_uri()

    def prune_prefix_keep_last(self, prefix: str, keep_last: int) -> list[str]:
        """Delete all but the newest ``keep_last`` objects under ``prefix``
        that are ALSO past the retention window. Returns deleted keys."""
        keys = self.list_keys(prefix)
        keys.sort(key=lambda k: self._path(k).stat().st_mtime, reverse=True)
        deleted: list[str] = []
        for key in keys[max(0, int(keep_last)):]:
            try:
                self.delete(key)
                deleted.append(key)
            except RetentionError:
                continue
        return deleted


class S3ObjectStore:
    """S3-compatible store. Credentials ONLY via the boto3 environment
    chain; presigned URLs provide short-lived read access."""

    def __init__(
        self,
        bucket: str,
        *,
        prefix: str = "",
        endpoint_url: str | None = None,
        region_name: str | None = None,
        retention_seconds: int | None = None,
        label: str | None = None,
        max_object_bytes: int = DEFAULT_MAX_OBJECT_BYTES,
    ) -> None:
        try:
            import boto3  # type: ignore[import-untyped]
        except ImportError as exc:  # pragma: no cover - exercised without boto3
            raise ImportError(
                "boto3 is required for S3ObjectStore; install with "
                "`pip install flchain-fl[s3]`"
            ) from exc
        if any(marker in bucket for marker in ("@", "?", ":")):
            raise ValueError("bucket must be a plain bucket name (no credentials/URLs)")
        self.bucket = bucket
        self.prefix = prefix.strip("/")
        if retention_seconds is None:
            retention_seconds = int(
                os.getenv("FLCHAIN_DA_RETENTION_SECONDS", str(DEFAULT_RETENTION_SECONDS))
            )
        self.retention_seconds = _validate_retention_seconds(retention_seconds)
        if (
            isinstance(max_object_bytes, bool)
            or not isinstance(max_object_bytes, int)
            or max_object_bytes <= 0
        ):
            raise ValueError("max_object_bytes must be a positive integer")
        self.max_object_bytes = max_object_bytes
        validated_endpoint = _validate_s3_endpoint(
            endpoint_url if endpoint_url is not None else os.getenv("FLCHAIN_S3_ENDPOINT")
        )
        # Replica LABEL for manifests — never a credentialed URL.
        self.label = label or f"s3://{bucket}"
        self._client = boto3.client(
            "s3",
            endpoint_url=validated_endpoint,
            region_name=region_name or os.getenv("FLCHAIN_S3_REGION") or None,
        )

    @property
    def backend_name(self) -> str:
        return "s3"

    def healthcheck(self) -> bool:
        try:
            self._client.head_bucket(Bucket=self.bucket)
            return True
        except Exception:
            return False

    def _full_key(self, key: str) -> str:
        key = _validate_key(key)
        return f"{self.prefix}/{key}" if self.prefix else key

    def put(self, key: str, data: bytes) -> None:
        self._client.put_object(Bucket=self.bucket, Key=self._full_key(key), Body=bytes(data))

    def get(self, key: str, *, max_bytes: int | None = None) -> bytes:
        limit = self.max_object_bytes if max_bytes is None else max_bytes
        if isinstance(limit, bool) or not isinstance(limit, int) or limit <= 0:
            raise ValueError("max_bytes must be a positive integer")
        try:
            response = self._client.get_object(Bucket=self.bucket, Key=self._full_key(key))
        except self._client.exceptions.NoSuchKey as exc:
            raise FileNotFoundError(key) from exc
        body = response["Body"]
        close = getattr(body, "close", None)
        try:
            content_length = response.get("ContentLength")
            if type(content_length) is int and content_length > limit:
                raise ValueError(
                    f"object {key} exceeds maximum size of {limit} bytes"
                )
            chunks = bytearray()
            remaining = limit + 1
            while remaining > 0:
                chunk = body.read(min(_STREAM_CHUNK_BYTES, remaining))
                if not chunk:
                    break
                chunks.extend(chunk)
                remaining -= len(chunk)
                if len(chunks) > limit:
                    raise ValueError(
                        f"object {key} exceeds maximum size of {limit} bytes"
                    )
            return bytes(chunks)
        finally:
            if callable(close):
                close()

    def exists(self, key: str) -> bool:
        try:
            self._client.head_object(Bucket=self.bucket, Key=self._full_key(key))
            return True
        except Exception:
            return False

    def object_age_seconds(self, key: str) -> float:
        head = self._client.head_object(Bucket=self.bucket, Key=self._full_key(key))
        modified = head["LastModified"]
        return max(0.0, time.time() - modified.timestamp())

    def delete(self, key: str, *, force: bool = False) -> None:
        if not self.exists(key):
            return
        if not force and self.object_age_seconds(key) < self.retention_seconds:
            raise RetentionError(
                f"object {key} is inside the {self.retention_seconds}s retention window"
            )
        self._client.delete_object(Bucket=self.bucket, Key=self._full_key(key))

    def list_keys(self, prefix: str = "") -> list[str]:
        full_prefix = self._full_key(prefix) if prefix else (self.prefix + "/" if self.prefix else "")
        paginator = self._client.get_paginator("list_objects_v2")
        keys: list[str] = []
        for page in paginator.paginate(Bucket=self.bucket, Prefix=full_prefix):
            for item in page.get("Contents", []):
                key = item["Key"]
                if self.prefix and key.startswith(self.prefix + "/"):
                    key = key[len(self.prefix) + 1:]
                keys.append(key)
        return sorted(keys)

    def presigned_url(self, key: str, *, expires_seconds: int | None = None) -> str:
        """Short-lived GET URL (default FLCHAIN_S3_PRESIGN_SECONDS = 300s)."""
        expires = int(
            expires_seconds
            if expires_seconds is not None
            else os.getenv("FLCHAIN_S3_PRESIGN_SECONDS", "300")
        )
        return self._client.generate_presigned_url(
            "get_object",
            Params={"Bucket": self.bucket, "Key": self._full_key(key)},
            ExpiresIn=max(1, min(expires, 3600)),
        )

    def prune_prefix_keep_last(self, prefix: str, keep_last: int) -> list[str]:
        keys = self.list_keys(prefix)
        aged = sorted(keys, key=lambda k: self.object_age_seconds(k))
        deleted: list[str] = []
        for key in aged[max(0, int(keep_last)):]:
            try:
                self.delete(key)
                deleted.append(key)
            except RetentionError:
                continue
        return deleted


def build_object_store(env: dict[str, str] | None = None) -> Any | None:
    """Factory from env: ``FLCHAIN_OBJECT_STORE`` = ``s3`` | ``local`` |
    ``none``/unset. S3 requires ``FLCHAIN_S3_BUCKET`` (endpoint via
    ``FLCHAIN_S3_ENDPOINT`` for MinIO/R2); local requires
    ``FLCHAIN_DA_DIR``."""
    environ = env if env is not None else dict(os.environ)
    backend = environ.get("FLCHAIN_OBJECT_STORE", "").strip().lower()
    if backend in ("", "none", "disabled", "0"):
        return None
    retention = _validate_retention_seconds(
        int(environ.get("FLCHAIN_DA_RETENTION_SECONDS", str(DEFAULT_RETENTION_SECONDS)))
    )
    if backend == "local":
        base_dir = environ.get("FLCHAIN_DA_DIR", "")
        if not base_dir:
            raise ValueError("FLCHAIN_OBJECT_STORE=local requires FLCHAIN_DA_DIR")
        return LocalDirObjectStore(base_dir, retention_seconds=retention)
    if backend == "s3":
        bucket = environ.get("FLCHAIN_S3_BUCKET", "")
        if not bucket:
            raise ValueError("FLCHAIN_OBJECT_STORE=s3 requires FLCHAIN_S3_BUCKET")
        return S3ObjectStore(
            bucket,
            prefix=environ.get("FLCHAIN_S3_PREFIX", ""),
            endpoint_url=environ.get("FLCHAIN_S3_ENDPOINT") or None,
            region_name=environ.get("FLCHAIN_S3_REGION") or None,
            retention_seconds=retention,
            label=environ.get("FLCHAIN_S3_LABEL") or None,
        )
    raise ValueError(f"unsupported FLCHAIN_OBJECT_STORE backend: {backend}")
