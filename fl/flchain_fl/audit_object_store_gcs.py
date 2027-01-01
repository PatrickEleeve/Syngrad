"""IAM-scoped, generation-conditional GCS audit reveals with Cloud KMS CMEK.

TLS, GCS, IAM and the configured KMS key are trusted transport boundaries;
worker signatures remain the reveal authentication boundary.
"""

from __future__ import annotations

import base64
import hashlib
import ipaddress
import os
import re
from typing import Any

from .audit_object_store import (
    AuditRevealIntegrityError,
    AuditRevealNotFoundError,
    AuditRevealObjectRef,
    AuditRevealRemoteUnavailableError,
    AuditRevealStoreRole,
    S3AuditRevealStore,
    _normalize_genesis_hash,
    _normalize_prefix,
    _normalize_role,
)
from .audit_transport import (
    MAX_AUDIT_REVEAL_BYTES,
    AuditRevealSigner,
    AuditRevealStoreError,
    AuditRevealVerifier,
    load_bounded_audit_reveal_payload,
    normalize_audit_reveal_key,
)

_GCS_TIMEOUT: tuple[float, float] = (10.0, 30.0)


def _default_gcs_retry() -> Any:
    try:
        from google.api_core.retry import Retry  # type: ignore[import-untyped]
    except ImportError:  # pragma: no cover - optional dependency
        return None
    return Retry(initial=0.5, maximum=5.0, multiplier=2.0, deadline=30.0)


class AuditRevealGCSUnavailableError(AuditRevealRemoteUnavailableError):
    """GCS, IAM or Cloud KMS could not provide a determinate result."""


def _status(exc: Exception) -> int | None:
    code = getattr(exc, "code", None)
    return int(code) if isinstance(code, int) else None


def _validate_gcs_bucket(bucket: str) -> str:
    if (
        not isinstance(bucket, str)
        or not re.fullmatch(r"[a-z0-9][a-z0-9._-]{1,220}[a-z0-9]", bucket)
        or any(len(part) > 63 for part in bucket.split("."))
        or ".." in bucket
        or ".-" in bucket
        or "-." in bucket
        or bucket.startswith("goog")
        or "google" in bucket
        or "g00gle" in bucket
    ):
        raise ValueError("GCS bucket must be a valid bucket name")
    try:
        ipaddress.ip_address(bucket)
    except ValueError:
        return bucket
    raise ValueError("GCS bucket must not be an IP address")


def _validate_gcs_kms_key_name(key: str) -> re.Match[str]:
    match = re.fullmatch(
        r"projects/[^/\s]+/locations/(?P<location>[^/\s]+)/keyRings/[^/\s]+/cryptoKeys/[^/\s]+",
        key,
    )
    if match is None:
        raise ValueError("GCS KMS key must be a full cryptoKey name, not a version")
    return match


class GCSAuditRevealStore(S3AuditRevealStore):
    """Share only the schema-neutral key, codec, role and retry helpers with S3."""

    def __init__(
        self,
        bucket: str,
        *,
        genesis_hash: str | bytes,
        expected_project_number: str,
        kms_key_name: str,
        role: AuditRevealStoreRole | str,
        signer: AuditRevealSigner | None = None,
        verifier: AuditRevealVerifier | None = None,
        prefix: str = "audit-reveals",
        client: Any | None = None,
        max_reveal_bytes: int = MAX_AUDIT_REVEAL_BYTES,
        require_auth: bool = True,
        timeout: float | tuple[float, float] = _GCS_TIMEOUT,
        retry: Any = None,
    ) -> None:
        self.bucket = _validate_gcs_bucket(bucket)
        if not re.fullmatch(r"[0-9]+", expected_project_number):
            raise ValueError("GCS expected project number must be numeric")
        _validate_gcs_kms_key_name(kms_key_name)
        self.genesis_hash = _normalize_genesis_hash(genesis_hash)
        self.expected_project_number = expected_project_number
        self.kms_key_name = kms_key_name
        self.role = _normalize_role(role)
        self.prefix = _normalize_prefix(prefix)
        self._signer, self._verifier = signer, verifier
        self._require_auth = bool(require_auth)
        self._timeout = timeout
        self._retry = _default_gcs_retry() if retry is None else retry
        self.max_reveal_bytes = int(max_reveal_bytes)
        if not 0 < self.max_reveal_bytes <= MAX_AUDIT_REVEAL_BYTES:
            raise ValueError("GCS audit reveal byte limit is out of range")
        if client is None:
            if os.environ.get("STORAGE_EMULATOR_HOST", "").strip():
                raise ValueError(
                    "GCS audit reveal store refuses STORAGE_EMULATOR_HOST override"
                )
            try:
                from google.cloud import storage
            except ImportError as exc:
                raise ImportError(
                    "GCS audit reveals require `pip install flchain-fl[gcs]`"
                ) from exc
            # Explicit endpoint prevents SDK environment endpoint overrides.
            client = storage.Client(
                client_options={
                    "api_endpoint": "https://storage.googleapis.com",
                }
            )
        self._client = client
        self._bucket = client.bucket(bucket)
        self._bucket_checked = False

    @property
    def backend_name(self) -> str:
        return "gcs-audit-reveal"

    def _check_bucket(self, *, force: bool = False) -> None:
        if self._bucket_checked and not force:
            return
        try:
            self._bucket.reload(timeout=self._timeout, retry=self._retry)
        except Exception as exc:
            raise AuditRevealGCSUnavailableError(
                "GCS bucket metadata unavailable"
            ) from exc
        if (
            str(getattr(self._bucket, "project_number", None))
            != self.expected_project_number
        ):
            raise AuditRevealIntegrityError("GCS bucket project number differs")
        iam = getattr(self._bucket, "iam_configuration", None)
        if getattr(iam, "uniform_bucket_level_access_enabled", None) is not True:
            raise AuditRevealIntegrityError("GCS requires uniform bucket-level access")
        self._bucket_checked = True

    def _validate_blob(self, blob: Any) -> int:
        kms = blob.kms_key_name
        if not isinstance(kms, str) or not re.fullmatch(
            re.escape(self.kms_key_name) + r"/cryptoKeyVersions/[0-9]+", kms
        ):
            raise AuditRevealIntegrityError("GCS object KMS key differs or is missing")
        if blob._properties.get("customerEncryption") is not None:
            raise AuditRevealIntegrityError(
                "GCS customer-supplied encryption is forbidden"
            )
        generation = blob.generation
        if not str(generation).isdigit() or int(generation) <= 0:
            raise AuditRevealIntegrityError("GCS object requires a generation")
        if type(blob.size) is not int or not 0 <= blob.size <= self.max_reveal_bytes:
            raise AuditRevealIntegrityError(
                "GCS object size is invalid or exceeds limit"
            )
        metadata = blob.metadata
        if (
            not isinstance(metadata, dict)
            or metadata.get("flchain-format") != "canonical-json"
            or not re.fullmatch(
                r"[0-9a-f]{64}", str(metadata.get("flchain-sha256", ""))
            )
        ):
            raise AuditRevealIntegrityError(
                "GCS object digest/format metadata is invalid"
            )
        return int(generation)

    def _load_blob(
        self, object_key: str, *, generation: int | None = None
    ) -> Any:
        self._check_bucket()
        blob = (
            self._bucket.blob(object_key, generation=generation)
            if generation is not None
            else self._bucket.blob(object_key)
        )
        try:
            blob.reload(timeout=self._timeout, retry=self._retry)
        except Exception as exc:
            if _status(exc) == 404:
                self._check_bucket(force=True)
                raise AuditRevealNotFoundError(
                    "GCS audit reveal object is absent"
                ) from exc
            raise AuditRevealGCSUnavailableError(
                "GCS object metadata unavailable"
            ) from exc
        self._validate_blob(blob)
        return blob

    def _get_encoded(
        self, object_key: str, *, expected_generation: int | None = None
    ) -> tuple[bytes, AuditRevealObjectRef]:
        blob = self._load_blob(object_key, generation=expected_generation)
        generation = self._validate_blob(blob)
        if expected_generation is not None and generation != expected_generation:
            raise AuditRevealIntegrityError(
                "GCS object generation differs from upload confirmation"
            )
        if blob.size == 0:
            # Avoid issuing a ranged GET (bytes=0-N) against a 0-byte object,
            # which GCS rejects with HTTP 416 Range Not Satisfiable.
            raw: bytes = b""
        else:
            try:
                raw = blob.download_as_bytes(
                    start=0,
                    end=self.max_reveal_bytes,
                    raw_download=True,
                    if_generation_match=generation,
                    checksum=None,
                    timeout=self._timeout,
                    retry=self._retry,
                )
            except Exception as exc:
                if _status(exc) == 404:
                    self._check_bucket(force=True)
                    raise AuditRevealNotFoundError(
                        "GCS audit reveal generation is absent"
                    ) from exc
                raise AuditRevealGCSUnavailableError("GCS body unavailable") from exc
        if (
            not isinstance(raw, bytes)
            or len(raw) != blob.size
            or len(raw) > self.max_reveal_bytes
        ):
            raise AuditRevealIntegrityError("GCS body truncated or exceeds limit")
        digest = hashlib.sha256(raw).hexdigest()
        if digest != blob.metadata["flchain-sha256"]:
            raise AuditRevealIntegrityError("GCS metadata digest differs")
        # GCS supplies MD5 for these non-composite, single-upload objects.
        checksum = base64.b64encode(
            hashlib.md5(raw, usedforsecurity=False).digest()
        ).decode("ascii")
        if not blob.md5_hash or blob.md5_hash != checksum:
            raise AuditRevealIntegrityError("GCS server checksum differs or is missing")
        return raw, AuditRevealObjectRef(object_key, digest, str(generation), False)

    def publish_encoded(
        self,
        worker: str,
        task_id: int,
        epoch: int,
        shard_index: int,
        encoded: bytes | bytearray | memoryview,
    ) -> AuditRevealObjectRef:
        self._require_role(AuditRevealStoreRole.WRITER)
        key = normalize_audit_reveal_key(worker, task_id, epoch, shard_index)
        if not isinstance(encoded, (bytes, bytearray, memoryview)):
            raise AuditRevealStoreError("audit reveal entry must be bytes")
        size = encoded.nbytes if isinstance(encoded, memoryview) else len(encoded)
        if size > self.max_reveal_bytes:
            raise AuditRevealStoreError("audit reveal entry exceeds size limit")
        raw = bytes(encoded)
        load_bounded_audit_reveal_payload(raw)
        self._check_bucket()
        object_key = self.object_key(*key)
        blob = self._bucket.blob(object_key, kms_key_name=self.kms_key_name)
        blob.metadata = {
            "flchain-sha256": hashlib.sha256(raw).hexdigest(),
            "flchain-format": "canonical-json",
        }
        try:
            blob.upload_from_string(
                raw,
                content_type="application/json",
                if_generation_match=0,
                checksum="md5",
                timeout=self._timeout,
                retry=self._retry,
            )
        except Exception as exc:
            status = _status(exc)
            if status == 412:
                return self._reconcile_existing(raw, object_key)
            if status is None or status >= 500:
                try:
                    return self._reconcile_existing(raw, object_key)
                except AuditRevealNotFoundError:
                    pass
            raise AuditRevealGCSUnavailableError("GCS upload unavailable") from exc
        uploaded_generation = self._validate_blob(blob)
        observed, reference = self._get_encoded(
            object_key, expected_generation=uploaded_generation
        )
        if observed != raw:
            raise AuditRevealIntegrityError("GCS post-publish bytes differ")
        return reference

    def delete(self, worker: str, task_id: int, epoch: int, shard_index: int) -> bool:
        self._require_role(AuditRevealStoreRole.JANITOR)
        object_key = self.object_key(worker, task_id, epoch, shard_index)
        try:
            blob = self._load_blob(object_key)
        except AuditRevealNotFoundError:
            return False
        generation = self._validate_blob(blob)
        try:
            self._bucket.delete_blob(
                object_key,
                generation=generation,
                if_generation_match=generation,
                timeout=self._timeout,
                retry=self._retry,
            )
        except Exception as exc:
            if _status(exc) == 404:
                self._check_bucket(force=True)
                return False
            raise AuditRevealGCSUnavailableError("GCS deletion unavailable") from exc
        return True
