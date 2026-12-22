"""Crash-safe local store for pre-commit V4 masked vector payloads.

The chain commitment is irreversible while the off-chain upload is retryable.
Workers therefore fsync the exact masked chunks and opening material before
submitting the commitment.  Protocol-v6 workers additionally seal an atomic
replay envelope containing the exact aggregator commitment before entering the
chain submission RPC.  A restart can load these bytes; it must never
re-mask/re-train the same logical round under a new root.
"""

from __future__ import annotations

import errno
import hashlib
import hmac
import json
import math
import os
import shutil
import stat
import tempfile
import threading
from contextlib import contextmanager
from typing import Any

if os.name == "posix":
    import fcntl
elif os.name == "nt":  # pragma: no cover - exercised on Windows workers
    import msvcrt

from .payload_manifest import PAYLOAD_PROTOCOL_VERSION, build_payload_manifest
from .sketch import DEFAULT_VECTOR_INT_BYTES, decode_int_vector, encode_int_vector

_PAYLOAD_STATE_VERSION = 2
_REPLAY_SCHEMA = "flchain-prepared-payload-replay-v1"
_REPLAY_STATES = frozenset({"prepared", "submitting", "committed", "delivered"})
_REPLAY_REQUIRED_FIELDS = frozenset(
    {
        "schema",
        "state",
        "worker_id",
        "task_id",
        "epoch",
        "shard_index",
        "threshold_context_id",
        "num_samples",
        "num_steps",
        "quantized_norm",
        "loss",
        "model_hash",
        "sketch_seed",
        "payload_root",
        "update_root",
        "masked_payload_hash",
        "commitment_proto",
        "commitment_digest",
    }
)
_REPLAY_OPTIONAL_FIELDS = frozenset(
    {"submission_index", "delivered_round_id", "delivered_attempt"}
)
_MANIFEST_V1_FIELDS = frozenset(
    {
        "version",
        "protocol_version",
        "worker_id",
        "task_id",
        "epoch",
        "shard_index",
        "vector_length",
        "total_chunks",
        "payload_root",
        "masked_payload_hash",
        "update_root",
        "cohort_hash",
        "chunk_hashes",
        "stream_hashes",
    }
)
_MANIFEST_V2_FIELDS = _MANIFEST_V1_FIELDS | {"threshold_context_id"}
_STORE_LOCK_NAME = ".store.lock"
_STORE_THREAD_LOCKS: dict[str, threading.RLock] = {}
_STORE_THREAD_LOCKS_GUARD = threading.Lock()


class PreparedPayloadRecoveryError(RuntimeError):
    """Durable payload state exists but cannot be replayed safely."""


def _thread_lock_for(directory: str) -> threading.RLock:
    with _STORE_THREAD_LOCKS_GUARD:
        return _STORE_THREAD_LOCKS.setdefault(directory, threading.RLock())


def _reject_duplicate_json_fields(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    decoded: dict[str, Any] = {}
    for key, value in pairs:
        if key in decoded:
            raise ValueError(f"duplicate JSON field {key!r}")
        decoded[key] = value
    return decoded


def _write_fsynced(path: str, data: bytes) -> None:
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
    descriptor = os.open(path, flags, 0o600)
    try:
        view = memoryview(data)
        while view:
            written = os.write(descriptor, view)
            if written <= 0:
                raise OSError("short write while persisting prepared payload")
            view = view[written:]
        os.fsync(descriptor)
    finally:
        os.close(descriptor)


def _replace_fsynced(path: str, data: bytes) -> None:
    """Atomically replace one private file and fsync its parent directory."""

    parent = os.path.dirname(os.path.abspath(path))
    descriptor, temporary = tempfile.mkstemp(prefix=".replace-", dir=parent)
    try:
        os.fchmod(descriptor, 0o600)
        view = memoryview(data)
        while view:
            written = os.write(descriptor, view)
            if written <= 0:
                raise OSError("short write while replacing prepared payload state")
            view = view[written:]
        os.fsync(descriptor)
        os.close(descriptor)
        descriptor = -1
        os.replace(temporary, path)
        _fsync_directory(parent)
    finally:
        if descriptor >= 0:
            os.close(descriptor)
        try:
            os.unlink(temporary)
        except FileNotFoundError:
            pass


def _fsync_directory(path: str) -> None:
    if os.name != "posix":  # pragma: no cover - Windows has no directory fsync
        return
    descriptor = os.open(path, os.O_RDONLY)
    try:
        os.fsync(descriptor)
    finally:
        os.close(descriptor)


def _validate_private_directory(path: str) -> None:
    try:
        info = os.lstat(path)
    except OSError as exc:
        raise PreparedPayloadRecoveryError(
            "prepared payload directory is unavailable"
        ) from exc
    if stat.S_ISLNK(info.st_mode) or not stat.S_ISDIR(info.st_mode):
        raise PreparedPayloadRecoveryError(
            "prepared payload directory must not be a symlink"
        )
    if os.name == "posix":
        if stat.S_IMODE(info.st_mode) != 0o700:
            raise PreparedPayloadRecoveryError(
                "prepared payload directory must have mode 0700"
            )
        if hasattr(os, "geteuid") and info.st_uid != os.geteuid():
            raise PreparedPayloadRecoveryError(
                "prepared payload directory must be worker-owned"
            )


def _validate_private_file_descriptor(descriptor: int, *, label: str) -> None:
    info = os.fstat(descriptor)
    if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
        raise PreparedPayloadRecoveryError(
            f"{label} must be a singly-linked regular file"
        )
    if os.name == "posix":
        if stat.S_IMODE(info.st_mode) != 0o600:
            raise PreparedPayloadRecoveryError(f"{label} must have mode 0600")
        if hasattr(os, "geteuid") and info.st_uid != os.geteuid():
            raise PreparedPayloadRecoveryError(f"{label} must be worker-owned")


_MAX_BINARY_READ_BYTES = 512 * 1024 * 1024
_MAX_JSON_READ_BYTES = 64 * 1024 * 1024


def _check_write_size(name: str, size: int, maximum: int) -> None:
    if size > maximum:
        raise ValueError(
            f"prepared payload {name} exceeds maximum size ({size} > {maximum} bytes)"
        )


def _read_binary(path: str, *, max_bytes: int | None = None) -> bytes:
    if max_bytes is None:
        max_bytes = _MAX_BINARY_READ_BYTES
    flags = os.O_RDONLY | getattr(os, "O_BINARY", 0)
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    try:
        descriptor = os.open(path, flags)
        _validate_private_file_descriptor(
            descriptor, label="prepared payload file"
        )
        info = os.fstat(descriptor)
        if info.st_size > max_bytes:
            raise PreparedPayloadRecoveryError(
                "prepared payload file exceeds maximum size"
            )
        with os.fdopen(descriptor, "rb") as handle:
            descriptor = -1
            data = handle.read(max_bytes + 1)
        if len(data) > max_bytes:
            raise PreparedPayloadRecoveryError(
                "prepared payload file exceeds maximum size"
            )
        return data
    except PreparedPayloadRecoveryError:
        raise
    except OSError as exc:
        raise PreparedPayloadRecoveryError(
            "prepared payload file is unavailable or unsafe"
        ) from exc
    finally:
        if "descriptor" in locals() and descriptor >= 0:
            os.close(descriptor)


def _require_hash(name: str, value: object) -> bytes:
    if not isinstance(value, (bytes, bytearray, memoryview)):
        raise TypeError(f"{name} must be bytes-like")
    digest = bytes(value)
    if len(digest) != 32:
        raise ValueError(f"{name} must be 32 bytes")
    return digest


def _canonical_json(value: object) -> bytes:
    return json.dumps(
        value,
        sort_keys=True,
        separators=(",", ":"),
        allow_nan=False,
    ).encode()


def _strict_nonnegative_int(name: str, value: object, *, maximum: int) -> int:
    if type(value) is not int:
        raise ValueError(f"{name} must be an integer")
    parsed = value
    if not 0 <= parsed <= maximum:
        raise ValueError(f"{name} is outside its supported range")
    return parsed


def _decode_canonical_hash(name: str, value: object) -> bytes:
    if not isinstance(value, str) or len(value) != 64 or value != value.lower():
        raise ValueError(f"{name} must be canonical lowercase hex")
    try:
        decoded = bytes.fromhex(value)
    except ValueError as exc:
        raise ValueError(f"{name} must be canonical lowercase hex") from exc
    if len(decoded) != 32 or decoded.hex() != value:
        raise ValueError(f"{name} must encode exactly 32 bytes")
    return decoded


def _encode_replay(metadata: dict[str, Any]) -> bytes:
    body = dict(metadata)
    body.pop("journal_digest", None)
    body["journal_digest"] = hashlib.sha256(_canonical_json(body)).hexdigest()
    data = _canonical_json(body)
    _check_write_size("replay.json", len(data), _MAX_JSON_READ_BYTES)
    return data


def _decode_replay(path: str) -> dict[str, Any]:
    try:
        raw = json.loads(
            _read_binary(path, max_bytes=_MAX_JSON_READ_BYTES).decode("utf-8"),
            object_pairs_hook=_reject_duplicate_json_fields,
        )
    except (
        OSError,
        UnicodeError,
        ValueError,
        json.JSONDecodeError,
        PreparedPayloadRecoveryError,
    ) as exc:
        raise PreparedPayloadRecoveryError(
            "prepared payload replay journal is unreadable or corrupt"
        ) from exc
    if not isinstance(raw, dict) or raw.get("schema") != _REPLAY_SCHEMA:
        raise PreparedPayloadRecoveryError(
            "unsupported prepared payload replay journal schema"
        )
    expected = raw.get("journal_digest")
    if (
        not isinstance(expected, str)
        or len(expected) != 64
        or expected != expected.lower()
    ):
        raise PreparedPayloadRecoveryError(
            "prepared payload replay journal has no valid integrity digest"
        )
    body = dict(raw)
    body.pop("journal_digest", None)
    actual = hashlib.sha256(_canonical_json(body)).hexdigest()
    if not hmac.compare_digest(actual, expected.lower()):
        raise PreparedPayloadRecoveryError(
            "prepared payload replay journal failed integrity validation"
        )
    state = body.get("state")
    if state not in _REPLAY_STATES:
        raise PreparedPayloadRecoveryError(
            "prepared payload replay journal has an invalid state"
        )
    fields = frozenset(body)
    if not _REPLAY_REQUIRED_FIELDS <= fields or not fields <= (
        _REPLAY_REQUIRED_FIELDS | _REPLAY_OPTIONAL_FIELDS
    ):
        raise PreparedPayloadRecoveryError(
            "prepared payload replay journal fields are incomplete or ambiguous"
        )
    has_delivery_round = "delivered_round_id" in body
    has_delivery_attempt = "delivered_attempt" in body
    if has_delivery_round != has_delivery_attempt or (
        state != "delivered" and has_delivery_round
    ):
        raise PreparedPayloadRecoveryError(
            "prepared payload replay journal has an invalid delivery scope"
        )
    return body


class PreparedPayloadStore:
    """One immutable directory per ``(worker, task, epoch, shard)``."""

    def __init__(self, directory: str) -> None:
        self.directory = os.path.abspath(directory)
        if os.path.realpath(self.directory) != self.directory:
            raise PreparedPayloadRecoveryError(
                "prepared payload path must not traverse a symlink"
            )
        parent = os.path.dirname(self.directory)
        if os.path.islink(parent):
            raise PreparedPayloadRecoveryError(
                "prepared payload parent directory must not be a symlink"
            )
        if os.path.lexists(self.directory):
            _validate_private_directory(self.directory)
        else:
            try:
                os.makedirs(self.directory, mode=0o700, exist_ok=False)
            except OSError as exc:
                raise PreparedPayloadRecoveryError(
                    "prepared payload directory could not be created"
                ) from exc
            _validate_private_directory(self.directory)
        root_info = os.lstat(self.directory)
        self._root_identity = (int(root_info.st_dev), int(root_info.st_ino))
        self._thread_lock = _thread_lock_for(self.directory)
        self._lock_path = os.path.join(self.directory, _STORE_LOCK_NAME)
        with self._exclusive():
            self._sweep_retired()
            self._sweep_transients()

    def _validate_store_root(self) -> None:
        """Require the configured path to still name the initialized directory."""

        if os.path.realpath(self.directory) != self.directory:
            raise PreparedPayloadRecoveryError(
                "prepared payload store path now traverses a symlink"
            )
        _validate_private_directory(self.directory)
        info = os.lstat(self.directory)
        if (int(info.st_dev), int(info.st_ino)) != self._root_identity:
            raise PreparedPayloadRecoveryError(
                "prepared payload store directory identity changed"
            )

    @contextmanager
    def _exclusive(self):
        """Serialize state transitions across threads and worker processes."""

        with self._thread_lock:
            self._validate_store_root()
            flags = os.O_RDWR | os.O_CREAT | getattr(os, "O_BINARY", 0)
            if hasattr(os, "O_NOFOLLOW"):
                flags |= os.O_NOFOLLOW
            try:
                descriptor = os.open(self._lock_path, flags, 0o600)
                _validate_private_file_descriptor(
                    descriptor, label="prepared payload store lock"
                )
                if os.name == "posix":
                    fcntl.flock(descriptor, fcntl.LOCK_EX)
                elif os.name == "nt":  # pragma: no cover - Windows workers
                    if os.fstat(descriptor).st_size == 0:
                        os.write(descriptor, b"\x00")
                        os.fsync(descriptor)
                    os.lseek(descriptor, 0, os.SEEK_SET)
                    msvcrt.locking(descriptor, msvcrt.LK_LOCK, 1)
                else:  # pragma: no cover - unsupported worker platform
                    raise PreparedPayloadRecoveryError(
                        "prepared payload inter-process locking is unsupported"
                    )
                # Recheck after acquiring the process lock: a rename/replacement
                # between the first lstat and lock acquisition must not redirect
                # any subsequent payload operation into another directory.
                self._validate_store_root()
                lock_path_info = os.lstat(self._lock_path)
                lock_info = os.fstat(descriptor)
                if (
                    stat.S_ISLNK(lock_path_info.st_mode)
                    or (lock_path_info.st_dev, lock_path_info.st_ino)
                    != (lock_info.st_dev, lock_info.st_ino)
                ):
                    raise PreparedPayloadRecoveryError(
                        "prepared payload store lock identity changed"
                    )
            except PreparedPayloadRecoveryError:
                if "descriptor" in locals():
                    os.close(descriptor)
                raise
            except OSError as exc:
                if "descriptor" in locals():
                    os.close(descriptor)
                raise PreparedPayloadRecoveryError(
                    "prepared payload store lock is unavailable or unsafe"
                ) from exc
            try:
                yield
            finally:
                try:
                    if os.name == "posix":
                        fcntl.flock(descriptor, fcntl.LOCK_UN)
                    elif os.name == "nt":  # pragma: no cover - Windows workers
                        os.lseek(descriptor, 0, os.SEEK_SET)
                        msvcrt.locking(descriptor, msvcrt.LK_UNLCK, 1)
                finally:
                    os.close(descriptor)

    def _configured_payload_path(self, path: str) -> str:
        target = os.path.abspath(path)
        if (
            os.path.dirname(target) != self.directory
            or not self._is_payload_name(os.path.basename(target))
        ):
            raise ValueError("prepared payload path is outside its configured store")
        return target

    @staticmethod
    def _is_payload_name(name: str) -> bool:
        return len(name) == 64 and all(
            character in "0123456789abcdef" for character in name
        )

    def _sweep_retired(self) -> None:
        """Finish deletions atomically retired before a previous crash."""

        for entry in os.scandir(self.directory):
            if not entry.name.startswith(".retired-"):
                continue
            payload_name = entry.name[len(".retired-") :]
            if (
                not self._is_payload_name(payload_name)
                or entry.is_symlink()
                or not entry.is_dir(follow_symlinks=False)
            ):
                raise PreparedPayloadRecoveryError(
                    "prepared payload retirement tombstone is malformed"
                )
            _validate_private_directory(entry.path)
            shutil.rmtree(entry.path)
            _fsync_directory(self.directory)

    def _sweep_transients(self) -> None:
        """Delete only validated temp objects left by interrupted atomic writes."""

        changed_root = False
        for entry in list(os.scandir(self.directory)):
            if entry.name.startswith(".stage-"):
                suffix = entry.name[len(".stage-") :]
                if (
                    len(suffix) < 6
                    or not suffix.isascii()
                    or any(
                        character not in "abcdefghijklmnopqrstuvwxyz0123456789_"
                        for character in suffix
                    )
                    or entry.is_symlink()
                    or not entry.is_dir(follow_symlinks=False)
                ):
                    raise PreparedPayloadRecoveryError(
                        "prepared payload staging directory is malformed"
                    )
                _validate_private_directory(entry.path)
                shutil.rmtree(entry.path)
                changed_root = True
                continue
            if not self._is_payload_name(entry.name):
                continue
            if entry.is_symlink() or not entry.is_dir(follow_symlinks=False):
                raise PreparedPayloadRecoveryError(
                    "prepared payload entry is not a private directory"
                )
            _validate_private_directory(entry.path)
            changed_payload = False
            for child in list(os.scandir(entry.path)):
                if not child.name.startswith(".replace-"):
                    continue
                suffix = child.name[len(".replace-") :]
                if (
                    len(suffix) < 6
                    or not suffix.isascii()
                    or any(
                        character not in "abcdefghijklmnopqrstuvwxyz0123456789_"
                        for character in suffix
                    )
                    or child.is_symlink()
                    or not child.is_file(follow_symlinks=False)
                ):
                    raise PreparedPayloadRecoveryError(
                        "prepared payload replacement file is malformed"
                    )
                # Read through O_NOFOLLOW to validate owner/mode/link count
                # before unlinking this otherwise unauthenticated path.
                _read_binary(child.path)
                os.unlink(child.path)
                changed_payload = True
            if changed_payload:
                _fsync_directory(entry.path)
        if changed_root:
            _fsync_directory(self.directory)

    @staticmethod
    def _key(worker_id: str, task_id: int, epoch: int, shard_index: int) -> str:
        task_i = _strict_nonnegative_int(
            "task_id", task_id, maximum=0xFFFF_FFFF_FFFF_FFFF
        )
        epoch_i = _strict_nonnegative_int("epoch", epoch, maximum=0xFFFF_FFFF)
        shard_i = _strict_nonnegative_int("shard_index", shard_index, maximum=0xFFFF)
        worker = worker_id.encode("utf-8")
        material = (
            b"FLCHAIN-PREPARED-PAYLOAD-V1"
            + len(worker).to_bytes(2, "big")
            + worker
            + task_i.to_bytes(8, "big")
            + epoch_i.to_bytes(4, "big")
            + shard_i.to_bytes(2, "big")
        )
        return hashlib.sha256(material).hexdigest()

    def save(
        self,
        *,
        worker_id: str,
        task_id: int,
        epoch: int,
        shard_index: int,
        update_root: bytes,
        quantized_values: list[int],
        salts: list[bytes],
        prepared_payload: dict[str, Any],
    ) -> str:
        with self._exclusive():
            return self._save_locked(
                worker_id=worker_id,
                task_id=task_id,
                epoch=epoch,
                shard_index=shard_index,
                update_root=update_root,
                quantized_values=quantized_values,
                salts=salts,
                prepared_payload=prepared_payload,
            )

    def _save_locked(
        self,
        *,
        worker_id: str,
        task_id: int,
        epoch: int,
        shard_index: int,
        update_root: bytes,
        quantized_values: list[int],
        salts: list[bytes],
        prepared_payload: dict[str, Any],
    ) -> str:
        task_id = _strict_nonnegative_int(
            "task_id", task_id, maximum=0xFFFF_FFFF_FFFF_FFFF
        )
        epoch = _strict_nonnegative_int("epoch", epoch, maximum=0xFFFF_FFFF)
        shard_index = _strict_nonnegative_int(
            "shard_index", shard_index, maximum=0xFFFF
        )
        protocol_version = _strict_nonnegative_int(
            "protocol_version",
            prepared_payload["protocol_version"],
            maximum=0xFFFF_FFFF,
        )
        total_chunks = _strict_nonnegative_int(
            "total_chunks",
            prepared_payload["total_chunks"],
            maximum=0xFFFF_FFFF,
        )
        vector_length = _strict_nonnegative_int(
            "vector_length",
            prepared_payload["vector_length"],
            maximum=0xFFFF_FFFF,
        )
        # Each full-vector file must be readable on restart, independently
        # of the (usually much smaller) transport chunk size. Check before
        # encoding either vector or creating a staging directory.
        _check_write_size(
            "quantized.bin", len(quantized_values) * DEFAULT_VECTOR_INT_BYTES,
            _MAX_BINARY_READ_BYTES,
        )
        _check_write_size("salts.bin", len(salts) * 16, _MAX_BINARY_READ_BYTES)
        chunks = tuple(bytes(item) for item in prepared_payload["chunks"])
        for index, chunk in enumerate(chunks):
            _check_write_size(f"chunk {index}", len(chunk), _MAX_BINARY_READ_BYTES)
        root = _require_hash("payload_root", prepared_payload["payload_root"])
        update_root_bytes = _require_hash("update_root", update_root)
        cohort_hash = _require_hash("cohort_hash", prepared_payload["cohort_hash"])
        masked_payload_hash = _require_hash(
            "masked_payload_hash", prepared_payload["masked_payload_hash"]
        )
        stream_hashes = {
            str(peer): _require_hash(f"stream_hashes[{peer!r}]", digest)
            for peer, digest in prepared_payload.get("stream_hashes", {}).items()
        }
        threshold_context_id = _strict_nonnegative_int(
            "threshold_context_id",
            prepared_payload.get("threshold_context_id", 0),
            maximum=0xFFFF_FFFF_FFFF_FFFF,
        )
        payload_hashes = tuple(
            _require_hash(f"payload_hashes[{index}]", digest)
            for index, digest in enumerate(prepared_payload["payload_hashes"])
        )
        payload_proofs = tuple(
            tuple(
                _require_hash(f"payload_proofs[{index}][{proof_index}]", digest)
                for proof_index, digest in enumerate(proof)
            )
            for index, proof in enumerate(prepared_payload["payload_proofs"])
        )
        salt_bytes = tuple(bytes(salt) for salt in salts)
        manifest = build_payload_manifest(
            chunks,
            protocol_version=protocol_version,
            task_id=task_id,
            epoch=epoch,
            shard_index=shard_index,
            vector_len=len(quantized_values),
        )
        if (
            protocol_version != PAYLOAD_PROTOCOL_VERSION
            or manifest.root != root
            or total_chunks != len(chunks)
            or vector_length != len(quantized_values)
            or len(salt_bytes) != len(quantized_values)
            or any(len(salt) != 16 for salt in salt_bytes)
        ):
            raise ValueError("prepared payload is inconsistent and cannot be persisted")
        masked_hash = hashlib.sha256(b"".join(chunks)).digest()
        if masked_hash != masked_payload_hash:
            raise ValueError("prepared masked_payload_hash is inconsistent")
        expected_proofs = tuple(
            tuple(manifest.proof(index)) for index in range(len(chunks))
        )
        if (
            payload_hashes != tuple(manifest.chunk_hashes)
            or payload_proofs != expected_proofs
        ):
            raise ValueError("prepared payload hashes/proofs are inconsistent")

        def matches_retry(loaded: dict[str, Any]) -> bool:
            return (
                loaded["worker_id"] == worker_id
                and int(loaded["task_id"]) == int(task_id)
                and int(loaded["epoch"]) == int(epoch)
                and int(loaded["shard_index"]) == int(shard_index)
                and loaded["payload_root"] == root
                and loaded["masked_payload_hash"] == masked_payload_hash
                and loaded["update_root"] == update_root_bytes
                and loaded["cohort_hash"] == cohort_hash
                and tuple(loaded["chunks"]) == chunks
                and tuple(loaded["payload_hashes"]) == payload_hashes
                and tuple(loaded["payload_proofs"]) == payload_proofs
                and loaded["quantized_values"] == list(quantized_values)
                and tuple(loaded["salts"]) == salt_bytes
                and loaded["stream_hashes"] == stream_hashes
                and int(loaded.get("threshold_context_id", 0))
                == threshold_context_id
            )

        target = os.path.join(
            self.directory,
            self._key(worker_id, task_id, epoch, shard_index),
        )
        if os.path.lexists(target):
            if os.path.islink(target) or not os.path.isdir(target):
                raise PreparedPayloadRecoveryError(
                    "prepared payload target is not a private directory"
                )
            loaded = self.load_path(target)
            if not matches_retry(loaded):
                raise RuntimeError("existing prepared payload differs from retry")
            return target

        metadata = {
            "version": _PAYLOAD_STATE_VERSION,
            "protocol_version": PAYLOAD_PROTOCOL_VERSION,
            "worker_id": worker_id,
            "task_id": int(task_id),
            "epoch": int(epoch),
            "shard_index": int(shard_index),
            "vector_length": len(quantized_values),
            "total_chunks": len(chunks),
            "payload_root": root.hex(),
            "masked_payload_hash": masked_hash.hex(),
            "update_root": update_root_bytes.hex(),
            "cohort_hash": cohort_hash.hex(),
            "threshold_context_id": threshold_context_id,
            "chunk_hashes": [item.hex() for item in manifest.chunk_hashes],
            "stream_hashes": {
                peer: digest.hex()
                for peer, digest in sorted(stream_hashes.items())
            },
        }
        manifest_bytes = _canonical_json(metadata)
        _check_write_size("manifest.json", len(manifest_bytes), _MAX_JSON_READ_BYTES)

        stage = tempfile.mkdtemp(prefix=".stage-", dir=self.directory)
        try:
            os.chmod(stage, 0o700)
            chunks_dir = os.path.join(stage, "chunks")
            os.mkdir(chunks_dir, 0o700)
            for index, chunk in enumerate(chunks):
                _write_fsynced(os.path.join(chunks_dir, f"{index:08d}.bin"), chunk)
            _write_fsynced(
                os.path.join(stage, "quantized.bin"),
                encode_int_vector(quantized_values),
            )
            _write_fsynced(os.path.join(stage, "salts.bin"), b"".join(salt_bytes))
            _write_fsynced(os.path.join(stage, "manifest.json"), manifest_bytes)
            _fsync_directory(chunks_dir)
            _fsync_directory(stage)
            try:
                os.rename(stage, target)
            except OSError as error:
                if error.errno not in (errno.EEXIST, errno.ENOTEMPTY):
                    raise
                loaded = self.load_path(target)
                if not matches_retry(loaded):
                    raise RuntimeError("racing prepared payload differs from retry")
            _fsync_directory(self.directory)
        finally:
            if os.path.isdir(stage):
                shutil.rmtree(stage)
        return target

    def load(
        self,
        *,
        worker_id: str,
        task_id: int,
        epoch: int,
        shard_index: int,
        payload_root: bytes,
    ) -> dict[str, Any]:
        with self._exclusive():
            return self._load_locked(
                worker_id=worker_id,
                task_id=task_id,
                epoch=epoch,
                shard_index=shard_index,
                payload_root=payload_root,
            )

    def _load_locked(
        self,
        *,
        worker_id: str,
        task_id: int,
        epoch: int,
        shard_index: int,
        payload_root: bytes,
    ) -> dict[str, Any]:
        task_id = _strict_nonnegative_int(
            "task_id", task_id, maximum=0xFFFF_FFFF_FFFF_FFFF
        )
        epoch = _strict_nonnegative_int("epoch", epoch, maximum=0xFFFF_FFFF)
        shard_index = _strict_nonnegative_int(
            "shard_index", shard_index, maximum=0xFFFF
        )
        requested_root = _require_hash("payload_root", payload_root)
        path = os.path.join(
            self.directory,
            self._key(worker_id, task_id, epoch, shard_index),
        )
        loaded = self.load_path(path)
        if (
            loaded["worker_id"] != worker_id
            or int(loaded["task_id"]) != task_id
            or int(loaded["epoch"]) != epoch
            or int(loaded["shard_index"]) != shard_index
            or loaded["payload_root"] != requested_root
        ):
            raise ValueError("prepared payload state does not match requested context")
        return loaded

    def contribution_contexts(self) -> set[tuple[int, int, int]]:
        """Return every durable payload contribution after full validation."""

        with self._exclusive():
            contexts: set[tuple[int, int, int]] = set()
            for _path, loaded in self._validated_payload_directories():
                contexts.add(
                    (
                        int(loaded["task_id"]),
                        int(loaded["epoch"]),
                        int(loaded["shard_index"]),
                    )
                )
            return contexts

    def prune_contributions(
        self, contributions: set[tuple[int, int, int]]
    ) -> int:
        """Retire exact finalized contributions with crash-safe renames."""

        normalized: set[tuple[int, int, int]] = set()
        for task_id, epoch, shard_index in contributions:
            normalized.add(
                (
                    _strict_nonnegative_int(
                        "task_id", task_id, maximum=0xFFFF_FFFF_FFFF_FFFF
                    ),
                    _strict_nonnegative_int(
                        "epoch", epoch, maximum=0xFFFF_FFFF
                    ),
                    _strict_nonnegative_int(
                        "shard_index", shard_index, maximum=0xFFFF
                    ),
                )
            )
        if not normalized:
            return 0
        with self._exclusive():
            # Validate every committed directory before the first rename. A
            # corrupt journal therefore produces an explicit fault and cannot
            # cause a neighboring contribution to be deleted by guesswork.
            selected = [
                path
                for path, loaded in self._validated_payload_directories()
                if (
                    int(loaded["task_id"]),
                    int(loaded["epoch"]),
                    int(loaded["shard_index"]),
                )
                in normalized
            ]
            retired = 0
            for path in selected:
                name = os.path.basename(path)
                tombstone = os.path.join(self.directory, f".retired-{name}")
                if os.path.lexists(tombstone):
                    raise PreparedPayloadRecoveryError(
                        "prepared payload retirement tombstone already exists"
                    )
                os.rename(path, tombstone)
                _fsync_directory(self.directory)
                shutil.rmtree(tombstone)
                _fsync_directory(self.directory)
                retired += 1
            return retired

    def _validated_payload_directories(
        self,
    ) -> list[tuple[str, dict[str, Any]]]:
        validated: list[tuple[str, dict[str, Any]]] = []
        for entry in os.scandir(self.directory):
            if entry.name == _STORE_LOCK_NAME:
                _read_binary(entry.path, max_bytes=_MAX_JSON_READ_BYTES)
                continue
            if entry.name.startswith((".stage-", ".replace-", ".retired-")):
                continue
            if (
                not self._is_payload_name(entry.name)
                or entry.is_symlink()
                or not entry.is_dir(follow_symlinks=False)
            ):
                raise PreparedPayloadRecoveryError(
                    "prepared payload store contains an unexpected entry"
                )
            try:
                loaded = self.load_path(entry.path)
            except Exception as exc:
                raise PreparedPayloadRecoveryError(
                    "prepared payload store contains corrupt state"
                ) from exc
            expected_name = self._key(
                str(loaded["worker_id"]),
                int(loaded["task_id"]),
                int(loaded["epoch"]),
                int(loaded["shard_index"]),
            )
            if expected_name != entry.name:
                raise PreparedPayloadRecoveryError(
                    "prepared payload directory name contradicts its manifest"
                )
            validated.append((entry.path, loaded))
        return validated

    @staticmethod
    def load_path(path: str) -> dict[str, Any]:
        _validate_private_directory(path)
        allowed_entries = {
            "chunks",
            "manifest.json",
            "quantized.bin",
            "salts.bin",
            "replay.json",
        }
        for entry in os.scandir(path):
            if entry.name in allowed_entries or entry.name.startswith(".replace-"):
                if entry.name == "replay.json":
                    _read_binary(entry.path, max_bytes=_MAX_JSON_READ_BYTES)
                continue
            raise PreparedPayloadRecoveryError(
                "prepared payload directory contains an unexpected entry"
            )
        chunks_path = os.path.join(path, "chunks")
        _validate_private_directory(chunks_path)
        try:
            metadata = json.loads(
                _read_binary(
                    os.path.join(path, "manifest.json"),
                    max_bytes=_MAX_JSON_READ_BYTES,
                ).decode("utf-8"),
                object_pairs_hook=_reject_duplicate_json_fields,
            )
        except PreparedPayloadRecoveryError:
            raise
        except (OSError, UnicodeError, ValueError) as exc:
            raise ValueError("prepared payload manifest is unreadable or corrupt") from exc
        if not isinstance(metadata, dict):
            raise TypeError("prepared payload manifest must be a JSON object")
        state_version = _strict_nonnegative_int(
            "version", metadata.get("version"), maximum=0xFFFF_FFFF
        )
        if state_version not in (1, _PAYLOAD_STATE_VERSION):
            raise ValueError("unsupported prepared payload state version")
        expected_fields = (
            _MANIFEST_V1_FIELDS
            if state_version == 1
            else _MANIFEST_V2_FIELDS
        )
        if frozenset(metadata) != expected_fields:
            raise ValueError("prepared payload manifest fields are incomplete or ambiguous")
        protocol_version = _strict_nonnegative_int(
            "protocol_version",
            metadata.get("protocol_version"),
            maximum=0xFFFF_FFFF,
        )
        if protocol_version != PAYLOAD_PROTOCOL_VERSION:
            raise ValueError("unsupported prepared payload protocol version")
        worker_id = metadata.get("worker_id")
        if (
            not isinstance(worker_id, str)
            or not worker_id
            or len(worker_id.encode("utf-8")) > 0xFFFF
        ):
            raise ValueError("prepared payload worker_id is malformed")
        task_id = _strict_nonnegative_int(
            "task_id", metadata.get("task_id"), maximum=0xFFFF_FFFF_FFFF_FFFF
        )
        epoch = _strict_nonnegative_int(
            "epoch", metadata.get("epoch"), maximum=0xFFFF_FFFF
        )
        shard_index = _strict_nonnegative_int(
            "shard_index", metadata.get("shard_index"), maximum=0xFFFF
        )
        vector_length = _strict_nonnegative_int(
            "vector_length", metadata.get("vector_length"), maximum=0xFFFF_FFFF
        )
        total = _strict_nonnegative_int(
            "total_chunks", metadata.get("total_chunks"), maximum=0xFFFF_FFFF
        )
        if vector_length == 0 or total == 0:
            raise ValueError("prepared payload vector and chunk counts must be positive")
        chunk_entries = list(os.scandir(chunks_path))
        if len(chunk_entries) != total:
            raise ValueError("prepared payload chunk directory is incomplete")
        seen_chunk_indices: set[int] = set()
        for entry in chunk_entries:
            name = entry.name
            if (
                len(name) != 12
                or not name.endswith(".bin")
                or not name[:8].isascii()
                or not name[:8].isdigit()
                or entry.is_symlink()
                or not entry.is_file(follow_symlinks=False)
            ):
                raise PreparedPayloadRecoveryError(
                    "prepared payload chunk entry is malformed"
                )
            index = int(name[:8])
            if index >= total or index in seen_chunk_indices:
                raise ValueError("prepared payload chunk indices are not canonical")
            seen_chunk_indices.add(index)
        chunks = tuple(
            _read_binary(os.path.join(chunks_path, f"{index:08d}.bin"))
            for index in range(total)
        )
        quantized = decode_int_vector(_read_binary(os.path.join(path, "quantized.bin")))
        salts_raw = _read_binary(os.path.join(path, "salts.bin"))
        salts = [salts_raw[index : index + 16] for index in range(0, len(salts_raw), 16)]
        manifest = build_payload_manifest(
            chunks,
            protocol_version=protocol_version,
            task_id=task_id,
            epoch=epoch,
            shard_index=shard_index,
            vector_len=vector_length,
        )
        root = _decode_canonical_hash("payload_root", metadata.get("payload_root"))
        update_root = _decode_canonical_hash(
            "update_root", metadata.get("update_root")
        )
        cohort_hash = _decode_canonical_hash(
            "cohort_hash", metadata.get("cohort_hash")
        )
        masked_payload_hash = _decode_canonical_hash(
            "masked_payload_hash", metadata.get("masked_payload_hash")
        )
        threshold_context_id = (
            0
            if state_version == 1
            else _strict_nonnegative_int(
                "threshold_context_id",
                metadata.get("threshold_context_id"),
                maximum=0xFFFF_FFFF_FFFF_FFFF,
            )
        )
        chunk_hashes_raw = metadata.get("chunk_hashes")
        if not isinstance(chunk_hashes_raw, list) or len(chunk_hashes_raw) != total:
            raise ValueError("prepared payload chunk_hashes are malformed")
        chunk_hashes = tuple(
            _decode_canonical_hash(f"chunk_hashes[{index}]", digest)
            for index, digest in enumerate(chunk_hashes_raw)
        )
        stream_hashes_raw = metadata.get("stream_hashes")
        if not isinstance(stream_hashes_raw, dict):
            raise TypeError("prepared payload stream_hashes must be an object")
        stream_hashes: dict[str, bytes] = {}
        for peer, digest in stream_hashes_raw.items():
            if not isinstance(peer, str) or not peer:
                raise ValueError("prepared payload stream_hashes key is malformed")
            stream_hashes[peer] = _decode_canonical_hash(
                f"stream_hashes[{peer!r}]", digest
            )
        if (
            manifest.root != root
            or tuple(manifest.chunk_hashes) != chunk_hashes
            or hashlib.sha256(b"".join(chunks)).digest() != masked_payload_hash
            or len(quantized) != vector_length
            or len(salts) != len(quantized)
            or any(len(salt) != 16 for salt in salts)
        ):
            raise ValueError("prepared payload state failed integrity validation")
        return {
            **metadata,
            "state_version": state_version,
            "payload_root": root,
            "masked_payload_hash": masked_payload_hash,
            "update_root": update_root,
            "cohort_hash": cohort_hash,
            "chunks": chunks,
            "payload_hashes": tuple(manifest.chunk_hashes),
            "payload_proofs": tuple(
                tuple(manifest.proof(index)) for index in range(total)
            ),
            "stream_hashes": stream_hashes,
            "quantized_values": quantized,
            "salts": salts,
            "threshold_context_id": threshold_context_id,
        }

    def seal_replay(
        self,
        path: str,
        *,
        worker_id: str,
        task_id: int,
        epoch: int,
        shard_index: int,
        threshold_context_id: int,
        commitment_proto: bytes,
        num_samples: int,
        num_steps: int,
        quantized_norm: int,
        loss: float,
        model_hash: str,
        sketch_seed: bytes,
    ) -> None:
        with self._exclusive():
            self._seal_replay_locked(
                path,
                worker_id=worker_id,
                task_id=task_id,
                epoch=epoch,
                shard_index=shard_index,
                threshold_context_id=threshold_context_id,
                commitment_proto=commitment_proto,
                num_samples=num_samples,
                num_steps=num_steps,
                quantized_norm=quantized_norm,
                loss=loss,
                model_hash=model_hash,
                sketch_seed=sketch_seed,
            )

    def _seal_replay_locked(
        self,
        path: str,
        *,
        worker_id: str,
        task_id: int,
        epoch: int,
        shard_index: int,
        threshold_context_id: int,
        commitment_proto: bytes,
        num_samples: int,
        num_steps: int,
        quantized_norm: int,
        loss: float,
        model_hash: str,
        sketch_seed: bytes,
    ) -> None:
        """Seal the exact post-commit replay envelope before chain I/O.

        The protobuf is embedded in the single atomically-replaced JSON file;
        there is no two-file window in which a manifest can name commitment
        bytes that have not reached durable storage.
        """

        target = self._configured_payload_path(path)
        loaded = self.load_path(target)
        task_id = _strict_nonnegative_int(
            "task_id", task_id, maximum=0xFFFF_FFFF_FFFF_FFFF
        )
        epoch = _strict_nonnegative_int("epoch", epoch, maximum=0xFFFF_FFFF)
        shard_index = _strict_nonnegative_int(
            "shard_index", shard_index, maximum=0xFFFF
        )
        context_id = _strict_nonnegative_int(
            "threshold_context_id",
            threshold_context_id,
            maximum=0xFFFF_FFFF_FFFF_FFFF,
        )
        commitment = bytes(commitment_proto)
        seed = bytes(sketch_seed)
        if not commitment:
            raise ValueError("commitment_proto must not be empty")
        if len(seed) != 32:
            raise ValueError("sketch_seed must be exactly 32 bytes")
        if (
            loaded["worker_id"] != str(worker_id)
            or int(loaded["task_id"]) != task_id
            or int(loaded["epoch"]) != epoch
            or int(loaded["shard_index"]) != shard_index
            or int(loaded.get("threshold_context_id", 0)) != context_id
        ):
            raise ValueError("replay envelope context does not match prepared payload")
        samples = _strict_nonnegative_int(
            "num_samples", num_samples, maximum=0xFFFF_FFFF
        )
        steps = _strict_nonnegative_int("num_steps", num_steps, maximum=0xFFFF_FFFF)
        norm = _strict_nonnegative_int(
            "quantized_norm", quantized_norm, maximum=0xFFFF_FFFF_FFFF_FFFF
        )
        if samples == 0 or steps == 0:
            raise ValueError("replay num_samples and num_steps must be positive")
        if isinstance(loss, bool) or not isinstance(loss, (int, float)):
            raise TypeError("replay loss must be a finite number")
        replay_loss = float(loss)
        if not math.isfinite(replay_loss):
            raise ValueError("replay loss must be a finite number")
        if not isinstance(model_hash, str) or not model_hash:
            raise ValueError("replay model_hash must be a non-empty string")
        metadata: dict[str, Any] = {
            "schema": _REPLAY_SCHEMA,
            "state": "prepared",
            "worker_id": str(worker_id),
            "task_id": task_id,
            "epoch": epoch,
            "shard_index": shard_index,
            "threshold_context_id": context_id,
            "num_samples": samples,
            "num_steps": steps,
            "quantized_norm": norm,
            "loss": replay_loss,
            "model_hash": model_hash,
            "sketch_seed": seed.hex(),
            "payload_root": bytes(loaded["payload_root"]).hex(),
            "update_root": bytes(loaded["update_root"]).hex(),
            "masked_payload_hash": bytes(loaded["masked_payload_hash"]).hex(),
            "commitment_proto": commitment.hex(),
            "commitment_digest": hashlib.sha256(commitment).hexdigest(),
        }
        replay_path = os.path.join(target, "replay.json")
        if os.path.lexists(replay_path):
            # Validate the whole payload first, then compare the journal's raw
            # immutable JSON representation (``load_replay_path`` helpfully
            # decodes byte fields and is therefore not directly comparable).
            self.load_replay_path(target)
            comparable = _decode_replay(replay_path)
            comparable.pop("state", None)
            comparable.pop("submission_index", None)
            comparable.pop("delivered_round_id", None)
            comparable.pop("delivered_attempt", None)
            candidate = dict(metadata)
            candidate.pop("state", None)
            if comparable != candidate:
                raise RuntimeError("existing replay envelope differs from retry")
            return
        _replace_fsynced(replay_path, _encode_replay(metadata))

    def transition_replay(
        self,
        path: str,
        state: str,
        *,
        submission_index: int | str | None = None,
        delivered_round_id: int | None = None,
        delivered_attempt: int | None = None,
    ) -> None:
        with self._exclusive():
            self._transition_replay_locked(
                path,
                state,
                submission_index=submission_index,
                delivered_round_id=delivered_round_id,
                delivered_attempt=delivered_attempt,
            )

    def _transition_replay_locked(
        self,
        path: str,
        state: str,
        *,
        submission_index: int | str | None = None,
        delivered_round_id: int | None = None,
        delivered_attempt: int | None = None,
    ) -> None:
        """Durably advance a replay envelope through its monotone lifecycle."""

        if state not in _REPLAY_STATES:
            raise ValueError("invalid replay state")
        target = self._configured_payload_path(path)
        # Cross-check the immutable payload/envelope first, then mutate the
        # raw JSON representation. ``load_replay_path`` decodes hex fields to
        # bytes for callers and those decoded values are intentionally not
        # JSON serializable.
        self.load_replay_path(target)
        replay_path = os.path.join(target, "replay.json")
        replay = _decode_replay(replay_path)
        current = str(replay["state"])
        order = {"prepared": 0, "submitting": 1, "committed": 2, "delivered": 3}
        if order[state] < order[current] or order[state] > order[current] + 1:
            raise PreparedPayloadRecoveryError(
                f"invalid prepared replay transition {current!r} -> {state!r}"
            )
        replay["state"] = state
        has_delivery_scope = (
            delivered_round_id is not None or delivered_attempt is not None
        )
        if state == "delivered":
            if delivered_round_id is None or delivered_attempt is None:
                raise ValueError(
                    "delivered replay transition requires round and attempt"
                )
            replay["delivered_round_id"] = _strict_nonnegative_int(
                "delivered_round_id",
                delivered_round_id,
                maximum=0xFFFF_FFFF,
            )
            replay["delivered_attempt"] = _strict_nonnegative_int(
                "delivered_attempt",
                delivered_attempt,
                maximum=0xFFFF_FFFF,
            )
        elif has_delivery_scope:
            raise ValueError("delivery scope is only valid for delivered replay state")
        if submission_index is not None:
            if state not in {"committed", "delivered"}:
                raise ValueError("submission_index is only valid after commitment")
            replay["submission_index"] = str(submission_index)
        _replace_fsynced(
            replay_path,
            _encode_replay(replay),
        )

    def load_replay(
        self,
        *,
        worker_id: str,
        task_id: int,
        epoch: int,
        shard_index: int,
    ) -> dict[str, Any] | None:
        with self._exclusive():
            return self._load_replay_locked(
                worker_id=worker_id,
                task_id=task_id,
                epoch=epoch,
                shard_index=shard_index,
            )

    def _load_replay_locked(
        self,
        *,
        worker_id: str,
        task_id: int,
        epoch: int,
        shard_index: int,
    ) -> dict[str, Any] | None:
        """Load one exact logical round, returning ``None`` only if absent."""

        task_id = _strict_nonnegative_int(
            "task_id", task_id, maximum=0xFFFF_FFFF_FFFF_FFFF
        )
        epoch = _strict_nonnegative_int("epoch", epoch, maximum=0xFFFF_FFFF)
        shard_index = _strict_nonnegative_int(
            "shard_index", shard_index, maximum=0xFFFF
        )
        path = os.path.join(
            self.directory,
            self._key(worker_id, task_id, epoch, shard_index),
        )
        if not os.path.lexists(path):
            return None
        loaded = self.load_replay_path(path)
        if (
            loaded["worker_id"] != str(worker_id)
            or int(loaded["task_id"]) != task_id
            or int(loaded["epoch"]) != epoch
            or int(loaded["shard_index"]) != shard_index
        ):
            raise PreparedPayloadRecoveryError(
                "prepared replay state does not match the requested logical round"
            )
        return loaded

    @staticmethod
    def load_replay_path(path: str) -> dict[str, Any]:
        """Load and cross-check payload bytes plus their replay journal.

        Version-1 payload directories remain readable through ``load_path``
        for operator inspection and exact upload tooling, but they do not have
        enough daemon result state for an automatic replay.  Treating them as
        resumable would silently invent a commitment bundle, so recovery fails
        closed with an explicit migration/operator-reconciliation error.
        """

        try:
            loaded = PreparedPayloadStore.load_path(path)
        except (OSError, TypeError, ValueError, KeyError) as exc:
            raise PreparedPayloadRecoveryError(
                "prepared payload bytes are malformed or corrupt"
            ) from exc
        replay_path = os.path.join(path, "replay.json")
        if not os.path.lexists(replay_path):
            legacy = int(loaded.get("state_version", 1)) == 1
            reason = "legacy version-1" if legacy else "incomplete"
            raise PreparedPayloadRecoveryError(
                f"{reason} prepared payload has no safe daemon replay envelope"
            )
        replay = _decode_replay(replay_path)
        try:
            hex_fields = {
                name: replay[name]
                for name in (
                    "commitment_proto",
                    "commitment_digest",
                    "sketch_seed",
                    "payload_root",
                    "update_root",
                    "masked_payload_hash",
                )
            }
            if any(
                not isinstance(value, str) or value != value.lower()
                for value in hex_fields.values()
            ):
                raise ValueError("replay hex fields must be canonical strings")
            commitment = bytes.fromhex(hex_fields["commitment_proto"])
            commitment_digest = hex_fields["commitment_digest"]
            seed = bytes.fromhex(hex_fields["sketch_seed"])
            payload_root = bytes.fromhex(hex_fields["payload_root"])
            update_root = bytes.fromhex(hex_fields["update_root"])
            masked_hash = bytes.fromhex(hex_fields["masked_payload_hash"])
            if (
                commitment.hex() != hex_fields["commitment_proto"]
                or seed.hex() != hex_fields["sketch_seed"]
                or payload_root.hex() != hex_fields["payload_root"]
                or update_root.hex() != hex_fields["update_root"]
                or masked_hash.hex() != hex_fields["masked_payload_hash"]
            ):
                raise ValueError("replay hex fields are not canonical")
            task_id = _strict_nonnegative_int(
                "task_id", replay["task_id"], maximum=0xFFFF_FFFF_FFFF_FFFF
            )
            epoch = _strict_nonnegative_int(
                "epoch", replay["epoch"], maximum=0xFFFF_FFFF
            )
            shard_index = _strict_nonnegative_int(
                "shard_index", replay["shard_index"], maximum=0xFFFF
            )
            context_id = _strict_nonnegative_int(
                "threshold_context_id",
                replay["threshold_context_id"],
                maximum=0xFFFF_FFFF_FFFF_FFFF,
            )
            samples = _strict_nonnegative_int(
                "num_samples", replay["num_samples"], maximum=0xFFFF_FFFF
            )
            steps = _strict_nonnegative_int(
                "num_steps", replay["num_steps"], maximum=0xFFFF_FFFF
            )
            norm = _strict_nonnegative_int(
                "quantized_norm",
                replay["quantized_norm"],
                maximum=0xFFFF_FFFF_FFFF_FFFF,
            )
            if (
                not isinstance(replay["worker_id"], str)
                or not replay["worker_id"]
                or not isinstance(replay["model_hash"], str)
                or not replay["model_hash"]
                or isinstance(replay["loss"], bool)
                or not isinstance(replay["loss"], (int, float))
                or not math.isfinite(float(replay["loss"]))
            ):
                raise ValueError("replay identity/model/loss fields are malformed")
            if "submission_index" in replay and not isinstance(
                replay["submission_index"], str
            ):
                raise ValueError("replay submission_index must be a string")
            has_delivery_scope = "delivered_round_id" in replay
            if has_delivery_scope:
                _strict_nonnegative_int(
                    "delivered_round_id",
                    replay["delivered_round_id"],
                    maximum=0xFFFF_FFFF,
                )
                _strict_nonnegative_int(
                    "delivered_attempt",
                    replay["delivered_attempt"],
                    maximum=0xFFFF_FFFF,
                )
        except (KeyError, TypeError, ValueError) as exc:
            raise PreparedPayloadRecoveryError(
                "prepared payload replay journal is incomplete or malformed"
            ) from exc
        if (
            not commitment
            or len(commitment_digest) != 64
            or hashlib.sha256(commitment).hexdigest() != commitment_digest
            or len(seed) != 32
            or len(payload_root) != 32
            or len(update_root) != 32
            or len(masked_hash) != 32
            or samples == 0
            or steps == 0
            or replay["worker_id"] != str(loaded["worker_id"])
            or task_id != int(loaded["task_id"])
            or epoch != int(loaded["epoch"])
            or shard_index != int(loaded["shard_index"])
            or context_id != int(loaded.get("threshold_context_id", 0))
            or payload_root != bytes(loaded["payload_root"])
            or update_root != bytes(loaded["update_root"])
            or masked_hash != bytes(loaded["masked_payload_hash"])
        ):
            raise PreparedPayloadRecoveryError(
                "prepared payload replay journal does not match its payload bytes"
            )
        replay.update(
            {
                "commitment_proto": commitment,
                "sketch_seed": seed,
                "payload_root": payload_root,
                "update_root": update_root,
                "masked_payload_hash": masked_hash,
                "threshold_context_id": context_id,
                "num_samples": samples,
                "num_steps": steps,
                "quantized_norm": norm,
            }
        )
        return {**loaded, "replay": replay, "prepared_payload_path": path}
