"""Crash-safe local store for pre-commit V4 masked vector payloads.

The chain commitment is irreversible while the off-chain upload is retryable.
Workers therefore fsync the exact masked chunks and opening material before
submitting the commitment.  A restart can load these bytes; it must never
re-mask/re-train the same logical round under a new root.
"""

from __future__ import annotations

import errno
import hashlib
import json
import os
import shutil
import tempfile
from typing import Any

from .payload_manifest import PAYLOAD_PROTOCOL_VERSION, build_payload_manifest
from .sketch import decode_int_vector, encode_int_vector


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


def _fsync_directory(path: str) -> None:
    if os.name != "posix":  # pragma: no cover - Windows has no directory fsync
        return
    descriptor = os.open(path, os.O_RDONLY)
    try:
        os.fsync(descriptor)
    finally:
        os.close(descriptor)


def _read_binary(path: str) -> bytes:
    with open(path, "rb") as handle:
        return handle.read()


def _require_hash(name: str, value: object) -> bytes:
    if not isinstance(value, (bytes, bytearray, memoryview)):
        raise TypeError(f"{name} must be bytes-like")
    digest = bytes(value)
    if len(digest) != 32:
        raise ValueError(f"{name} must be 32 bytes")
    return digest


class PreparedPayloadStore:
    """One immutable directory per ``(worker, task, epoch, shard)``."""

    def __init__(self, directory: str) -> None:
        self.directory = os.path.abspath(directory)
        os.makedirs(self.directory, mode=0o700, exist_ok=True)
        if os.name == "posix":
            os.chmod(self.directory, 0o700)

    @staticmethod
    def _key(worker_id: str, task_id: int, epoch: int, shard_index: int) -> str:
        worker = worker_id.encode("utf-8")
        material = (
            b"FLCHAIN-PREPARED-PAYLOAD-V1"
            + len(worker).to_bytes(2, "big")
            + worker
            + int(task_id).to_bytes(8, "big")
            + int(epoch).to_bytes(4, "big")
            + int(shard_index).to_bytes(2, "big")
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
        chunks = tuple(bytes(item) for item in prepared_payload["chunks"])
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
            protocol_version=int(prepared_payload["protocol_version"]),
            task_id=int(task_id),
            epoch=int(epoch),
            shard_index=int(shard_index),
            vector_len=len(quantized_values),
        )
        if (
            int(prepared_payload["protocol_version"]) != PAYLOAD_PROTOCOL_VERSION
            or manifest.root != root
            or int(prepared_payload["total_chunks"]) != len(chunks)
            or int(prepared_payload["vector_length"]) != len(quantized_values)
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
            )

        target = os.path.join(
            self.directory,
            self._key(worker_id, task_id, epoch, shard_index),
        )
        if os.path.isdir(target):
            loaded = self.load_path(target)
            if not matches_retry(loaded):
                raise RuntimeError("existing prepared payload differs from retry")
            return target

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
            metadata = {
                "version": 1,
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
                "chunk_hashes": [item.hex() for item in manifest.chunk_hashes],
                "stream_hashes": {
                    peer: digest.hex()
                    for peer, digest in sorted(stream_hashes.items())
                },
            }
            _write_fsynced(
                os.path.join(stage, "manifest.json"),
                json.dumps(metadata, sort_keys=True, separators=(",", ":")).encode(),
            )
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
        requested_root = _require_hash("payload_root", payload_root)
        path = os.path.join(
            self.directory,
            self._key(worker_id, task_id, epoch, shard_index),
        )
        loaded = self.load_path(path)
        if (
            loaded["worker_id"] != worker_id
            or int(loaded["task_id"]) != int(task_id)
            or int(loaded["epoch"]) != int(epoch)
            or int(loaded["shard_index"]) != int(shard_index)
            or loaded["payload_root"] != requested_root
        ):
            raise ValueError("prepared payload state does not match requested context")
        return loaded

    @staticmethod
    def load_path(path: str) -> dict[str, Any]:
        with open(os.path.join(path, "manifest.json"), encoding="utf-8") as handle:
            metadata = json.load(handle)
        if int(metadata.get("version", 0)) != 1:
            raise ValueError("unsupported prepared payload state version")
        if int(metadata.get("protocol_version", 0)) != PAYLOAD_PROTOCOL_VERSION:
            raise ValueError("unsupported prepared payload protocol version")
        total = int(metadata["total_chunks"])
        chunks = tuple(
            _read_binary(os.path.join(path, "chunks", f"{index:08d}.bin"))
            for index in range(total)
        )
        with open(os.path.join(path, "quantized.bin"), "rb") as handle:
            quantized = decode_int_vector(handle.read())
        with open(os.path.join(path, "salts.bin"), "rb") as handle:
            salts_raw = handle.read()
        salts = [salts_raw[index : index + 16] for index in range(0, len(salts_raw), 16)]
        manifest = build_payload_manifest(
            chunks,
            protocol_version=int(metadata["protocol_version"]),
            task_id=int(metadata["task_id"]),
            epoch=int(metadata["epoch"]),
            shard_index=int(metadata["shard_index"]),
            vector_len=int(metadata["vector_length"]),
        )
        root = bytes.fromhex(metadata["payload_root"])
        update_root = bytes.fromhex(metadata["update_root"])
        cohort_hash = bytes.fromhex(metadata["cohort_hash"])
        masked_payload_hash = bytes.fromhex(metadata["masked_payload_hash"])
        stream_hashes = {
            str(peer): bytes.fromhex(digest)
            for peer, digest in metadata["stream_hashes"].items()
        }
        if (
            len(root) != 32
            or len(update_root) != 32
            or len(cohort_hash) != 32
            or len(masked_payload_hash) != 32
            or any(len(digest) != 32 for digest in stream_hashes.values())
            or manifest.root != root
            or tuple(item.hex() for item in manifest.chunk_hashes)
            != tuple(metadata["chunk_hashes"])
            or hashlib.sha256(b"".join(chunks)).digest() != masked_payload_hash
            or len(quantized) != int(metadata["vector_length"])
            or len(salts) != len(quantized)
            or any(len(salt) != 16 for salt in salts)
        ):
            raise ValueError("prepared payload state failed integrity validation")
        return {
            **metadata,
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
        }
