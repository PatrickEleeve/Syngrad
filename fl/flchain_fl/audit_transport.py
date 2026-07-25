"""Selected-only DP audit reveal transport.

The worker keeps reveal material in memory until the chain places the exact
``(worker, task, epoch, shard)`` commitment in ``PendingAudits``.  Only then is
the material published into this private file-backed mailbox.  The auditor
consumes (reads and deletes) the matching file before replaying the on-chain
attestation.

The mailbox directory is intentionally required to be private on POSIX
(``0700``; reveal files are ``0600``).  It should be a dedicated worker/auditor
volume, not a public artifact or log directory.  Writes use a temporary file,
``fsync`` and ``os.replace`` so readers never observe partial JSON.
"""

from __future__ import annotations

from collections.abc import Mapping
import hashlib
import json
import math
import os
from pathlib import Path
import stat
import tempfile
from typing import Any

from .settlement import AuditReveal


_SCHEMA = "flchain-dp-audit-reveal-v1"
#: Cap on one mailbox entry.
#:
#: 16 KiB sufficed while a reveal was only DP material (a seed, a sigma, a
#: few scalars). A P2b transcript opening is structurally larger: `m` audited
#: steps, each carrying `θ_{i-1}`, `optimizer_{i-1}` and `θ_i` plus the batch
#: records and their Merkle paths — `O(m · |θ|)`. At the old cap every PoTT
#: reveal beyond the toy model would have been rejected at publish time, and
#: a reveal that cannot be published is an audit the worker fails.
#:
#: A cap still exists, because the mailbox is written by the party under
#: audit: without one a worker could fill the auditor's disk instead of
#: answering. Override with `FLCHAIN_AUDIT_REVEAL_MAX_BYTES` when the model
#: family needs more — this is a resource bound, not a security boundary.
#:
#: Structural limitation, stated plainly: this transport is a shared
#: FILESYSTEM. It works when worker and auditor share a volume, which is the
#: local/compose topology. A multi-machine deployment needs the reveal to go
#: through the DA layer with only its hash on chain — the shape
#: docs/FLPOW_SECURITY.md S1 calls "preferred for size". Not built here.
_MAX_REVEAL_BYTES = int(
    os.getenv("FLCHAIN_AUDIT_REVEAL_MAX_BYTES", str(64 * 1024 * 1024))
)


class AuditRevealStoreError(ValueError):
    """A reveal mailbox entry is malformed or the mailbox is unsafe."""


class AuditRevealStore:
    """Private, atomic file mailbox keyed by one selected commitment."""

    def __init__(self, directory: str | os.PathLike[str]) -> None:
        raw_directory = os.fspath(directory)
        if not raw_directory.strip():
            raise ValueError("audit reveal directory must not be empty")
        self.directory = Path(raw_directory).absolute()
        if self.directory.is_symlink():
            raise AuditRevealStoreError("audit reveal directory must not be a symlink")
        self.directory.mkdir(mode=0o700, parents=True, exist_ok=True)
        self._validate_directory()

    def publish(
        self,
        worker: str,
        task_id: int,
        epoch: int,
        shard_index: int,
        reveal: AuditReveal | Mapping[str, Any],
    ) -> Path:
        """Atomically publish reveal material for an already-selected audit."""
        key = _normalize_key(worker, task_id, epoch, shard_index)
        material = _normalize_reveal(reveal)
        payload = {
            "schema": _SCHEMA,
            "key": {
                "worker": key[0],
                "task_id": key[1],
                "epoch": key[2],
                "shard_index": key[3],
            },
            "reveal": {
                "dp_noise_seed": material.dp_noise_seed.hex(),
                "dp_sigma": material.dp_sigma,
                "local_entropy": material.local_entropy.hex(),
                "chain_beacon": material.chain_beacon.hex(),
                "beacon_block": material.beacon_block,
                "dp_vrf_pre_output": material.dp_vrf_pre_output.hex(),
                "dp_vrf_proof": material.dp_vrf_proof.hex(),
            },
        }
        encoded = json.dumps(
            payload,
            sort_keys=True,
            separators=(",", ":"),
            allow_nan=False,
        ).encode("utf-8")
        if len(encoded) > _MAX_REVEAL_BYTES:
            raise AuditRevealStoreError("audit reveal entry exceeds size limit")

        destination = self._entry_path(*key)
        descriptor, temporary_name = tempfile.mkstemp(
            dir=self.directory,
            prefix=".audit-reveal-",
            suffix=".tmp",
        )
        try:
            if hasattr(os, "fchmod"):
                os.fchmod(descriptor, 0o600)
            with os.fdopen(descriptor, "wb") as handle:
                descriptor = -1
                handle.write(encoded)
                handle.flush()
                os.fsync(handle.fileno())
            os.replace(temporary_name, destination)
            if os.name == "posix":
                os.chmod(destination, 0o600)
            self._fsync_directory()
        finally:
            if descriptor >= 0:
                os.close(descriptor)
            try:
                os.unlink(temporary_name)
            except FileNotFoundError:
                pass
        return destination

    def peek(
        self,
        worker: str,
        task_id: int,
        epoch: int,
        shard_index: int,
    ) -> AuditReveal | None:
        """Read the mailbox entry WITHOUT deleting it; ``None`` if absent.

        Required by any committee larger than one. `consume` unlinks, so the
        first member to poll deletes the entry and every other member then
        sees ``None`` and votes FAIL — on a 7-member committee that is 6
        spurious failures, which clears the ceil(2c/3) threshold and slashes
        an HONEST worker. The per-verifier daemon must use this; `consume`
        remains for the legacy single-operator loop, which owns the mailbox.
        """
        return self._read_entry(worker, task_id, epoch, shard_index, delete=False)

    def consume(
        self,
        worker: str,
        task_id: int,
        epoch: int,
        shard_index: int,
    ) -> AuditReveal | None:
        """Read and delete the exact mailbox entry, returning ``None`` if absent.

        A successfully read entry is deleted even when its JSON is malformed,
        preventing a poisoned file from being retried forever.  Validation
        errors are still raised so the operator can log and withhold a vote.

        DESTRUCTIVE — safe only where exactly ONE reader exists. A sampled
        committee must use `peek` instead.
        """
        return self._read_entry(worker, task_id, epoch, shard_index, delete=True)

    def _read_entry(
        self,
        worker: str,
        task_id: int,
        epoch: int,
        shard_index: int,
        *,
        delete: bool,
    ) -> AuditReveal | None:
        key = _normalize_key(worker, task_id, epoch, shard_index)
        path = self._entry_path(*key)
        flags = os.O_RDONLY
        if hasattr(os, "O_NOFOLLOW"):
            flags |= os.O_NOFOLLOW
        try:
            descriptor = os.open(path, flags)
        except FileNotFoundError:
            return None

        try:
            with os.fdopen(descriptor, "rb") as handle:
                encoded = handle.read(_MAX_REVEAL_BYTES + 1)
        finally:
            if delete:
                try:
                    path.unlink()
                    self._fsync_directory()
                except FileNotFoundError:
                    pass

        if len(encoded) > _MAX_REVEAL_BYTES:
            raise AuditRevealStoreError("audit reveal entry exceeds size limit")
        try:
            payload = json.loads(encoded.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise AuditRevealStoreError("audit reveal entry is not valid JSON") from exc
        if not isinstance(payload, dict) or payload.get("schema") != _SCHEMA:
            raise AuditRevealStoreError("unsupported audit reveal schema")
        stored_key = payload.get("key")
        if not isinstance(stored_key, dict):
            raise AuditRevealStoreError("audit reveal key is missing")
        try:
            decoded_key = _normalize_key(
                stored_key["worker"],
                stored_key["task_id"],
                stored_key["epoch"],
                stored_key["shard_index"],
            )
        except (KeyError, TypeError, ValueError) as exc:
            raise AuditRevealStoreError("audit reveal key is malformed") from exc
        if decoded_key != key:
            raise AuditRevealStoreError("audit reveal key does not match mailbox path")
        material = payload.get("reveal")
        if not isinstance(material, dict):
            raise AuditRevealStoreError("audit reveal material is missing")
        return _normalize_reveal(material)

    def _entry_path(self, worker: str, task_id: int, epoch: int, shard_index: int) -> Path:
        digest = hashlib.sha256(
            b"FLCHAIN-DP-AUDIT-REVEAL-PATH-V1\x00"
            + worker.encode("utf-8")
            + b"\x00"
            + task_id.to_bytes(8, "big")
            + epoch.to_bytes(8, "big")
            + shard_index.to_bytes(4, "big")
        ).hexdigest()
        return self.directory / f"reveal-{digest}.json"

    def _validate_directory(self) -> None:
        info = self.directory.lstat()
        if stat.S_ISLNK(info.st_mode) or not stat.S_ISDIR(info.st_mode):
            raise AuditRevealStoreError("audit reveal path must be a real directory")
        if os.name != "posix":
            return
        if hasattr(os, "geteuid") and info.st_uid != os.geteuid():
            raise AuditRevealStoreError("audit reveal directory must be owned by this user")
        if stat.S_IMODE(info.st_mode) & 0o077:
            raise AuditRevealStoreError("audit reveal directory permissions must be 0700 or stricter")

    def _fsync_directory(self) -> None:
        if os.name != "posix":
            return
        descriptor = os.open(self.directory, os.O_RDONLY)
        try:
            os.fsync(descriptor)
        finally:
            os.close(descriptor)


def _normalize_key(
    worker: Any,
    task_id: Any,
    epoch: Any,
    shard_index: Any,
) -> tuple[str, int, int, int]:
    worker_value = str(worker)
    if not worker_value or len(worker_value.encode("utf-8")) > 512:
        raise ValueError("audit worker identity must contain 1..512 UTF-8 bytes")
    values = (int(task_id), int(epoch), int(shard_index))
    limits = ((1 << 64) - 1, (1 << 64) - 1, (1 << 32) - 1)
    if any(value < 0 or value > limit for value, limit in zip(values, limits, strict=True)):
        raise ValueError("audit key integers are out of range")
    return worker_value, values[0], values[1], values[2]


def _normalize_reveal(reveal: AuditReveal | Mapping[str, Any]) -> AuditReveal:
    def field(name: str) -> Any:
        if isinstance(reveal, Mapping):
            try:
                return reveal[name]
            except KeyError as exc:
                raise AuditRevealStoreError(f"audit reveal field {name!r} is missing") from exc
        return getattr(reveal, name)

    sigma = float(field("dp_sigma"))
    if not math.isfinite(sigma) or sigma <= 0:
        raise AuditRevealStoreError("dp_sigma must be finite and positive")
    beacon_block = int(field("beacon_block"))
    if beacon_block < 0 or beacon_block > (1 << 64) - 1:
        raise AuditRevealStoreError("beacon_block is out of range")
    return AuditReveal(
        dp_noise_seed=_bytes32(field("dp_noise_seed"), "dp_noise_seed"),
        dp_sigma=sigma,
        local_entropy=_bytes32(field("local_entropy"), "local_entropy"),
        chain_beacon=_bytes32(field("chain_beacon"), "chain_beacon"),
        beacon_block=beacon_block,
        dp_vrf_pre_output=_bytes32(
            field("dp_vrf_pre_output"), "dp_vrf_pre_output"
        ),
        dp_vrf_proof=_bytes_exact(field("dp_vrf_proof"), "dp_vrf_proof", 64),
    )


def _bytes32(value: Any, name: str) -> bytes:
    return _bytes_exact(value, name, 32)


def _bytes_exact(value: Any, name: str, length: int) -> bytes:
    if isinstance(value, str):
        encoded = value[2:] if value.startswith("0x") else value
        try:
            raw = bytes.fromhex(encoded)
        except ValueError as exc:
            raise AuditRevealStoreError(f"{name} must be {length}-byte hex") from exc
    else:
        try:
            raw = bytes(value)
        except (TypeError, ValueError) as exc:
            raise AuditRevealStoreError(f"{name} must be exactly {length} bytes") from exc
    if len(raw) != length:
        raise AuditRevealStoreError(f"{name} must be exactly {length} bytes")
    return raw
