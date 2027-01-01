"""Selected-only DP audit reveal transport.

The worker keeps reveal material in memory until the chain places the exact
``(worker, task, epoch, shard)`` commitment in ``PendingAudits``.  Only then is
the material published into this private file-backed mailbox. Production
verifier committees peek the worker-authenticated file without deleting it.
The operator deletes it only after the chain's vote/challenge lifecycle is
terminal; the legacy one-reader development resolver may consume it earlier.

The mailbox directory is intentionally required to be private on POSIX
(``0700``; reveal files are ``0600``).  It should be a dedicated worker/auditor
volume, not a public artifact or log directory.  Writes use a temporary file,
``fsync`` and ``os.replace`` so readers never observe partial JSON.
"""

from __future__ import annotations

import hashlib
import json
import math
import os
import stat
import tempfile
from collections.abc import Callable, Mapping
from pathlib import Path
from typing import Any

from .settlement import AuditReveal

AuditRevealKey = tuple[str, int, int, int]
AuditRevealSigner = Callable[[bytes], bytes]
AuditRevealVerifier = Callable[[str, bytes, bytes], bool]

__all__ = [
    "MAX_AUDIT_REVEAL_BYTES",
    "AuditRevealConflictError",
    "AuditRevealKey",
    "AuditRevealSigner",
    "AuditRevealStore",
    "AuditRevealStoreError",
    "AuditRevealVerifier",
    "audit_reveal_entry_name",
    "canonical_json_bytes",
    "decode_audit_reveal_envelope",
    "encode_audit_reveal_envelope",
    "load_bounded_audit_reveal_payload",
    "normalize_audit_reveal_key",
]

_SCHEMA = "flchain-dp-audit-reveal-v2"
_LEGACY_SCHEMA = "flchain-dp-audit-reveal-v1"
_SIGNATURE_DOMAIN = b"FLCHAIN-AUDIT-REVEAL-ENVELOPE-V1\x00"
_VALUE_TYPE_KEY = "__flchain_audit_value_v1__"
_ESCAPED_MAPPING = "mapping"
_TENSOR_VALUE = "tensor"
_BYTES_VALUE = "bytes"
#: Cap on one mailbox entry.
#:
#: 16 KiB sufficed while a reveal was only DP material (a seed, a sigma, a
#: few scalars). A P2b transcript opening is structurally larger: `m` audited
#: steps, each carrying `θ_{i-1}`, `optimizer_{i-1}` and `θ_i` plus the batch
#: records and their Merkle paths — `O(m · |θ|)`. At the old cap every PoTT
#: reveal beyond the toy model would have been rejected at publish time. An
#: unavailable reveal makes the committee abstain and the audit inconclusive;
#: it is never converted into an infrastructure-induced worker FAIL.
#:
#: A cap still exists, because the mailbox is written by the party under
#: audit: without one a worker could fill the auditor's disk instead of
#: answering. Override with `FLCHAIN_AUDIT_REVEAL_MAX_BYTES` when the model
#: family needs more — this is a resource bound, not a security boundary.
#:
#: ``AuditRevealStore`` below is the shared-filesystem rehearsal adapter. The
#: production remote adapter in ``audit_object_store`` applies this same bound
#: to chain-anchored exact bytes in a role-scoped S3 namespace.
MAX_AUDIT_REVEAL_BYTES = int(
    os.getenv("FLCHAIN_AUDIT_REVEAL_MAX_BYTES", str(64 * 1024 * 1024))
)
# Private compatibility name retained for tests and resource-limit monkeypatches.
_MAX_REVEAL_BYTES = MAX_AUDIT_REVEAL_BYTES
# A signed worker is still an untrusted input producer. Byte size alone is
# not a memory bound for JSON: a compact list of small numbers expands into
# millions of Python objects before torch copies it. These structural caps
# are sized for the production demo/mnist-cnn profiles while keeping a
# 512 MiB verifier container away from deterministic OOM.
_MAX_JSON_SEPARATORS = 2_100_000
_MAX_TRANSPORT_NODES = 2_100_000
_MAX_TENSOR_ELEMENTS = 2_000_000
_MAX_TRANSPORT_DEPTH = 32
_MAX_MAPPING_ENTRIES = 100_000
_MAX_TENSOR_RANK = 8
# JSON's on-disk byte cap is not a verifier-memory cap.  In particular, one
# large string may become a wide Python unicode object, and tagged hex values
# allocate a second decoded buffer.  Keep both the individual and aggregate
# forms bounded.  Mapping keys have a tighter bound because they are copied
# into every decoded dictionary (including escaped mappings).
_MAX_STRING_UTF8_BYTES = 4 * 1024 * 1024
_MAX_TOTAL_UTF8_BYTES = 16 * 1024 * 1024
_MAX_MAPPING_KEY_UTF8_BYTES = 4 * 1024
_MAX_TOTAL_MAPPING_KEY_UTF8_BYTES = 4 * 1024 * 1024
_MAX_DECODED_BYTES_VALUE = 2 * 1024 * 1024
_MAX_TOTAL_DECODED_BYTES = 8 * 1024 * 1024
_ALLOWED_TENSOR_DTYPES = {
    "bfloat16",
    "bool",
    "float16",
    "float32",
    "float64",
    "int8",
    "int16",
    "int32",
    "int64",
    "uint8",
}


class AuditRevealStoreError(ValueError):
    """A reveal mailbox entry is malformed or the mailbox is unsafe."""


class AuditRevealConflictError(AuditRevealStoreError):
    """A write-once entry already contains different encoded bytes."""


def canonical_json_bytes(payload: Mapping[str, Any]) -> bytes:
    """Serialize a mapping with the audit transport's bounded JSON contract."""
    if not isinstance(payload, Mapping):
        raise AuditRevealStoreError("audit reveal payload must be a mapping")
    try:
        _validate_transport_tree(payload)
        encoded = json.dumps(
            payload,
            sort_keys=True,
            separators=(",", ":"),
            allow_nan=False,
        ).encode("utf-8")
    except (MemoryError, RecursionError, TypeError, ValueError) as exc:
        raise AuditRevealStoreError(
            "audit reveal exceeds transport resource limits"
        ) from exc
    if len(encoded) > _MAX_REVEAL_BYTES:
        raise AuditRevealStoreError("audit reveal entry exceeds size limit")
    return encoded


def _reject_duplicate_json_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    decoded: dict[str, Any] = {}
    for key, value in pairs:
        if key in decoded:
            raise ValueError(f"duplicate JSON key {key!r}")
        decoded[key] = value
    return decoded


def load_bounded_audit_reveal_payload(
    encoded: bytes | bytearray | memoryview,
) -> dict[str, Any]:
    """Load one schema-neutral JSON object under all reveal resource caps."""
    if not isinstance(encoded, (bytes, bytearray, memoryview)):
        raise AuditRevealStoreError("audit reveal entry must be bytes")
    size = encoded.nbytes if isinstance(encoded, memoryview) else len(encoded)
    if size > _MAX_REVEAL_BYTES:
        raise AuditRevealStoreError("audit reveal entry exceeds size limit")
    raw = bytes(encoded)
    try:
        _validate_json_resource_shape(raw)
        # The pre-scan above accounts UTF-8 bytes. Decode explicitly so
        # json.loads cannot auto-detect UTF-16/32 and bypass that budget.
        payload = json.loads(
            raw.decode("utf-8"),
            object_pairs_hook=_reject_duplicate_json_keys,
        )
        _validate_transport_tree(payload)
    except (
        UnicodeDecodeError,
        json.JSONDecodeError,
        MemoryError,
        RecursionError,
        TypeError,
        ValueError,
    ) as exc:
        raise AuditRevealStoreError("audit reveal entry is not valid JSON") from exc
    if not isinstance(payload, dict):
        raise AuditRevealStoreError("audit reveal payload must be a JSON object")
    return payload


def _encode_reveal_material(
    reveal: AuditReveal | Mapping[str, Any],
) -> dict[str, Any]:
    """Normalize reveal material into its bounded JSON-serializable dict."""
    material = _normalize_reveal(reveal)
    encoded_material: dict[str, Any] = {
        "dp_noise_seed": material.dp_noise_seed.hex(),
        "dp_sigma": material.dp_sigma,
        "local_entropy": material.local_entropy.hex(),
        "chain_beacon": material.chain_beacon.hex(),
        "beacon_block": material.beacon_block,
        "dp_vrf_pre_output": material.dp_vrf_pre_output.hex(),
        "dp_vrf_proof": material.dp_vrf_proof.hex(),
    }
    if material.transcript is not None:
        encoded_material["transcript"] = _encode_transport_value(material.transcript)
    return encoded_material


def encode_audit_reveal_envelope(
    worker: str,
    task_id: int,
    epoch: int,
    shard_index: int,
    reveal: AuditReveal | Mapping[str, Any],
    *,
    signer: AuditRevealSigner | None = None,
    require_auth: bool = False,
) -> bytes:
    """Encode the existing canonical v2 reveal envelope.

    This is the one transport codec shared by filesystem and remote stores.
    Keeping it here preserves the protocol-3/v2 JSON and signature preimage;
    storage adapters must not grow their own subtly different encoding.
    """
    key = normalize_audit_reveal_key(worker, task_id, epoch, shard_index)
    payload = {
        "schema": _SCHEMA,
        "key": {
            "worker": key[0],
            "task_id": key[1],
            "epoch": key[2],
            "shard_index": key[3],
        },
        "reveal": _encode_reveal_material(reveal),
    }
    try:
        _validate_transport_tree(payload)
    except (MemoryError, RecursionError, TypeError, ValueError) as exc:
        raise AuditRevealStoreError(
            "audit reveal exceeds transport resource limits"
        ) from exc
    if signer is not None:
        signature = bytes(signer(_signature_message(payload)))
        if len(signature) != 64:
            raise AuditRevealStoreError(
                "audit reveal signer must return a 64-byte signature"
            )
        payload["auth"] = {
            "scheme": "substrate-sr25519",
            "signature": signature.hex(),
        }
    elif require_auth:
        raise AuditRevealStoreError(
            "authenticated audit reveal publication requires a signer"
        )
    return canonical_json_bytes(payload)


def decode_audit_reveal_envelope(
    encoded: bytes | bytearray | memoryview,
    worker: str,
    task_id: int,
    epoch: int,
    shard_index: int,
    *,
    verifier: AuditRevealVerifier | None = None,
    require_auth: bool = False,
) -> AuditReveal:
    """Decode one bounded envelope and bind it to the requested entry key."""
    key = normalize_audit_reveal_key(worker, task_id, epoch, shard_index)
    payload = _load_audit_reveal_payload(encoded)
    return _decode_audit_reveal_payload(
        payload,
        key,
        verifier=verifier,
        require_auth=require_auth,
    )


def audit_reveal_entry_name(
    worker: str,
    task_id: int,
    epoch: int,
    shard_index: int,
) -> str:
    """Return the stable v1 mailbox filename for one normalized audit key."""
    key = normalize_audit_reveal_key(worker, task_id, epoch, shard_index)
    digest = hashlib.sha256(
        b"FLCHAIN-DP-AUDIT-REVEAL-PATH-V1\x00"
        + key[0].encode("utf-8")
        + b"\x00"
        + key[1].to_bytes(8, "big")
        + key[2].to_bytes(8, "big")
        + key[3].to_bytes(4, "big")
    ).hexdigest()
    return f"reveal-{digest}.json"


class AuditRevealStore:
    """Private, atomic file mailbox keyed by one selected commitment."""

    def __init__(
        self,
        directory: str | os.PathLike[str],
        *,
        signer: Callable[[bytes], bytes] | None = None,
        verifier: Callable[[str, bytes, bytes], bool] | None = None,
        require_auth: bool = False,
    ) -> None:
        raw_directory = os.fspath(directory)
        if not raw_directory.strip():
            raise ValueError("audit reveal directory must not be empty")
        self.directory = Path(raw_directory).absolute()
        self._signer = signer
        self._verifier = verifier
        self._require_auth = bool(require_auth)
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
        key = normalize_audit_reveal_key(worker, task_id, epoch, shard_index)
        encoded = encode_audit_reveal_envelope(
            *key,
            reveal,
            signer=self._signer,
            require_auth=self._require_auth,
        )
        return self.publish_encoded(*key, encoded)

    def publish_encoded(
        self,
        worker: str,
        task_id: int,
        epoch: int,
        shard_index: int,
        encoded: bytes | bytearray | memoryview,
    ) -> Path:
        """Atomically create one bounded JSON entry without overwriting it.

        The method is schema-neutral so a versioned outer codec can share the
        same local and S3 repository interface. Exact-byte retries succeed;
        different bytes at the occupied audit key are an explicit conflict.
        """
        key = normalize_audit_reveal_key(worker, task_id, epoch, shard_index)
        if not isinstance(encoded, (bytes, bytearray, memoryview)):
            raise AuditRevealStoreError("audit reveal entry must be bytes")
        size = encoded.nbytes if isinstance(encoded, memoryview) else len(encoded)
        if size > _MAX_REVEAL_BYTES:
            raise AuditRevealStoreError("audit reveal entry exceeds size limit")
        raw = bytes(encoded)
        load_bounded_audit_reveal_payload(raw)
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
                handle.write(raw)
                handle.flush()
                os.fsync(handle.fileno())
            for _attempt in range(2):
                try:
                    os.link(temporary_name, destination)
                except FileExistsError:
                    existing = self._read_encoded(*key, delete=False)
                    if existing is None:
                        continue
                    if existing == raw:
                        return destination
                    raise AuditRevealConflictError(
                        "immutable audit reveal key already contains different bytes"
                    )
                else:
                    if os.name == "posix":
                        os.chmod(destination, 0o600)
                    self._fsync_directory()
                    return destination
            raise AuditRevealStoreError(
                "audit reveal entry changed during write-once publication"
            )
        finally:
            if descriptor >= 0:
                os.close(descriptor)
            try:
                os.unlink(temporary_name)
            except FileNotFoundError:
                pass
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
        key = normalize_audit_reveal_key(worker, task_id, epoch, shard_index)
        encoded = self.peek_encoded(*key)
        if encoded is None:
            return None
        return decode_audit_reveal_envelope(
            encoded,
            *key,
            verifier=self._verifier,
            require_auth=self._require_auth,
        )

    def peek_encoded(
        self,
        worker: str,
        task_id: int,
        epoch: int,
        shard_index: int,
    ) -> bytes | None:
        """Read exact bounded JSON bytes without decoding a versioned codec."""
        key = normalize_audit_reveal_key(worker, task_id, epoch, shard_index)
        return self._read_encoded(*key, delete=False)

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

    def delete(
        self,
        worker: str,
        task_id: int,
        epoch: int,
        shard_index: int,
    ) -> bool:
        """Delete a terminal entry without parsing attacker-controlled data.

        Committee readers must never call this. The operator janitor calls it
        only after the chain proves the vote/challenge lifecycle is terminal.
        """
        key = normalize_audit_reveal_key(worker, task_id, epoch, shard_index)
        path = self._entry_path(*key)
        try:
            path.unlink()
        except FileNotFoundError:
            return False
        self._fsync_directory()
        return True

    def _read_entry(
        self,
        worker: str,
        task_id: int,
        epoch: int,
        shard_index: int,
        *,
        delete: bool,
    ) -> AuditReveal | None:
        key = normalize_audit_reveal_key(worker, task_id, epoch, shard_index)
        encoded = self._read_encoded(*key, delete=delete)
        if encoded is None:
            return None
        return decode_audit_reveal_envelope(
            encoded,
            *key,
            verifier=self._verifier,
            require_auth=self._require_auth,
        )

    def _read_encoded(
        self,
        worker: str,
        task_id: int,
        epoch: int,
        shard_index: int,
        *,
        delete: bool,
    ) -> bytes | None:
        key = normalize_audit_reveal_key(worker, task_id, epoch, shard_index)
        path = self._entry_path(*key)
        flags = os.O_RDONLY | getattr(os, "O_BINARY", 0)
        if hasattr(os, "O_NOFOLLOW"):
            flags |= os.O_NOFOLLOW
        if hasattr(os, "O_CLOEXEC"):
            flags |= os.O_CLOEXEC
        try:
            descriptor = os.open(path, flags)
        except FileNotFoundError:
            return None

        read_ok = False
        try:
            info = os.fstat(descriptor)
            if not stat.S_ISREG(info.st_mode):
                raise AuditRevealStoreError("audit reveal entry must be a regular file")
            with os.fdopen(descriptor, "rb") as handle:
                descriptor = -1
                encoded = handle.read(_MAX_REVEAL_BYTES + 1)
            read_ok = True
        finally:
            if descriptor >= 0:
                os.close(descriptor)
            if delete and read_ok:
                try:
                    path.unlink()
                    self._fsync_directory()
                except FileNotFoundError:
                    pass
        load_bounded_audit_reveal_payload(encoded)
        return encoded

    def _entry_path(
        self, worker: str, task_id: int, epoch: int, shard_index: int
    ) -> Path:
        return self.directory / audit_reveal_entry_name(
            worker, task_id, epoch, shard_index
        )

    def _validate_directory(self) -> None:
        info = self.directory.lstat()
        if stat.S_ISLNK(info.st_mode) or not stat.S_ISDIR(info.st_mode):
            raise AuditRevealStoreError("audit reveal path must be a real directory")
        if os.name != "posix":
            return
        if hasattr(os, "geteuid") and info.st_uid != os.geteuid():
            raise AuditRevealStoreError(
                "audit reveal directory must be owned by this user"
            )
        if stat.S_IMODE(info.st_mode) & 0o077:
            raise AuditRevealStoreError(
                "audit reveal directory permissions must be 0700 or stricter"
            )

    def _fsync_directory(self) -> None:
        if os.name != "posix":
            return
        descriptor = os.open(self.directory, os.O_RDONLY)
        try:
            os.fsync(descriptor)
        finally:
            os.close(descriptor)


def _load_audit_reveal_payload(
    encoded: bytes | bytearray | memoryview,
) -> dict[str, Any]:
    payload = load_bounded_audit_reveal_payload(encoded)
    if payload.get("schema") not in {
        _SCHEMA,
        _LEGACY_SCHEMA,
    }:
        raise AuditRevealStoreError("unsupported audit reveal schema")
    return payload


def _decode_audit_reveal_payload(
    payload: dict[str, Any],
    key: AuditRevealKey,
    *,
    verifier: AuditRevealVerifier | None,
    require_auth: bool,
) -> AuditReveal:
    if require_auth and payload.get("schema") != _SCHEMA:
        raise AuditRevealStoreError(
            "authenticated production audit reveals require the v2 schema"
        )
    stored_key = payload.get("key")
    if not isinstance(stored_key, dict):
        raise AuditRevealStoreError("audit reveal key is missing")
    try:
        decoded_key = normalize_audit_reveal_key(
            stored_key["worker"],
            stored_key["task_id"],
            stored_key["epoch"],
            stored_key["shard_index"],
        )
    except (KeyError, TypeError, ValueError) as exc:
        raise AuditRevealStoreError("audit reveal key is malformed") from exc
    if decoded_key != key:
        raise AuditRevealStoreError("audit reveal key does not match mailbox path")
    auth = payload.get("auth")
    if auth is None:
        if require_auth:
            raise AuditRevealStoreError(
                "audit reveal is missing worker authentication"
            )
    else:
        if (
            not isinstance(auth, dict)
            or auth.get("scheme") != "substrate-sr25519"
            or not isinstance(auth.get("signature"), str)
        ):
            raise AuditRevealStoreError("audit reveal authentication is malformed")
        if verifier is None:
            if require_auth:
                raise AuditRevealStoreError(
                    "audit reveal authentication has no verifier"
                )
        else:
            unsigned = dict(payload)
            unsigned.pop("auth", None)
            try:
                signature = _bytes_exact(
                    auth["signature"], "audit reveal signature", 64
                )
                authentic = verifier(
                    key[0], _signature_message(unsigned), signature
                )
            except (TypeError, ValueError) as exc:
                raise AuditRevealStoreError(
                    "audit reveal authentication is malformed"
                ) from exc
            if not authentic:
                raise AuditRevealStoreError(
                    "audit reveal worker signature is invalid"
                )
    material = payload.get("reveal")
    if not isinstance(material, dict):
        raise AuditRevealStoreError("audit reveal material is missing")
    if "transcript" in material:
        material = dict(material)
        try:
            material["transcript"] = _decode_transport_value(material["transcript"])
        except (
            TypeError,
            ValueError,
            ImportError,
            MemoryError,
            RecursionError,
        ) as exc:
            raise AuditRevealStoreError(
                "audit reveal transcript encoding is malformed"
            ) from exc
    try:
        return _normalize_reveal(material, transcript_is_normalized=True)
    except AuditRevealStoreError:
        raise
    except (MemoryError, RecursionError, TypeError, ValueError) as exc:
        raise AuditRevealStoreError("audit reveal material is malformed") from exc


def _signature_message(payload: Mapping[str, Any]) -> bytes:
    """Canonical worker-authentication preimage for one v2 mailbox envelope."""
    return _SIGNATURE_DOMAIN + json.dumps(
        payload,
        sort_keys=True,
        separators=(",", ":"),
        allow_nan=False,
    ).encode("utf-8")


class _TransportResourceBudget:
    """Allocation-relevant counters shared by publishers and readers."""

    def __init__(self) -> None:
        self.nodes = 0
        self.tensor_elements = 0
        self.utf8_bytes = 0
        self.mapping_key_utf8_bytes = 0
        self.decoded_bytes = 0

    def add_node(self, depth: int) -> None:
        self.nodes += 1
        if self.nodes > _MAX_TRANSPORT_NODES:
            raise ValueError("audit reveal contains too many decoded values")
        if depth > _MAX_TRANSPORT_DEPTH:
            raise ValueError("audit reveal nesting exceeds the depth limit")

    def add_string(self, value: str, *, mapping_key: bool = False) -> None:
        self.add_utf8_size(_utf8_size(value), mapping_key=mapping_key)

    def add_utf8_size(self, size: int, *, mapping_key: bool = False) -> None:
        if size > _MAX_STRING_UTF8_BYTES:
            raise ValueError("audit reveal string exceeds the UTF-8 byte limit")
        self.utf8_bytes += size
        if self.utf8_bytes > _MAX_TOTAL_UTF8_BYTES:
            raise ValueError("audit reveal strings exceed the total UTF-8 byte limit")
        if mapping_key:
            if size > _MAX_MAPPING_KEY_UTF8_BYTES:
                raise ValueError(
                    "audit reveal mapping key exceeds the UTF-8 byte limit"
                )
            self.mapping_key_utf8_bytes += size
            if self.mapping_key_utf8_bytes > _MAX_TOTAL_MAPPING_KEY_UTF8_BYTES:
                raise ValueError(
                    "audit reveal mapping keys exceed the total UTF-8 byte limit"
                )

    def add_decoded_bytes(self, size: int) -> None:
        if size > _MAX_DECODED_BYTES_VALUE:
            raise ValueError("audit reveal byte value exceeds the decoded byte limit")
        self.decoded_bytes += size
        if self.decoded_bytes > _MAX_TOTAL_DECODED_BYTES:
            raise ValueError(
                "audit reveal byte values exceed the total decoded byte limit"
            )

    def add_tensor(self, elements: int) -> None:
        if elements > _MAX_TENSOR_ELEMENTS:
            raise ValueError("transcript tensor allocation exceeds the limit")
        self.tensor_elements += elements
        if self.tensor_elements > _MAX_TENSOR_ELEMENTS:
            raise ValueError("transcript tensors exceed the total element limit")


def _utf8_size(value: str) -> int:
    """Return the exact UTF-8 size without allocating another large string."""
    size = 0
    for character in value:
        codepoint = ord(character)
        if codepoint <= 0x7F:
            size += 1
        elif codepoint <= 0x7FF:
            size += 2
        elif 0xD800 <= codepoint <= 0xDFFF:
            raise ValueError("audit reveal string contains an unpaired surrogate")
        elif codepoint <= 0xFFFF:
            size += 3
        else:
            size += 4
    return size


def _json_hex_code_unit(encoded: bytes, offset: int) -> int:
    digits = encoded[offset : offset + 4]
    if len(digits) != 4 or any(not _is_ascii_hex(byte) for byte in digits):
        raise ValueError("audit reveal JSON unicode escape is malformed")
    return int(digits, 16)


def _scan_json_string(encoded: bytes, offset: int) -> tuple[int, int]:
    """Scan one JSON string and return (decoded UTF-8 size, next offset)."""
    utf8_bytes = 0
    while offset < len(encoded):
        byte = encoded[offset]
        if byte == 0x22:  # quote
            return utf8_bytes, offset + 1
        if byte < 0x20:
            raise ValueError("audit reveal JSON string contains a control byte")
        if byte != 0x5C:  # backslash; raw UTF-8 has identical byte length
            utf8_bytes += 1
            if utf8_bytes > _MAX_STRING_UTF8_BYTES:
                raise ValueError(
                    "audit reveal JSON string exceeds the UTF-8 byte limit"
                )
            offset += 1
            continue
        if offset + 1 >= len(encoded):
            raise ValueError("audit reveal JSON escape is truncated")
        escape = encoded[offset + 1]
        if escape in b'"\\/bfnrt':
            utf8_bytes += 1
            offset += 2
        elif escape == 0x75:  # u
            codepoint = _json_hex_code_unit(encoded, offset + 2)
            offset += 6
            if 0xD800 <= codepoint <= 0xDBFF:
                if encoded[offset : offset + 2] != b"\\u":
                    raise ValueError("audit reveal JSON surrogate pair is malformed")
                low = _json_hex_code_unit(encoded, offset + 2)
                if not 0xDC00 <= low <= 0xDFFF:
                    raise ValueError("audit reveal JSON surrogate pair is malformed")
                utf8_bytes += 4
                offset += 6
            elif 0xDC00 <= codepoint <= 0xDFFF:
                raise ValueError("audit reveal JSON surrogate pair is malformed")
            elif codepoint <= 0x7F:
                utf8_bytes += 1
            elif codepoint <= 0x7FF:
                utf8_bytes += 2
            else:
                utf8_bytes += 3
        else:
            raise ValueError("audit reveal JSON escape is malformed")
        if utf8_bytes > _MAX_STRING_UTF8_BYTES:
            raise ValueError("audit reveal JSON string exceeds the UTF-8 byte limit")
    raise ValueError("audit reveal JSON string is unterminated")


def _validate_json_resource_shape(encoded: bytes) -> None:
    """Reject deep, dense, or string-heavy JSON before ``json.loads``."""
    depth = 0
    separators = 0
    offset = 0
    budget = _TransportResourceBudget()
    while offset < len(encoded):
        byte = encoded[offset]
        if byte == 0x22:
            string_size, offset = _scan_json_string(encoded, offset + 1)
            budget.add_utf8_size(string_size)
            continue
        if byte in (0x5B, 0x7B):  # [ {
            depth += 1
            if depth > _MAX_TRANSPORT_DEPTH:
                raise ValueError("audit reveal JSON nesting exceeds the depth limit")
        elif byte in (0x5D, 0x7D):  # ] }
            depth -= 1
            if depth < 0:
                raise ValueError("audit reveal JSON delimiters are malformed")
        elif byte in (0x2C, 0x3A):  # comma / colon
            separators += 1
            if separators > _MAX_JSON_SEPARATORS:
                raise ValueError("audit reveal JSON contains too many values")
        offset += 1
    if depth != 0:
        raise ValueError("audit reveal JSON delimiters are malformed")


def _validate_transport_tree(root: Any) -> None:
    """Precisely bound strings, keys, byte buffers, nodes and tensors."""
    budget = _TransportResourceBudget()

    def visit(value: Any, depth: int, *, mapping_key: bool = False) -> None:
        budget.add_node(depth)
        if value is None or isinstance(value, (bool, int)):
            return
        if isinstance(value, str):
            budget.add_string(value, mapping_key=mapping_key)
            return
        if isinstance(value, float):
            if not math.isfinite(value):
                raise ValueError("audit reveal contains a non-finite number")
            return
        if isinstance(value, list):
            if len(value) > _MAX_TRANSPORT_NODES:
                raise ValueError("audit reveal list exceeds the item limit")
            for item in value:
                visit(item, depth + 1)
            return
        if not isinstance(value, dict):
            raise TypeError("audit reveal contains an unsupported JSON value")
        if len(value) > _MAX_MAPPING_ENTRIES or any(
            not isinstance(key, str) for key in value
        ):
            raise ValueError("audit reveal mapping is too large or malformed")
        for key in value:
            visit(key, depth + 1, mapping_key=True)

        kind = value.get(_VALUE_TYPE_KEY)
        if kind == _ESCAPED_MAPPING:
            if set(value) != {_VALUE_TYPE_KEY, "items"}:
                raise ValueError("escaped transcript mapping is malformed")
            items = value["items"]
            if not isinstance(items, list) or len(items) > _MAX_MAPPING_ENTRIES:
                raise ValueError("escaped transcript mapping is malformed")
            visit(kind, depth + 1)
            budget.add_node(depth + 1)  # the items list
            seen: set[str] = set()
            for entry in items:
                budget.add_node(depth + 2)  # the [key, value] pair
                if (
                    not isinstance(entry, list)
                    or len(entry) != 2
                    or not isinstance(entry[0], str)
                    or entry[0] in seen
                ):
                    raise ValueError("escaped transcript mapping entry is malformed")
                seen.add(entry[0])
                visit(entry[0], depth + 3, mapping_key=True)
                visit(entry[1], depth + 3)
            return
        if kind == _BYTES_VALUE:
            if set(value) != {_VALUE_TYPE_KEY, "hex"}:
                raise ValueError("transcript byte envelope is malformed")
            hex_value = value["hex"]
            decoded_size = _validated_hex_size(hex_value)
            budget.add_decoded_bytes(decoded_size)
        elif kind == _TENSOR_VALUE:
            if set(value) != {_VALUE_TYPE_KEY, "dtype", "shape", "values"}:
                raise ValueError("transcript tensor envelope is malformed")
            dtype_value = value["dtype"]
            if not isinstance(dtype_value, str):
                raise ValueError("transcript tensor dtype is malformed")
            dtype_name = dtype_value.removeprefix("torch.")
            if dtype_name not in _ALLOWED_TENSOR_DTYPES:
                raise ValueError("transcript tensor dtype is unsupported")
            shape_raw = value["shape"]
            values = value["values"]
            if not isinstance(shape_raw, list) or len(shape_raw) > _MAX_TENSOR_RANK:
                raise ValueError("transcript tensor rank exceeds the limit")
            if any(
                type(dimension) is not int or dimension < 0 for dimension in shape_raw
            ):
                raise ValueError("transcript tensor shape is malformed")
            expected = math.prod(shape_raw) if shape_raw else 1
            if not isinstance(values, list):
                raise ValueError("transcript tensor allocation exceeds the limit")
            if len(values) != expected:
                raise ValueError("transcript tensor shape does not match its values")
            budget.add_tensor(expected)
        for item in value.values():
            visit(item, depth + 1)

    visit(root, 0)


def normalize_audit_reveal_key(
    worker: Any,
    task_id: Any,
    epoch: Any,
    shard_index: Any,
) -> AuditRevealKey:
    worker_value = str(worker)
    try:
        worker_size = _utf8_size(worker_value)
    except ValueError as exc:
        raise ValueError("audit worker identity is not valid UTF-8") from exc
    if not worker_value or worker_size > 512:
        raise ValueError("audit worker identity must contain 1..512 UTF-8 bytes")
    values = (int(task_id), int(epoch), int(shard_index))
    limits = ((1 << 64) - 1, (1 << 64) - 1, (1 << 32) - 1)
    if any(
        value < 0 or value > limit for value, limit in zip(values, limits, strict=True)
    ):
        raise ValueError("audit key integers are out of range")
    return worker_value, values[0], values[1], values[2]


def _normalize_reveal(
    reveal: AuditReveal | Mapping[str, Any],
    *,
    transcript_is_normalized: bool = False,
) -> AuditReveal:
    def field(name: str) -> Any:
        if isinstance(reveal, Mapping):
            try:
                return reveal[name]
            except KeyError as exc:
                raise AuditRevealStoreError(
                    f"audit reveal field {name!r} is missing"
                ) from exc
        return getattr(reveal, name)

    try:
        sigma = float(field("dp_sigma"))
        beacon_block = int(field("beacon_block"))
    except (TypeError, ValueError) as exc:
        raise AuditRevealStoreError("audit reveal scalar is malformed") from exc
    if not math.isfinite(sigma) or sigma <= 0:
        raise AuditRevealStoreError("dp_sigma must be finite and positive")
    if beacon_block < 0 or beacon_block > (1 << 64) - 1:
        raise AuditRevealStoreError("beacon_block is out of range")
    transcript_value = (
        reveal.get("transcript")
        if isinstance(reveal, Mapping)
        else getattr(reveal, "transcript", None)
    )
    if (
        transcript_is_normalized
        and transcript_value is not None
        and not isinstance(transcript_value, dict)
    ):
        raise AuditRevealStoreError("transcript must be a JSON object")
    return AuditReveal(
        dp_noise_seed=_bytes32(field("dp_noise_seed"), "dp_noise_seed"),
        dp_sigma=sigma,
        local_entropy=_bytes32(field("local_entropy"), "local_entropy"),
        chain_beacon=_bytes32(field("chain_beacon"), "chain_beacon"),
        beacon_block=beacon_block,
        dp_vrf_pre_output=_bytes32(field("dp_vrf_pre_output"), "dp_vrf_pre_output"),
        dp_vrf_proof=_bytes_exact(field("dp_vrf_proof"), "dp_vrf_proof", 64),
        transcript=(
            transcript_value
            if transcript_is_normalized
            else _normalize_transcript(transcript_value)
        ),
    )


def _normalize_transcript(value: Any) -> dict[str, Any] | None:
    """Return a detached, finite JSON transcript or reject the envelope.

    PoTT openings can be tens of MiB and contain nested model/batch state. A
    transport encode/decode creates a detached value while applying the same
    no-NaN/no-custom-object contract as the mailbox.  Avoiding an intermediate
    ``dumps``/``loads`` round trip prevents two full-size string copies before
    the publish-side resource budget has accepted the transcript.
    """
    if value is None:
        return None
    if not isinstance(value, Mapping):
        raise AuditRevealStoreError("transcript must be a JSON object")
    try:
        transport_value = _encode_transport_value(value)
        _validate_transport_tree(transport_value)
        normalized = _decode_transport_value(transport_value)
    except (MemoryError, RecursionError, TypeError, ValueError) as exc:
        raise AuditRevealStoreError(
            "transcript must contain only finite JSON values"
        ) from exc
    if not isinstance(normalized, dict):
        raise AuditRevealStoreError("transcript must be a JSON object")
    return normalized


def _encode_transport_value(value: Any) -> Any:
    """Encode tensor-backed records after allocation-safe source validation."""
    budget = _TransportResourceBudget()

    def encode(item: Any, depth: int) -> Any:
        budget.add_node(depth)
        if item is None or isinstance(item, (str, bool, int)):
            if isinstance(item, str):
                budget.add_string(item)
            return item
        if isinstance(item, float):
            if not math.isfinite(item):
                raise ValueError("transcript contains a non-finite number")
            return item
        if isinstance(item, (bytes, bytearray, memoryview)):
            size = item.nbytes if isinstance(item, memoryview) else len(item)
            budget.add_decoded_bytes(size)
            return {_VALUE_TYPE_KEY: _BYTES_VALUE, "hex": bytes(item).hex()}
        if isinstance(item, Mapping):
            if len(item) > _MAX_MAPPING_ENTRIES:
                raise ValueError("transcript mapping exceeds the entry limit")
            for key in item:
                if not isinstance(key, str):
                    raise TypeError("transcript mapping keys must be strings")
                budget.add_node(depth + 1)
                budget.add_string(key, mapping_key=True)
            if _VALUE_TYPE_KEY in item:
                return {
                    _VALUE_TYPE_KEY: _ESCAPED_MAPPING,
                    "items": [
                        [key, encode(nested, depth + 1)] for key, nested in item.items()
                    ],
                }
            return {key: encode(nested, depth + 1) for key, nested in item.items()}
        if isinstance(item, (list, tuple)):
            if len(item) > _MAX_TRANSPORT_NODES:
                raise ValueError("transcript list exceeds the item limit")
            return [encode(nested, depth + 1) for nested in item]

        shape_raw = getattr(item, "shape", None)
        tolist = getattr(item, "tolist", None)
        if shape_raw is not None and callable(tolist):
            shape = [int(dimension) for dimension in shape_raw]
            if len(shape) > _MAX_TENSOR_RANK or any(
                dimension < 0 for dimension in shape
            ):
                raise ValueError("transcript tensor shape is malformed")
            dtype_value = str(getattr(item, "dtype", ""))
            dtype_name = dtype_value.removeprefix("torch.")
            if dtype_name not in _ALLOWED_TENSOR_DTYPES:
                raise ValueError("transcript tensor dtype is unsupported")
            expected = math.prod(shape) if shape else 1
            budget.add_tensor(expected)
            tensor = item
            detach = getattr(tensor, "detach", None)
            if callable(detach):
                tensor = detach()
            cpu = getattr(tensor, "cpu", None)
            if callable(cpu):
                tensor = cpu()
            reshape = getattr(tensor, "reshape", None)
            flat = (
                reshape(-1).tolist()
                if callable(reshape)
                else _flatten_json(tensor.tolist())
            )
            if not isinstance(flat, list) or len(flat) != expected:
                raise ValueError("transcript tensor shape does not match its values")
            return {
                _VALUE_TYPE_KEY: _TENSOR_VALUE,
                "dtype": dtype_value,
                "shape": shape,
                "values": flat,
            }
        raise TypeError(f"unsupported transcript value {type(item).__name__}")

    return encode(value, 0)


def _flatten_json(value: Any) -> list[Any]:
    if isinstance(value, list):
        flattened: list[Any] = []
        for item in value:
            flattened.extend(_flatten_json(item))
        return flattened
    return [value]


def _is_ascii_hex(codepoint: int) -> bool:
    return (
        0x30 <= codepoint <= 0x39
        or 0x41 <= codepoint <= 0x46
        or 0x61 <= codepoint <= 0x66
    )


def _validated_hex_size(value: Any) -> int:
    """Validate tagged transport hex without allocating its decoded buffer."""
    if not isinstance(value, str) or len(value) % 2:
        raise ValueError("transcript byte encoding is malformed")
    if any(not _is_ascii_hex(ord(character)) for character in value):
        raise ValueError("transcript byte encoding is malformed")
    return len(value) // 2


def _decode_transport_value(value: Any) -> Any:
    if isinstance(value, list):
        return [_decode_transport_value(item) for item in value]
    if not isinstance(value, dict):
        return value
    kind = value.get(_VALUE_TYPE_KEY)
    if kind == _ESCAPED_MAPPING and set(value) == {_VALUE_TYPE_KEY, "items"}:
        items = value.get("items")
        if not isinstance(items, list):
            raise ValueError("escaped transcript mapping is malformed")
        decoded: dict[str, Any] = {}
        for entry in items:
            if (
                not isinstance(entry, list)
                or len(entry) != 2
                or not isinstance(entry[0], str)
                or entry[0] in decoded
            ):
                raise ValueError("escaped transcript mapping entry is malformed")
            decoded[entry[0]] = _decode_transport_value(entry[1])
        return decoded
    if kind == _BYTES_VALUE and set(value) == {_VALUE_TYPE_KEY, "hex"}:
        hex_value = value["hex"]
        _validated_hex_size(hex_value)
        return bytes.fromhex(hex_value)
    if kind == _TENSOR_VALUE and set(value) == {
        _VALUE_TYPE_KEY,
        "dtype",
        "shape",
        "values",
    }:
        import torch

        dtype_name = str(value["dtype"]).removeprefix("torch.")
        dtype = getattr(torch, dtype_name, None)
        if not isinstance(dtype, torch.dtype):
            raise ValueError(f"unsupported transcript tensor dtype {dtype_name!r}")
        shape = [int(dimension) for dimension in value["shape"]]
        if any(dimension < 0 for dimension in shape):
            raise ValueError("transcript tensor shape is negative")
        values = value["values"]
        if not isinstance(values, list):
            raise ValueError("transcript tensor values are malformed")
        expected = math.prod(shape) if shape else 1
        if len(values) != expected:
            raise ValueError("transcript tensor shape does not match its values")
        return torch.tensor(values, dtype=dtype).reshape(shape)
    return {key: _decode_transport_value(item) for key, item in value.items()}


def _bytes32(value: Any, name: str) -> bytes:
    return _bytes_exact(value, name, 32)


def _bytes_exact(value: Any, name: str, length: int) -> bytes:
    if isinstance(value, str):
        encoded = value.removeprefix("0x")
        if len(encoded) != length * 2 or any(
            not _is_ascii_hex(ord(character)) for character in encoded
        ):
            raise AuditRevealStoreError(f"{name} must be {length}-byte hex")
        try:
            raw = bytes.fromhex(encoded)
        except ValueError as exc:
            raise AuditRevealStoreError(f"{name} must be {length}-byte hex") from exc
    elif isinstance(value, (bytes, bytearray, memoryview)):
        size = value.nbytes if isinstance(value, memoryview) else len(value)
        if size != length:
            raise AuditRevealStoreError(f"{name} must be exactly {length} bytes")
        raw = bytes(value)
    else:
        raise AuditRevealStoreError(f"{name} must be exactly {length} bytes")
    if len(raw) != length:
        raise AuditRevealStoreError(f"{name} must be exactly {length} bytes")
    return raw
