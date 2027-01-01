"""Data-availability manifest (M6): the REAL object behind ``da_manifest_hash``.

Since spec 11 every aggregate proposal has carried a 32-byte
``da_manifest_hash``; until M6 callers passed zeros. This module defines the
manifest the hash now commits to, its canonical byte encoding, and the
publish/fetch key layout shared by the aggregator, the verifier sidecar and
the monitor DA probe.

Canonical format (byte-exact — verifiers recompute the hash):

* The manifest is a JSON object with EXACTLY these keys:
  ``{"version": 1, "task_id": u64, "round_id": u32, "attempt": u32,
  "epoch": u32, "entries": [...]}``.
* Each entry is ``{"kind": "transcript"|"checkpoint"|"chunks",
  "cid": str, "size": u64, "sha256": lowercase-hex,
  "replicas": [str, ...]}``; ``replicas`` are storage labels such as
  ``"s3://<bucket-label>"`` (a LABEL, never a credentialed URL) and
  ``"ipfs"``.
* Entries are sorted by ``(kind, cid)``; ``replicas`` are sorted.
* Canonical bytes = ``json.dumps(obj, sort_keys=True,
  separators=(",", ":"), ensure_ascii=False).encode("utf-8")``.
* ``manifest_hash = blake2b(canonical_bytes, digest_size=32)`` — the value
  passed to ``propose_aggregate(da_manifest_hash=...)``.

Import-light (stdlib only) so the verifier sidecar and monitor can use it
on hosts without torch/grpc.
"""

from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass, field
from typing import Any

# A cid may be an IPFS CID (``Qm...``) OR a LOCAL digest (``sha256:<hex>``) —
# the latter is the documented transparent fallback when IPFS support is
# unavailable. It must stay path-safe (no ``/``, ``\\``, ``..``), but unlike a
# full object-store key it MAY contain the ``:`` scheme separator (Codex P1).
_CID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9:._\-]*$")

__all__ = [
    "MANIFEST_VERSION",
    "ENTRY_KINDS",
    "DAEntry",
    "DataAvailabilityManifest",
    "manifest_key",
    "entry_key",
]

MANIFEST_VERSION = 1
ENTRY_KINDS = ("transcript", "checkpoint", "chunks")
_SINGLETON_ENTRY_KINDS = frozenset({"transcript", "checkpoint"})
#: Hard cap on checkpoint chunk objects per round (cids are zero-padded to
#: four digits so lexicographic cid order IS reassembly order).
MAX_CHECKPOINT_CHUNKS = 10_000
MAX_MANIFEST_BYTES = 16 * 1024 * 1024
MAX_MANIFEST_ENTRIES = MAX_CHECKPOINT_CHUNKS + 16


def _round_prefix(task_id: int, round_id: int, attempt: int, shard_index: int) -> str:
    """Key prefix of one round attempt's object set. Per-shard rounds
    (phase 5): shard > 0 gains a ``shard-{s}`` segment; shard 0 keeps the
    legacy layout byte-for-byte so single-shard tasks and their existing
    verifiers/probes are untouched."""
    base = f"da/task-{int(task_id)}"
    if int(shard_index):
        base += f"/shard-{int(shard_index)}"
    return f"{base}/round-{int(round_id)}/attempt-{int(attempt)}"


def manifest_key(
    task_id: int, round_id: int, attempt: int, *, shard_index: int = 0
) -> str:
    """Storage key of the manifest object itself (shared layout between the
    aggregator publisher, the verifier sidecar and the monitor probe)."""
    return f"{_round_prefix(task_id, round_id, attempt, shard_index)}/manifest.json"


def entry_key(
    task_id: int,
    round_id: int,
    attempt: int,
    kind: str,
    name: str,
    *,
    shard_index: int = 0,
) -> str:
    """Storage key of one payload object referenced by the manifest."""
    if kind not in ENTRY_KINDS:
        raise ValueError(f"unknown DA entry kind: {kind}")
    return f"{_round_prefix(task_id, round_id, attempt, shard_index)}/{name}"


@dataclass(slots=True)
class DAEntry:
    kind: str
    cid: str
    size: int
    sha256: str
    replicas: list[str] = field(default_factory=list)

    def validate(self) -> None:
        if self.kind not in ENTRY_KINDS:
            raise ValueError(f"unknown DA entry kind: {self.kind}")
        if not isinstance(self.cid, str) or not self.cid:
            raise ValueError("DA entry cid must be a non-empty string")
        # A cid is (re)used as an object-store key by consumers; constrain it
        # to a path-safe charset (no separators/traversal) BUT allow the ``:``
        # scheme separator so LOCAL ``sha256:<digest>`` checkpoint IDs survive
        # (Codex P1).
        if not _CID_RE.fullmatch(self.cid) or ".." in self.cid:
            raise ValueError(
                "DA entry cid must be a safe object key (no '..', no path "
                f"separators): {self.cid!r}"
            )
        if isinstance(self.size, bool) or not isinstance(self.size, int) or self.size < 0:
            raise ValueError("DA entry size must be non-negative")
        if (
            not isinstance(self.sha256, str)
            or len(self.sha256) != 64
            or any(c not in "0123456789abcdef" for c in self.sha256)
        ):
            raise ValueError("DA entry sha256 must be 64 lowercase hex chars")
        for replica in self.replicas:
            lowered = str(replica).lower()
            # Credentials must NEVER appear in anything chain- or log-bound.
            if any(marker in lowered for marker in ("secret", "aws_", "@", "?")):
                raise ValueError("DA replica labels must not carry credentials")

    def to_obj(self) -> dict[str, Any]:
        self.validate()
        return {
            "kind": self.kind,
            "cid": self.cid,
            "size": int(self.size),
            "sha256": self.sha256,
            "replicas": sorted(str(r) for r in self.replicas),
        }


@dataclass(slots=True)
class DataAvailabilityManifest:
    task_id: int
    round_id: int
    attempt: int
    epoch: int
    entries: list[DAEntry] = field(default_factory=list)
    version: int = MANIFEST_VERSION
    #: Model shard whose round this manifest belongs to (per-shard rounds,
    #: phase 5). Emitted only when non-zero so shard-0 manifests keep their
    #: pre-phase-5 canonical bytes (and manifest hashes).
    shard_index: int = 0

    def validate(self) -> None:
        if len(self.entries) > MAX_MANIFEST_ENTRIES:
            raise ValueError(
                f"DA manifest exceeds maximum entry count ({MAX_MANIFEST_ENTRIES})"
            )
        seen_singleton_kinds: set[str] = set()
        seen_pairs: set[tuple[str, str]] = set()
        for entry in self.entries:
            entry.validate()
            if entry.kind in _SINGLETON_ENTRY_KINDS:
                if entry.kind in seen_singleton_kinds:
                    raise ValueError(f"duplicate DA manifest entry kind: {entry.kind}")
                seen_singleton_kinds.add(entry.kind)
            pair = (entry.kind, entry.cid)
            if pair in seen_pairs:
                raise ValueError(
                    f"duplicate DA manifest entry: ({entry.kind}, {entry.cid})"
                )
            seen_pairs.add(pair)

    def to_obj(self) -> dict[str, Any]:
        self.validate()
        obj: dict[str, Any] = {
            "version": int(self.version),
            "task_id": int(self.task_id),
            "round_id": int(self.round_id),
            "attempt": int(self.attempt),
            "epoch": int(self.epoch),
            "entries": [
                entry.to_obj()
                for entry in sorted(self.entries, key=lambda e: (e.kind, e.cid))
            ],
        }
        if int(self.shard_index):
            obj["shard_index"] = int(self.shard_index)
        return obj

    def to_canonical_json(self) -> bytes:
        return json.dumps(
            self.to_obj(),
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=False,
            allow_nan=False,
        ).encode("utf-8")

    def manifest_hash(self) -> bytes:
        """blake2b-256 of the canonical JSON — the on-chain
        ``da_manifest_hash`` of the proposal."""
        return hashlib.blake2b(self.to_canonical_json(), digest_size=32).digest()

    def entry(self, kind: str) -> DAEntry | None:
        for candidate in self.entries:
            if candidate.kind == kind:
                return candidate
        return None

    @classmethod
    def from_json(cls, data: bytes | str) -> "DataAvailabilityManifest":
        if isinstance(data, (bytes, bytearray)):
            if len(data) > MAX_MANIFEST_BYTES:
                raise ValueError(
                    f"DA manifest exceeds {MAX_MANIFEST_BYTES} byte limit"
                )
            text = data.decode("utf-8")
        elif isinstance(data, str):
            if len(data.encode("utf-8")) > MAX_MANIFEST_BYTES:
                raise ValueError(
                    f"DA manifest exceeds {MAX_MANIFEST_BYTES} byte limit"
                )
            text = data
        else:
            raise ValueError("DA manifest must be JSON bytes or str")
        obj = json.loads(text)
        if not isinstance(obj, dict):
            raise ValueError("DA manifest must be a JSON object")
        if int(obj.get("version", -1)) != MANIFEST_VERSION:
            raise ValueError(f"unsupported DA manifest version: {obj.get('version')}")
        raw_entries = obj.get("entries")
        if not isinstance(raw_entries, list):
            raise ValueError("DA manifest 'entries' must be a JSON array")
        if len(raw_entries) > MAX_MANIFEST_ENTRIES:
            raise ValueError(
                f"DA manifest exceeds maximum entry count ({MAX_MANIFEST_ENTRIES})"
            )
        entries: list[DAEntry] = []
        for raw in raw_entries:
            if not isinstance(raw, dict):
                raise ValueError("DA manifest entries must be JSON objects")
            replicas = raw.get("replicas")
            if replicas is not None and not isinstance(replicas, list):
                raise ValueError("DA entry 'replicas' must be a JSON array")
            raw_size = raw["size"]
            if isinstance(raw_size, bool) or not isinstance(raw_size, int):
                raise ValueError("DA entry size must be a non-negative integer")
            raw_sha256 = raw["sha256"]
            if not isinstance(raw_sha256, str):
                raise ValueError("DA entry sha256 must be 64 lowercase hex chars")
            entries.append(
                DAEntry(
                    kind=str(raw["kind"]),
                    cid=str(raw["cid"]),
                    size=raw_size,
                    sha256=raw_sha256,
                    replicas=[str(r) for r in replicas] if replicas else [],
                )
            )
        manifest = cls(
            task_id=int(obj["task_id"]),
            round_id=int(obj["round_id"]),
            attempt=int(obj["attempt"]),
            epoch=int(obj["epoch"]),
            entries=entries,
            shard_index=int(obj.get("shard_index", 0)),
        )
        manifest.validate()
        return manifest


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def build_round_manifest(
    *,
    task_id: int,
    round_id: int,
    attempt: int,
    epoch: int,
    transcript_bytes: bytes,
    checkpoint_bytes: bytes | None,
    checkpoint_cid: str | None,
    replicas: list[str],
    chunk_size: int | None = None,
    shard_index: int = 0,
) -> tuple[DataAvailabilityManifest, dict[str, bytes]]:
    """Build the manifest plus the ``{storage_key: payload}`` objects to
    publish alongside it. The transcript is always present; the checkpoint
    entry is included when checkpoint bytes are available.

    Chunk-level DA: when ``chunk_size`` is set and the checkpoint payload
    exceeds it, the payload is stored as ``checkpoint.json.part-NNNN``
    objects (kind ``"chunks"``, one manifest entry per part committing to
    that part's bytes) and NO single ``checkpoint.json`` object is written.
    The ``"checkpoint"`` entry still commits to the FULL payload (size +
    sha256 of the concatenation), so verifiers hash-verify each part,
    reassemble in cid order, and check the whole — bounded object sizes
    for gigabyte-scale checkpoints without weakening the hash chain."""
    transcript_key = entry_key(
        task_id, round_id, attempt, "transcript", "transcript.json", shard_index=shard_index
    )
    objects: dict[str, bytes] = {transcript_key: bytes(transcript_bytes)}
    entries = [
        DAEntry(
            kind="transcript",
            cid=transcript_key.rsplit("/", 1)[-1],
            size=len(transcript_bytes),
            sha256=sha256_hex(bytes(transcript_bytes)),
            replicas=list(replicas),
        )
    ]
    if checkpoint_bytes is not None:
        payload = bytes(checkpoint_bytes)
        checkpoint_key = entry_key(
            task_id,
            round_id,
            attempt,
            "checkpoint",
            "checkpoint.json",
            shard_index=shard_index,
        )
        entries.append(
            DAEntry(
                kind="checkpoint",
                cid=str(checkpoint_cid or checkpoint_key.rsplit("/", 1)[-1]),
                size=len(payload),
                sha256=sha256_hex(payload),
                replicas=list(replicas),
            )
        )
        if chunk_size is not None and 0 < int(chunk_size) < len(payload):
            step = int(chunk_size)
            num_parts = (len(payload) + step - 1) // step
            if num_parts > MAX_CHECKPOINT_CHUNKS:
                raise ValueError(
                    f"checkpoint needs {num_parts} chunks; cap is "
                    f"{MAX_CHECKPOINT_CHUNKS} — raise chunk_size"
                )
            for index in range(num_parts):
                part = payload[index * step : (index + 1) * step]
                name = f"checkpoint.json.part-{index:04d}"
                objects[
                    entry_key(
                        task_id, round_id, attempt, "chunks", name, shard_index=shard_index
                    )
                ] = part
                entries.append(
                    DAEntry(
                        kind="chunks",
                        cid=name,
                        size=len(part),
                        sha256=sha256_hex(part),
                        replicas=list(replicas),
                    )
                )
        else:
            objects[checkpoint_key] = payload
    manifest = DataAvailabilityManifest(
        task_id=task_id,
        round_id=round_id,
        attempt=attempt,
        epoch=epoch,
        entries=entries,
        shard_index=int(shard_index),
    )
    objects[manifest_key(task_id, round_id, attempt, shard_index=shard_index)] = (
        manifest.to_canonical_json()
    )
    return manifest, objects
