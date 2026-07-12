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
from dataclasses import dataclass, field
from typing import Any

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


def manifest_key(task_id: int, round_id: int, attempt: int) -> str:
    """Storage key of the manifest object itself (shared layout between the
    aggregator publisher, the verifier sidecar and the monitor probe)."""
    return f"da/task-{int(task_id)}/round-{int(round_id)}/attempt-{int(attempt)}/manifest.json"


def entry_key(task_id: int, round_id: int, attempt: int, kind: str, name: str) -> str:
    """Storage key of one payload object referenced by the manifest."""
    if kind not in ENTRY_KINDS:
        raise ValueError(f"unknown DA entry kind: {kind}")
    return f"da/task-{int(task_id)}/round-{int(round_id)}/attempt-{int(attempt)}/{name}"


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
        if int(self.size) < 0:
            raise ValueError("DA entry size must be non-negative")
        digest = str(self.sha256).lower()
        if len(digest) != 64 or any(c not in "0123456789abcdef" for c in digest):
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
            "sha256": str(self.sha256).lower(),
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

    def to_obj(self) -> dict[str, Any]:
        return {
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

    def to_canonical_json(self) -> bytes:
        return json.dumps(
            self.to_obj(), sort_keys=True, separators=(",", ":"), ensure_ascii=False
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
        obj = json.loads(data.decode("utf-8") if isinstance(data, (bytes, bytearray)) else data)
        if not isinstance(obj, dict):
            raise ValueError("DA manifest must be a JSON object")
        if int(obj.get("version", -1)) != MANIFEST_VERSION:
            raise ValueError(f"unsupported DA manifest version: {obj.get('version')}")
        entries = [
            DAEntry(
                kind=str(raw["kind"]),
                cid=str(raw["cid"]),
                size=int(raw["size"]),
                sha256=str(raw["sha256"]),
                replicas=[str(r) for r in raw.get("replicas", [])],
            )
            for raw in obj.get("entries", [])
        ]
        manifest = cls(
            task_id=int(obj["task_id"]),
            round_id=int(obj["round_id"]),
            attempt=int(obj["attempt"]),
            epoch=int(obj["epoch"]),
            entries=entries,
        )
        for entry in manifest.entries:
            entry.validate()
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
) -> tuple[DataAvailabilityManifest, dict[str, bytes]]:
    """Build the manifest plus the ``{storage_key: payload}`` objects to
    publish alongside it. The transcript is always present; the checkpoint
    entry is included when checkpoint bytes are available."""
    transcript_key = entry_key(task_id, round_id, attempt, "transcript", "transcript.json")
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
        checkpoint_key = entry_key(task_id, round_id, attempt, "checkpoint", "checkpoint.json")
        objects[checkpoint_key] = bytes(checkpoint_bytes)
        entries.append(
            DAEntry(
                kind="checkpoint",
                cid=str(checkpoint_cid or checkpoint_key.rsplit("/", 1)[-1]),
                size=len(checkpoint_bytes),
                sha256=sha256_hex(bytes(checkpoint_bytes)),
                replicas=list(replicas),
            )
        )
    manifest = DataAvailabilityManifest(
        task_id=task_id, round_id=round_id, attempt=attempt, epoch=epoch, entries=entries
    )
    objects[manifest_key(task_id, round_id, attempt)] = manifest.to_canonical_json()
    return manifest, objects
