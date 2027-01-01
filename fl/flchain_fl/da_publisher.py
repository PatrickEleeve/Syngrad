"""Round DA publishing — the leader/aggregator side of the M6 DA layer.

Extracted from ``scripts/run_experiment.py`` so ANY round driver (the demo
experiment loop today, an aggregator-leader daemon later) publishes the
byte-identical object set the verifier sidecar fetches and hash-verifies:

* ``transcript.json``  — the round's anchor material (canonical JSON)
* ``checkpoint.json``  — the version-2 checkpoint payload
  (``da_checkpoint.RoundCheckpoint``: metadata + delta vectors)
* ``manifest.json``    — the ``DataAvailabilityManifest`` whose blake2b-256
  is bound on-chain via ``propose_aggregate(da_manifest_hash=...)``

Import-light (stdlib + the da_* sibling modules); the object store is
injected by the caller (``flchain_fl.object_store.build_object_store``).
"""

from __future__ import annotations

import gzip
import json
from typing import Any

from .da_checkpoint import RoundCheckpoint
from .da_manifest import DataAvailabilityManifest, build_round_manifest

__all__ = [
    "TRANSCRIPT_BINDING",
    "build_round_checkpoint",
    "canonical_json_bytes",
    "publish_round_da",
    "transcript_root_of",
]

#: Value of the transcript's ``binding`` field declaring that the round
#: proposal's ``transcript_root`` is the blake2b-256 of THIS payload's
#: canonical bytes. Verifiers strongly check the dimension only when the
#: (manifest-sha256-bound) payload declares the binding, so legacy
#: proposals whose transcript_root is the aggregator's internal anchor
#: hash keep reporting "unverified" instead of a false mismatch.
TRANSCRIPT_BINDING = "flchain-transcript-root-v1"


def canonical_json_bytes(obj: Any) -> bytes:
    """The DA layer's canonical JSON encoding (sorted keys, no spaces)."""
    return json.dumps(
        obj, sort_keys=True, separators=(",", ":"), allow_nan=False
    ).encode()


def transcript_root_of(transcript: dict[str, Any]) -> bytes:
    """The chain-bound transcript root: blake2b-256 over the transcript's
    canonical DA bytes (what ``publish_round_da`` writes)."""
    import hashlib

    return hashlib.blake2b(canonical_json_bytes(transcript), digest_size=32).digest()


def build_round_checkpoint(
    *,
    task_id: int,
    epoch: int,
    checkpoint_cid: str,
    rounds_aggregated: int,
    model: str,
    accumulated_delta: list[float],
    previous_delta: list[float] | None = None,
    shard_index: int = 0,
    window: tuple[int, int] | None = None,
) -> RoundCheckpoint:
    """Build the v2 checkpoint payload from the tracked global state.

    ``previous_delta`` is the accumulated delta BEFORE this round (empty /
    ``None`` on the first round); it is zero-padded on the right when the
    tracked vector grew (shard-range scatter), and the per-round delta is
    the elementwise difference.

    Per-shard rounds (phase 5): ``window`` = the shard's ``(offset,
    length)`` coordinate window in the full-length global vector. The
    ``accumulated_delta`` stays FULL-length (the global-model contract is
    unchanged: init + accumulated delta pins the proposed model), but the
    ``round_delta`` is confined to the window — coordinates outside it are
    forced to zero, attributing concurrent OTHER-shard folds to their own
    rounds instead of this one. Verifiers re-check the confinement via
    ``RoundCheckpoint.validate``."""
    accumulated = [float(x) for x in accumulated_delta]
    prev = [float(x) for x in (previous_delta or [])]
    if len(prev) > len(accumulated):
        raise ValueError(
            f"previous delta length {len(prev)} exceeds current {len(accumulated)}"
        )
    prev.extend([0.0] * (len(accumulated) - len(prev)))
    round_delta = [accumulated[i] - prev[i] for i in range(len(accumulated))]
    window_offset, window_length = 0, None
    if window is not None:
        window_offset, window_length = int(window[0]), int(window[1])
        end = window_offset + window_length
        round_delta = [
            value if window_offset <= index < end else 0.0
            for index, value in enumerate(round_delta)
        ]
    checkpoint = RoundCheckpoint(
        task_id=int(task_id),
        epoch=int(epoch),
        checkpoint_cid=str(checkpoint_cid),
        rounds_aggregated=int(rounds_aggregated),
        vector_length=len(accumulated),
        model=str(model),
        accumulated_delta=accumulated,
        round_delta=round_delta,
        shard_index=int(shard_index),
        window_offset=window_offset,
        window_length=window_length,
    )
    checkpoint.validate()
    return checkpoint


def publish_round_da(
    store: Any,
    *,
    task_id: int,
    round_id: int,
    attempt: int,
    epoch: int,
    transcript: dict[str, Any],
    checkpoint: RoundCheckpoint,
    compress_threshold: int = 65536,
    chunk_size: int = 8 * 1024 * 1024,
    shard_index: int = 0,
) -> tuple[DataAvailabilityManifest, bytes]:
    """Publish one round attempt's DA object set and return
    ``(manifest, manifest_hash)`` — the hash is the value the leader binds
    on-chain via ``propose_aggregate(da_manifest_hash=...)``.

    Checkpoint payloads larger than ``compress_threshold`` bytes are
    gzip-compressed (``mtime=0`` so the bytes — and therefore the manifest
    sha256 — stay deterministic); ``RoundCheckpoint.from_json`` sniffs the
    gzip magic transparently, so verifiers need no configuration. JSON
    delta vectors compress ~4-6x, which is what keeps million-parameter
    dense checkpoints tractable in the DA store. Set the threshold
    negative to disable.

    Payloads still exceeding ``chunk_size`` after compression are stored
    as ``checkpoint.json.part-NNNN`` chunk objects (manifest kind
    ``"chunks"``, per-part sha256) with the ``"checkpoint"`` entry
    committing to the full concatenation — bounded object sizes for
    gigabyte-scale checkpoints. Verifiers reassemble transparently. Set
    ``chunk_size`` to 0/negative to disable chunking.

    ``store`` needs ``put(key, bytes)`` and (optionally) a ``label``
    attribute used as the manifest replica label."""
    checkpoint_bytes = checkpoint.to_canonical_json()
    if 0 <= int(compress_threshold) < len(checkpoint_bytes):
        checkpoint_bytes = gzip.compress(checkpoint_bytes, mtime=0)
    manifest, objects = build_round_manifest(
        task_id=int(task_id),
        round_id=int(round_id),
        attempt=int(attempt),
        epoch=int(epoch),
        transcript_bytes=canonical_json_bytes(transcript),
        checkpoint_bytes=checkpoint_bytes,
        checkpoint_cid=checkpoint.checkpoint_cid,
        replicas=[str(getattr(store, "label", "localdir"))],
        chunk_size=int(chunk_size) if int(chunk_size) > 0 else None,
        shard_index=int(shard_index),
    )
    for key, payload in objects.items():
        store.put(key, payload)
    return manifest, manifest.manifest_hash()
