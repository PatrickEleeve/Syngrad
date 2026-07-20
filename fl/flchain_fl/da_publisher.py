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
    return json.dumps(obj, sort_keys=True, separators=(",", ":")).encode()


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
) -> RoundCheckpoint:
    """Build the v2 checkpoint payload from the tracked global state.

    ``previous_delta`` is the accumulated delta BEFORE this round (empty /
    ``None`` on the first round); it is zero-padded on the right when the
    tracked vector grew (shard-range scatter), and the per-round delta is
    the elementwise difference."""
    accumulated = [float(x) for x in accumulated_delta]
    prev = [float(x) for x in (previous_delta or [])]
    if len(prev) > len(accumulated):
        raise ValueError(
            f"previous delta length {len(prev)} exceeds current {len(accumulated)}"
        )
    prev.extend([0.0] * (len(accumulated) - len(prev)))
    return RoundCheckpoint(
        task_id=int(task_id),
        epoch=int(epoch),
        checkpoint_cid=str(checkpoint_cid),
        rounds_aggregated=int(rounds_aggregated),
        vector_length=len(accumulated),
        model=str(model),
        accumulated_delta=accumulated,
        round_delta=[accumulated[i] - prev[i] for i in range(len(accumulated))],
    )


def publish_round_da(
    store: Any,
    *,
    task_id: int,
    round_id: int,
    attempt: int,
    epoch: int,
    transcript: dict[str, Any],
    checkpoint: RoundCheckpoint,
) -> tuple[DataAvailabilityManifest, bytes]:
    """Publish one round attempt's DA object set and return
    ``(manifest, manifest_hash)`` — the hash is the value the leader binds
    on-chain via ``propose_aggregate(da_manifest_hash=...)``.

    ``store`` needs ``put(key, bytes)`` and (optionally) a ``label``
    attribute used as the manifest replica label."""
    manifest, objects = build_round_manifest(
        task_id=int(task_id),
        round_id=int(round_id),
        attempt=int(attempt),
        epoch=int(epoch),
        transcript_bytes=canonical_json_bytes(transcript),
        checkpoint_bytes=checkpoint.to_canonical_json(),
        checkpoint_cid=checkpoint.checkpoint_cid,
        replicas=[str(getattr(store, "label", "localdir"))],
    )
    for key, payload in objects.items():
        store.put(key, payload)
    return manifest, manifest.manifest_hash()
