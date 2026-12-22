"""Round checkpoint payload for the DA layer (``checkpoint.json``).

Until this module the DA checkpoint object was metadata only
(``checkpoint_cid`` / ``rounds_aggregated`` / ``vector_length``) — enough to
prove availability, useless for evaluation. Version 2 additionally carries
the model-delta vectors, making the object self-contained for the verifier's
loss evaluation (``RoundVerifier.evaluate_loss_delta``):

* ``accumulated_delta`` — the aggregator's tracked global mean-delta AFTER
  this round. The global model contract everywhere in the pipeline (worker
  pull, ``run_experiment --v2-loop``) is ``deterministic init + accumulated
  delta``, so this vector alone pins the PROPOSED model.
* ``round_delta``       — this round's contribution (post − pre accumulated
  delta), so the PREVIOUS model is ``proposed − round_delta`` without
  fetching any earlier round's DA objects (attempts/gaps make cross-round
  fetches brittle).
* ``model``             — informational registry family (``demo`` /
  ``mnist-cnn`` / ``lora``); the verifier trusts its OWN configured family
  and refuses to evaluate on a mismatch.

Canonical bytes = ``json.dumps(obj, sort_keys=True, separators=(",", ":"))``
UTF-8 — the same convention as the DA manifest, and what the manifest
entry's sha256 commits to. Version-1 payloads (no ``version`` key) still
parse: the delta fields come back ``None`` and evaluation is skipped.

Import-light (stdlib only) so the verifier sidecar can use it on hosts
without torch/grpc.
"""

from __future__ import annotations

import json
import math
import os
import zlib
from dataclasses import dataclass
from typing import Any

__all__ = [
    "CHECKPOINT_VERSION",
    "MAX_CHECKPOINT_BYTES",
    "RoundCheckpoint",
    "decompress_checkpoint_bytes",
]

CHECKPOINT_VERSION = 2

#: Upper bound on a DA checkpoint's bytes, both as stored (compressed) and
#: after gzip decompression. The payload is written by the round leader, so
#: without a bound a small gzip of zeros expands until the verifier runs out
#: of memory. Override with ``FLCHAIN_DA_CHECKPOINT_MAX_BYTES`` when the model
#: family needs more — this is a resource bound, not a security boundary.
MAX_CHECKPOINT_BYTES = int(
    os.getenv("FLCHAIN_DA_CHECKPOINT_MAX_BYTES", str(512 * 1024 * 1024))
)

_GZIP_MAGIC = b"\x1f\x8b"
_DECOMPRESS_STEP = 1024 * 1024


def decompress_checkpoint_bytes(data: bytes, max_bytes: int | None = None) -> bytes:
    """Bounded gzip decompression (multi-member, like ``gzip.decompress``).

    Raises ``ValueError`` as soon as the output would exceed ``max_bytes``
    (default ``MAX_CHECKPOINT_BYTES``), so memory stays bounded by the limit
    regardless of the compression ratio."""
    if max_bytes is None:
        limit = MAX_CHECKPOINT_BYTES
    else:
        if isinstance(max_bytes, bool) or not isinstance(max_bytes, int):
            raise ValueError("max_bytes must be a positive integer")
        limit = max_bytes
    if limit <= 0:
        raise ValueError("max_bytes must be positive")
    out = bytearray()
    remaining = bytes(data)
    while remaining:
        decompressor = zlib.decompressobj(wbits=31)
        pending = remaining
        while not decompressor.eof:
            try:
                chunk = decompressor.decompress(
                    pending, min(_DECOMPRESS_STEP, limit + 1 - len(out))
                )
            except zlib.error as exc:
                raise ValueError(f"invalid gzip DA checkpoint: {exc}") from exc
            out += chunk
            if len(out) > limit:
                raise ValueError(f"DA checkpoint decompresses beyond {limit} bytes")
            pending = decompressor.unconsumed_tail
            if not chunk and not pending and not decompressor.eof:
                raise ValueError("truncated gzip DA checkpoint")
        remaining = decompressor.unused_data
    return bytes(out)


@dataclass(slots=True)
class RoundCheckpoint:
    task_id: int
    epoch: int
    checkpoint_cid: str
    rounds_aggregated: int
    vector_length: int
    #: Model registry family that produced the vectors ("" when unknown/v1).
    model: str = ""
    #: Global mean-delta after this round (None on v1 metadata-only payloads).
    accumulated_delta: list[float] | None = None
    #: This round's contribution: accumulated post − accumulated pre.
    round_delta: list[float] | None = None
    version: int = CHECKPOINT_VERSION
    #: Model shard whose round produced this checkpoint (per-shard rounds,
    #: phase 5; 0 = legacy single-shard round). Emitted only when a shard
    #: or window is declared, keeping shard-0 full-vector payloads (and
    #: their manifest sha256) byte-identical to pre-phase-5.
    shard_index: int = 0
    #: The shard's coordinate window in the full-length global vector:
    #: this round's ``round_delta`` must vanish OUTSIDE
    #: ``[window_offset, window_offset + window_length)`` — the shard round
    #: may only move its own window. ``window_length is None`` = no window
    #: declared (legacy full-vector round).
    window_offset: int = 0
    window_length: int | None = None

    def validate(self) -> None:
        if int(self.rounds_aggregated) < 0 or int(self.vector_length) < 0:
            raise ValueError("checkpoint counters must be non-negative")
        if int(self.shard_index) < 0 or int(self.window_offset) < 0:
            raise ValueError("checkpoint shard/window fields must be non-negative")
        for name in ("accumulated_delta", "round_delta"):
            vector = getattr(self, name)
            if vector is not None:
                if len(vector) != int(self.vector_length):
                    raise ValueError(
                        f"checkpoint {name} length {len(vector)} != "
                        f"vector_length {self.vector_length}"
                    )
                # NaN/Infinity would serialize as non-standard JSON and break
                # the cross-end canonical-hash contract (MED-2).
                for index, value in enumerate(vector):
                    if not math.isfinite(float(value)):
                        raise ValueError(
                            f"checkpoint {name}[{index}] is not a finite number"
                        )
        if (self.accumulated_delta is None) != (self.round_delta is None):
            raise ValueError(
                "checkpoint delta vectors must be present together or not at all"
            )
        if self.window_length is not None:
            if int(self.window_length) <= 0:
                raise ValueError("checkpoint window_length must be positive")
            end = int(self.window_offset) + int(self.window_length)
            if end > int(self.vector_length):
                raise ValueError(
                    f"checkpoint window [{self.window_offset}, {end}) exceeds "
                    f"vector_length {self.vector_length}"
                )
            # The shard-round integrity invariant: a windowed round's delta
            # is confined to its window. Verifiers get this check for free
            # via from_json.
            if self.round_delta is not None:
                for index, value in enumerate(self.round_delta):
                    if value != 0.0 and not (
                        int(self.window_offset) <= index < end
                    ):
                        raise ValueError(
                            f"checkpoint round_delta[{index}] != 0 outside "
                            f"the declared shard window [{self.window_offset}, {end})"
                        )

    def to_obj(self) -> dict[str, Any]:
        self.validate()
        obj: dict[str, Any] = {
            "version": int(self.version),
            "task_id": int(self.task_id),
            "epoch": int(self.epoch),
            "checkpoint_cid": str(self.checkpoint_cid),
            "rounds_aggregated": int(self.rounds_aggregated),
            "vector_length": int(self.vector_length),
            "model": str(self.model),
        }
        if self.accumulated_delta is not None and self.round_delta is not None:
            obj["accumulated_delta"] = [float(x) for x in self.accumulated_delta]
            obj["round_delta"] = [float(x) for x in self.round_delta]
        if int(self.shard_index) or self.window_length is not None:
            obj["shard_index"] = int(self.shard_index)
            obj["window_offset"] = int(self.window_offset)
            if self.window_length is not None:
                obj["window_length"] = int(self.window_length)
        return obj

    def to_canonical_json(self) -> bytes:
        """Canonical byte encoding — what the DA manifest entry's sha256
        commits to (same convention as ``DataAvailabilityManifest``)."""
        return json.dumps(
            self.to_obj(),
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=False,
            allow_nan=False,
        ).encode("utf-8")

    @classmethod
    def from_json(cls, data: bytes | str) -> "RoundCheckpoint":
        # Large checkpoints are stored gzip-compressed in the DA layer
        # (deterministic mtime=0 bytes); sniff the magic transparently.
        if len(data) > MAX_CHECKPOINT_BYTES:
            raise ValueError(
                f"DA checkpoint exceeds {MAX_CHECKPOINT_BYTES} bytes"
            )
        if isinstance(data, (bytes, bytearray)) and bytes(data[:2]) == _GZIP_MAGIC:
            data = decompress_checkpoint_bytes(bytes(data))
        obj = json.loads(
            data.decode("utf-8") if isinstance(data, (bytes, bytearray)) else data
        )
        if not isinstance(obj, dict):
            raise ValueError("DA checkpoint must be a JSON object")
        # Pre-M7 payloads carry no version key: metadata-only v1.
        version = int(obj.get("version", 1))
        if version > CHECKPOINT_VERSION:
            raise ValueError(f"unsupported DA checkpoint version: {version}")
        accumulated = obj.get("accumulated_delta")
        round_delta = obj.get("round_delta")
        window_length = obj.get("window_length")
        checkpoint = cls(
            task_id=int(obj["task_id"]),
            epoch=int(obj["epoch"]),
            checkpoint_cid=str(obj.get("checkpoint_cid", "")),
            rounds_aggregated=int(obj["rounds_aggregated"]),
            vector_length=int(obj["vector_length"]),
            model=str(obj.get("model", "")),
            accumulated_delta=(
                [float(x) for x in accumulated] if accumulated is not None else None
            ),
            round_delta=(
                [float(x) for x in round_delta] if round_delta is not None else None
            ),
            version=version,
            shard_index=int(obj.get("shard_index", 0)),
            window_offset=int(obj.get("window_offset", 0)),
            window_length=int(window_length) if window_length is not None else None,
        )
        checkpoint.validate()
        return checkpoint
