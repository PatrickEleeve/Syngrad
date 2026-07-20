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

import gzip
import json
from dataclasses import dataclass
from typing import Any

__all__ = ["CHECKPOINT_VERSION", "RoundCheckpoint"]

CHECKPOINT_VERSION = 2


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

    def validate(self) -> None:
        if int(self.rounds_aggregated) < 0 or int(self.vector_length) < 0:
            raise ValueError("checkpoint counters must be non-negative")
        for name in ("accumulated_delta", "round_delta"):
            vector = getattr(self, name)
            if vector is not None and len(vector) != int(self.vector_length):
                raise ValueError(
                    f"checkpoint {name} length {len(vector)} != "
                    f"vector_length {self.vector_length}"
                )
        if (self.accumulated_delta is None) != (self.round_delta is None):
            raise ValueError(
                "checkpoint delta vectors must be present together or not at all"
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
        return obj

    def to_canonical_json(self) -> bytes:
        """Canonical byte encoding — what the DA manifest entry's sha256
        commits to (same convention as ``DataAvailabilityManifest``)."""
        return json.dumps(
            self.to_obj(), sort_keys=True, separators=(",", ":"), ensure_ascii=False
        ).encode("utf-8")

    @classmethod
    def from_json(cls, data: bytes | str) -> "RoundCheckpoint":
        # Large checkpoints are stored gzip-compressed in the DA layer
        # (deterministic mtime=0 bytes); sniff the magic transparently.
        if isinstance(data, (bytes, bytearray)) and bytes(data[:2]) == b"\x1f\x8b":
            data = gzip.decompress(bytes(data))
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
        )
        checkpoint.validate()
        return checkpoint
