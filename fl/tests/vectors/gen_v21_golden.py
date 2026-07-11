"""Generator for the V2.1 cross-language golden vectors.

Run from the repo root:

    C:/Python314/python fl/tests/vectors/gen_v21_golden.py

Regenerates `v21_golden.json`. The Rust twin
(`chain/pallets/aggregation/src/tests.rs::v21_golden_vectors_match_python`)
hardcodes the same expected values; if this file's outputs change, the
byte-level V2.1 spec changed and BOTH sides (plus docs/V2_DESIGN.md) must be
updated together.
"""

from __future__ import annotations

import hashlib
import json
import sys
from pathlib import Path

REPO_FL = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO_FL))

from flchain_fl.round_context import RoundContext  # noqa: E402
from flchain_fl.sketch import (  # noqa: E402
    aggregate_sketch_hash,
    aggregate_sketches_wrapped,
    coordinate_merkle_proof,
    coordinate_merkle_root,
    derive_opening_seed,
    derive_signed_coordinates,
)

SKETCH_DIM = 6

VECTORS = {
    "worker_a": [11, -22, 33, -4, 5, 60, -7, 8],
    "worker_b": [7, 8, -9, 10, -11, 12, 13, -14],
}


def salts_for(worker: str, count: int) -> list[bytes]:
    return [
        hashlib.sha256(f"flchain-v21-golden:{worker}:{index}".encode()).digest()[:16]
        for index in range(count)
    ]


def main() -> None:
    ctx = RoundContext(
        protocol_version=1,
        genesis_hash=b"\x11" * 32,
        task_id=7,
        round_id=3,
        attempt=2,
        shard_id=0,
        model_hash=b"\x22" * 32,
        params_id=b"\x33" * 32,
        verification_profile="V2Sketch",
    )
    round_seed = b"\x44" * 32
    ctx_hash = ctx.hash()
    opening_seed = derive_opening_seed(round_seed, ctx_hash)

    vector_len = len(VECTORS["worker_a"])
    coords = derive_signed_coordinates(opening_seed, vector_len, SKETCH_DIM)

    out: dict = {
        "spec": "flchain-v2.1-vector-binding",
        "sketch_dim": SKETCH_DIM,
        "vector_len": vector_len,
        "round_context": {
            "protocol_version": ctx.protocol_version,
            "genesis_hash": ctx.genesis_hash.hex(),
            "task_id": ctx.task_id,
            "round_id": ctx.round_id,
            "attempt": ctx.attempt,
            "shard_id": ctx.shard_id,
            "model_hash": ctx.model_hash.hex(),
            "params_id": ctx.params_id.hex(),
            "verification_profile": ctx.verification_profile,
        },
        "round_ctx_scale": ctx.encode().hex(),
        "round_ctx_hash": ctx_hash.hex(),
        "round_seed": round_seed.hex(),
        "opening_seed": opening_seed.hex(),
        "coordinates": [{"index": c.index, "sign": c.sign} for c in coords],
        "workers": {},
    }

    sketches = []
    for worker, values in VECTORS.items():
        salts = salts_for(worker, len(values))
        root = coordinate_merkle_root(values, salts)
        sketch = [c.sign * values[c.index] for c in coords]
        sketches.append(sketch)
        openings = []
        for c in coords:
            proof = coordinate_merkle_proof(values, salts, c.index)
            openings.append(
                {
                    "index": c.index,
                    "value": values[c.index],
                    "salt": salts[c.index].hex(),
                    "proof": [node.hex() for node in proof],
                }
            )
        out["workers"][worker] = {
            "values": values,
            "salts": [s.hex() for s in salts],
            "update_root": root.hex(),
            "sketch_values": sketch,
            "openings": openings,
        }

    aggregate = aggregate_sketches_wrapped(sketches)
    out["aggregate_sketch"] = aggregate
    out["aggregate_sketch_hash"] = aggregate_sketch_hash(aggregate).hex()

    target = Path(__file__).with_name("v21_golden.json")
    target.write_text(json.dumps(out, indent=2) + "\n")
    print(f"wrote {target}")
    print(json.dumps(out, indent=2))


if __name__ == "__main__":
    main()
