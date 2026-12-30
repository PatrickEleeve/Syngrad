#!/usr/bin/env python3
"""
Secure-aggregation communication-overhead model for FLChain.

This is an *analytic* model (not a live network measurement): it computes the
per-worker and total bytes exchanged by two secure-aggregation variants from the
protocol's actual message-size constants, plus a *measured* masking throughput
micro-benchmark. It backs the whitepaper ``tab:secagg-overhead`` — every derived
number is labelled ``analytic`` so it is never mistaken for a wall-clock testnet
measurement.

Two variants:

  * ``malicious`` — full Bonawitz et al. (CCS'17) with double-masking (pairwise
    mask + self-mask), Shamir shares of *both* secret seeds, per-share signatures,
    a separate Ed25519 signing identity, and a signed consistency-check round.
  * ``semi_honest`` — FLChain's current v6 threshold-unmasking variant. Scalar
    VSS was retired in protocol 9 (ADR 0055); input binding and sampled PoTT
    audits live outside the masking layer. Like the double-masked design, each
    worker uses both a pairwise DH mask key (``PAIRWISE_MASK_KEY``) and a
    self-mask seed (``SELF_MASK_SEED``) and distributes *both* secrets as
    signed Shamir shares so surviving peers can cancel dropped pairwise
    masks or reconstruct surviving self-masks, while omitting the separate
    malicious-consistency check round.

The masked-vector payload itself (``d * int_bytes``) is identical for both
variants. The model compares selected *control-plane* costs using a common
41-byte reference reveal. It excludes transport framing, encrypted envelope
overhead and the actual number of signed reveals. The total columns add the
masked vector to these modeled costs.

Usage:
    python simulation/sim_secagg_overhead.py
    python simulation/sim_secagg_overhead.py --workers 10 25 50 --dim 1000000 --csv out.csv
"""

from __future__ import annotations

import argparse
import math
import os
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "fl"))

from sim_csv import write_rows

# Protocol constants (mirror the real code so the model tracks the implementation).
try:
    from flchain_fl.secure_agg import (
        DH_MASK_BYTES,
        UNMASK_SHARE_NONCE_BYTES,
        UNMASK_SHARE_PAYLOAD_BYTES,
    )
    from flchain_fl.sketch import DEFAULT_VECTOR_INT_BYTES
except Exception:  # pragma: no cover - fall back to literals if import path differs
    DH_MASK_BYTES = 8
    UNMASK_SHARE_NONCE_BYTES = 32
    UNMASK_SHARE_PAYLOAD_BYTES = 1 + 8 + UNMASK_SHARE_NONCE_BYTES  # version + drop-index + nonce
    DEFAULT_VECTOR_INT_BYTES = 16

X25519_PUBKEY_BYTES = 32
ED25519_PUBKEY_BYTES = 32
ED25519_SIG_BYTES = 64
SHARE_SECRET_BYTES = 32  # Shamir share of a 32-byte key (GF(2^8), one byte/coefficient)
SHARE_INDEX_BYTES = 1


def _shamir_share_round_bytes(n: int, num_secrets: int, signed: bool) -> int:
    """Bytes a single worker uploads to secret-share ``num_secrets`` keys to its
    ``n-1`` peers (one share per peer), optionally Ed25519-signed."""
    per_share = SHARE_SECRET_BYTES + SHARE_INDEX_BYTES + (ED25519_SIG_BYTES if signed else 0)
    return (n - 1) * num_secrets * per_share


def model_variant(n: int, d: int, int_bytes: int, variant: str) -> dict:
    """Per-worker byte breakdown for one worker in an ``n``-worker round over a
    ``d``-dimensional vector."""
    masked_payload = d * int_bytes  # identical across variants

    # Key advertisement.
    pubkey_up = X25519_PUBKEY_BYTES
    if variant == "malicious":
        pubkey_up += ED25519_PUBKEY_BYTES  # separate signing key

    # Both variants send one signed share per secret and peer. FLChain
    # encrypts share + signature in the dealer envelope (worker.py).
    share_up = _shamir_share_round_bytes(n, num_secrets=2, signed=True)

    # Use the same 41-byte reference reveal allowance in both columns.
    # The comparison excludes transport envelopes, framing and the variable
    # number of signed threshold reveals in an actual round.
    reveal = UNMASK_SHARE_PAYLOAD_BYTES

    # Consistency-check round (malicious-secure only): sign the participant set.
    consistency = ED25519_SIG_BYTES if variant == "malicious" else 0

    control = pubkey_up + share_up + reveal + consistency
    total = control + masked_payload
    return {
        "masked_payload": masked_payload,
        "control": control,
        "total": total,
    }


def build_rows(workers: list[int], dim: int, int_bytes: int) -> list[dict]:
    rows = []
    for n in workers:
        semi = model_variant(n, dim, int_bytes, "semi_honest")
        mal = model_variant(n, dim, int_bytes, "malicious")
        control_reduction = (
            100.0 * (mal["control"] - semi["control"]) / mal["control"]
            if mal["control"]
            else 0.0
        )
        total_reduction = (
            100.0 * (mal["total"] - semi["total"]) / mal["total"] if mal["total"] else 0.0
        )
        rows.append(
            {
                "workers": n,
                "dim": dim,
                "int_bytes": int_bytes,
                "masked_payload_bytes": semi["masked_payload"],
                "malicious_control_bytes": mal["control"],
                "semi_honest_control_bytes": semi["control"],
                "control_reduction_pct": round(control_reduction, 1),
                "malicious_total_bytes": mal["total"],
                "semi_honest_total_bytes": semi["total"],
                "total_reduction_pct": round(total_reduction, 2),
                "source": "analytic",
            }
        )
    return rows


def measure_masking_throughput(dim: int, iterations: int = 5) -> dict:
    """Measured (not analytic) coordinate-masking throughput using a SHA-256
    counter-mode PRG stream, matching the P4 vector-mask derivation shape."""
    import hashlib

    seed = b"secagg-overhead-bench-seed-000000"

    def mask_stream(count: int) -> int:
        acc = 0
        for i in range(count):
            block = hashlib.sha256(seed + i.to_bytes(8, "big")).digest()
            acc ^= int.from_bytes(block[:DH_MASK_BYTES], "big")
        return acc

    best = math.inf
    for _ in range(iterations):
        start = time.perf_counter()
        mask_stream(dim)
        best = min(best, time.perf_counter() - start)
    coords_per_sec = dim / best if best > 0 else float("inf")
    return {
        "dim": dim,
        "best_seconds": round(best, 6),
        "coords_per_sec": round(coords_per_sec, 1),
        "mask_bytes_per_coord": DH_MASK_BYTES,
        "source": "measured",
    }


def print_summary(rows: list[dict], throughput: dict) -> None:
    print("=" * 78)
    print("  Secure-Aggregation Communication Overhead (analytic model)")
    print("=" * 78)
    print(
        f"  constants: X25519 pubkey={X25519_PUBKEY_BYTES}B, mask={DH_MASK_BYTES}B/coord, "
        f"share={SHARE_SECRET_BYTES}B, Ed25519 sig={ED25519_SIG_BYTES}B, "
        f"vector int={rows[0]['int_bytes']}B/coord"
    )
    print()
    print(
        f"  {'n':>4} {'ctrl malicious':>16} {'ctrl semi':>12} {'ctrl -%':>9} "
        f"{'total -%':>9}"
    )
    print(f"  {'----':>4} {'--------------':>16} {'---------':>12} {'-------':>9} {'--------':>9}")
    for r in rows:
        print(
            f"  {r['workers']:>4} {r['malicious_control_bytes']:>16,} "
            f"{r['semi_honest_control_bytes']:>12,} "
            f"{r['control_reduction_pct']:>8.1f}% {r['total_reduction_pct']:>8.2f}%"
        )
    print()
    print(
        f"  Masking throughput (measured): {throughput['coords_per_sec']:,.0f} coords/s "
        f"for d={throughput['dim']:,}"
    )
    print("  NOTE: control-plane % excludes the identical masked-vector payload;")
    print("  total % is small for large d because the payload dominates both variants.")
    print("=" * 78)


def main() -> int:
    parser = argparse.ArgumentParser(description="Secure-aggregation overhead model")
    parser.add_argument("--workers", type=int, nargs="+", default=[10, 25, 50])
    parser.add_argument("--dim", type=int, default=1_000_000, help="Model dimension (coords)")
    parser.add_argument(
        "--int-bytes",
        type=int,
        default=DEFAULT_VECTOR_INT_BYTES,
        help="Bytes per masked coordinate on the wire",
    )
    parser.add_argument("--throughput-dim", type=int, default=100_000)
    parser.add_argument("--csv", default=None, help="Write comm rows to this CSV path")
    parser.add_argument(
        "--measured-csv",
        default=None,
        help="Write the measured masking-throughput row to this separate CSV path "
             "(kept apart so --csv stays purely analytic for the whitepaper tables)",
    )
    args = parser.parse_args()

    if args.dim < 1:
        parser.error("--dim must be >= 1")
    if args.int_bytes < 1:
        parser.error("--int-bytes must be >= 1")
    for n in args.workers:
        if n < 2:
            parser.error(f"--workers value {n} must be >= 2 (a worker needs at least one peer to share keys with)")

    rows = build_rows(args.workers, args.dim, args.int_bytes)
    throughput = measure_masking_throughput(args.throughput_dim)
    print_summary(rows, throughput)

    if args.csv:
        write_rows(args.csv, rows)
        print(f"  CSV written to {args.csv}")
    if args.measured_csv:
        # Measured row is tagged source="measured" and written separately so the
        # analytic comm CSV above stays consumable by
        # scripts/make_whitepaper_tables.py (which reads every column of every row).
        write_rows(args.measured_csv, [throughput])
        print(f"  Measured throughput CSV written to {args.measured_csv}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
