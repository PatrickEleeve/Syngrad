#!/usr/bin/env python3
"""
Generate production-grade VSS public parameters for an FLChain task and cache
them as JSON.

This is the *testnet* parameter path: it generates a fresh RSA group of unknown
order single-party via the ``flchain_privacy`` Rust extension. For a real
production deployment, use a distributed-RSA ceremony instead and validate its
transcript with ``scripts/verify_rsa_ceremony.py`` (see ``docs/CRYPTO_SETUP.md``);
the resulting parameters serialize to the same JSON schema this script emits.

The output JSON is consumed by:
  - ``scripts/deploy_task.py --params-file``   (create_task + set_public_params)
  - the aggregator via ``FLCHAIN_PARAMS_FILE`` (Register response)
  - ``scripts/benchmark.py --params-file``      (realistic proof benchmarks)
  - the worker (chain-first, Register-response fallback; params_id cross-checked)

Examples:
  python scripts/gen_params.py --out params.json
  python scripts/gen_params.py --rsa-bits 2048 --num-shards 4 --threshold 2 --out params.json
  python scripts/gen_params.py --insecure-demo --num-shards 4 --out demo-params.json
"""

from __future__ import annotations

import argparse
import sys
import time
from pathlib import Path

ROOT_DIR = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT_DIR / "fl"))

from flchain_fl import PublicParams, save_public_params
from flchain_fl.ceremony import build_ceremony_transcript

# Small distinct primes used only for the insecure demo group. Mirrors
# deploy_task.py's demo CRT prime selection.
DEMO_CRT_PRIMES: tuple[int, ...] = (59, 61, 67, 71, 73, 79, 83, 89)


def demo_crt_primes(num_shards: int) -> tuple[int, ...]:
    if num_shards < 1 or num_shards > len(DEMO_CRT_PRIMES):
        raise SystemExit(
            f"--num-shards must be between 1 and {len(DEMO_CRT_PRIMES)} for --insecure-demo"
        )
    return DEMO_CRT_PRIMES[:num_shards]


def main() -> int:
    parser = argparse.ArgumentParser(description="Generate FLChain VSS public parameters")
    parser.add_argument("--out", required=True, help="Output JSON path")
    parser.add_argument("--rsa-bits", type=int, default=2048, help="RSA modulus size (>= 2048)")
    parser.add_argument("--num-shards", type=int, default=4, help="Number of shards / CRT primes")
    parser.add_argument("--threshold", type=int, default=2, help="CRT reconstruction threshold")
    parser.add_argument(
        "--secret-bits",
        type=int,
        default=32,
        help="Secret-space bit width (quantized norm domain)",
    )
    parser.add_argument(
        "--ceremony-transcript",
        default=None,
        help="Also write an M7 ceremony transcript JSON to this path and embed its "
        "binding (transcript_hash + ceremony params_id) into the params file. "
        "Production chains require this binding for set_public_params.",
    )
    parser.add_argument(
        "--participant",
        action="append",
        default=None,
        help="Ceremony participant label (repeatable). Default: single-party-dev",
    )
    parser.add_argument(
        "--generation-method",
        default="single-party-rust-osrng",
        help="Recorded prime-generation method (e.g. boneh-franklin-mpc for a "
        "future distributed ceremony)",
    )
    parser.add_argument(
        "--insecure-demo",
        action="store_true",
        help="Emit the small insecure demo group instead of generating a real RSA modulus "
        "(fast, NOT for production; rejected by production runtimes)",
    )
    args = parser.parse_args()

    if args.generation_method != "single-party-rust-osrng":
        raise SystemExit(
            "gen_params.py performs single-party generation and may not label its "
            "output as a distributed ceremony; import externally generated "
            "parameters/transcript instead"
        )

    if args.insecure_demo:
        primes = demo_crt_primes(args.num_shards)
        params = PublicParams.demo(primes, threshold=args.threshold)
        print(
            f"WARNING: generated INSECURE demo params (modulus {params.rsa_modulus.bit_length()} "
            "bits). These are rejected by production runtimes.",
            file=sys.stderr,
        )
    else:
        if args.rsa_bits < 2048:
            raise SystemExit("--rsa-bits must be at least 2048 for production parameters")
        print(
            f"Generating {args.rsa_bits}-bit RSA safe primes; this is CPU-intensive and can "
            "take several minutes...",
            file=sys.stderr,
        )
        start = time.time()
        try:
            params = PublicParams.generate(
                rsa_bits=args.rsa_bits,
                num_shards=args.num_shards,
                privacy_threshold=args.threshold,
                secret_bits=args.secret_bits,
            )
        except ImportError as exc:
            raise SystemExit(
                f"{exc}\nInstall the verified release privacy wheel first with "
                "'bash scripts/setup.sh' (or '.\\scripts\\setup.ps1' on Windows). "
                "Only developers building from source should set "
                "FLCHAIN_BUILD_FROM_SOURCE=1 before running setup."
            ) from exc
        print(f"Generated in {time.time() - start:.1f}s", file=sys.stderr)

    # Sanity-check before writing (production mode rejects demo-width moduli).
    params.validate(allow_insecure_demo=args.insecure_demo)
    save_public_params(params, args.out)

    if args.ceremony_transcript:
        import json
        from datetime import datetime, timezone

        # The embedded binding is resolved relative to the params file's
        # directory (deploy_task.py: Path(params_file).parent / transcript_path)
        # and that resolution only accepts a plain filename, so force the
        # transcript into the SAME directory as --out and store its basename.
        out_path = Path(args.out).resolve()
        transcript_path = Path(args.ceremony_transcript).resolve()
        if transcript_path.parent != out_path.parent:
            raise SystemExit(
                f"ceremony transcript must be in the same directory as the "
                f"params file ({out_path.parent}) so its binding resolves "
                f"relative to it; move it there and re-run"
            )

        transcript = build_ceremony_transcript(
            params,
            participants=args.participant or ["single-party-dev"],
            generation_method=args.generation_method,
            created_at=datetime.now(timezone.utc).isoformat(),
        )
        with open(args.ceremony_transcript, "w", encoding="utf-8") as handle:
            json.dump(transcript, handle, indent=2, sort_keys=True)
            handle.write("\n")
        # Embed the binding into the params JSON so downstream tooling
        # (deploy_task.py) can pass transcript_hash / ceremony params_id to
        # set_public_params without re-reading the transcript.
        with open(args.out, "r", encoding="utf-8") as handle:
            params_doc = json.load(handle)
        params_doc["ceremony"] = {
            "transcript_hash": transcript["transcript_hash"],
            "params_id": transcript["params_id"],
            "transcript_path": transcript_path.name,
        }
        with open(args.out, "w", encoding="utf-8") as handle:
            json.dump(params_doc, handle, indent=2, sort_keys=True)
            handle.write("\n")
        print(
            f"Wrote ceremony transcript to {args.ceremony_transcript} "
            f"(transcript_hash={transcript['transcript_hash']}, "
            f"ceremony params_id={transcript['params_id']})"
        )

    print(
        f"Wrote params to {args.out} "
        f"(params_id={params.params_id().hex()}, is_demo={params.is_demo()})"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
