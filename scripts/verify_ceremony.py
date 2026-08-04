#!/usr/bin/env python3
"""One-command ceremony-transcript verification for validators (A3 of
docs/PRODUCTION_READINESS.md).

Run this against a ceremony transcript (or a params file with an embedded
ceremony binding) BEFORE voting to accept `set_public_params`:

    python scripts/verify_ceremony.py path/to/transcript.json
    python scripts/verify_ceremony.py --params-file path/to/params.json

Checks, in order:
  1. Binding: `transcript_hash` and `params_id` recompute from the
     canonical transcript bytes (tamper evidence).
  2. Cryptography: g and h are the canonical nothing-up-my-sleeve
     hash-to-QR_N derivation from N (a substituted pair may hide a known
     discrete-log relation, breaking commitment binding), and N is odd,
     composite, not a perfect power, free of small factors and at least
     the declared bit length.
  3. Policy: the generation method is multi-party (single-party methods
     are rejected without --allow-single-party), at least
     --min-participants distinct participants are recorded, and MPC
     methods carry at least one attestation hash.

What this CANNOT check — and where the residual trust lives — is that no
party knows the factorization of N. That assurance comes from the
external multi-party generation procedure itself; the recorded
participants + attestations are the auditable evidence trail.

Exit code 0 = acceptable; 1 = violations (listed on stderr).
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "fl"))

from flchain_fl.ceremony import (  # noqa: E402
    verify_ceremony_crypto,
    verify_ceremony_transcript,
)

#: Generation methods accepted as multi-party. Extend deliberately.
MULTI_PARTY_METHODS = {
    "boneh-franklin-mpc",
    "distributed-rsa-mpc",
}


def check_transcript(
    transcript: dict,
    *,
    allow_single_party: bool,
    min_participants: int,
) -> list[str]:
    violations: list[str] = []

    # 1. Binding.
    try:
        verify_ceremony_transcript(transcript)
    except ValueError as exc:
        return [f"binding: {exc}"]

    # 2. Cryptography (canonical generators + modulus structure).
    violations.extend(f"crypto: {v}" for v in verify_ceremony_crypto(transcript))

    # 3. Policy.
    method = str(transcript.get("generation_method", ""))
    participants = [str(p) for p in transcript.get("participants", [])]
    attestations = [str(a) for a in transcript.get("attestations", [])]
    if method not in MULTI_PARTY_METHODS:
        if allow_single_party:
            print(
                f"NOTICE: single-party generation method {method!r} accepted "
                "via --allow-single-party (dev/test only)",
                file=sys.stderr,
            )
        else:
            violations.append(
                f"policy: generation_method {method!r} is not a recognised "
                f"multi-party method ({', '.join(sorted(MULTI_PARTY_METHODS))}); "
                "whoever ran a single-party generation could retain the "
                "factorization of N"
            )
    if len(set(participants)) < min_participants:
        violations.append(
            f"policy: {len(set(participants))} distinct participant(s) recorded, "
            f"minimum is {min_participants}"
        )
    if method in MULTI_PARTY_METHODS and not attestations:
        violations.append(
            "policy: multi-party method recorded without any attestation "
            "hashes (the evidence trail of the MPC rounds is required)"
        )
    return violations


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("transcript", nargs="?", help="ceremony transcript JSON")
    parser.add_argument(
        "--params-file",
        help="params JSON with an embedded ceremony binding (resolves and "
        "verifies the referenced transcript, exactly as deploy_task does)",
    )
    parser.add_argument("--allow-single-party", action="store_true")
    parser.add_argument("--min-participants", type=int, default=2)
    args = parser.parse_args()

    if bool(args.transcript) == bool(args.params_file):
        parser.error("pass exactly one of: transcript path, --params-file")

    if args.params_file:
        from flchain_fl.vss_prover import load_public_params_with_ceremony

        try:
            _params, ceremony = load_public_params_with_ceremony(args.params_file)
        except ValueError as exc:
            print(f"VIOLATION: {exc}", file=sys.stderr)
            return 1
        if ceremony is None:
            print(
                "VIOLATION: params file has no embedded ceremony binding",
                file=sys.stderr,
            )
            return 1
        transcript_path = str(ceremony.get("transcript_path") or "")
        if not transcript_path:
            print(
                "VIOLATION: ceremony binding references no transcript file",
                file=sys.stderr,
            )
            return 1
        # Resolved relative to the params file's directory; only a plain
        # filename is accepted (path-traversal guard, as in deploy_task).
        if (
            transcript_path.startswith("/")
            or "/" in transcript_path
            or "\\" in transcript_path
        ):
            print(
                "VIOLATION: ceremony binding transcript_path must be a plain "
                "filename, not a path",
                file=sys.stderr,
            )
            return 1
        resolved = Path(args.params_file).resolve().parent / transcript_path
        try:
            transcript = json.loads(resolved.read_text(encoding="utf-8"))
        except (OSError, ValueError) as exc:
            print(
                f"VIOLATION: could not read ceremony transcript {resolved}: {exc}",
                file=sys.stderr,
            )
            return 1
    else:
        try:
            transcript = json.loads(Path(args.transcript).read_text(encoding="utf-8"))
        except (OSError, ValueError) as exc:
            print(
                f"VIOLATION: could not read transcript {args.transcript}: {exc}",
                file=sys.stderr,
            )
            return 1

    violations = check_transcript(
        transcript,
        allow_single_party=args.allow_single_party,
        min_participants=args.min_participants,
    )
    if violations:
        for violation in violations:
            print(f"VIOLATION: {violation}", file=sys.stderr)
        return 1
    print("ceremony transcript OK")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
