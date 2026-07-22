"""M7 (spec 16): ceremony-transcript binding for VSS public parameters."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]

from flchain_fl.ceremony import (
    PARAMS_BINDING_DOMAIN,
    build_ceremony_transcript,
    canonical_transcript_bytes,
    ceremony_params_id,
    load_ceremony_transcript,
    params_ceremony_id,
    transcript_hash,
    verify_ceremony_transcript,
)
from flchain_fl.vss_prover import PublicParams


def _demo_params() -> PublicParams:
    return PublicParams.demo((59, 61, 67, 71), threshold=3)


def test_ceremony_params_id_golden_vector():
    # Cross-language golden vector (Rust twin:
    # chain/pallets/fl-pow/src/tests.rs::ceremony_params_id_matches_python_golden_vector).
    params_id = ceremony_params_id(
        bytes([0x11]) * 32,
        rsa_modulus=0x0102,
        generator_g=0x03,
        generator_h=0x04,
        crt_primes=(59, 61),
        lift_prime=127,
        threshold=2,
        randomness_bound_l=999,
    )
    assert params_id.hex() == (
        "d980dc35345fcc2ae403104766419b0dcd67c346605016bbef3c4c3f5e4a5d30"
    )


def test_params_binding_domain_matches_chain():
    assert PARAMS_BINDING_DOMAIN == b"FLCHAIN-PARAMS-V1"


def test_canonicalization_excludes_derived_and_timestamp_keys():
    base = {"schema": "s", "b": 2, "a": 1}
    stamped = dict(base)
    stamped["transcript_hash"] = "ff" * 32
    stamped["params_id"] = "ee" * 32
    stamped["created_at"] = "2026-07-12T00:00:00Z"
    assert canonical_transcript_bytes(base) == canonical_transcript_bytes(stamped)
    # Key order is irrelevant; values are binding.
    reordered = {"a": 1, "schema": "s", "b": 2}
    assert canonical_transcript_bytes(base) == canonical_transcript_bytes(reordered)
    changed = dict(base)
    changed["a"] = 2
    assert canonical_transcript_bytes(base) != canonical_transcript_bytes(changed)
    assert transcript_hash(base) == transcript_hash(stamped)


def test_build_and_verify_roundtrip():
    params = _demo_params()
    transcript = build_ceremony_transcript(
        params,
        participants=["operator-a", "operator-b"],
        generation_method="single-party-rust-osrng",
        created_at="2026-07-12T00:00:00Z",
    )
    digest, params_id = verify_ceremony_transcript(transcript)
    assert digest.hex() == transcript["transcript_hash"]
    assert params_id.hex() == transcript["params_id"]
    assert params_id == params_ceremony_id(params, digest)
    # JSON round-trip stays verifiable (file-format stability).
    assert verify_ceremony_transcript(json.loads(json.dumps(transcript)))


def test_verify_rejects_tampered_transcript():
    params = _demo_params()
    transcript = build_ceremony_transcript(
        params,
        participants=["operator-a", "operator-b"],
        generation_method="single-party-rust-osrng",
    )

    tampered = dict(transcript)
    tampered["participants"] = ["operator-a", "operator-evil"]
    with pytest.raises(ValueError, match="transcript_hash"):
        verify_ceremony_transcript(tampered)

    wrong_id = dict(transcript)
    wrong_id["params_id"] = "00" * 32
    with pytest.raises(ValueError, match="params_id"):
        verify_ceremony_transcript(wrong_id)

    # Changing a bound parameter field breaks the transcript hash first.
    wrong_field = json.loads(json.dumps(transcript))
    wrong_field["public_params"]["lift_prime"] += 2
    with pytest.raises(ValueError):
        verify_ceremony_transcript(wrong_field)


def test_build_rejects_bad_participants():
    params = _demo_params()
    with pytest.raises(ValueError):
        build_ceremony_transcript(params, participants=[], generation_method="x")
    with pytest.raises(ValueError):
        build_ceremony_transcript(
            params, participants=["dup", "dup"], generation_method="x"
        )


def test_load_ceremony_transcript_from_file(tmp_path):
    params = _demo_params()
    transcript = build_ceremony_transcript(
        params,
        participants=["operator-a"],
        generation_method="single-party-rust-osrng",
    )
    path = tmp_path / "transcript.json"
    path.write_text(json.dumps(transcript), encoding="utf-8")
    loaded, digest, params_id = load_ceremony_transcript(str(path))
    assert loaded["participants"] == ["operator-a"]
    assert digest.hex() == transcript["transcript_hash"]
    assert params_id.hex() == transcript["params_id"]


def test_load_public_params_with_ceremony(tmp_path):
    from flchain_fl.vss_prover import (
        load_public_params_with_ceremony,
        save_public_params,
    )

    params = _demo_params()
    transcript = build_ceremony_transcript(
        params, participants=["op"], generation_method="single-party-rust-osrng"
    )
    path = tmp_path / "params.json"
    save_public_params(params, str(path))
    doc = json.loads(path.read_text(encoding="utf-8"))
    doc["ceremony"] = {
        "transcript_hash": transcript["transcript_hash"],
        "params_id": transcript["params_id"],
    }
    path.write_text(json.dumps(doc), encoding="utf-8")

    loaded, ceremony = load_public_params_with_ceremony(str(path))
    assert loaded == params
    assert ceremony["params_id"] == transcript["params_id"]

    # A ceremony block whose params_id does not bind these params is rejected.
    doc["ceremony"]["params_id"] = "00" * 32
    path.write_text(json.dumps(doc), encoding="utf-8")
    with pytest.raises(ValueError):
        load_public_params_with_ceremony(str(path))

    # Legacy files (no ceremony block) load with ceremony=None.
    del doc["ceremony"]
    path.write_text(json.dumps(doc), encoding="utf-8")
    _, ceremony = load_public_params_with_ceremony(str(path))
    assert ceremony is None


def test_load_public_params_verifies_referenced_transcript(tmp_path):
    from flchain_fl.vss_prover import (
        load_public_params_with_ceremony,
        save_public_params,
    )

    params = _demo_params()
    transcript = build_ceremony_transcript(
        params,
        participants=["operator-a", "operator-b"],
        generation_method="boneh-franklin-mpc",
        attestations=["aa" * 32, "bb" * 32],
    )
    transcript_path = tmp_path / "ceremony.json"
    transcript_path.write_text(json.dumps(transcript), encoding="utf-8")
    params_path = tmp_path / "params.json"
    save_public_params(params, str(params_path))
    doc = json.loads(params_path.read_text(encoding="utf-8"))
    doc["ceremony"] = {
        "transcript_hash": transcript["transcript_hash"],
        "params_id": transcript["params_id"],
        "transcript_path": transcript_path.name,
    }
    params_path.write_text(json.dumps(doc), encoding="utf-8")

    loaded, ceremony = load_public_params_with_ceremony(str(params_path))
    assert loaded == params
    assert ceremony["params_id"] == transcript["params_id"]

    transcript["participants"] = ["operator-a", "operator-evil"]
    transcript_path.write_text(json.dumps(transcript), encoding="utf-8")
    with pytest.raises(ValueError, match="transcript_hash"):
        load_public_params_with_ceremony(str(params_path))


# === A3: canonical generators + modulus structure (cross-language) ========

#: The deterministic production-width test modulus — byte-identical to
#: Rust's ``PublicParams::insecure_wide_for_tests`` (goldens asserted on
#: both sides prove the Python hash-to-QR_N port matches
#: ``select_generators`` exactly).
WIDE_N_HEX = (
    "9000000000000000000000000000000000000000000000000000000000000000"
    "0000000000000000000000000000000000000000000000000000000000000000"
    "0000000000000000000000000000000000000000000000000000000000000000"
    "0000000000000000000000000000000000000000000000000000000016699764"
    "0000000000000000000000000000000000000000000000000000000000000000"
    "0000000000000000000000000000000000000000000000000000000000000000"
    "0000000000000000000000000000000000000000000000000000000000000000"
    "00000000000000000000000000000000000000000000000000d49b57eb1a681f"
)
WIDE_N = int(WIDE_N_HEX, 16)


def _sha(value: int) -> str:
    import hashlib

    return hashlib.sha256(format(value, "x").encode()).hexdigest()


def test_canonical_generators_match_rust_goldens():
    from flchain_fl.ceremony import derive_canonical_generators

    assert _sha(WIDE_N) == (
        "c6b1cf49ca3583ae6847dafd92eb7e8588ac36cabcd49d35fd08ce65c915f353"
    )
    g, h = derive_canonical_generators(WIDE_N)
    assert _sha(g) == "411a9fa4595e495d04259673411064ad98a1fcfc70117ef30daa3b0c94203746"
    assert _sha(h) == "bf70d56a1298c53c2c95685d187f42922ab044169f2c165f23107e9e43133562"


def test_modulus_structure_rejections():
    from flchain_fl.ceremony import validate_modulus_structure

    assert validate_modulus_structure(WIDE_N) == []
    assert any("even" in v for v in validate_modulus_structure(WIDE_N - 1))
    # A prime is not a two-prime composite.
    assert any("prime" in v for v in validate_modulus_structure(2**2203 - 1))
    # Perfect power.
    assert any("perfect power" in v for v in validate_modulus_structure(3**1300))
    # Small factor.
    assert any("small factor" in v for v in validate_modulus_structure(WIDE_N * 3))
    # Declared-bits floor.
    assert any(
        "below the declared" in v
        for v in validate_modulus_structure(WIDE_N, declared_bits=4096)
    )


def _wide_transcript(g: int | None = None, h: int | None = None) -> dict:
    from types import SimpleNamespace

    from flchain_fl.ceremony import build_ceremony_transcript, derive_canonical_generators

    canonical_g, canonical_h = derive_canonical_generators(WIDE_N)
    params = SimpleNamespace(
        rsa_modulus=WIDE_N,
        generator_g=g if g is not None else canonical_g,
        generator_h=h if h is not None else canonical_h,
        lift_prime=3593,
        crt_primes=(59, 61, 67, 71),
        threshold=2,
        randomness_bound_l=1,
    )
    return build_ceremony_transcript(
        params,
        participants=["op-a", "op-b"],
        generation_method="boneh-franklin-mpc",
        attestations=["aa" * 32],
    )


def test_verify_ceremony_crypto_accepts_canonical_and_rejects_substitution():
    from flchain_fl.ceremony import verify_ceremony_crypto

    assert verify_ceremony_crypto(_wide_transcript()) == []
    # A substituted generator pair (possibly with a KNOWN dlog relation,
    # e.g. h = g^2) passes every legacy structural check but is rejected.
    from flchain_fl.ceremony import derive_canonical_generators

    g, _ = derive_canonical_generators(WIDE_N)
    violations = verify_ceremony_crypto(_wide_transcript(g=g, h=pow(g, 2, WIDE_N)))
    assert any("canonical" in v for v in violations)


def test_verify_ceremony_crypto_skips_demo_scale_with_notice():
    from types import SimpleNamespace

    from flchain_fl.ceremony import build_ceremony_transcript, verify_ceremony_crypto

    demo = SimpleNamespace(
        rsa_modulus=9516311845790656153499716760847001433441357,
        generator_g=5,
        generator_h=7,
        lift_prime=3593,
        crt_primes=(59, 61, 67, 71),
        threshold=2,
        randomness_bound_l=1,
    )
    transcript = build_ceremony_transcript(
        demo, participants=["dev"], generation_method="single-party-rust-osrng"
    )
    notices = verify_ceremony_crypto(transcript)
    assert len(notices) == 1 and "SKIPPED" in notices[0]


def test_verify_ceremony_cli_policy(tmp_path):
    import subprocess
    import sys as _sys

    script = ROOT / "scripts" / "verify_ceremony.py"

    good = tmp_path / "mpc.json"
    good.write_text(json.dumps(_wide_transcript()))
    ok = subprocess.run(
        [_sys.executable, str(script), str(good)], capture_output=True, text=True
    )
    assert ok.returncode == 0, ok.stderr

    # Single-party method: rejected without the dev escape hatch.
    from types import SimpleNamespace

    from flchain_fl.ceremony import build_ceremony_transcript, derive_canonical_generators

    g, h = derive_canonical_generators(WIDE_N)
    single = build_ceremony_transcript(
        SimpleNamespace(
            rsa_modulus=WIDE_N,
            generator_g=g,
            generator_h=h,
            lift_prime=3593,
            crt_primes=(59, 61, 67, 71),
            threshold=2,
            randomness_bound_l=1,
        ),
        participants=["solo-op"],
        generation_method="single-party-rust-osrng",
    )
    bad = tmp_path / "solo.json"
    bad.write_text(json.dumps(single))
    fail = subprocess.run(
        [_sys.executable, str(script), str(bad)], capture_output=True, text=True
    )
    assert fail.returncode == 1
    assert "single-party" in fail.stderr or "multi-party" in fail.stderr
    # ...but accepted for dev with the explicit flag AND enough participants
    # waived down.
    dev = subprocess.run(
        [
            _sys.executable,
            str(script),
            str(bad),
            "--allow-single-party",
            "--min-participants",
            "1",
        ],
        capture_output=True,
        text=True,
    )
    assert dev.returncode == 0, dev.stderr
