from __future__ import annotations

import subprocess
import sys
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from scripts.verify_rsa_ceremony import (
    _canonical_transcript_hash,
    _params_id,
    validate_transcript,
)


def _ceremony_record() -> dict:
    public_params = {
        "rsa_modulus": "0x" + "f" * 512,
        "generator_g": "0x05",
        "generator_h": "0x07",
        "lift_prime": 7919,
        "crt_primes": [7927, 7933, 7937, 7949],
        "threshold": 3,
        "randomness_bound_l": 2,
    }
    record = {
        "ceremony_type": "distributed_rsa",
        "participants": [
            {"id": "operator-a", "commitment": "a" * 64},
            {"id": "operator-b", "commitment": "b" * 64},
        ],
        "public_params": public_params,
    }
    transcript_hash = _canonical_transcript_hash(record)
    record["transcript_hash"] = transcript_hash
    record["params_id"] = _params_id(transcript_hash, public_params)
    return record


def test_rsa_ceremony_transcript_validates(tmp_path):
    transcript = tmp_path / "ceremony.json"
    transcript.write_text(json.dumps(_ceremony_record()), encoding="utf-8")

    result = validate_transcript(transcript)

    assert result.ceremony_type == "distributed_rsa"
    assert result.participants == 2
    assert len(result.params_id) == 64


def test_rsa_ceremony_rejects_single_party(tmp_path):
    record = _ceremony_record()
    record["ceremony_type"] = "single_party_rsa"
    record["participants"] = [{"id": "operator-a", "commitment": "a" * 64}]
    record["transcript_hash"] = _canonical_transcript_hash(record)
    transcript = tmp_path / "ceremony.json"
    transcript.write_text(json.dumps(record), encoding="utf-8")

    try:
        validate_transcript(transcript)
    except ValueError as exc:
        assert "single-party" in str(exc)
    else:
        raise AssertionError("single-party ceremony should be rejected")


def test_production_env_requires_rust_vss_and_ceremony(tmp_path):
    env_file = tmp_path / "prod.env"
    env_file.write_text(
        "\n".join(
            [
                "FLCHAIN_DEPLOYMENT_MODE=production",
                "FLCHAIN_CHAIN_SPEC=prod",
                "FLCHAIN_RPC_METHODS=Safe",
                "FLCHAIN_RPC_CORS=https://example.invalid",
                "CHAIN_SIGNER_URI=private-signer",
                "CHAIN_SUDO_URI=private-sudo",
                "USE_RUST_VSS=0",
            ]
        ),
        encoding="utf-8",
    )

    result = subprocess.run(
        [sys.executable, "scripts/validate_deployment_env.py", "--mode", "production", str(env_file)],
        cwd=str(ROOT),
        text=True,
        capture_output=True,
        check=False,
    )

    assert result.returncode == 1
    assert "USE_RUST_VSS=1" in result.stderr
    assert "RSA_SETUP_TRANSCRIPT_PATH" in result.stderr
