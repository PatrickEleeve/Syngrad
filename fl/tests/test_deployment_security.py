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
from scripts.deploy_task import validate_production_ceremony


def _ceremony_record() -> dict:
    public_params = {
        "rsa_modulus": hex((1 << 2048) - 159),
        "generator_g": "0x05",
        "generator_h": "0x07",
        "lift_prime": 7919,
        "crt_primes": [7927, 7933, 7937, 7949],
        "threshold": 3,
        "randomness_bound_l": 2,
    }
    record = {
        "schema": "flchain-ceremony-transcript-v1",
        "version": 1,
        "generation_method": "boneh-franklin-mpc",
        "participants": ["operator-a", "operator-b"],
        "attestations": ["a" * 64, "b" * 64],
        "modulus_bits": 2048,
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

    assert result.ceremony_type == "boneh-franklin-mpc"
    assert result.participants == 2
    assert len(result.params_id) == 64


def test_rsa_ceremony_rejects_single_party(tmp_path):
    record = _ceremony_record()
    record["generation_method"] = "single-party-rust-osrng"
    record["participants"] = ["operator-a"]
    record["attestations"] = []
    record["transcript_hash"] = _canonical_transcript_hash(record)
    transcript = tmp_path / "ceremony.json"
    transcript.write_text(json.dumps(record), encoding="utf-8")

    try:
        validate_transcript(transcript)
    except ValueError as exc:
        assert "single-party" in str(exc)
    else:
        raise AssertionError("single-party ceremony should be rejected")


def test_production_deploy_requires_and_validates_referenced_m7_transcript(tmp_path):
    record = _ceremony_record()
    transcript = tmp_path / "ceremony.json"
    transcript.write_text(json.dumps(record), encoding="utf-8")
    params_file = tmp_path / "params.json"
    params_file.write_text("{}", encoding="utf-8")
    ceremony = {
        "transcript_hash": record["transcript_hash"],
        "params_id": record["params_id"],
        "transcript_path": transcript.name,
    }

    validate_production_ceremony(str(params_file), ceremony)

    bad = dict(ceremony)
    bad["params_id"] = "00" * 32
    try:
        validate_production_ceremony(str(params_file), bad)
    except ValueError as exc:
        assert "params_id" in str(exc)
    else:
        raise AssertionError("mismatched ceremony id should be rejected")


def test_compose_defaults_are_secure_by_default():
    compose = (ROOT / "docker" / "docker-compose.yml").read_text(encoding="utf-8")
    # Secure-by-default: production deployment mode and disabled insecure opt-ins.
    assert "${FLCHAIN_DEPLOYMENT_MODE:-production}" in compose
    assert "${FLCHAIN_ALLOW_INSECURE_GRPC:-0}" in compose
    assert "${CHAIN_ALLOW_DEV_KEYS:-0}" in compose
    # The old insecure defaults must be gone.
    assert "${FLCHAIN_DEPLOYMENT_MODE:-local}" not in compose
    assert "${FLCHAIN_ALLOW_INSECURE_GRPC:-1}" not in compose
    assert "${CHAIN_ALLOW_DEV_KEYS:-1}" not in compose
    # Host-published ports stay on loopback by default.
    for bind in (
        "FLCHAIN_AGGREGATOR_BIND_HOST:-127.0.0.1",
        "FLCHAIN_MONITOR_BIND_HOST:-127.0.0.1",
        "FLCHAIN_PROMETHEUS_BIND_HOST:-127.0.0.1",
        "FLCHAIN_GRAFANA_BIND_HOST:-127.0.0.1",
    ):
        assert bind in compose


def test_validation_rejects_insecure_production_combo(tmp_path):
    env_file = tmp_path / "insecure.env"
    env_file.write_text(
        "\n".join(
            [
                "FLCHAIN_DEPLOYMENT_MODE=production",
                "FLCHAIN_NODE_EXTRA_ARGS=--alice --unsafe-force-node-key-generation",
                "FLCHAIN_CHAIN_SPEC=dev",
                "FLCHAIN_RPC_CORS=all",
                "CHAIN_ALLOW_DEV_KEYS=1",
                "FLCHAIN_ALLOW_INSECURE_GRPC=1",
                "CHAIN_SIGNER_URI=//Alice",
                "FLCHAIN_AGGREGATOR_BIND_HOST=0.0.0.0",
                "USE_RUST_VSS=1",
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
    err = result.stderr
    assert "--unsafe-force-node-key-generation" in err
    assert "FLCHAIN_RPC_CORS=all" in err
    assert "CHAIN_ALLOW_DEV_KEYS=1" in err
    assert "plaintext gRPC" in err
    assert "public bind FLCHAIN_AGGREGATOR_BIND_HOST=0.0.0.0" in err


def test_aggregator_startup_preflight_blocks_insecure_production():
    from flchain_fl.aggregator import _run_startup_preflight, evaluate_production_preflight

    insecure_env = {
        "FLCHAIN_DEPLOYMENT_MODE": "production",
        "FLCHAIN_ALLOW_INSECURE_GRPC": "1",
    }
    findings = evaluate_production_preflight(insecure_env, host="0.0.0.0", has_tls=False)
    assert any("FLCHAIN_ALLOW_INSECURE_GRPC" in f for f in findings)
    assert any("public bind" in f for f in findings)

    import pytest

    with pytest.raises(RuntimeError, match="deployment preflight failed"):
        _run_startup_preflight(host="0.0.0.0", has_tls=False, env=insecure_env)

    # A loopback bind with no insecure opt-ins passes, and local mode is exempt.
    _run_startup_preflight(
        host="127.0.0.1", has_tls=False, env={"FLCHAIN_DEPLOYMENT_MODE": "production"}
    )
    _run_startup_preflight(
        host="0.0.0.0", has_tls=False, env={"FLCHAIN_DEPLOYMENT_MODE": "local"}
    )


def test_missing_rsa_transcript_is_a_clean_finding_not_a_crash(tmp_path):
    # A nonexistent RSA_SETUP_TRANSCRIPT_PATH must produce a normal validation
    # failure (exit 1 + finding), not an uncaught FileNotFoundError traceback.
    env_file = tmp_path / "prod.env"
    env_file.write_text(
        "\n".join(
            [
                "FLCHAIN_DEPLOYMENT_MODE=production",
                "FLCHAIN_CHAIN_SPEC=prod",
                "CHAIN_SIGNER_URI=private-signer",
                "CHAIN_SUDO_URI=private-sudo",
                "USE_RUST_VSS=1",
                "RSA_SETUP_TRANSCRIPT_PATH=/does/not/exist.json",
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
    assert "Traceback" not in result.stderr
    assert "transcript could not be validated" in result.stderr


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
    assert "FLCHAIN_DP_STATE_FILE" in result.stderr
    assert "FLCHAIN_VRF_SEED_FILE" in result.stderr
    assert "FLCHAIN_DP_AUDIT_REVEAL_DIR" in result.stderr
