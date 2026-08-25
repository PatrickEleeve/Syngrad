from __future__ import annotations

import subprocess
import sys
import json
import hashlib
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "fl"))

from scripts.verify_rsa_ceremony import (
    _canonical_transcript_hash,
    _params_id,
    validate_transcript,
)
from scripts.deploy_task import validate_production_ceremony
from scripts.validate_deployment_env import calibrated_profile_findings
from flchain_fl.runtime_profile import (  # noqa: E402
    RUNTIME_PACKAGE_DISTRIBUTIONS,
    RUNTIME_SOURCE_FILES,
    runtime_profile_fingerprint,
)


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
    assert "${FLCHAIN_CHAIN_SPEC:-/spec/chain-raw.json}" in compose
    assert "${FLCHAIN_CHAIN_SPEC:-local}" not in compose
    # Host-published ports stay on loopback by default.
    for bind in (
        "FLCHAIN_AGGREGATOR_BIND_HOST:-127.0.0.1",
        "FLCHAIN_MONITOR_BIND_HOST:-127.0.0.1",
        "FLCHAIN_PROMETHEUS_BIND_HOST:-127.0.0.1",
        "FLCHAIN_GRAFANA_BIND_HOST:-127.0.0.1",
    ):
        assert bind in compose

    entrypoint = (ROOT / "docker" / "entrypoint-node.sh").read_text(
        encoding="utf-8"
    )
    assert '[ "$chain_spec" != "/spec/chain-raw.json" ]' in entrypoint
    assert "multiple --chain arguments" in entrypoint


def test_calibrated_compose_overlays_pin_production_runtime_roles_to_one_digest():
    main = (ROOT / "docker" / "docker-compose.calibrated.yml").read_text(
        encoding="utf-8"
    )
    host = (
        ROOT / "docker" / "docker-compose.host.calibrated.yml"
    ).read_text(encoding="utf-8")
    required = (
        "worker:",
        "leader:",
        "operator:",
        "verifier:",
    )
    assert all(service in main for service in required)
    assert "worker-1:" not in main  # base multi-worker is explicitly dev-only
    assert "${FLCHAIN_CAL_IMAGE:?" in main
    assert "${FLCHAIN_CAL_IMAGE:?" in host
    assert main.count("pull_policy: always") == 1
    assert host.count("pull_policy: always") == 2
    assert main.count("FLCHAIN_CAL_IMAGE: ${FLCHAIN_CAL_IMAGE:?") == 1
    assert host.count("FLCHAIN_CAL_IMAGE: ${FLCHAIN_CAL_IMAGE:?") == 2


def test_production_data_plane_overlays_split_private_key_from_worker():
    aggregator = (
        ROOT / "docker" / "docker-compose.aggregator-production.yml"
    ).read_text(encoding="utf-8")
    worker = (
        ROOT / "docker" / "docker-compose.worker-production.yml"
    ).read_text(encoding="utf-8")
    assert "TLS_CERT_PATH: /run/flchain-secrets/aggregator.crt" in aggregator
    assert "TLS_KEY_PATH: /run/flchain-secrets/aggregator.key" in aggregator
    assert "FLCHAIN_PARAMS_FILE: /run/flchain-secrets/public-params.json" in aggregator
    assert "AGGREGATOR_SIGNER_URI:?" in aggregator
    assert "FLCHAIN_DEPLOYMENT_MODE: production" in aggregator
    assert "AGGREGATOR_CA_CERT_PATH" in worker
    assert "AGGREGATOR_AUTH_TOKEN:?" in worker
    assert "TLS_KEY_PATH" not in worker
    assert "TLS_KEY_HOST_PATH" not in worker
    leader = (
        ROOT / "docker" / "docker-compose.leader-production.yml"
    ).read_text(encoding="utf-8")
    assert "AGGREGATOR_CA_CERT_PATH" in leader
    assert "AGGREGATOR_SIGNER_URI:?" in leader
    assert "FLCHAIN_DEPLOYMENT_MODE: production" in leader
    assert "TLS_KEY" not in leader
    node = (
        ROOT / "docker" / "docker-compose.node-production.yml"
    ).read_text(encoding="utf-8")
    assert "FLCHAIN_NODE_EXTRA_ARGS:?" in node
    assert "FLCHAIN_NODE_KEY_HOST_PATH:?" in node
    assert "FLCHAIN_RPC_CORS:?" in node
    assert "--alice" not in node


def test_host_compose_persists_pott_and_supports_remote_reveal_mount():
    host = (ROOT / "docker" / "docker-compose.host.yml").read_text(
        encoding="utf-8"
    )
    assert 'profiles: ["verifier"]' in host
    assert "FLCHAIN_POTT_DIR: /var/lib/flchain/pott" in host
    assert "FLCHAIN_DP_STATE_FILE: /var/lib/flchain/dp-accountant.json" in host
    assert "FLCHAIN_VRF_SEED_FILE: /var/lib/flchain/vrf-seed.bin" in host
    assert host.count("${FLCHAIN_ALLOW_INSECURE_GRPC:-0}") == 2
    assert "${FLCHAIN_ALLOW_INSECURE_GRPC:-1}" not in host
    assert host.count(
        "${FLCHAIN_AUDIT_REVEAL_VOLUME:-audit-reveal-data}:/var/lib/flchain-audit"
    ) == 2
    assert host.count(
        "${FLCHAIN_AUDIT_REVEAL_VOLUME:-audit-reveal-data}:/var/lib/flchain-audit:ro"
    ) == 1
    assert "worker-data:/var/lib/flchain" in host
    assert "ops-report-data:/var/lib/flchain-ops" in host
    assert "checkpoint-data:/var/lib/flchain-checkpoints" in host
    assert "AGGREGATOR_STATE_FILE: /var/lib/flchain-checkpoints/" in host
    assert "FLCHAIN_NODE_KEY_HOST_PATH:?" in host
    main = (ROOT / "docker" / "docker-compose.yml").read_text(encoding="utf-8")
    assert "BATCH_SIZE: ${BATCH_SIZE:-8}" in main
    assert 'profiles: ["operator"]' in main
    assert "/app/scripts/auditor_settle_loop.py" in main
    operator = main.split("  operator:", 1)[1].split("  verifier:", 1)[0]
    assert "OPERATOR_RESOLVE_AUDITS: 0" in operator
    assert "audit-reveal-data:/var/lib/flchain-audit" in operator
    assert "OPERATOR_AUDIT_CLEANUP_STATE" in operator
    assert "OPERATOR_MATURE_BATCHES_PER_TICK" in operator
    assert "OPERATOR_MATURE_ITEMS_PER_BATCH" in operator

    aggregator_image = (ROOT / "docker" / "Dockerfile.aggregator").read_text(
        encoding="utf-8"
    )
    assert "[s3,ipfs,substrate]" in aggregator_image
    worker_image = (ROOT / "docker" / "Dockerfile.worker").read_text(
        encoding="utf-8"
    )
    assert "/var/lib/flchain-audit" in worker_image
    assert "[substrate,s3,ipfs]" in worker_image

    spec_overlay = (ROOT / "docker" / "docker-compose.spec.yml").read_text(
        encoding="utf-8"
    )
    assert "FLCHAIN_CHAIN_SPEC_HOST_PATH" in spec_overlay
    assert "FLCHAIN_CHAIN_SPEC_HOST_PATH:?" in spec_overlay
    assert ":/spec/chain-raw.json:ro" in spec_overlay


def _valid_calibrated_profile_env(tmp_path: Path) -> dict[str, str]:
    image = "registry.example/flchain@sha256:" + "a" * 64
    runtime_profile = {
        "schema_version": 2,
        "execution_device": "cpu",
        "architecture": "test-arch",
        "python": {"implementation": "CPython", "version": "3.test"},
        "torch": {
            "version": "test",
            "build_config_sha256": "10" * 32,
            "threads": 1,
            "interop_threads": 1,
        },
        "package_versions": {
            package: "test" for package in RUNTIME_PACKAGE_DISTRIBUTIONS
        },
        "numeric_environment": {
            "OMP_NUM_THREADS": "1",
            "MKL_NUM_THREADS": "1",
            "OPENBLAS_NUM_THREADS": "1",
        },
        "container_image": image,
        "model": "mnist-cnn",
        "model_structure_sha256": "20" * 32,
        "optimizer": "SGD",
        "optimizer_groups": [],
        "dtype": "torch.float32",
        "batch_size": 8,
        "max_grad_norm": 10.0,
        "scale_log2": 16,
        "source_sha256": {
            source: "30" * 32 for source in RUNTIME_SOURCE_FILES
        },
        "floating_point": {},
    }
    manifest = {
        "artifact": "flchain-pott-calibration-manifest",
        "schema_version": 1,
        "production_eligible": True,
        "blockers": [],
        "model_runtime_fingerprint": runtime_profile_fingerprint(runtime_profile),
        "model": "mnist-cnn",
        "epsilon": "0.125",
        "epsilon_quantized": 125,
        "epsilon_scale": 3,
        "min_reexecuted_steps": 3,
        "training_steps_per_round": 50,
        "audited_steps_per_round": 3,
        "runtime_profile": runtime_profile,
    }
    manifest["calibration_manifest_sha256"] = hashlib.sha256(
        json.dumps(
            manifest,
            allow_nan=False,
            ensure_ascii=False,
            separators=(",", ":"),
            sort_keys=True,
        ).encode("utf-8")
    ).hexdigest()
    manifest_path = tmp_path / "calibration-manifest.json"
    manifest_path.write_text(
        json.dumps(manifest, allow_nan=False, separators=(",", ":"), sort_keys=True),
        encoding="utf-8",
    )
    return {
        "FLCHAIN_CAL_IMAGE": image,
        "FLCHAIN_CALIBRATION_MANIFEST": str(manifest_path),
        "FLCHAIN_POTT": "1",
        "VERIFIER_POTT": "1",
        "WORKER_MODEL": "mnist-cnn",
        "VERIFIER_EVAL_MODEL": "mnist-cnn",
        "LOCAL_STEPS": "50",
        "BATCH_SIZE": "8",
        "VERIFIER_EVAL_BATCH_SIZE": "8",
        "MAX_GRADIENT_NORM": "10.0",
        "OMP_NUM_THREADS": "1",
        "MKL_NUM_THREADS": "1",
        "OPENBLAS_NUM_THREADS": "1",
    }


def _write_matching_chain_spec(path: Path, env: dict[str, str]) -> None:
    manifest = json.loads(
        Path(env["FLCHAIN_CALIBRATION_MANIFEST"]).read_text(encoding="utf-8")
    )
    policy = {
        "epsilonQuantized": manifest["epsilon_quantized"],
        "epsilonScale": manifest["epsilon_scale"],
        "minReexecutedSteps": manifest["min_reexecuted_steps"],
        "modelRuntimeFingerprint": list(
            bytes.fromhex(manifest["model_runtime_fingerprint"])
        ),
        "calibrationManifestHash": list(
            bytes.fromhex(manifest["calibration_manifest_sha256"])
        ),
    }
    path.write_text(
        json.dumps(
            {
                "flPow": {
                    "allowInsecureDemoParams": False,
                    "dpBudgetLimitMilli": 100_000,
                    "requireTranscript": True,
                    "requirePayloadRoot": True,
                    "defaultAuditPolicy": policy,
                },
                "aggregation": {"allowUnattestedFinalize": False},
                "taskRegistry": {
                    "unbondingDelayBlocks": 201_600,
                    "allowUnpricedTasks": False,
                },
            }
        ),
        encoding="utf-8",
    )


def test_calibrated_production_profile_accepts_complete_frozen_runtime(tmp_path):
    assert calibrated_profile_findings(_valid_calibrated_profile_env(tmp_path)) == []


@pytest.mark.parametrize(
    ("updates", "expected"),
    [
        ({"FLCHAIN_CAL_IMAGE": "registry.example/flchain:latest"}, "immutable image"),
        ({"FLCHAIN_POTT": "0"}, "FLCHAIN_POTT=1"),
        ({"VERIFIER_POTT": ""}, "VERIFIER_POTT=1"),
        ({"WORKER_MODEL": "lora"}, "WORKER_MODEL must be one of"),
        ({"VERIFIER_EVAL_MODEL": "demo"}, "must match exactly"),
        ({"OMP_NUM_THREADS": "2"}, "OMP_NUM_THREADS=1"),
        ({"BATCH_SIZE": "0"}, "positive integer BATCH_SIZE"),
        ({"VERIFIER_EVAL_BATCH_SIZE": "16"}, "must match exactly"),
        ({"MAX_GRADIENT_NORM": "nan"}, "finite positive MAX_GRADIENT_NORM"),
        ({"VERIFIER_POTT_EPSILON": "0.1"}, "VERIFIER_POTT_EPSILON"),
        ({"FLCHAIN_DEV_ALLOW_LOCAL_EPSILON": "1"}, "FLCHAIN_DEV_ALLOW_LOCAL_EPSILON"),
    ],
)
def test_calibrated_production_profile_fails_closed(tmp_path, updates, expected):
    env = _valid_calibrated_profile_env(tmp_path)
    env.update(updates)
    assert any(expected in finding for finding in calibrated_profile_findings(env))


def test_pott_activation_cannot_bypass_calibration_by_omitting_image(tmp_path):
    env = _valid_calibrated_profile_env(tmp_path)
    env["FLCHAIN_CAL_IMAGE"] = ""
    findings = calibrated_profile_findings(env)
    assert any("immutable image reference" in finding for finding in findings)


@pytest.mark.parametrize(
    ("mutation", "expected"),
    [
        ({"artifact": "not-a-manifest"}, "artifact type"),
        ({"schema_version": 99}, "schema_version"),
        ({"production_eligible": False}, "production_eligible=true"),
        ({"blockers": ["underpowered"]}, "blockers must be empty"),
        ({"calibration_manifest_sha256": "0" * 64}, "does not match"),
    ],
)
def test_calibrated_manifest_must_be_eligible_and_self_hashed(
    tmp_path, mutation, expected
):
    env = _valid_calibrated_profile_env(tmp_path)
    manifest_path = Path(env["FLCHAIN_CALIBRATION_MANIFEST"])
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    manifest.update(mutation)
    manifest_path.write_text(json.dumps(manifest), encoding="utf-8")
    assert any(
        expected in finding for finding in calibrated_profile_findings(env)
    )


def test_calibrated_manifest_image_must_match_deployment_image(tmp_path):
    env = _valid_calibrated_profile_env(tmp_path)
    env["FLCHAIN_CAL_IMAGE"] = "registry.example/flchain@sha256:" + "b" * 64
    assert any(
        "container_image must equal" in finding
        for finding in calibrated_profile_findings(env)
    )


@pytest.mark.parametrize(
    ("updates", "expected"),
    [
        (
            {"WORKER_MODEL": "demo", "VERIFIER_EVAL_MODEL": "demo"},
            "runtime profile model",
        ),
        (
            {"BATCH_SIZE": "16", "VERIFIER_EVAL_BATCH_SIZE": "16"},
            "runtime profile batch_size",
        ),
        ({"MAX_GRADIENT_NORM": "20.0"}, "runtime profile max_grad_norm"),
        ({"LOCAL_STEPS": "51"}, "training_steps_per_round"),
    ],
)
def test_deployment_runtime_fields_must_match_manifest(tmp_path, updates, expected):
    env = _valid_calibrated_profile_env(tmp_path)
    env.update(updates)
    assert any(
        expected in finding for finding in calibrated_profile_findings(env)
    )


def test_calibrated_profile_requires_manifest_path(tmp_path):
    env = _valid_calibrated_profile_env(tmp_path)
    del env["FLCHAIN_CALIBRATION_MANIFEST"]
    assert any(
        "requires FLCHAIN_CALIBRATION_MANIFEST" in finding
        for finding in calibrated_profile_findings(env)
    )


def _rewrite_manifest(path: Path, mutation) -> dict:
    manifest = json.loads(path.read_text(encoding="utf-8"))
    mutation(manifest)
    manifest.pop("calibration_manifest_sha256", None)
    manifest["calibration_manifest_sha256"] = hashlib.sha256(
        json.dumps(
            manifest,
            allow_nan=False,
            ensure_ascii=False,
            separators=(",", ":"),
            sort_keys=True,
        ).encode("utf-8")
    ).hexdigest()
    path.write_text(
        json.dumps(
            manifest,
            allow_nan=False,
            ensure_ascii=False,
            separators=(",", ":"),
            sort_keys=True,
        ),
        encoding="utf-8",
    )
    return manifest


def test_calibrated_manifest_runtime_fingerprint_is_rederived(tmp_path):
    env = _valid_calibrated_profile_env(tmp_path)
    path = Path(env["FLCHAIN_CALIBRATION_MANIFEST"])
    _rewrite_manifest(
        path,
        lambda manifest: manifest.__setitem__(
            "model_runtime_fingerprint", "0" * 64
        ),
    )
    assert any(
        "model_runtime_fingerprint" in finding
        for finding in calibrated_profile_findings(env)
    )


@pytest.mark.parametrize("scale_log2", [24, 63])
def test_calibrated_manifest_rejects_nonproduction_scale(tmp_path, scale_log2):
    env = _valid_calibrated_profile_env(tmp_path)
    path = Path(env["FLCHAIN_CALIBRATION_MANIFEST"])

    def mutate(manifest):
        manifest["runtime_profile"]["scale_log2"] = scale_log2
        manifest["model_runtime_fingerprint"] = runtime_profile_fingerprint(
            manifest["runtime_profile"]
        )

    _rewrite_manifest(path, mutate)
    assert any(
        "scale_log2" in finding for finding in calibrated_profile_findings(env)
    )


def test_calibrated_manifest_rejects_uncontrolled_numeric_environment(tmp_path):
    env = _valid_calibrated_profile_env(tmp_path)
    path = Path(env["FLCHAIN_CALIBRATION_MANIFEST"])

    def mutate(manifest):
        manifest["runtime_profile"]["numeric_environment"][
            "MKL_CBWR"
        ] = "COMPATIBLE"
        manifest["model_runtime_fingerprint"] = runtime_profile_fingerprint(
            manifest["runtime_profile"]
        )

    _rewrite_manifest(path, mutate)
    assert any(
        "numerical environment" in finding
        for finding in calibrated_profile_findings(env)
    )


@pytest.mark.parametrize("batch_size", [86, 100])
def test_calibrated_manifest_rejects_oversized_reveal_profile(tmp_path, batch_size):
    env = _valid_calibrated_profile_env(tmp_path)
    path = Path(env["FLCHAIN_CALIBRATION_MANIFEST"])

    def mutate(manifest):
        manifest["runtime_profile"]["batch_size"] = batch_size
        manifest["model_runtime_fingerprint"] = runtime_profile_fingerprint(
            manifest["runtime_profile"]
        )

    _rewrite_manifest(path, mutate)
    env["BATCH_SIZE"] = str(batch_size)
    env["VERIFIER_EVAL_BATCH_SIZE"] = str(batch_size)
    assert any(
        "transcript reveal limit" in finding
        for finding in calibrated_profile_findings(env)
    )


def test_deployment_cli_rejects_huge_runtime_number_without_traceback(tmp_path):
    env = _valid_calibrated_profile_env(tmp_path)
    path = Path(env["FLCHAIN_CALIBRATION_MANIFEST"])

    def mutate(manifest):
        manifest["runtime_profile"]["max_grad_norm"] = 10**4000

    _rewrite_manifest(path, mutate)
    env["FLCHAIN_DEPLOYMENT_MODE"] = "production"
    env_file = tmp_path / "malformed.env"
    env_file.write_text(
        "\n".join(f"{key}={value}" for key, value in env.items()) + "\n",
        encoding="utf-8",
    )
    result = subprocess.run(
        [
            sys.executable,
            "scripts/validate_deployment_env.py",
            "--mode",
            "production",
            str(env_file),
        ],
        cwd=str(ROOT),
        text=True,
        capture_output=True,
        check=False,
    )
    assert result.returncode == 1
    assert "Traceback" not in result.stderr


def test_deployment_cli_enforces_calibrated_profile_in_production(tmp_path):
    transcript = tmp_path / "ceremony.json"
    transcript.write_text(json.dumps(_ceremony_record()), encoding="utf-8")
    aggregator_ca = tmp_path / "aggregator-ca.crt"
    aggregator_ca.write_text("test CA", encoding="utf-8")
    chain_spec = tmp_path / "chain-raw.json"
    node_key = tmp_path / "node.key"
    node_key.write_text("test node key", encoding="utf-8")
    env = {
        "FLCHAIN_DEPLOYMENT_MODE": "production",
        "COMPOSE_PROFILES": "worker",
        "FLCHAIN_CHAIN_SPEC": "/spec/chain-raw.json",
        "FLCHAIN_CHAIN_SPEC_HOST_PATH": str(chain_spec),
        "FLCHAIN_NODE_KEY_HOST_PATH": str(node_key),
        "FLCHAIN_RPC_METHODS": "Safe",
        "FLCHAIN_RPC_CORS": "https://operator.example",
        "CHAIN_SIGNER_URI": "worker-production-signer",
        "VERIFIER_SIGNER_URI": "verifier-production-signer",
        "CHAIN_SUDO_URI": "operator-production-signer",
        "CHAIN_ALLOW_DEV_KEYS": "0",
        "FLCHAIN_ALLOW_INSECURE_GRPC": "0",
        "AGGREGATOR_AUTH_TOKEN": "a" * 32,
        "AGGREGATOR_URL": "aggregator:8080",
        "VERIFIER_DA_URL": "https://replica.example/flchain-da",
        "FLCHAIN_AGGREGATOR_CA_CERT_HOST_PATH": str(aggregator_ca),
        "USE_RUST_VSS": "1",
        "RSA_SETUP_TRANSCRIPT_PATH": str(transcript),
        "FLCHAIN_DP_STATE_FILE": "/var/lib/flchain/dp-accountant.json",
        "FLCHAIN_VRF_SEED_FILE": "/var/lib/flchain/vrf-seed.bin",
        "FLCHAIN_DP_AUDIT_REVEAL_DIR": "/var/lib/flchain-audit/reveals",
        "FLCHAIN_SINGLE_HOST_REHEARSAL": "1",
        **_valid_calibrated_profile_env(tmp_path),
    }
    _write_matching_chain_spec(chain_spec, env)
    env_file = tmp_path / "production.env"
    env_file.write_text(
        "\n".join(f"{key}={value}" for key, value in env.items()) + "\n",
        encoding="utf-8",
    )

    command = [
        sys.executable,
        "scripts/validate_deployment_env.py",
        "--mode",
        "production",
        str(env_file),
    ]
    accepted = subprocess.run(
        command, cwd=str(ROOT), text=True, capture_output=True, check=False
    )
    assert accepted.returncode == 0, accepted.stderr

    env.pop("FLCHAIN_SINGLE_HOST_REHEARSAL")
    env_file.write_text(
        "\n".join(f"{key}={value}" for key, value in env.items()) + "\n",
        encoding="utf-8",
    )
    unacknowledged_mailbox = subprocess.run(
        command, cwd=str(ROOT), text=True, capture_output=True, check=False
    )
    assert unacknowledged_mailbox.returncode == 1
    assert "FLCHAIN_SINGLE_HOST_REHEARSAL=1" in unacknowledged_mailbox.stderr
    env["FLCHAIN_SINGLE_HOST_REHEARSAL"] = "1"

    for profile, signer_key in (
        ("worker", "CHAIN_SIGNER_URI"),
        ("verifier", "VERIFIER_SIGNER_URI"),
    ):
        signer = env.pop(signer_key)
        env["COMPOSE_PROFILES"] = profile
        env_file.write_text(
            "\n".join(f"{key}={value}" for key, value in env.items()) + "\n",
            encoding="utf-8",
        )
        missing_signer = subprocess.run(
            command, cwd=str(ROOT), text=True, capture_output=True, check=False
        )
        assert missing_signer.returncode == 1
        assert signer_key in missing_signer.stderr
        env[signer_key] = signer
    env["COMPOSE_PROFILES"] = "worker"

    del env["FLCHAIN_AGGREGATOR_CA_CERT_HOST_PATH"]
    env_file.write_text(
        "\n".join(f"{key}={value}" for key, value in env.items()) + "\n",
        encoding="utf-8",
    )
    rejected = subprocess.run(
        command, cwd=str(ROOT), text=True, capture_output=True, check=False
    )
    assert rejected.returncode == 1
    assert "FLCHAIN_AGGREGATOR_CA_CERT_HOST_PATH" in rejected.stderr

    env["FLCHAIN_CAL_IMAGE"] = "registry.example/flchain:latest"
    env_file.write_text(
        "\n".join(f"{key}={value}" for key, value in env.items()) + "\n",
        encoding="utf-8",
    )
    rejected = subprocess.run(
        command, cwd=str(ROOT), text=True, capture_output=True, check=False
    )
    assert rejected.returncode == 1
    assert "immutable image reference" in rejected.stderr


def test_production_env_rejects_missing_cors_spec_and_dev_multiworker(tmp_path):
    transcript = tmp_path / "ceremony.json"
    transcript.write_text(json.dumps(_ceremony_record()), encoding="utf-8")
    env_file = tmp_path / "production.env"
    env_file.write_text(
        "\n".join(
            [
                "FLCHAIN_DEPLOYMENT_MODE=production",
                "COMPOSE_PROFILES=multi-worker,operator",
                "FLCHAIN_CHAIN_SPEC=/spec/chain-raw.json",
                "OPERATOR_SIGNER_URI=operator-production-signer",
                "OPERATOR_RESOLVE_AUDITS=1",
                "CHAIN_ALLOW_DEV_KEYS=0",
                "FLCHAIN_ALLOW_INSECURE_GRPC=0",
                "USE_RUST_VSS=1",
                f"RSA_SETUP_TRANSCRIPT_PATH={transcript}",
                "FLCHAIN_DP_STATE_FILE=/var/lib/flchain/dp-accountant.json",
                "FLCHAIN_VRF_SEED_FILE=/var/lib/flchain/vrf-seed.bin",
                "FLCHAIN_DP_AUDIT_REVEAL_DIR=/var/lib/flchain-audit/reveals",
            ]
        )
        + "\n",
        encoding="utf-8",
    )

    result = subprocess.run(
        [
            sys.executable,
            "scripts/validate_deployment_env.py",
            "--mode",
            "production",
            str(env_file),
        ],
        cwd=str(ROOT),
        text=True,
        capture_output=True,
        check=False,
    )
    assert result.returncode == 1
    assert "trusted FLCHAIN_RPC_CORS" in result.stderr
    assert "dev-only multi-worker" in result.stderr
    assert "must not consume" in result.stderr
    assert "FLCHAIN_CHAIN_SPEC_HOST_PATH" in result.stderr
    assert "FLCHAIN_NODE_KEY_HOST_PATH" in result.stderr


def _node_only_production_env(tmp_path: Path, spec_contents: str) -> dict[str, str]:
    chain_spec = tmp_path / "chain-raw.json"
    chain_spec.write_text(spec_contents, encoding="utf-8")
    node_key = tmp_path / "node.key"
    node_key.write_text("node key", encoding="utf-8")
    return {
        "FLCHAIN_DEPLOYMENT_MODE": "production",
        "COMPOSE_PROFILES": "",
        "FLCHAIN_CHAIN_SPEC": "/spec/chain-raw.json",
        "FLCHAIN_CHAIN_SPEC_HOST_PATH": str(chain_spec),
        "FLCHAIN_NODE_KEY_HOST_PATH": str(node_key),
        "FLCHAIN_RPC_CORS": "https://operator.example",
        "CHAIN_ALLOW_DEV_KEYS": "0",
    }


def _run_deployment_gate(
    tmp_path: Path, env: dict[str, str], *, cli_mode: str | None = "production"
) -> subprocess.CompletedProcess[str]:
    env_file = tmp_path / "node.env"
    env_file.write_text(
        "\n".join(f"{key}={value}" for key, value in env.items()) + "\n",
        encoding="utf-8",
    )
    command = [sys.executable, "scripts/validate_deployment_env.py"]
    if cli_mode is not None:
        command.extend(("--mode", cli_mode))
    command.append(str(env_file))
    return subprocess.run(
        command,
        cwd=str(ROOT),
        text=True,
        capture_output=True,
        check=False,
    )


def test_production_gate_accepts_explicit_node_only_role_scope(tmp_path):
    env = _node_only_production_env(
        tmp_path,
        (ROOT / "chain" / "specs" / "production-genesis-patch.json").read_text(
            encoding="utf-8"
        ),
    )
    result = _run_deployment_gate(tmp_path, env)
    assert result.returncode == 0, result.stderr


def test_production_gate_rejects_structurally_empty_host_spec(tmp_path):
    env = _node_only_production_env(tmp_path, "{}")

    result = _run_deployment_gate(tmp_path, env)

    assert result.returncode == 1
    assert "production chain spec could not be validated" in result.stderr
    assert "neither genesis.raw.top nor a runtimeGenesis patch" in result.stderr


@pytest.mark.parametrize(
    "alias",
    [
        "local_testnet",
        "chain-raw.json",
        "/spec/../spec/chain-raw.json",
    ],
)
def test_production_gate_rejects_chain_spec_aliases(tmp_path, alias):
    env = _node_only_production_env(
        tmp_path,
        (ROOT / "chain" / "specs" / "production-genesis-patch.json").read_text(
            encoding="utf-8"
        ),
    )
    env["FLCHAIN_CHAIN_SPEC"] = alias

    result = _run_deployment_gate(tmp_path, env)

    assert result.returncode == 1
    assert "FLCHAIN_CHAIN_SPEC=/spec/chain-raw.json exactly" in result.stderr


def test_deployment_mode_typo_and_cli_override_cannot_bypass_env_mode(tmp_path):
    patch = (
        ROOT / "chain" / "specs" / "production-genesis-patch.json"
    ).read_text(encoding="utf-8")
    env = _node_only_production_env(tmp_path, patch)
    env["FLCHAIN_DEPLOYMENT_MODE"] = "prodution"

    typo = _run_deployment_gate(tmp_path, env, cli_mode=None)

    assert typo.returncode == 1
    assert "must be exactly local, devnet, or production" in typo.stderr

    env["FLCHAIN_DEPLOYMENT_MODE"] = "local"
    production_override = _run_deployment_gate(tmp_path, env)

    assert production_override.returncode == 1
    assert "--mode production requires the env file" in production_override.stderr

    env["FLCHAIN_DEPLOYMENT_MODE"] = "production"
    local_override = _run_deployment_gate(tmp_path, env, cli_mode="local")

    assert local_override.returncode == 1
    assert "must not contradict FLCHAIN_DEPLOYMENT_MODE" in local_override.stderr


def test_production_gate_accepts_verifier_without_worker_or_ceremony(tmp_path):
    chain_spec = tmp_path / "chain-raw.json"
    node_key = tmp_path / "node.key"
    node_key.write_text("node key", encoding="utf-8")
    env = _valid_calibrated_profile_env(tmp_path)
    env.update(
        {
            "FLCHAIN_DEPLOYMENT_MODE": "production",
            "COMPOSE_PROFILES": "verifier",
            "FLCHAIN_CHAIN_SPEC": "/spec/chain-raw.json",
            "FLCHAIN_CHAIN_SPEC_HOST_PATH": str(chain_spec),
            "FLCHAIN_NODE_KEY_HOST_PATH": str(node_key),
            "FLCHAIN_RPC_CORS": "https://operator.example",
            "VERIFIER_SIGNER_URI": "verifier-production-signer",
            "CHAIN_ALLOW_DEV_KEYS": "0",
            "FLCHAIN_ALLOW_INSECURE_GRPC": "0",
            "FLCHAIN_DP_AUDIT_REVEAL_DIR": "/var/lib/flchain-audit/reveals",
            "FLCHAIN_SINGLE_HOST_REHEARSAL": "1",
            "VERIFIER_DA_URL": "https://replica.example/flchain-da",
        }
    )
    for key in (
        "FLCHAIN_POTT",
        "WORKER_MODEL",
        "LOCAL_STEPS",
        "BATCH_SIZE",
    ):
        env.pop(key, None)
    _write_matching_chain_spec(chain_spec, env)
    env_file = tmp_path / "verifier.env"
    env_file.write_text(
        "\n".join(f"{key}={value}" for key, value in env.items()) + "\n",
        encoding="utf-8",
    )
    result = subprocess.run(
        [
            sys.executable,
            "scripts/validate_deployment_env.py",
            "--mode",
            "production",
            str(env_file),
        ],
        cwd=str(ROOT),
        text=True,
        capture_output=True,
        check=False,
    )
    assert result.returncode == 0, result.stderr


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
                "VERIFIER_SIGNER_URI=//Bob",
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
    assert "VERIFIER_SIGNER_URI=//Bob" in err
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
