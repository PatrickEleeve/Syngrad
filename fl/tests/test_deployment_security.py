from __future__ import annotations

import hashlib
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "fl"))

from flchain_fl.runtime_profile import (  # noqa: E402
    RUNTIME_PACKAGE_DISTRIBUTIONS,
    RUNTIME_SOURCE_FILES,
    runtime_profile_fingerprint,
)

from scripts.check_audit_reveal_s3 import (
    audit_reveal_bucket_findings,
    cloudformation_template_findings,
    writer_cloudformation_template_findings,
)
from scripts.validate_deployment_env import (
    CALIBRATED_MODEL_FAMILIES,
    audit_reveal_store_findings,
    calibrated_profile_findings,
    threshold_unmask_state_findings,
)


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

    entrypoint = (ROOT / "docker" / "entrypoint-node.sh").read_text(encoding="utf-8")
    assert '[ "$chain_spec" != "/spec/chain-raw.json" ]' in entrypoint
    assert "multiple --chain arguments" in entrypoint


def test_daemon_loops_default_to_production_deployment_mode():
    # The loops resolve FLCHAIN_DEPLOYMENT_MODE at import time. An operator
    # who forgets the variable must get the production posture, never the
    # single-daemon local behaviour (unattested finalize, plaintext reveal
    # stores, missing-DA-store tolerance).
    env = {
        key: value
        for key, value in os.environ.items()
        if key != "FLCHAIN_DEPLOYMENT_MODE"
    }
    env["PYTHONPATH"] = os.pathsep.join([str(ROOT), str(ROOT / "fl")])
    code = (
        "import scripts.auditor_settle_loop as operator, "
        "scripts.leader_loop as leader; "
        "print(operator.DEPLOYMENT_MODE, leader.DEPLOYMENT_MODE)"
    )
    result = subprocess.run(
        [sys.executable, "-c", code],
        cwd=str(ROOT),
        env=env,
        text=True,
        capture_output=True,
        check=False,
    )
    assert result.returncode == 0, result.stderr
    assert result.stdout.split() == ["production", "production"]
    # verifier_loop resolves its mode inside main(); assert the same default.
    verifier_source = (ROOT / "scripts" / "verifier_loop.py").read_text(
        encoding="utf-8"
    )
    assert 'os.getenv("FLCHAIN_DEPLOYMENT_MODE", "production")' in verifier_source


def test_single_node_example_env_uses_an_authoring_chain_spec():
    # A lone node on the three-authority `local` spec never authors (0 peers
    # => offline, force_authoring=false); the single-node example must use dev.
    example = (ROOT / "docker" / "compose.env.example").read_text(encoding="utf-8")
    assert "\nFLCHAIN_CHAIN_SPEC=dev\n" in example
    assert "\nFLCHAIN_CHAIN_SPEC=local\n" not in example
    # The multi-validator low-memory profile keeps the shared `local` genesis.
    lowmem = (ROOT / "docker" / "compose.lowmem.env").read_text(encoding="utf-8")
    assert "\nFLCHAIN_CHAIN_SPEC=local\n" in f"\n{lowmem}"


def test_node_container_ports_are_fixed_and_only_host_ports_vary():
    compose = (ROOT / "docker" / "docker-compose.yml").read_text(encoding="utf-8")
    for flag, port in (("--rpc-port", "9944"), ("--prometheus-port", "9615"), ("--port", "30333")):
        assert f'- "{flag}"\n      - "{port}"' in compose
    for variable in ("FLCHAIN_RPC_PORT", "FLCHAIN_NODE_PROMETHEUS_PORT", "FLCHAIN_P2P_PORT"):
        assert f'      - "${{{variable}:-' not in compose
    for name in ("docker-compose.yml", "docker-compose.host.yml"):
        text = (ROOT / "docker" / name).read_text(encoding="utf-8")
        assert '      AGGREGATOR_PORT: "8080"\n' in text, name
        assert "AGGREGATOR_PORT: ${FLCHAIN_AGGREGATOR_PORT" not in text, name


@pytest.mark.skipif(shutil.which("docker") is None, reason="docker CLI not installed")
def test_rendered_compose_maps_custom_host_ports_to_fixed_container_ports():
    env = {
        **os.environ,
        "FLCHAIN_RPC_PORT": "19944",
        "FLCHAIN_P2P_PORT": "30343",
        "FLCHAIN_NODE_PROMETHEUS_PORT": "19615",
        "FLCHAIN_AGGREGATOR_PORT": "18080",
    }
    result = subprocess.run(
        ["docker", "compose", "-f", "docker/docker-compose.yml", "config", "--format", "json", "node", "aggregator"],
        cwd=str(ROOT),
        env=env,
        text=True,
        capture_output=True,
        check=False,
    )
    if result.returncode != 0 and "is not a docker command" in result.stderr:
        pytest.skip("docker compose plugin not installed")
    assert result.returncode == 0, result.stderr
    node = json.loads(result.stdout)["services"]["node"]
    published = {int(p["target"]): str(p["published"]) for p in node["ports"]}
    assert published == {9944: "19944", 30333: "30343", 9615: "19615"}
    command = node["command"]
    for flag, port in (("--rpc-port", "9944"), ("--prometheus-port", "9615"), ("--port", "30333")):
        assert command[command.index(flag) + 1] == port
    aggregator = json.loads(result.stdout)["services"]["aggregator"]
    assert [(p["target"], str(p["published"])) for p in aggregator["ports"]] == [(8080, "18080")]
    assert aggregator["environment"]["AGGREGATOR_PORT"] == "8080"


def test_calibrated_compose_overlays_pin_production_runtime_roles_to_one_digest():
    main = (ROOT / "docker" / "docker-compose.calibrated.yml").read_text(
        encoding="utf-8"
    )
    host = (ROOT / "docker" / "docker-compose.host.calibrated.yml").read_text(
        encoding="utf-8"
    )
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
    worker = (ROOT / "docker" / "docker-compose.worker-production.yml").read_text(
        encoding="utf-8"
    )
    assert "TLS_CERT_PATH: /run/flchain-secrets/aggregator.crt" in aggregator
    assert "TLS_KEY_PATH: /run/flchain-secrets/aggregator.key" in aggregator
    assert "FLCHAIN_PARAMS_FILE" not in aggregator
    assert "FLCHAIN_UNMASK_RELAY_STATE_FILE:?" in aggregator
    assert "FLCHAIN_AGGREGATOR_ROUND_STATE_FILE:?" in aggregator
    assert "AGGREGATOR_SIGNER_URI:?" in aggregator
    assert "FLCHAIN_DEPLOYMENT_MODE: production" in aggregator
    # S6b fail-closed: the base file's development default (0) must never
    # reach a production aggregator, which would refuse to start on it.
    assert 'AGGREGATOR_ENFORCE_EXCLUSION: "1"' in aggregator
    assert 'AGGREGATOR_RECEIPT_CONTEXT: "1"' in aggregator
    assert "AGGREGATOR_CA_CERT_PATH" in worker
    assert "AGGREGATOR_AUTH_TOKEN:?" in worker
    assert "FLCHAIN_THRESHOLD_UNMASK_STATE_DIR:?" in worker
    assert "FLCHAIN_RECEIPT_DIR:?" in worker
    assert "TLS_KEY_PATH" not in worker
    assert "TLS_KEY_HOST_PATH" not in worker
    leader = (ROOT / "docker" / "docker-compose.leader-production.yml").read_text(
        encoding="utf-8"
    )
    assert "AGGREGATOR_CA_CERT_PATH" in leader
    assert "AGGREGATOR_SIGNER_URI:?" in leader
    assert "FLCHAIN_DEPLOYMENT_MODE: production" in leader
    assert "TLS_KEY" not in leader
    node = (ROOT / "docker" / "docker-compose.node-production.yml").read_text(
        encoding="utf-8"
    )
    assert "FLCHAIN_NODE_EXTRA_ARGS:?" in node
    assert "FLCHAIN_NODE_KEY_HOST_PATH:?" in node
    assert "FLCHAIN_RPC_CORS:?" in node
    assert "--alice" not in node


def test_live_smoke_jobs_run_on_isolated_github_hosted_linux():
    smoke = (ROOT / ".github" / "workflows" / "smoke.yml").read_text(encoding="utf-8")
    runners = {
        line.strip().removeprefix("runs-on:").strip()
        for line in smoke.splitlines()
        if line.strip().startswith("runs-on:")
    }
    assert runners == {"ubuntu-24.04"}
    concurrency = smoke.split("\nconcurrency:", 1)[1].split("\nenv:", 1)[0]
    assert "group: ${{ github.workflow }}-${{ github.ref }}" in concurrency
    assert "cancel-in-progress: false" in concurrency


def test_host_compose_persists_pott_and_supports_remote_reveal_mount():
    host = (ROOT / "docker" / "docker-compose.host.yml").read_text(encoding="utf-8")
    assert 'profiles: ["verifier"]' in host
    assert "FLCHAIN_POTT_DIR: /var/lib/flchain/pott" in host
    assert "FLCHAIN_DP_STATE_FILE: /var/lib/flchain/dp-accountant.json" in host
    assert "FLCHAIN_VRF_SEED_FILE: /var/lib/flchain/vrf-seed.bin" in host
    assert "FLCHAIN_THRESHOLD_UNMASK: ${FLCHAIN_THRESHOLD_UNMASK:-1}" in host
    assert "FLCHAIN_THRESHOLD_UNMASK_STATE_DIR:" in host
    assert "FLCHAIN_RECEIPT_DIR:" in host
    assert "FLCHAIN_UNMASK_RELAY_STATE_FILE:" in host
    assert "FLCHAIN_AGGREGATOR_ROUND_STATE_FILE:" in host
    assert host.count("${FLCHAIN_ALLOW_INSECURE_GRPC:-0}") == 2
    assert "${FLCHAIN_ALLOW_INSECURE_GRPC:-1}" not in host
    assert (
        host.count(
            "${FLCHAIN_AUDIT_REVEAL_VOLUME:-audit-reveal-data}:/var/lib/flchain-audit"
        )
        == 2
    )
    assert (
        host.count(
            "${FLCHAIN_AUDIT_REVEAL_VOLUME:-audit-reveal-data}:/var/lib/flchain-audit:ro"
        )
        == 1
    )
    assert "worker-data:/var/lib/flchain" in host
    assert "ops-report-data:/var/lib/flchain-ops" in host
    assert "checkpoint-data:/var/lib/flchain-checkpoints" in host
    assert "unmask-relay-data:/var/lib/flchain/unmask-relay" in host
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
    assert "OPERATOR_EMPTY_EPOCH_RETRY_BLOCKS" in operator

    aggregator_image = (ROOT / "docker" / "Dockerfile.aggregator").read_text(
        encoding="utf-8"
    )
    assert "[s3,ipfs,substrate]" in aggregator_image
    worker_image = (ROOT / "docker" / "Dockerfile.worker").read_text(encoding="utf-8")
    assert "/var/lib/flchain-audit" in worker_image
    assert "[substrate,s3,gcs,ipfs]" in worker_image
    spec_overlay = (ROOT / "docker" / "docker-compose.spec.yml").read_text(
        encoding="utf-8"
    )
    assert "FLCHAIN_CHAIN_SPEC_HOST_PATH" in spec_overlay
    assert "FLCHAIN_CHAIN_SPEC_HOST_PATH:?" in spec_overlay
    assert ":/spec/chain-raw.json:ro" in spec_overlay


def test_runtime_profile_closure_covers_threshold_unmask_semantics():
    assert "fl/flchain_fl/threshold_unmask.py" in RUNTIME_SOURCE_FILES


def test_protocol_v6_production_state_paths_are_explicit_and_separate():
    worker_env = {
        "FLCHAIN_THRESHOLD_UNMASK": "1",
        "FLCHAIN_THRESHOLD_UNMASK_STATE_DIR": "/var/lib/flchain/threshold-unmask",
        "FLCHAIN_RECEIPT_DIR": "/var/lib/flchain/receipts",
    }
    assert (
        threshold_unmask_state_findings(
            worker_env,
            mode="production",
            enabled_roles={"worker"},
        )
        == []
    )

    aggregator_env = {
        "FLCHAIN_THRESHOLD_UNMASK": "1",
        "FLCHAIN_UNMASK_RELAY_STATE_FILE": (
            "/var/lib/flchain/unmask-relay/relay-state.json"
        ),
        "AGGREGATOR_STATE_FILE": ("/var/lib/flchain-checkpoints/v2_global_model.json"),
        "FLCHAIN_AGGREGATOR_ROUND_STATE_FILE": (
            "/var/lib/flchain-checkpoints/active-rounds/rounds.sqlite3"
        ),
    }
    assert (
        threshold_unmask_state_findings(
            aggregator_env,
            mode="production",
            enabled_roles={"aggregator"},
        )
        == []
    )

    missing_worker = threshold_unmask_state_findings(
        {"FLCHAIN_THRESHOLD_UNMASK": "1"},
        mode="production",
        enabled_roles={"worker"},
    )
    assert any("FLCHAIN_THRESHOLD_UNMASK_STATE_DIR" in item for item in missing_worker)
    assert any("FLCHAIN_RECEIPT_DIR" in item for item in missing_worker)

    reused_worker = dict(worker_env)
    reused_worker["FLCHAIN_RECEIPT_DIR"] = reused_worker[
        "FLCHAIN_THRESHOLD_UNMASK_STATE_DIR"
    ]
    reused_worker_findings = threshold_unmask_state_findings(
        reused_worker,
        mode="production",
        enabled_roles={"worker"},
    )
    assert any(
        "must name distinct durable directories" in item
        for item in reused_worker_findings
    )

    reused = dict(aggregator_env)
    reused["FLCHAIN_UNMASK_RELAY_STATE_FILE"] = reused["AGGREGATOR_STATE_FILE"]
    reused_findings = threshold_unmask_state_findings(
        reused,
        mode="production",
        enabled_roles={"aggregator"},
    )
    assert any("must name distinct durable files" in item for item in reused_findings)

    assert (
        threshold_unmask_state_findings(
            {}, mode="devnet", enabled_roles={"aggregator", "worker"}
        )
        == []
    )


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
        "source_sha256": {source: "30" * 32 for source in RUNTIME_SOURCE_FILES},
        "floating_point": {},
    }
    manifest = {
        "artifact": "flchain-pott-calibration-manifest",
        "schema_version": 2,
        "production_eligible": True,
        "blockers": [],
        "model_runtime_fingerprint": runtime_profile_fingerprint(runtime_profile),
        "model": "mnist-cnn",
        "epsilon": "0.125",
        "epsilon_quantized": 125,
        "epsilon_scale": 3,
        "min_reexecuted_steps": 5,
        "training_steps_per_round": 50,
        "audited_steps_per_round": 5,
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
        "FLCHAIN_GLOBAL_DA_URL": "https://replica.example/flchain-da",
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


def _valid_audit_reveal_s3_env() -> dict[str, str]:
    return {
        "FLCHAIN_AUDIT_REVEAL_STORE": "s3",
        "FLCHAIN_AUDIT_REVEAL_S3_BUCKET": "flchain-private-audit-reveals",
        "FLCHAIN_AUDIT_REVEAL_S3_EXPECTED_BUCKET_OWNER": "123456789012",
        "FLCHAIN_AUDIT_REVEAL_S3_KMS_KEY_ID": (
            "arn:aws:kms:us-east-1:123456789012:key/1234-abcd"
        ),
        "FLCHAIN_AUDIT_REVEAL_S3_REGION": "us-east-1",
        "FLCHAIN_AUDIT_REVEAL_S3_MIN_RETENTION_DAYS": "30",
    }


def _valid_audit_reveal_gcs_env() -> dict[str, str]:
    return {
        "FLCHAIN_AUDIT_REVEAL_STORE": "gcs",
        "FLCHAIN_AUDIT_REVEAL_GCS_BUCKET": "flchain-private-audit-reveals",
        "FLCHAIN_AUDIT_REVEAL_GCS_PROJECT_NUMBER": "123456789012",
        "FLCHAIN_AUDIT_REVEAL_GCS_KMS_KEY_NAME": (
            "projects/flchain/locations/us-central1/keyRings/audit/cryptoKeys/reveals"
        ),
        "FLCHAIN_AUDIT_REVEAL_GCS_LOCATION": "us-central1",
        "FLCHAIN_AUDIT_REVEAL_GCS_MIN_RETENTION_DAYS": "30",
    }


@pytest.mark.parametrize("role", ["worker", "verifier", "operator"])
def test_production_gcs_audit_reveals_accepted(role):
    env = _valid_audit_reveal_gcs_env()
    assert (
        audit_reveal_store_findings(env, mode="production", enabled_roles={role}) == []
    )
    env["FLCHAIN_AUDIT_REVEAL_REQUIRE_AUTH"] = "1"
    env["FLCHAIN_AUDIT_REVEAL_GENESIS_HASH"] = "0x" + "ab" * 32
    env["FLCHAIN_AUDIT_REVEAL_GCS_PREFIX"] = "private/audit-reveals"
    env["FLCHAIN_AUDIT_REVEAL_GCS_MIN_RETENTION_DAYS"] = "3650"
    assert (
        audit_reveal_store_findings(env, mode="production", enabled_roles={role}) == []
    )


@pytest.mark.parametrize(
    "suffix",
    ["BUCKET", "PROJECT_NUMBER", "KMS_KEY_NAME", "LOCATION", "MIN_RETENTION_DAYS"],
)
@pytest.mark.parametrize("value", [None, "", "   "])
def test_production_gcs_audit_reveals_require_security_pins(suffix, value):
    env = _valid_audit_reveal_gcs_env()
    key = "FLCHAIN_AUDIT_REVEAL_GCS_" + suffix
    if value is None:
        env.pop(key)
    else:
        env[key] = value
    findings = audit_reveal_store_findings(
        env, mode="production", enabled_roles={"worker"}
    )
    assert any(key in item for item in findings)


@pytest.mark.parametrize(
    "suffix,value",
    [
        ("BUCKET", "UPPER-bucket"),
        ("BUCKET", "a" * 64),
        ("BUCKET", "ab"),
        ("BUCKET", "192.0.2.1"),
        ("BUCKET", "google-audit"),
        ("BUCKET", "bad..bucket"),
        ("PROJECT_NUMBER", "project-id"),
        ("PROJECT_NUMBER", "１２３"),
        (
            "KMS_KEY_NAME",
            "projects/p/locations/us-central1/keyRings/a/cryptoKeys/b/cryptoKeyVersions/1",
        ),
        ("KMS_KEY_NAME", "short"),
        ("KMS_KEY_NAME", "projects/p/locations/us-central1/cryptoKeys/b"),
        ("LOCATION", "europe-west1"),
        ("LOCATION", "US CENTRAL1"),
        ("MIN_RETENTION_DAYS", "0"),
        ("MIN_RETENTION_DAYS", "3651"),
        ("MIN_RETENTION_DAYS", "01"),
        ("MIN_RETENTION_DAYS", "+1"),
        ("MIN_RETENTION_DAYS", "1.0"),
        ("MIN_RETENTION_DAYS", "no"),
        ("PREFIX", ""),
        ("PREFIX", "../reveals"),
        ("PREFIX", "audit//reveals"),
        ("PREFIX", "audit/./reveals"),
        ("PREFIX", "audit?reveals"),
    ],
)
def test_production_gcs_audit_reveals_reject_invalid_fields(suffix, value):
    env = _valid_audit_reveal_gcs_env()
    key = "FLCHAIN_AUDIT_REVEAL_GCS_" + suffix
    env[key] = value
    findings = audit_reveal_store_findings(
        env, mode="production", enabled_roles={"operator"}
    )
    assert any(key in item for item in findings)


@pytest.mark.parametrize(
    "key,value",
    [
        ("FLCHAIN_SINGLE_HOST_REHEARSAL", "1"),
        ("FLCHAIN_AUDIT_REVEAL_REQUIRE_AUTH", "0"),
        ("FLCHAIN_AUDIT_REVEAL_GENESIS_HASH", "bad"),
        ("FLCHAIN_AUDIT_REVEAL_S3_BUCKET", "inactive-bucket"),
    ],
)
def test_production_gcs_audit_reveals_reject_unsafe_common_settings(key, value):
    env = _valid_audit_reveal_gcs_env()
    env[key] = value
    findings = audit_reveal_store_findings(
        env, mode="production", enabled_roles={"worker"}
    )
    assert any(key in item for item in findings)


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
                    "dpBudgetLimitMilli": 100_000,
                    "requireTranscript": True,
                    "requirePayloadRoot": True,
                    "defaultAuditPolicy": policy,
                },
                "aggregation": {"allowUnattestedFinalize": False},
                "computeGovernance": {"rewardsHalted": True},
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


def test_default_v2_demo_model_has_a_supported_calibration_profile():
    assert "demo-v2" in CALIBRATED_MODEL_FAMILIES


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
    assert any(expected in finding for finding in calibrated_profile_findings(env))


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
    assert any(expected in finding for finding in calibrated_profile_findings(env))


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
        lambda manifest: manifest.__setitem__("model_runtime_fingerprint", "0" * 64),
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
    assert any("scale_log2" in finding for finding in calibrated_profile_findings(env))


def test_calibrated_manifest_rejects_uncontrolled_numeric_environment(tmp_path):
    env = _valid_calibrated_profile_env(tmp_path)
    path = Path(env["FLCHAIN_CALIBRATION_MANIFEST"])

    def mutate(manifest):
        manifest["runtime_profile"]["numeric_environment"]["MKL_CBWR"] = "COMPATIBLE"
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
        "FLCHAIN_DP_STATE_FILE": "/var/lib/flchain/dp-accountant.json",
        "FLCHAIN_VRF_SEED_FILE": "/var/lib/flchain/vrf-seed.bin",
        "FLCHAIN_THRESHOLD_UNMASK": "1",
        "FLCHAIN_THRESHOLD_UNMASK_STATE_DIR": "/var/lib/flchain/threshold-unmask",
        "FLCHAIN_RECEIPT_DIR": "/var/lib/flchain/receipts",
        **_valid_audit_reveal_s3_env(),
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

    remote_store = {
        key: env.pop(key)
        for key in tuple(env)
        if key.startswith("FLCHAIN_AUDIT_REVEAL_S3_")
        or key == "FLCHAIN_AUDIT_REVEAL_STORE"
    }
    env.update(
        {
            "FLCHAIN_AUDIT_REVEAL_STORE": "local",
            "FLCHAIN_DP_AUDIT_REVEAL_DIR": "/var/lib/flchain-audit/reveals",
            "FLCHAIN_SINGLE_HOST_REHEARSAL": "1",
        }
    )
    env_file.write_text(
        "\n".join(f"{key}={value}" for key, value in env.items()) + "\n",
        encoding="utf-8",
    )
    unacknowledged_mailbox = subprocess.run(
        command, cwd=str(ROOT), text=True, capture_output=True, check=False
    )
    assert unacknowledged_mailbox.returncode == 1
    assert "cannot be claimed as production" in unacknowledged_mailbox.stderr
    env.pop("FLCHAIN_DP_AUDIT_REVEAL_DIR")
    env.pop("FLCHAIN_SINGLE_HOST_REHEARSAL")
    env.pop("FLCHAIN_AUDIT_REVEAL_STORE")
    env.update(remote_store)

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


def _calibrated_production_patch() -> str:
    """The checked-in production patch with its seed audit policy replaced.

    The checked-in patch still carries the public-testnet seed provenance,
    which the production gate rejects until B4 calibration lands.
    """
    spec = json.loads(
        (ROOT / "chain" / "specs" / "production-genesis-patch.json").read_text(
            encoding="utf-8"
        )
    )
    policy = spec["flPow"]["defaultAuditPolicy"]
    policy["modelRuntimeFingerprint"] = [0x5A] * 32
    policy["calibrationManifestHash"] = [0xA5] * 32
    return json.dumps(spec)


def test_production_gate_accepts_explicit_node_only_role_scope(tmp_path):
    env = _node_only_production_env(tmp_path, _calibrated_production_patch())
    result = _run_deployment_gate(tmp_path, env)
    assert result.returncode == 0, result.stderr


def test_production_gate_rejects_seed_audit_policy(tmp_path):
    env = _node_only_production_env(
        tmp_path,
        (ROOT / "chain" / "specs" / "production-genesis-patch.json").read_text(
            encoding="utf-8"
        ),
    )

    result = _run_deployment_gate(tmp_path, env)

    assert result.returncode == 1
    assert "public-testnet seed provenance" in result.stderr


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
    patch = (ROOT / "chain" / "specs" / "production-genesis-patch.json").read_text(
        encoding="utf-8"
    )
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


def test_production_gate_accepts_verifier_without_worker_role(tmp_path):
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
            "VERIFIER_DA_URL": "https://replica.example/flchain-da",
            **_valid_audit_reveal_s3_env(),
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
            ]
        ),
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
    err = result.stderr
    assert "--unsafe-force-node-key-generation" in err
    assert "FLCHAIN_RPC_CORS=all" in err
    assert "CHAIN_ALLOW_DEV_KEYS=1" in err
    assert "VERIFIER_SIGNER_URI=//Bob" in err
    assert "plaintext gRPC" in err
    assert "public bind FLCHAIN_AGGREGATOR_BIND_HOST=0.0.0.0" in err


def test_aggregator_startup_preflight_blocks_insecure_production():
    from flchain_fl.aggregator import (
        _run_startup_preflight,
        evaluate_production_preflight,
    )

    insecure_env = {
        "FLCHAIN_DEPLOYMENT_MODE": "production",
        "FLCHAIN_ALLOW_INSECURE_GRPC": "1",
    }
    findings = evaluate_production_preflight(
        insecure_env, host="0.0.0.0", has_tls=False
    )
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


def test_production_env_names_retired_vss_settings(tmp_path):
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
                "USE_RUST_VSS=1",
                "RSA_SETUP_TRANSCRIPT_PATH=/run/ceremony.json",
            ]
        ),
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
    # Protocol 9 (ADR 0055) removed VSS: a stale env file is named, not obeyed.
    assert "USE_RUST_VSS was retired" in result.stderr
    assert "RSA_SETUP_TRANSCRIPT_PATH was retired" in result.stderr
    assert "FLCHAIN_DP_STATE_FILE" in result.stderr
    assert "FLCHAIN_VRF_SEED_FILE" in result.stderr
    assert "FLCHAIN_AUDIT_REVEAL_STORE=s3" in result.stderr


def test_audit_reveal_store_env_is_remote_and_fail_closed_in_production(tmp_path):
    env = _valid_audit_reveal_s3_env()
    assert (
        audit_reveal_store_findings(
            env,
            mode="production",
            enabled_roles={"worker"},
        )
        == []
    )

    local_env = {
        "FLCHAIN_AUDIT_REVEAL_STORE": "local",
        "FLCHAIN_DP_AUDIT_REVEAL_DIR": str(tmp_path / "reveals"),
        "FLCHAIN_SINGLE_HOST_REHEARSAL": "1",
    }
    local_findings = audit_reveal_store_findings(
        local_env,
        mode="production",
        enabled_roles={"verifier"},
    )
    assert any("cannot be claimed as production" in item for item in local_findings)
    assert (
        audit_reveal_store_findings(
            local_env,
            mode="devnet",
            enabled_roles=None,
        )
        == []
    )

    local_env.pop("FLCHAIN_SINGLE_HOST_REHEARSAL")
    assert any(
        "FLCHAIN_SINGLE_HOST_REHEARSAL=1" in item
        for item in audit_reveal_store_findings(
            local_env,
            mode="devnet",
            enabled_roles=None,
        )
    )

    s3_rehearsal = _valid_audit_reveal_s3_env()
    s3_rehearsal["FLCHAIN_SINGLE_HOST_REHEARSAL"] = "1"
    assert any(
        "must not set FLCHAIN_SINGLE_HOST_REHEARSAL=1" in item
        for item in audit_reveal_store_findings(
            s3_rehearsal,
            mode="production",
            enabled_roles={"worker"},
        )
    )


@pytest.mark.parametrize(
    "missing_key",
    [
        "FLCHAIN_AUDIT_REVEAL_S3_BUCKET",
        "FLCHAIN_AUDIT_REVEAL_S3_EXPECTED_BUCKET_OWNER",
        "FLCHAIN_AUDIT_REVEAL_S3_KMS_KEY_ID",
        "FLCHAIN_AUDIT_REVEAL_S3_REGION",
        "FLCHAIN_AUDIT_REVEAL_S3_MIN_RETENTION_DAYS",
    ],
)
def test_audit_reveal_store_env_requires_every_s3_security_pin(missing_key):
    env = _valid_audit_reveal_s3_env()
    env.pop(missing_key)
    findings = audit_reveal_store_findings(
        env,
        mode="production",
        enabled_roles={"worker"},
    )
    assert any(missing_key in item for item in findings)


@pytest.mark.parametrize(
    ("key", "value", "expected"),
    [
        (
            "FLCHAIN_AUDIT_REVEAL_S3_EXPECTED_BUCKET_OWNER",
            "123",
            "12-digit AWS account ID",
        ),
        (
            "FLCHAIN_AUDIT_REVEAL_S3_BUCKET",
            "Not_A_Bucket",
            "DNS-compatible S3 bucket name",
        ),
        (
            "FLCHAIN_AUDIT_REVEAL_S3_REGION",
            "global",
            "explicit AWS region",
        ),
        (
            "FLCHAIN_AUDIT_REVEAL_S3_KMS_KEY_ID",
            "alias/aws/s3",
            "customer-managed KMS key ARN",
        ),
        (
            "FLCHAIN_AUDIT_REVEAL_S3_MIN_RETENTION_DAYS",
            "0",
            "canonical integer in 1..3650",
        ),
    ],
)
def test_audit_reveal_store_env_rejects_malformed_s3_pins(key, value, expected):
    env = _valid_audit_reveal_s3_env()
    env[key] = value
    findings = audit_reveal_store_findings(
        env,
        mode="production",
        enabled_roles={"operator"},
    )
    assert any(expected in item for item in findings)


def test_audit_reveal_store_env_rejects_cross_account_region_and_http_endpoint():
    env = _valid_audit_reveal_s3_env()
    env.update(
        {
            "FLCHAIN_AUDIT_REVEAL_S3_EXPECTED_BUCKET_OWNER": "210987654321",
            "FLCHAIN_AUDIT_REVEAL_S3_REGION": "us-west-2",
            "FLCHAIN_AUDIT_REVEAL_S3_ENDPOINT": "http://minio.internal:9000",
        }
    )
    findings = audit_reveal_store_findings(
        env,
        mode="production",
        enabled_roles={"worker", "verifier"},
    )
    assert any("KMS key account" in item for item in findings)
    assert any("KMS key region" in item for item in findings)
    assert any("must be an HTTPS origin" in item for item in findings)
    assert any(
        "requires FLCHAIN_AUDIT_REVEAL_S3_CA_BUNDLE" in item for item in findings
    )


def test_production_gate_does_not_certify_custom_s3_semantics(tmp_path):
    ca_bundle = tmp_path / "custom-s3-ca.pem"
    ca_bundle.write_text("test CA", encoding="utf-8")
    env = _valid_audit_reveal_s3_env()
    env.update(
        {
            "FLCHAIN_AUDIT_REVEAL_S3_ENDPOINT": "https://objects.internal:9000",
            "FLCHAIN_AUDIT_REVEAL_S3_CA_BUNDLE": str(ca_bundle),
        }
    )
    findings = audit_reveal_store_findings(
        env,
        mode="production",
        enabled_roles={"worker"},
    )
    assert any("independent acceptance is required" in item for item in findings)
    assert any("fake/MinIO tests" in item for item in findings)


def test_audit_reveal_cloudformation_template_has_least_privilege_controls():
    base_path = ROOT / "scripts" / "audit-reveal-s3-cloudformation.json"
    writer_path = ROOT / "scripts" / "audit-reveal-s3-writer-cloudformation.json"
    base = json.loads(base_path.read_text(encoding="utf-8"))
    writer = json.loads(writer_path.read_text(encoding="utf-8"))
    assert cloudformation_template_findings(base) == []
    assert writer_cloudformation_template_findings(writer) == []

    assert "WriterPolicy" not in base["Resources"]
    assert "WorkerPrefix" not in base["Parameters"]
    assert set(writer["Parameters"]) == {
        "BaseStackName",
        "WorkerPrefix",
        "WriterRoleName",
    }
    assert "GenesisHash" not in writer["Parameters"]
    assert "AuditRevealPrefix" not in writer["Parameters"]
    serialized_writer = json.dumps(writer, sort_keys=True)
    assert "${BaseStackName}-GenesisHash" in serialized_writer
    assert "${BaseStackName}-AuditRevealPrefix" in serialized_writer
    assert base["Resources"]["ReaderPolicy"]["Properties"]["Roles"] == [
        {"Ref": "ReaderRoleName"}
    ]
    janitor = base["Resources"]["JanitorPolicy"]
    assert janitor["Properties"]["Roles"] == [{"Ref": "JanitorRoleName"}]
    janitor_actions = janitor["Properties"]["PolicyDocument"]["Statement"][0]["Action"]
    assert "s3:DeleteObjectVersion" in janitor_actions
    assert "s3:DeleteObject" not in janitor_actions
    assert set(writer["Resources"]) == {"WriterPolicy"}
    assert writer["Resources"]["WriterPolicy"]["Properties"]["Roles"] == [
        {"Ref": "WriterRoleName"}
    ]

    widened = json.loads(json.dumps(writer))
    widened["Resources"]["WriterPolicy"]["Properties"]["PolicyDocument"]["Statement"][
        0
    ]["Action"] = ["s3:GetObject", "s3:ListBucket"]
    findings = writer_cloudformation_template_findings(widened)
    assert any("WriterPolicy actions" in item for item in findings)

    unversioned_delete = json.loads(json.dumps(base))
    actions = unversioned_delete["Resources"]["JanitorPolicy"]["Properties"][
        "PolicyDocument"
    ]["Statement"][0]["Action"]
    actions.append("s3:DeleteObject")
    assert any(
        "JanitorPolicy actions" in item or "unversioned" in item
        for item in cloudformation_template_findings(unversioned_delete)
    )

    nonconditional = json.loads(json.dumps(base))
    statements = nonconditional["Resources"]["AuditRevealBucketPolicy"]["Properties"][
        "PolicyDocument"
    ]["Statement"]
    statements[:] = [
        statement
        for statement in statements
        if statement["Sid"] != "DenyNonConditionalObjectCreation"
    ]
    assert any(
        "DenyNonConditionalObjectCreation" in item
        for item in cloudformation_template_findings(nonconditional)
    )


def test_audit_reveal_base_template_rejects_missing_role_separation_rule():
    path = ROOT / "scripts" / "audit-reveal-s3-cloudformation.json"
    template = json.loads(path.read_text(encoding="utf-8"))
    template["Rules"].pop("SeparateReaderAndJanitorRoles")

    assert any(
        "ReaderRoleName equals JanitorRoleName" in item
        for item in cloudformation_template_findings(template)
    )


def test_audit_reveal_writer_template_rejects_manual_chain_binding_parameter():
    path = ROOT / "scripts" / "audit-reveal-s3-writer-cloudformation.json"
    template = json.loads(path.read_text(encoding="utf-8"))
    template["Parameters"]["GenesisHash"] = {"Type": "String"}

    assert any(
        "chain/prefix values must be imported" in item
        for item in writer_cloudformation_template_findings(template)
    )


class _HealthyAuditRevealS3:
    def __init__(self, *, bucket: str, kms_key_id: str, region: str, prefix: str):
        self.bucket = bucket
        self.kms_key_id = kms_key_id
        self.region = region
        self.prefix = prefix

    def head_bucket(self, **_kwargs):
        return {}

    def get_bucket_location(self, **_kwargs):
        return {"LocationConstraint": self.region}

    def get_bucket_versioning(self, **_kwargs):
        return {"Status": "Enabled"}

    def get_public_access_block(self, **_kwargs):
        return {
            "PublicAccessBlockConfiguration": {
                "BlockPublicAcls": True,
                "BlockPublicPolicy": True,
                "IgnorePublicAcls": True,
                "RestrictPublicBuckets": True,
            }
        }

    def get_bucket_policy_status(self, **_kwargs):
        return {"PolicyStatus": {"IsPublic": False}}

    def get_bucket_ownership_controls(self, **_kwargs):
        return {
            "OwnershipControls": {"Rules": [{"ObjectOwnership": "BucketOwnerEnforced"}]}
        }

    def get_bucket_encryption(self, **_kwargs):
        return {
            "ServerSideEncryptionConfiguration": {
                "Rules": [
                    {
                        "ApplyServerSideEncryptionByDefault": {
                            "SSEAlgorithm": "aws:kms",
                            "KMSMasterKeyID": self.kms_key_id,
                        },
                        "BucketKeyEnabled": False,
                    }
                ]
            }
        }

    def get_object_lock_configuration(self, **_kwargs):
        return {
            "ObjectLockConfiguration": {
                "ObjectLockEnabled": "Enabled",
                "Rule": {"DefaultRetention": {"Mode": "COMPLIANCE", "Days": 30}},
            }
        }

    def get_bucket_policy(self, **_kwargs):
        object_arn = f"arn:aws:s3:::{self.bucket}/{self.prefix}/*"
        return {
            "Policy": json.dumps(
                {
                    "Version": "2012-10-17",
                    "Statement": [
                        {
                            "Sid": "DenyInsecureTransport",
                            "Effect": "Deny",
                            "Principal": "*",
                            "Action": "s3:*",
                            "Resource": [
                                f"arn:aws:s3:::{self.bucket}",
                                f"arn:aws:s3:::{self.bucket}/*",
                            ],
                            "Condition": {"Bool": {"aws:SecureTransport": "false"}},
                        },
                        {
                            "Sid": "DenyMissingKmsKeyHeader",
                            "Effect": "Deny",
                            "Principal": "*",
                            "Action": "s3:PutObject",
                            "Resource": object_arn,
                            "Condition": {
                                "Null": {
                                    "s3:x-amz-server-side-encryption-aws-kms-key-id": "true"
                                }
                            },
                        },
                        {
                            "Sid": "DenyNonConditionalObjectCreation",
                            "Effect": "Deny",
                            "Principal": "*",
                            "Action": "s3:PutObject",
                            "Resource": object_arn,
                            "Condition": {
                                "Bool": {"s3:ObjectCreationOperation": "true"},
                                "Null": {"s3:if-none-match": "true"},
                            },
                        },
                        {
                            "Sid": "DenyWrongEncryptionAlgorithm",
                            "Effect": "Deny",
                            "Principal": "*",
                            "Action": "s3:PutObject",
                            "Resource": object_arn,
                            "Condition": {
                                "StringNotEquals": {
                                    "s3:x-amz-server-side-encryption": "aws:kms"
                                }
                            },
                        },
                        {
                            "Sid": "DenyWrongKmsKey",
                            "Effect": "Deny",
                            "Principal": "*",
                            "Action": "s3:PutObject",
                            "Resource": object_arn,
                            "Condition": {
                                "StringNotEquals": {
                                    "s3:x-amz-server-side-encryption-aws-kms-key-id": self.kms_key_id
                                }
                            },
                        },
                    ],
                }
            )
        }


class _HealthyAuditRevealKms:
    def __init__(self, kms_key_id: str):
        self.kms_key_id = kms_key_id

    def describe_key(self, **_kwargs):
        return {
            "KeyMetadata": {
                "Arn": self.kms_key_id,
                "Enabled": True,
                "KeyManager": "CUSTOMER",
                "KeyState": "Enabled",
                "KeyUsage": "ENCRYPT_DECRYPT",
                "KeySpec": "SYMMETRIC_DEFAULT",
            }
        }

    def get_key_rotation_status(self, **_kwargs):
        return {"KeyRotationEnabled": True}


def test_audit_reveal_s3_read_only_preflight_accepts_all_required_controls():
    env = _valid_audit_reveal_s3_env()
    bucket = env["FLCHAIN_AUDIT_REVEAL_S3_BUCKET"]
    kms_key_id = env["FLCHAIN_AUDIT_REVEAL_S3_KMS_KEY_ID"]
    region = env["FLCHAIN_AUDIT_REVEAL_S3_REGION"]
    findings = audit_reveal_bucket_findings(
        _HealthyAuditRevealS3(
            bucket=bucket,
            kms_key_id=kms_key_id,
            region=region,
            prefix="audit-reveals",
        ),
        _HealthyAuditRevealKms(kms_key_id),
        bucket=bucket,
        expected_bucket_owner=env["FLCHAIN_AUDIT_REVEAL_S3_EXPECTED_BUCKET_OWNER"],
        kms_key_id=kms_key_id,
        region=region,
        min_retention_days=30,
    )
    assert findings == []


def test_audit_reveal_s3_read_only_preflight_fails_closed_on_weak_controls():
    env = _valid_audit_reveal_s3_env()
    bucket = env["FLCHAIN_AUDIT_REVEAL_S3_BUCKET"]
    kms_key_id = env["FLCHAIN_AUDIT_REVEAL_S3_KMS_KEY_ID"]
    region = env["FLCHAIN_AUDIT_REVEAL_S3_REGION"]

    class WeakS3(_HealthyAuditRevealS3):
        def get_bucket_versioning(self, **_kwargs):
            return {"Status": "Suspended"}

        def get_public_access_block(self, **_kwargs):
            raise RuntimeError("AccessDenied")

        def get_object_lock_configuration(self, **_kwargs):
            return {
                "ObjectLockConfiguration": {
                    "ObjectLockEnabled": "Enabled",
                    "Rule": {"DefaultRetention": {"Mode": "GOVERNANCE", "Days": 1}},
                }
            }

    class WeakKms(_HealthyAuditRevealKms):
        def get_key_rotation_status(self, **_kwargs):
            return {"KeyRotationEnabled": False}

    findings = audit_reveal_bucket_findings(
        WeakS3(
            bucket=bucket,
            kms_key_id=kms_key_id,
            region=region,
            prefix="audit-reveals",
        ),
        WeakKms(kms_key_id),
        bucket=bucket,
        expected_bucket_owner=env["FLCHAIN_AUDIT_REVEAL_S3_EXPECTED_BUCKET_OWNER"],
        kms_key_id=kms_key_id,
        region=region,
        min_retention_days=30,
    )
    assert any("versioning" in item for item in findings)
    assert any("public-access block could not be read" in item for item in findings)
    assert any("COMPLIANCE" in item for item in findings)
    assert any("shorter than configured" in item for item in findings)
    assert any("rotation" in item for item in findings)


def test_audit_reveal_s3_offline_preflight_disclaims_fleet_acceptance():
    result = subprocess.run(
        [
            sys.executable,
            "scripts/check_audit_reveal_s3.py",
            "--offline-template-only",
        ],
        cwd=str(ROOT),
        text=True,
        capture_output=True,
        check=False,
    )
    assert result.returncode == 0, result.stderr
    assert "not multi-host" in result.stdout
    assert "fleet-acceptance" in result.stdout
    assert "actual managed-policy attachments" in result.stdout
    assert "403 is expected until expiry" in result.stdout
    assert "cleanup must retry" in result.stdout
    assert "base and per-worker policy templates" in result.stdout
    assert "Custom S3-compatible endpoints" in result.stdout
    assert "not AWS S3 equivalence evidence" in result.stdout


def test_audit_reveal_gcs_offline_preflight_disclaims_fleet_acceptance():
    result = subprocess.run(
        [sys.executable, "scripts/check_audit_reveal_gcs.py", "--offline-template-only"],
        cwd=str(ROOT), text=True, capture_output=True, check=False,
    )
    assert result.returncode == 0, result.stderr
    assert "base and per-worker policy templates" in result.stdout
    assert "not multi-host" in result.stdout
    assert "fleet-acceptance" in result.stdout
    assert "Actual IAM bindings" in result.stdout
    assert "403 is expected until expiry" in result.stdout
    assert "cleanup must retry" in result.stdout
    assert "does not enforce encryption-only uploads" in result.stdout



@pytest.mark.parametrize(
    ("mutation", "expected"),
    [
        ({"FLCHAIN_GLOBAL_DA_URL": ""}, "FLCHAIN_GLOBAL_DA_URL"),
        ({"FLCHAIN_PULL_GLOBAL": "0"}, "FLCHAIN_PULL_GLOBAL"),
    ],
)
def test_production_workers_must_verify_the_global_model(tmp_path, mutation, expected):
    # ADR 0046: an audit FAILs a round not started from the chain-anchored
    # global model, so the deployment must let the worker verify it.
    env = _valid_calibrated_profile_env(tmp_path)
    env.update(mutation)
    assert any(expected in finding for finding in calibrated_profile_findings(env))


def test_a_global_model_directory_also_satisfies_the_worker(tmp_path):
    env = _valid_calibrated_profile_env(tmp_path)
    env["FLCHAIN_GLOBAL_DA_URL"] = ""
    env["FLCHAIN_GLOBAL_DA_DIR"] = "/da-mirror"
    assert not any(
        "FLCHAIN_GLOBAL_DA" in finding for finding in calibrated_profile_findings(env)
    )


@pytest.mark.parametrize(
    ("overrides", "finding"),
    [
        ({"AGGREGATOR_ENFORCE_EXCLUSION": "0"}, "S6b exclusion enforcement"),
        ({"AGGREGATOR_RECEIPT_CONTEXT": "0"}, "AGGREGATOR_RECEIPT_CONTEXT=1"),
        ({"AGGREGATOR_ROUND_ABORT_SECONDS": "0"}, "AGGREGATOR_ROUND_ABORT_SECONDS"),
        ({"AGGREGATOR_ROUND_ABORT_SECONDS": "inf"}, "AGGREGATOR_ROUND_ABORT_SECONDS"),
    ],
)
def test_production_aggregator_env_rejects_disabling_s6b(tmp_path, overrides, finding):
    def findings_for(extra: dict[str, str]) -> str:
        env = {
            "FLCHAIN_DEPLOYMENT_MODE": "production",
            "COMPOSE_PROFILES": "aggregator",
            **extra,
        }
        env_file = tmp_path / "aggregator.env"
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
        assert "Traceback" not in result.stderr
        return result.stdout + result.stderr

    assert finding in findings_for(overrides)
    assert finding not in findings_for({})


def test_security_audit_scans_dockerfiles_compose_and_workflows(tmp_path):
    from scripts import security_audit

    files = security_audit.iter_files()
    names = {path.name for path in files}
    assert "Dockerfile.worker" in names
    assert "Dockerfile.general-operator" in names
    assert "docker-compose.host.yml" in names
    assert "ci.yml" in names

    # FROM --platform=... parsing and USER root check
    df = tmp_path / "Dockerfile.sample"
    df_text = "FROM --platform=linux/amd64 python:latest\nUSER root\n"
    df_findings = security_audit.check_docker_images(df, df_text)
    assert any("latest tag" in f for f in df_findings)
    assert any("runs as root" in f for f in df_findings)

    # Multi-stage Dockerfile dropping root -> clean
    df_safe = (
        "FROM --platform=linux/amd64 python:3.12-slim AS builder\n"
        "USER root\n"
        "FROM --platform=linux/amd64 python:3.12-slim\n"
        "USER 65534:65534\n"
    )
    assert security_audit.check_docker_images(df, df_safe) == []

    # Compose checks: 0.0.0.0:, network_mode: host, privileged: true
    compose = tmp_path / "docker-compose.custom.yml"
    compose_text = (
        "services:\n"
        "  app:\n"
        "    privileged: true\n"
        "    network_mode: host\n"
        "    ports:\n"
        '      - "0.0.0.0:8080:8080"\n'
    )
    comp_findings = security_audit.check_compose_exposure(compose_text, compose)
    assert any("privileged" in f for f in comp_findings)
    assert any("network_mode: host" in f for f in comp_findings)
    assert any("0.0.0.0" in f for f in comp_findings)


def test_validate_deployment_env_parsing_seed_detection_and_internal_binds(tmp_path):
    from scripts.validate_deployment_env import DEV_PHRASE, load_env

    # Inline unquoted comments stripped cleanly
    clean = tmp_path / "clean.env"
    clean.write_text(
        'A=hello # trailing comment\nB="keep # inside"\nC=\'single # kept\' # ok\n',
        encoding="utf-8",
    )
    assert load_env(clean) == {"A": "hello", "B": "keep # inside", "C": "single # kept"}

    # Duplicate-key shadowing rejected
    dup = tmp_path / "dup.env"
    dup.write_text("CHAIN_ALLOW_DEV_KEYS=0\nCHAIN_ALLOW_DEV_KEYS=1\n", encoding="utf-8")
    with pytest.raises(SystemExit, match="duplicate key"):
        load_env(dup)

    # Mixed / unterminated quotes rejected
    mixed = tmp_path / "mixed.env"
    mixed.write_text('FOO="bar\'\n', encoding="utf-8")
    with pytest.raises(SystemExit, match="quotes"):
        load_env(mixed)

    # Production checks: DEV_PHRASE, BIP39, degenerate hex, case-insensitivity,
    # and internal-only binds still rejected under FLCHAIN_ALLOW_PUBLIC_BIND=1
    env = {
        "FLCHAIN_DEPLOYMENT_MODE": "production",
        "COMPOSE_PROFILES": "",
        "DEBIAN_MIRROR": "HTTP://deb.debian.org/debian",
        "FLCHAIN_RPC_METHODS": "unsafe",
        "FLCHAIN_RPC_CORS": "https://ok.example,*",
        "CHAIN_SIGNER_URI": f"{DEV_PHRASE}//prod",
        "VERIFIER_SIGNER_URI": "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about",
        "OPERATOR_SIGNER_URI": "0x" + "11" * 32,
        "FLCHAIN_ALLOW_PUBLIC_BIND": "1",
        "FLCHAIN_P2P_BIND_HOST": "0.0.0.0",
        "FLCHAIN_RPC_BIND_HOST": "0.0.0.0",
        "FLCHAIN_GRAFANA_BIND_HOST": "::",
    }
    res = _run_deployment_gate(tmp_path, env)
    assert res.returncode == 1
    assert "DEBIAN_MIRROR must use HTTPS" in res.stderr
    assert "FLCHAIN_RPC_METHODS=Unsafe" in res.stderr
    assert "FLCHAIN_RPC_CORS=all" in res.stderr
    assert "dev_phrase" in res.stderr
    assert "bip39_test_vector" in res.stderr
    assert "degenerate_hex_seed" in res.stderr
    assert "public bind FLCHAIN_RPC_BIND_HOST=0.0.0.0" in res.stderr
    assert "public bind FLCHAIN_GRAFANA_BIND_HOST=::" in res.stderr
    assert "FLCHAIN_P2P_BIND_HOST" not in res.stderr


def test_s3_and_gcs_iac_hardening():
    import copy
    from scripts.check_audit_reveal_gcs import audit_reveal_bucket_findings as gcs_findings
    from scripts.check_audit_reveal_s3 import bucket_policy_findings

    # S3 template: extra Allow, duplicate Sid, bad DenyInsecureTransport Resource,
    # and missing ReaderPolicy KMS condition all fail closed.
    base = json.loads(
        (ROOT / "scripts" / "audit-reveal-s3-cloudformation.json").read_text(
            encoding="utf-8"
        )
    )
    assert cloudformation_template_findings(base) == []

    extra_allow = copy.deepcopy(base)
    extra_allow["Resources"]["AuditRevealBucketPolicy"]["Properties"]["PolicyDocument"][
        "Statement"
    ].append(
        {
            "Sid": "SneakyAllow",
            "Effect": "Allow",
            "Principal": "*",
            "Action": "s3:GetObject",
            "Resource": "*",
        }
    )
    assert any(
        "Allow" in item or "unexpected" in item
        for item in cloudformation_template_findings(extra_allow)
    )

    dup_sid = copy.deepcopy(base)
    stmts = dup_sid["Resources"]["AuditRevealBucketPolicy"]["Properties"][
        "PolicyDocument"
    ]["Statement"]
    stmts.append(copy.deepcopy(stmts[0]))
    assert any(
        "duplicate Sid" in item for item in cloudformation_template_findings(dup_sid)
    )

    bad_tls_res = copy.deepcopy(base)
    bad_tls_res["Resources"]["AuditRevealBucketPolicy"]["Properties"]["PolicyDocument"][
        "Statement"
    ][0]["Resource"] = "arn:aws:s3:::other-bucket/*"
    assert any(
        "DenyInsecureTransport" in item
        for item in cloudformation_template_findings(bad_tls_res)
    )

    bad_kms_cond = copy.deepcopy(base)
    bad_kms_cond["Resources"]["ReaderPolicy"]["Properties"]["PolicyDocument"][
        "Statement"
    ][1]["Condition"] = {}
    assert any(
        "ReaderPolicy KMS decrypt condition" in item
        for item in cloudformation_template_findings(bad_kms_cond)
    )

    # Live bucket policy: rejects extra Allow and wrong DenyInsecureTransport Resource
    kms_arn = "arn:aws:kms:us-east-1:123456789012:key/1234-abcd"
    healthy_doc = json.loads(
        _HealthyAuditRevealS3(
            bucket="flchain-bucket",
            kms_key_id=kms_arn,
            region="us-east-1",
            prefix="audit-reveals",
        ).get_bucket_policy()["Policy"]
    )
    assert (
        bucket_policy_findings(
            healthy_doc,
            bucket="flchain-bucket",
            prefix="audit-reveals",
            kms_key_id=kms_arn,
        )
        == []
    )
    bad_live = copy.deepcopy(healthy_doc)
    bad_live["Statement"][0]["Resource"] = ["arn:aws:s3:::flchain-bucket/*"]
    bad_live["Statement"].append(
        {
            "Sid": "ExtraAllow",
            "Effect": "Allow",
            "Principal": "*",
            "Action": "s3:GetObject",
            "Resource": "*",
        }
    )
    live_findings = bucket_policy_findings(
        bad_live,
        bucket="flchain-bucket",
        prefix="audit-reveals",
        kms_key_id=kms_arn,
    )
    assert any("Allow" in item for item in live_findings)
    assert any("insecure transport" in item for item in live_findings)

    # GCS base template role_id stays <= 64 chars even for northamerica-northeast1
    gcs_base = json.loads(
        (ROOT / "scripts" / "audit-reveal-gcs-base.tf.json").read_text(
            encoding="utf-8"
        )
    )
    loc_hash = hashlib.sha256(b"northamerica-northeast1").hexdigest()[:12]
    for role, res in gcs_base["resource"]["google_project_iam_custom_role"].items():
        rendered = (
            res["role_id"]
            .replace("${substr(var.genesis_hash, 0, 12)}", "a" * 12)
            .replace("${substr(sha256(var.location), 0, 12)}", loc_hash)
        )
        assert len(rendered) <= 64, (role, rendered)

    # GCS live policy check pins owning project for custom roles
    class _ForeignRoleSession:
        def get(self, url, **_kwargs):
            class _Resp:
                def __init__(self, payload):
                    self._payload = payload

                def raise_for_status(self):
                    pass

                def json(self):
                    return self._payload

            kms = "projects/owning-proj/locations/us-central1/keyRings/audit/cryptoKeys/reveals"
            if url.endswith("/iam"):
                return _Resp(
                    {
                        "version": 3,
                        "bindings": [
                            {
                                "role": "projects/foreign-proj/roles/flchainAuditReader",
                                "members": [
                                    "serviceAccount:reader-sa@owning-proj.iam.gserviceaccount.com"
                                ],
                            }
                        ],
                    }
                )
            if url.endswith("/b/flchain-audit-reveals"):
                return _Resp(
                    {
                        "projectNumber": "123456789012",
                        "location": "us-central1",
                        "iamConfiguration": {
                            "uniformBucketLevelAccess": {"enabled": True},
                            "publicAccessPrevention": "enforced",
                        },
                        "versioning": {"enabled": True},
                        "encryption": {"defaultKmsKeyName": kms},
                        "retentionPolicy": {
                            "retentionPeriod": str(30 * 86400),
                            "isLocked": True,
                        },
                    }
                )
            if url.endswith(":getIamPolicy"):
                return _Resp(
                    {
                        "bindings": [
                            {
                                "role": "roles/cloudkms.cryptoKeyEncrypterDecrypter",
                                "members": [
                                    "serviceAccount:service-123456789012@gs-project-accounts.iam.gserviceaccount.com"
                                ],
                            }
                        ]
                    }
                )
            return _Resp(
                {
                    "name": kms,
                    "purpose": "ENCRYPT_DECRYPT",
                    "primary": {"state": "ENABLED"},
                    "rotationPeriod": "7776000s",
                }
            )

    foreign_findings = gcs_findings(
        _ForeignRoleSession(),
        bucket="flchain-audit-reveals",
        project_number="123456789012",
        kms_key_name="projects/owning-proj/locations/us-central1/keyRings/audit/cryptoKeys/reveals",
        location="us-central1",
        prefix="audit-reveals",
        genesis_hash="ab" * 32,
        min_retention_days=30,
    )
    assert any("pinned owning project" in item for item in foreign_findings)


def test_compute_gang_preflight_ssh_digest_and_env_hardening(tmp_path, monkeypatch):
    from scripts import compute_gang_preflight as preflight

    known = tmp_path / "known_hosts"
    known.write_text("host ssh-ed25519 AAAA\n", encoding="utf-8")

    # Leading '-' in user or host is rejected
    for bad_host in ("-oProxyCommand=evil@host", "user@-host"):
        with pytest.raises(ValueError, match="user@host"):
            preflight.ssh_command({"host": bad_host, "known_hosts": str(known)}, ["id"])

    # Valid host gets '--' and DOCKER_TLS_VERIFY / DOCKER_CERT_PATH cleared
    cmd = preflight.ssh_command(
        {"host": "worker@host1", "known_hosts": str(known)}, ["docker", "info"]
    )
    assert "--" in cmd
    assert cmd[cmd.index("--") + 1] == "worker@host1"
    assert "SetEnv=DOCKER_TLS_VERIFY=" in cmd
    assert "SetEnv=DOCKER_CERT_PATH=" in cmd

    monkeypatch.setenv("DOCKER_TLS_VERIFY", "1")
    monkeypatch.setenv("DOCKER_CERT_PATH", "/tmp/certs")
    clean = preflight._sanitized_subprocess_env()
    assert "DOCKER_TLS_VERIFY" not in clean
    assert "DOCKER_CERT_PATH" not in clean

    # Digest validation accepts repo@sha256 and bare sha256, rejects malformed refs
    digest = "sha256:" + "a" * 64
    assert preflight.validate_image_digest(digest) == digest
    assert (
        preflight.validate_image_digest(f"ghcr.io/org/app@{digest}")
        == f"ghcr.io/org/app@{digest}"
    )
    for bad_img in (
        f"ghcr.io/org/app:latest@{digest}",
        f"-bad/app@{digest}",
        f"ghcr.io//app@{digest}",
        "ghcr.io/org/app:v1",
    ):
        with pytest.raises(ValueError, match="immutable image digest"):
            preflight.validate_image_digest(bad_img)


def test_fetch_mnist_enforces_https_checksum_and_size_cap(tmp_path):
    from scripts import fetch_mnist

    assert fetch_mnist.main(["--mirror", "http://example.invalid/mnist", "--out", str(tmp_path)]) == 2
    with pytest.raises(ValueError, match="https://"):
        fetch_mnist.validate_mirror_url("file:///etc/passwd")

    # Tampered existing file fails SHA-256 verification and is unlinked
    target = tmp_path / "t10k-labels-idx1-ubyte.gz"
    target.write_bytes(b"corrupt")
    result = fetch_mnist._download_and_verify(
        "http://example.invalid/t10k-labels-idx1-ubyte.gz",
        target,
        timeout=1.0,
        expected_sha256=fetch_mnist.EXPECTED_SHA256["t10k-labels-idx1-ubyte.gz"],
    )
    assert result is False
    assert not target.exists()


def test_operator_loops_hardening(monkeypatch):
    from scripts import auditor_settle_loop, deploy_task, leader_loop, verifier_loop

    # 1. run_worker.sh must not default CHAIN_SUDO_URI to CHAIN_SIGNER_URI
    run_worker = (ROOT / "scripts" / "run_worker.sh").read_text(encoding="utf-8")
    assert "CHAIN_SUDO_URI" not in run_worker

    # 2. deploy_task.py rejects production CHAIN_ALLOW_DEV_KEYS=1 and bare // derivations
    monkeypatch.setenv("FLCHAIN_DEPLOYMENT_MODE", "production")
    monkeypatch.setenv("CHAIN_ALLOW_DEV_KEYS", "1")
    with pytest.raises(SystemExit, match="CHAIN_ALLOW_DEV_KEYS=1 is forbidden"):
        deploy_task.resolve_signer_uri("private-signer", "CHAIN_SIGNER_URI")
    monkeypatch.setenv("CHAIN_ALLOW_DEV_KEYS", "0")
    with pytest.raises(SystemExit, match="public dev key"):
        deploy_task.resolve_signer_uri("//Alice//stash", "CHAIN_SIGNER_URI")

    # 3. auditor_settle_loop blocks GCS with legacy RESOLVE_AUDITS and rejects production dev keys
    monkeypatch.setenv("CHAIN_ALLOW_DEV_KEYS", "0")
    with pytest.raises(RuntimeError, match="GCS"):
        auditor_settle_loop.validate_audit_transport_config(
            deployment_mode="devnet",
            reveal_directory=None,
            reveal_backend="gcs",
            allow_unverified_audits=False,
            resolve_audits=True,
        )
    monkeypatch.setenv("CHAIN_ALLOW_DEV_KEYS", "1")
    with pytest.raises(RuntimeError, match="CHAIN_ALLOW_DEV_KEYS=1 is forbidden"):
        auditor_settle_loop.validate_audit_transport_config(
            deployment_mode="production",
            reveal_directory=None,
            reveal_backend="s3",
            allow_unverified_audits=False,
            resolve_audits=False,
            cleanup_state_path="/tmp/cleanup.json",
        )

    # 4. verifier_loop normalizes deployment mode, rejects production dev keys,
    #    and classifies WS/connection errors for reconnect
    monkeypatch.setenv("FLCHAIN_DEPLOYMENT_MODE", "prodution")
    with pytest.raises(ValueError, match="FLCHAIN_DEPLOYMENT_MODE"):
        verifier_loop._current_deployment_mode()
    monkeypatch.setenv("FLCHAIN_DEPLOYMENT_MODE", "production")
    monkeypatch.setenv("CHAIN_ALLOW_DEV_KEYS", "1")
    with pytest.raises(RuntimeError, match="CHAIN_ALLOW_DEV_KEYS=1 is forbidden"):
        verifier_loop.build_chain()
    assert verifier_loop._is_transport_error(ConnectionResetError("ws closed")) is True
    assert leader_loop._is_transport_error(OSError("broken pipe")) is True
    monkeypatch.setattr(leader_loop, "DEPLOYMENT_MODE", "production")
    with pytest.raises(RuntimeError, match="CHAIN_ALLOW_DEV_KEYS=1 is forbidden"):
        leader_loop.build_leaders()
