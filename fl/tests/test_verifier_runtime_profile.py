"""Production verifier runtime-profile and development override gates."""

from __future__ import annotations

import ast
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from flchain_fl.runtime_profile import RUNTIME_SOURCE_FILES  # noqa: E402

from scripts import verifier_loop  # noqa: E402


def test_audit_voter_task_schedule_is_unique_across_shards():
    verifiers = {
        (7, 0): object(),
        (7, 1): object(),
        (9, 0): object(),
        (7, 2): object(),
        (9, 1): object(),
    }

    assert verifier_loop._audit_tasks_for_pass(verifiers) == (7, 9)


@pytest.mark.parametrize(
    "mode",
    ["", "production", "prodution", "prod", "staging", "unknown"],
)
def test_local_epsilon_override_fails_closed_outside_explicit_dev_modes(mode):
    with pytest.raises(RuntimeError, match="explicit development"):
        verifier_loop._validate_local_epsilon_override(
            enabled=True,
            deployment_mode=mode,
        )


@pytest.mark.parametrize("mode", ["dev", "development", "devnet", "local", "test"])
def test_local_epsilon_override_allows_only_explicit_dev_modes(mode):
    verifier_loop._validate_local_epsilon_override(
        enabled=True,
        deployment_mode=mode,
    )


def test_production_audit_voter_requires_durable_nonce_state():
    with pytest.raises(RuntimeError, match="FLCHAIN_AUDIT_VOTE_STATE"):
        verifier_loop._validated_audit_vote_state_path(
            state_path=None,
            deployment_mode="production",
        )

    assert (
        verifier_loop._validated_audit_vote_state_path(
            state_path=" /var/lib/flchain-ops/audit-votes.json ",
            deployment_mode="production",
        )
        == "/var/lib/flchain-ops/audit-votes.json"
    )
    assert (
        verifier_loop._validated_audit_vote_state_path(
            state_path=None,
            deployment_mode="local",
        )
        is None
    )


@pytest.mark.parametrize("backend", ["s3", "gcs"])
def test_verifier_reveal_store_is_reader_pinned_to_connected_genesis(monkeypatch, backend):
    captured = {}

    class _Chain:
        def get_genesis_hash(self):
            return b"v" * 32

        def verify_audit_reveal_signature(self, *_args):
            return True

    def fake_builder(env, **kwargs):
        captured["env"] = dict(env)
        captured.update(kwargs)
        return object()

    monkeypatch.setattr(
        "flchain_fl.audit_object_store.build_audit_reveal_store",
        fake_builder,
    )
    repository = verifier_loop._build_verifier_audit_reveal_store(
        _Chain(),
        deployment_mode="production",
        environ={"FLCHAIN_AUDIT_REVEAL_STORE": backend},
    )

    assert repository is not None
    assert captured["role"].value == "reader"
    assert captured["env"]["FLCHAIN_AUDIT_REVEAL_STORE"] == backend
    assert captured["genesis_hash"] == b"v" * 32
    assert callable(captured["verifier"])


def test_verifier_reveal_store_local_shorthand_is_not_a_production_default(
    monkeypatch, tmp_path
):
    captured = {}

    class _Chain:
        def get_genesis_hash(self):
            return b"v" * 32

    def fake_builder(env, **_kwargs):
        captured.update(env)
        return object()

    monkeypatch.setattr(
        "flchain_fl.audit_object_store.build_audit_reveal_store",
        fake_builder,
    )
    verifier_loop._build_verifier_audit_reveal_store(
        _Chain(),
        deployment_mode="dev",
        environ={"FLCHAIN_DP_AUDIT_REVEAL_DIR": str(tmp_path)},
    )
    assert captured["FLCHAIN_AUDIT_REVEAL_STORE"] == "local"

    with pytest.raises(RuntimeError, match="require FLCHAIN_AUDIT_REVEAL_STORE=s3"):
        verifier_loop._build_verifier_audit_reveal_store(
            _Chain(),
            deployment_mode="production",
            environ={"FLCHAIN_DP_AUDIT_REVEAL_DIR": str(tmp_path)},
        )
    with pytest.raises(RuntimeError, match="allowed only"):
        verifier_loop._build_verifier_audit_reveal_store(
            _Chain(),
            deployment_mode="production",
            environ={
                "FLCHAIN_AUDIT_REVEAL_STORE": "local",
                "FLCHAIN_DP_AUDIT_REVEAL_DIR": str(tmp_path),
            },
        )
    verifier_loop._build_verifier_audit_reveal_store(
        _Chain(),
        deployment_mode="production",
        environ={
            "FLCHAIN_AUDIT_REVEAL_STORE": "local",
            "FLCHAIN_DP_AUDIT_REVEAL_DIR": str(tmp_path),
            "FLCHAIN_SINGLE_HOST_REHEARSAL": "1",
        },
    )
    assert captured["FLCHAIN_DEPLOYMENT_MODE"] == "production"


def test_runtime_fingerprint_is_derived_not_read_from_operator_env(monkeypatch):
    pytest.importorskip("torch", reason="exercised by the CPU calibration CI job")
    claimed = "ab" * 32
    monkeypatch.setenv("VERIFIER_MODEL_RUNTIME_FINGERPRINT", claimed)
    verifier_loop._derive_local_runtime_fingerprint.cache_clear()
    first = verifier_loop._derive_local_runtime_fingerprint("demo", 8, 10.0, 16)

    monkeypatch.setenv("VERIFIER_MODEL_RUNTIME_FINGERPRINT", "cd" * 32)
    verifier_loop._derive_local_runtime_fingerprint.cache_clear()
    second = verifier_loop._derive_local_runtime_fingerprint("demo", 8, 10.0, 16)

    assert first == second
    assert first != bytes.fromhex(claimed)
    assert len(first) == 32


def test_runtime_profile_hashes_policy_and_transport_critical_sources():
    assert {
        "fl/flchain_fl/audit_transport.py",
        "fl/flchain_fl/chain_client.py",
        "fl/flchain_fl/gradient_quantizer.py",
        "fl/flchain_fl/payload_manifest.py",
        "fl/flchain_fl/pott_session.py",
        "fl/flchain_fl/prepared_payload.py",
        "fl/flchain_fl/settlement.py",
        "fl/flchain_fl/sketch.py",
        "fl/flchain_fl/transcript_audit.py",
        "fl/flchain_fl/round_commitment.py",
        "scripts/verifier_loop.py",
    }.issubset(RUNTIME_SOURCE_FILES)


def test_runtime_sources_are_checked_out_with_lf(tmp_path):
    """Even with autocrlf, a fresh checkout must preserve fingerprint inputs."""
    git = shutil.which("git")
    if not git:
        pytest.skip("git is required to check checkout attributes")
    shutil.copyfile(ROOT / ".gitattributes", tmp_path / ".gitattributes")
    subprocess.run([git, "init", "--quiet"], cwd=tmp_path, check=True)
    result = subprocess.run(
        [git, "-c", "core.autocrlf=true", "check-attr", "--stdin", "eol"],
        input="\n".join(RUNTIME_SOURCE_FILES) + "\n",
        cwd=tmp_path,
        capture_output=True,
        text=True,
        check=True,
    )
    assert result.stdout.splitlines() == [
        f"{path}: eol: lf" for path in RUNTIME_SOURCE_FILES
    ]


def test_runtime_source_inventory_covers_local_import_closure():
    inventory = set(RUNTIME_SOURCE_FILES)
    package_dir = ROOT / "fl" / "flchain_fl"
    package_modules = {
        path.stem: f"fl/flchain_fl/{path.name}" for path in package_dir.glob("*.py")
    }
    missing: list[tuple[str, str]] = []
    for relative in RUNTIME_SOURCE_FILES:
        tree = ast.parse((ROOT / relative).read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            if not isinstance(node, ast.ImportFrom):
                continue
            modules: list[str] = []
            if node.level and relative.startswith("fl/flchain_fl/"):
                modules = (
                    [node.module.split(".")[0]]
                    if node.module
                    else [alias.name.split(".")[0] for alias in node.names]
                )
            elif node.module and node.module.startswith("flchain_fl."):
                modules = [node.module.split(".")[1]]
            for module in modules:
                dependency = package_modules.get(module)
                if dependency and dependency not in inventory:
                    missing.append((relative, dependency))
    assert missing == []


def test_runtime_fingerprint_binds_digest_qualified_container_image(monkeypatch):
    pytest.importorskip("torch", reason="exercised by the CPU calibration CI job")
    monkeypatch.setenv(
        "FLCHAIN_CAL_IMAGE", "registry.example/flchain@sha256:" + "a" * 64
    )
    verifier_loop._derive_local_runtime_fingerprint.cache_clear()
    first = verifier_loop._derive_local_runtime_fingerprint("demo", 8, 10.0, 16)

    monkeypatch.setenv(
        "FLCHAIN_CAL_IMAGE", "registry.example/flchain@sha256:" + "b" * 64
    )
    verifier_loop._derive_local_runtime_fingerprint.cache_clear()
    second = verifier_loop._derive_local_runtime_fingerprint("demo", 8, 10.0, 16)

    assert first != second


@pytest.mark.parametrize("capability", ["AVX512", "AVX2", "DEFAULT"])
def test_build_fingerprint_ignores_host_detected_cpu_capability(monkeypatch, capability):
    # One image must fingerprint identically on Intel AVX-512 and AMD AVX2
    # hosts: torch reports the SIMD level it detected on the running CPU in
    # its build description, which is a host fact, not a build fact.
    torch = pytest.importorskip("torch", reason="exercised by the CPU calibration CI job")

    from flchain_fl import runtime_profile

    build = (
        "PyTorch built with:\n"
        "  - GCC 11.2\n"
        f"  - CPU capability usage: {capability}\n"
        "  - Build settings: BLAS_INFO=mkl, USE_MKLDNN=ON\n"
    )
    monkeypatch.setattr(torch.__config__, "show", lambda: build)
    baseline = build.replace(f"  - CPU capability usage: {capability}\n", "")
    import hashlib

    assert (
        runtime_profile.torch_facts()["build_config_sha256"]
        == hashlib.sha256(baseline.encode()).hexdigest()
    )


def test_build_fingerprint_still_binds_real_build_settings(monkeypatch):
    torch = pytest.importorskip("torch", reason="exercised by the CPU calibration CI job")

    from flchain_fl import runtime_profile

    monkeypatch.setattr(torch.__config__, "show", lambda: "  - Build settings: USE_MKLDNN=ON\n")
    on = runtime_profile.torch_facts()["build_config_sha256"]
    monkeypatch.setattr(torch.__config__, "show", lambda: "  - Build settings: USE_MKLDNN=OFF\n")
    assert runtime_profile.torch_facts()["build_config_sha256"] != on


def test_portable_numerics_refuses_a_half_configured_host(monkeypatch):
    from flchain_fl import runtime_profile

    monkeypatch.setenv("FLCHAIN_PORTABLE_NUMERICS", "1")
    for key in runtime_profile.PORTABLE_NUMERICS_ENV:
        monkeypatch.delenv(key, raising=False)
    with pytest.raises(RuntimeError, match="requires"):
        runtime_profile.apply_numeric_profile()


def test_portable_numerics_disables_onednn_and_is_fingerprinted(monkeypatch):
    torch = pytest.importorskip("torch", reason="exercised by the CPU calibration CI job")

    from flchain_fl import runtime_profile

    monkeypatch.setenv("FLCHAIN_PORTABLE_NUMERICS", "1")
    for key, value in runtime_profile.PORTABLE_NUMERICS_ENV.items():
        monkeypatch.setenv(key, value)
    previous = torch.backends.mkldnn.enabled
    try:
        runtime_profile.apply_numeric_profile()
        assert torch.backends.mkldnn.enabled is False
        assert runtime_profile.torch_facts()["mkldnn_enabled"] is False
    finally:
        torch.backends.mkldnn.enabled = previous
    assert set(runtime_profile.PORTABLE_NUMERICS_ENV) <= set(runtime_profile.NUMERIC_ENV_KEYS)
    assert "FLCHAIN_PORTABLE_NUMERICS" in runtime_profile.NUMERIC_ENV_KEYS
