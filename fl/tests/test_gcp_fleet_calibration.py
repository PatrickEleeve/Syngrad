"""Dry-run contract of scripts/gcp/fleet_calibration.sh.

The script drives real cloud resources, so CI checks only the plan it would
execute: the statistical design it picks, and the safety properties it must
never trade for convenience.
"""

from __future__ import annotations

import os
import subprocess
from pathlib import Path

import pytest

SCRIPT = Path(__file__).resolve().parents[2] / "scripts" / "gcp" / "fleet_calibration.sh"
DIGEST = "reg.example/flchain-worker@sha256:" + "a" * 64


def _run(command: str, tmp_path: Path, **env: str) -> subprocess.CompletedProcess:
    full_env = {
        **os.environ,
        "DRY_RUN": "1",
        "GCP_PROJECT": "demo-project",
        "FLCHAIN_CAL_IMAGE": DIGEST,
        "EPSILON_CEILING": "0.001",
        "STATE_DIR": str(tmp_path / "state"),
        **env,
    }
    return subprocess.run(
        ["bash", str(SCRIPT), command],
        env=full_env,
        capture_output=True,
        text=True,
        check=False,
    )


def test_distinct_machine_families_plan_two_bonferroni_strata(tmp_path):
    out = _run("plan", tmp_path).stdout
    assert "3688 rounds x 2 directions" in out
    assert "2 directed" in out


def test_one_machine_family_plans_one_stratum(tmp_path):
    out = _run(
        "plan", tmp_path, MACHINE_A="n2-standard-8", MACHINE_B="n2-standard-16"
    ).stdout
    assert "2995 rounds x 2 directions" in out
    assert "1 (same machine family)" in out


@pytest.mark.parametrize("image", ["reg.example/flchain-worker:latest", "x@sha256:abc"])
def test_an_unpinned_image_is_refused(tmp_path, image):
    result = _run("calibrate", tmp_path, FLCHAIN_CAL_IMAGE=image)
    assert result.returncode == 2
    assert "pinned by digest" in result.stderr


def test_fit_requires_a_precommitted_ceiling(tmp_path):
    result = _run("fit", tmp_path, EPSILON_CEILING="")
    assert result.returncode == 2
    assert "EPSILON_CEILING" in result.stderr


def test_finalize_never_attests_on_the_operators_behalf(tmp_path):
    out = _run("finalize", tmp_path).stdout
    assert "--attest-independent-validation" not in out
    assert "--attest-production-profile-scope" not in out
    attested = _run(
        "finalize",
        tmp_path,
        ATTEST_INDEPENDENT_VALIDATION="1",
        ATTEST_PRODUCTION_PROFILE_SCOPE="1",
    ).stdout
    assert "--attest-independent-validation" in attested
    assert "--attest-production-profile-scope" in attested


def test_vms_get_a_pull_only_identity_and_no_public_address(tmp_path):
    out = _run("up", tmp_path).stdout
    assert "--no-address" in out
    assert "roles/artifactregistry.reader" in out
    assert "flchain-cal-vm@demo-project.iam.gserviceaccount.com" in out


def test_private_bundles_never_leave_the_vms(tmp_path):
    out = _run("fetch", tmp_path).stdout
    fetched = out.split("{", 1)[1].split("}", 1)[0].split(",")
    assert fetched == [
        "reports",
        "epsilon-candidate.json",
        "calibration-manifest.json",
        "audit-policy-candidate.json",
    ]
    for phase in ("calibrate", "validate"):
        out = _run(phase, tmp_path).stdout
        # Bundles move VM->VM through the staging bucket, both directions,
        # verified and deleted; the operator relay carries none of them.
        assert "transfer flchain-cal-cpu-v1-a:" in out
        assert "transfer flchain-cal-cpu-v1-b:" in out
        assert "(sha256-verified, then deleted)" in out
        for line in out.splitlines():
            if line.startswith("+ relay"):
                assert "private/" not in line


def test_staging_bucket_is_private_scoped_and_destroyed(tmp_path):
    out = _run("calibrate", tmp_path).stdout
    assert "--uniform-bucket-level-access --public-access-prevention" in out
    # Access is granted on the campaign bucket only, never project-wide.
    (grant,) = [line for line in out.splitlines() if "roles/storage.objectAdmin" in line]
    assert "buckets add-iam-policy-binding gs://demo-project-flchain-cal-cpu-v1" in grant
    assert "projects add-iam-policy-binding" not in out
    down = _run("down", tmp_path).stdout
    assert "storage rm --recursive gs://demo-project-flchain-cal-cpu-v1" in down


def _rendered_build_config(tmp_path: Path, **env: str) -> str:
    tmp = tmp_path / "tmp"
    tmp.mkdir()
    result = _run(
        "image", tmp_path, FLCHAIN_CAL_IMAGE="", FLCHAIN_REF="a" * 40, TMPDIR=str(tmp), **env
    )
    assert result.returncode == 0, result.stderr
    (config,) = tmp.glob("*/cloudbuild.yaml")
    return config.read_text()


def test_image_build_uses_the_default_pool_and_sets_targetarch(tmp_path):
    # New projects have no quota for large Cloud Build machine types, and the
    # classic builder leaves TARGETARCH unset (Dockerfile.worker needs it).
    config = _rendered_build_config(tmp_path)
    assert "machineType" not in config
    assert "--build-arg TARGETARCH=amd64" in config


def test_image_build_machine_type_is_opt_in(tmp_path):
    config = _rendered_build_config(tmp_path, BUILD_MACHINE_TYPE="E2_HIGHCPU_8")
    assert "options:\n  machineType: E2_HIGHCPU_8\n" in config


def test_a_rerun_phase_skips_completed_shards_and_reports(tmp_path):
    # The tool refuses to overwrite an artifact, so a phase resumed after a
    # dropped operator connection must skip what already exists, passing
    # shard/bundle values via positional $1 rather than unsafe xargs -I{}.
    out = _run("calibrate", tmp_path).stdout.replace("\\", "")
    assert 'test -s /home/flchain-cal/cpu-v1/private/calibration-a/host-a-"$shard".json.gz || exec' in out
    assert 'test -s /home/flchain-cal/cpu-v1/reports/calibration/"$name".report.json || exec' in out
    assert "-I{} sh -c" not in out


@pytest.mark.parametrize("bad_id", ["bad;id", "../escape", "UPPER", "-leading", "a b"])
def test_invalid_campaign_id_is_rejected(tmp_path, bad_id):
    result = _run("plan", tmp_path, CAMPAIGN_ID=bad_id)
    assert result.returncode == 2
    assert "invalid CAMPAIGN_ID" in result.stderr


def test_same_machine_family_warns_without_cpu_model_and_honors_distinct_cpu_models(tmp_path):
    warn_out = _run(
        "plan", tmp_path, MACHINE_A="n2-standard-8", MACHINE_B="n2-standard-16"
    ).stdout
    assert "warning" in warn_out and "cpu_model" in warn_out

    distinct_cpu = _run(
        "plan",
        tmp_path,
        MACHINE_A="n2-standard-8",
        MACHINE_B="n2-standard-16",
        CPU_MODEL_A="Intel Cascade Lake",
        CPU_MODEL_B="Intel Ice Lake",
    ).stdout
    assert "3688 rounds x 2 directions" in distinct_cpu
    assert "2 directed (different cpu_model" in distinct_cpu


def test_plan_estimate_uses_the_smaller_hosts_vcpus(tmp_path):
    out = _run(
        "plan", tmp_path, MACHINE_A="n2-standard-4", MACHINE_B="n2d-standard-4"
    ).stdout
    assert "4 vCPUs per host" in out
    assert "16 vCPUs" not in out


def test_portable_numerics_is_opt_in_and_reaches_every_container(tmp_path):
    flags = "-e FLCHAIN_PORTABLE_NUMERICS=1 -e ATEN_CPU_CAPABILITY=avx2"
    assert "FLCHAIN_PORTABLE_NUMERICS" not in _run("calibrate", tmp_path).stdout
    out = _run("calibrate", tmp_path, PORTABLE_NUMERICS="1").stdout.replace("\\", "")
    # Both emits and both audits carry the same profile.
    assert out.count(flags) == 4
    fit = _run("fit", tmp_path, PORTABLE_NUMERICS="1").stdout.replace("\\", "")
    assert flags in fit


def test_probe_replays_each_hosts_rounds_on_the_other(tmp_path):
    out = _run("probe", tmp_path, PORTABLE_NUMERICS="1").stdout.replace("\\", "")
    assert "--round-offset 900000" in out
    assert "transfer flchain-cal-cpu-v1-a:/home/flchain-cal/cpu-v1/private/probe-a" in out
    assert "transfer flchain-cal-cpu-v1-b:/home/flchain-cal/cpu-v1/private/probe-b" in out
    assert "probe_summary.py" in out
