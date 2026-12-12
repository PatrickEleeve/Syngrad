"""Fleet PoTT epsilon calibration evidence and artifact safety."""

from __future__ import annotations

import hashlib
import json
import math
import os
import stat
import subprocess
import sys
from decimal import Decimal
from pathlib import Path

import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "..", "scripts"))

import calibrate_audit_epsilon as cal  # noqa: E402
from flchain_fl.runtime_profile import (  # noqa: E402
    RUNTIME_PACKAGE_DISTRIBUTIONS,
    RUNTIME_SOURCE_FILES,
)


EMIT_KW = dict(
    model_name="demo",
    rounds=2,
    steps=3,
    batch_size=4,
    max_grad_norm=10.0,
    scale_log2=16,
    campaign_id="test-campaign",
    phase="calibration",
    host_id="worker-a",
)


def _torch():
    return pytest.importorskip("torch")


def _fake_runtime_profile() -> dict:
    return {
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
        "numeric_environment": dict(cal.PRODUCTION_NUMERIC_ENVIRONMENT),
        "container_image": "registry.example/flchain@sha256:" + "ab" * 32,
        "model": "demo",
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


def _fake_report(
    *,
    phase: str,
    rounds: int,
    candidate_sha256: str | None = None,
    epsilon: str = "0.000123",
    emit_id: str = "worker-a",
    audit_id: str = "verifier-b",
    round_offset: int = 0,
    emit_environment_role: str = "emit-environment",
    audit_environment_role: str = "audit-environment",
    batch_size: int = 8,
    scale_log2: int = 16,
    numeric_environment: dict | None = None,
) -> dict:
    campaign_id = "campaign-1"
    training_steps = 10
    audited_steps = cal.CURRENT_AUDITED_STEPS_PER_ROUND
    round_indices = list(range(round_offset, round_offset + rounds))
    observations = [
        {
            "round": round_index,
            "step": step,
            "status": "measured",
            "deviation": 0.0,
        }
        for round_index in round_indices
        for step in cal._selected_audit_steps(
            campaign_id,
            phase,
            round_index,
            training_steps=training_steps,
            audited_steps=audited_steps,
        )
    ]
    evaluation_epsilon = float(Decimal(epsilon)) if phase == "validation" else None
    round_results = cal._round_results(observations, epsilon=evaluation_epsilon)
    runtime_profile = _fake_runtime_profile()
    runtime_profile["batch_size"] = batch_size
    runtime_profile["scale_log2"] = scale_log2
    if numeric_environment is not None:
        runtime_profile["numeric_environment"] = numeric_environment
    runtime_fingerprint = cal.runtime_profile_fingerprint(runtime_profile)

    def host(host_id: str, role: str) -> dict:
        value = {"host_id": host_id, "test_environment": role}
        value["environment_sha256"] = hashlib.sha256(
            cal.canonical_json_bytes({"test_environment": role})
        ).hexdigest()
        return value

    emit_host = host(emit_id, emit_environment_role)
    audit_host = host(audit_id, audit_environment_role)
    confidence = 0.95
    max_fp = 0.001
    upper = cal.exact_binomial_upper_bound(0, rounds, confidence=confidence)
    validation = (
        {
            "epsilon": format(Decimal(epsilon), "f"),
            "candidate_sha256": candidate_sha256,
            "round_trials": rounds,
            "false_positives": 0,
            "observed_fp_rate": 0.0,
            "confidence": confidence,
            "fp_upper_bound": upper,
            "max_fp": max_fp,
            "statistical_gate_passed": upper < max_fp,
        }
        if phase == "validation"
        else None
    )
    report = {
        "artifact": cal.REPORT_ARTIFACT,
        "schema_version": cal.REPORT_SCHEMA_VERSION,
        "campaign_id": campaign_id,
        "phase": phase,
        "bundle_sha256": hashlib.sha256(
            f"{phase}:{emit_id}:{audit_id}:{round_offset}:{rounds}".encode()
        ).hexdigest(),
        "bundle_schema_version": cal.BUNDLE_SCHEMA_VERSION,
        "model": "demo",
        "scale_log2": scale_log2,
        "training_steps_per_round": training_steps,
        "steps_per_round": audited_steps,
        "total_rounds": rounds,
        "round_offset": round_offset,
        "shard": {"index": 0, "count": 1},
        "model_runtime_fingerprint": runtime_fingerprint,
        "audit_runtime_fingerprint": runtime_fingerprint,
        "runtime_profile": runtime_profile,
        "audit_runtime_profile": runtime_profile,
        "data_handling": {
            "classification": "synthetic",
            "fixture": "repository-synthetic",
            "contains_raw_records": True,
            "contains_model_and_optimizer_states": True,
            "commit_or_publish_bundle": False,
        },
        "round_indices": round_indices,
        "emit_host": emit_host,
        "audit_host": audit_host,
        "distinct_host_ids": emit_id != audit_id,
        "runtime_compatible": True,
        "inconclusive_rounds": 0,
        "step_observations": observations,
        "calibration_selection": cal.summarise(
            [0.0] * len(observations), scale_log2=scale_log2, margin=8.0
        )
        if phase == "calibration"
        else None,
        "validation": validation,
        "round_results": round_results,
        "production_evidence_ready": bool(
            emit_id != audit_id
            and (
                phase == "calibration"
                or bool(candidate_sha256 and validation["statistical_gate_passed"])
            )
        ),
    }
    return cal._attach_digest(report, "report_sha256")


def _fit_candidate(calibration: dict, *, rounds: int = 2995) -> dict:
    return cal.fit_calibration_candidate(
        [calibration],
        epsilon_scale=6,
        epsilon_ceiling="0.001",
        validation_rounds=rounds,
        validation_round_offset=0,
        validation_confidence=0.95,
        validation_max_fp=0.001,
    )


def test_report_reveal_capacity_accepts_51_and_rejects_52():
    accepted = _fake_report(phase="calibration", rounds=10, batch_size=51)
    cal.validate_report(accepted)

    rejected = _fake_report(phase="calibration", rounds=10, batch_size=52)
    with pytest.raises(cal.ArtifactError, match="transcript reveal limit"):
        cal.validate_report(rejected)


@pytest.mark.parametrize("scale_log2", [24, 63])
def test_nonproduction_scale_cannot_become_selection_ready(scale_log2):
    report = _fake_report(phase="calibration", rounds=10, scale_log2=scale_log2)
    candidate = _fit_candidate(report)
    assert candidate["selection_ready"] is False
    assert any("DEFAULT_SCALE_LOG2=16" in blocker for blocker in candidate["blockers"])


def _numeric_blockers(candidate: dict) -> list[str]:
    return [b for b in candidate["blockers"] if "numerical environment" in b]


def test_portable_numerics_is_a_supported_production_environment():
    # A PORTABLE_NUMERICS=1 campaign records the single-thread settings plus
    # the portable ones; the first cpu-v1 fit rejected exactly this.
    portable = dict(cal.PORTABLE_PRODUCTION_NUMERIC_ENVIRONMENT)
    assert portable["FLCHAIN_PORTABLE_NUMERICS"] == "1"
    assert portable["MKL_CBWR"] == "AVX2,STRICT"
    report = _fake_report(phase="calibration", rounds=10, numeric_environment=portable)
    assert _numeric_blockers(_fit_candidate(report)) == []


@pytest.mark.parametrize(
    "numeric_environment",
    [
        # Portable ISA settings without the flag that disables oneDNN.
        {
            key: value
            for key, value in cal.PORTABLE_PRODUCTION_NUMERIC_ENVIRONMENT.items()
            if key != "FLCHAIN_PORTABLE_NUMERICS"
        },
        {**cal.PRODUCTION_NUMERIC_ENVIRONMENT, "MKL_CBWR": "COMPATIBLE"},
    ],
)
def test_a_half_configured_numeric_environment_is_still_blocked(numeric_environment):
    report = _fake_report(
        phase="calibration", rounds=10, numeric_environment=numeric_environment
    )
    candidate = _fit_candidate(report)
    assert candidate["selection_ready"] is False
    assert _numeric_blockers(candidate)


def test_emit_produces_a_hashed_self_contained_bundle():
    _torch()
    bundle = cal.emit(**EMIT_KW)

    cal.validate_bundle(bundle)
    assert bundle["artifact"] == cal.BUNDLE_ARTIFACT
    assert bundle["phase"] == "calibration"
    assert len(bundle["steps"]) == EMIT_KW["rounds"] * EMIT_KW["steps"]
    assert bundle["host"]["host_id"] == "worker-a"
    assert len(bundle["bundle_sha256"]) == 64
    for entry in bundle["steps"]:
        assert entry["state_before"] and entry["state_after"]
        assert entry["batch"]
        assert entry["hyper_params"]["batch_size"] == EMIT_KW["batch_size"]
    assert json.loads(json.dumps(bundle))["steps"]


def test_audit_round_trip_is_exact_but_identity_is_separate_from_profile():
    _torch()
    bundle = cal.emit(**EMIT_KW)
    report = cal.build_audit_report(
        json.loads(json.dumps(bundle)),
        audit_host_id="verifier-b",
        margin=8.0,
        evaluation_epsilon=None,
        confidence=0.95,
        max_fp=0.001,
    )

    assert report["distinct_host_ids"] is True
    assert report["runtime_compatible"] is True
    assert report["calibration_selection"]["max"] == 0.0
    assert report["calibration_selection"]["fp_rate_at_recommended"] is None
    assert report["production_evidence_ready"] is True


def test_record_encoding_preserves_tuple_list_and_tensor_dtypes():
    torch = _torch()
    record = (
        {"float": torch.tensor([1.25], dtype=torch.float32)},
        [torch.tensor([1, 2], dtype=torch.int64), True],
    )
    decoded = cal._decode_record(json.loads(json.dumps(cal._encode_record(record))))

    assert isinstance(decoded, tuple)
    assert isinstance(decoded[1], list)
    assert decoded[0]["float"].dtype == torch.float32
    assert decoded[1][0].dtype == torch.int64
    assert decoded[1][1] is True


def test_mnist_calibration_ignores_external_dataset_environment(monkeypatch):
    _torch()
    import flchain_fl.model_zoo as model_zoo

    sentinel = object()
    observed = {}

    def fake_builder(**kwargs):
        observed.update(kwargs)
        return sentinel

    monkeypatch.setenv("MNIST_DATA_DIR", "/private/silo")
    monkeypatch.setattr(model_zoo, "build_mnist_trainer", fake_builder)
    assert cal.build("mnist-cnn", 8, 10.0) is sentinel
    assert observed["data_dir"] is None


def test_demo_v2_calibration_uses_the_worker_model_registry(monkeypatch):
    _torch()
    import flchain_fl.model_zoo as model_zoo

    sentinel = object()
    observed = {}

    def fake_builder(name, **kwargs):
        observed["name"] = name
        observed.update(kwargs)
        return sentinel

    monkeypatch.setattr(model_zoo, "build_trainer", fake_builder)
    assert cal.build("demo-v2", 8, 10.0) is sentinel
    assert observed == {
        "name": "demo-v2",
        "batch_size": 8,
        "max_grad_norm": 10.0,
    }


def test_bundle_hash_and_json_finite_checks_fail_closed(tmp_path):
    _torch()
    bundle = cal.emit(**EMIT_KW)
    bundle["steps"][0]["state_after"][0] += 1.0
    with pytest.raises(cal.ArtifactError, match="modified"):
        cal.validate_bundle(bundle)

    malformed = tmp_path / "nan.json"
    malformed.write_text('{"value":NaN}', encoding="utf-8")
    with pytest.raises(cal.ArtifactError, match="non-finite"):
        cal.read_json_artifact(malformed)


def test_bundle_and_report_metadata_must_match_runtime_profile():
    _torch()
    bundle = cal.emit(**EMIT_KW)
    bundle["model"] = "mnist-cnn"
    bundle["bundle_sha256"] = cal._digest_without(bundle, "bundle_sha256")
    with pytest.raises(cal.ArtifactError, match="execution metadata"):
        cal.validate_bundle(bundle)

    report = _fake_report(phase="calibration", rounds=1)
    report["model"] = "mnist-cnn"
    report["report_sha256"] = cal._digest_without(report, "report_sha256")
    with pytest.raises(cal.ArtifactError, match="profile disagrees"):
        cal.validate_report(report)


def test_bad_artifact_size_environment_fails_cleanly(tmp_path, monkeypatch):
    artifact = tmp_path / "artifact.json"
    artifact.write_text("{}", encoding="utf-8")

    monkeypatch.setenv("FLCHAIN_CALIBRATION_MAX_ARTIFACT_BYTES", "not-an-int")
    with pytest.raises(cal.ArtifactError, match="base-10 integer"):
        cal.read_json_artifact(artifact)

    monkeypatch.setenv(
        "FLCHAIN_CALIBRATION_MAX_ARTIFACT_BYTES",
        str(cal.ABSOLUTE_MAX_ARTIFACT_BYTES + 1),
    )
    with pytest.raises(cal.ArtifactError, match=r"must be in 1\.\."):
        cal.read_json_artifact(artifact)


def test_gzip_artifact_reads_are_chunked_even_with_default_large_cap(
    tmp_path, monkeypatch
):
    path = tmp_path / "bundle.json.gz"
    cal.write_json_artifact(path, {"safe": True}, private=True)
    monkeypatch.delenv("FLCHAIN_CALIBRATION_MAX_ARTIFACT_BYTES", raising=False)
    original_read = cal.gzip.GzipFile.read
    reads = []

    def bounded_read(stream, size=-1):
        assert 0 < size <= 64 * 1024
        reads.append(size)
        return original_read(stream, size)

    monkeypatch.setattr(cal.gzip.GzipFile, "read", bounded_read)
    assert cal.read_json_artifact(path) == {"safe": True}
    assert reads


@pytest.mark.parametrize("expanded_size", [127, 128, 129])
def test_gzip_artifact_keeps_exact_expanded_size_limit(
    tmp_path, monkeypatch, expanded_size
):
    path = tmp_path / "bundle.json.gz"
    value = {
        "value": "x" * (expanded_size - len(cal.canonical_json_bytes({"value": ""})))
    }
    raw = cal.canonical_json_bytes(value)
    assert len(raw) == expanded_size
    path.write_bytes(cal.gzip.compress(raw))
    assert path.stat().st_size < 128
    monkeypatch.setenv("FLCHAIN_CALIBRATION_MAX_ARTIFACT_BYTES", "128")
    if expanded_size > 128:
        with pytest.raises(cal.ArtifactError, match="expands beyond"):
            cal.read_json_artifact(path)
    else:
        assert cal.read_json_artifact(path) == value


def test_private_artifact_is_atomic_0600_and_refuses_overwrite(tmp_path):
    path = tmp_path / "bundle.json.gz"
    cal.write_json_artifact(path, {"safe": True}, private=True)

    assert stat.S_IMODE(path.stat().st_mode) == 0o600
    assert cal.read_json_artifact(path) == {"safe": True}
    with pytest.raises(cal.ArtifactError, match="overwrite"):
        cal.write_json_artifact(path, {"safe": False}, private=True)


def test_finalization_publication_failure_leaves_fail_closed_tombstone(
    tmp_path, monkeypatch
):
    manifest_path = tmp_path / "manifest.json"
    policy_path = tmp_path / "policy.json"
    manifest = cal._attach_digest(
        {
            "campaign_id": "campaign",
            "blockers": [],
        },
        "calibration_manifest_sha256",
    )
    eligible = {"production_eligible": True, "policy": {"epsilon": 1}}
    original = cal.write_json_artifact

    def fail_manifest(path, value, *, private, overwrite=False):
        if Path(path) == manifest_path:
            raise OSError("simulated manifest disk failure")
        return original(
            path,
            value,
            private=private,
            overwrite=overwrite,
        )

    monkeypatch.setattr(cal, "write_json_artifact", fail_manifest)
    with pytest.raises(OSError, match="disk failure"):
        cal.write_finalization_artifacts(
            manifest_path=manifest_path,
            policy_path=policy_path,
            manifest=manifest,
            policy=eligible,
            overwrite=False,
        )

    tombstone = cal.read_json_artifact(policy_path)
    assert tombstone["production_eligible"] is False
    assert tombstone["policy"] is None
    assert "publication is incomplete" in tombstone["blockers"][0]


def test_shards_are_disjoint_and_phase_seeds_are_domain_separated():
    first = cal._selected_round_indices(
        rounds=10, round_offset=100, shard_index=0, shard_count=2
    )
    second = cal._selected_round_indices(
        rounds=10, round_offset=100, shard_index=1, shard_count=2
    )
    assert not set(first) & set(second)
    assert sorted(first + second) == list(range(100, 110))
    assert cal._round_randomness(
        "campaign", "calibration", 100
    ) != cal._round_randomness("campaign", "validation", 100)


def test_bundle_persists_only_production_selected_steps_from_longer_round():
    _torch()
    bundle = cal.emit(
        **{**EMIT_KW, "rounds": 1, "steps": 10},
        audited_steps=3,
    )
    cal.validate_bundle(bundle)
    selected = bundle["audit_steps"]["0"]
    assert len(selected) == 3
    assert bundle["training_steps_per_round"] == 10
    assert bundle["steps_per_round"] == 3
    assert [entry["index"] for entry in bundle["steps"]] == selected


def test_nonfinite_measurement_is_inconclusive_not_a_false_positive_pass():
    report = cal.summarise([0.0, float("nan"), float("inf")], scale_log2=16, margin=8.0)
    assert report["measured"] == 1
    assert report["inconclusive"] == 2
    assert report["fp_rate_at_recommended"] is None

    rounds = cal._round_results(
        [
            {"round": 0, "step": 0, "status": "measured", "deviation": 0.0},
            {
                "round": 0,
                "step": 1,
                "status": "inconclusive",
                "deviation": None,
                "reason": "nan",
            },
        ],
        epsilon=0.1,
    )
    assert rounds == [
        {
            "round": 0,
            "status": "inconclusive",
            "max_deviation": None,
            "false_positive": None,
            "reason": "nan",
        }
    ]


def test_false_positive_trial_is_one_round_not_each_step():
    results = cal._round_results(
        [
            {"round": 7, "step": 0, "status": "measured", "deviation": 0.0},
            {"round": 7, "step": 1, "status": "measured", "deviation": 0.2},
            {"round": 7, "step": 2, "status": "measured", "deviation": 0.3},
        ],
        epsilon=0.1,
    )
    assert len(results) == 1
    assert results[0]["false_positive"] is True
    assert results[0]["max_deviation"] == 0.3


def test_candidate_epsilon_keeps_18_decimal_identity_in_validation_report(
    monkeypatch,
):
    calibration = _fake_report(phase="calibration", rounds=1)
    candidate = _fit_candidate(calibration)
    quantized, represented = cal.quantize_epsilon("0.123456789012345678", scale=18)
    candidate.update(
        {
            "epsilon": represented,
            "epsilon_quantized": quantized,
            "epsilon_scale": 18,
            "epsilon_ceiling": "1",
        }
    )
    candidate["candidate_sha256"] = cal._digest_without(candidate, "candidate_sha256")
    cal.validate_candidate(candidate)

    steps = cal._selected_audit_steps(
        calibration["campaign_id"],
        "validation",
        0,
        training_steps=calibration["training_steps_per_round"],
        audited_steps=calibration["steps_per_round"],
    )
    observations = [
        {"round": 0, "step": step, "status": "measured", "deviation": 0.0}
        for step in steps
    ]
    monkeypatch.setattr(
        cal,
        "_audit_with_context",
        lambda _bundle, audit_host_id, lora_base=None: (
            observations,
            calibration["runtime_profile"],
            calibration["audit_host"],
            calibration["model_runtime_fingerprint"],
        ),
    )
    bundle = {
        "phase": "validation",
        "campaign_id": calibration["campaign_id"],
        "model_runtime_fingerprint": calibration["model_runtime_fingerprint"],
        "training_steps_per_round": calibration["training_steps_per_round"],
        "steps_per_round": calibration["steps_per_round"],
        "round_indices": [0],
        "host": calibration["emit_host"],
        "bundle_sha256": "40" * 32,
        "schema_version": cal.BUNDLE_SCHEMA_VERSION,
        "model": calibration["model"],
        "scale_log2": calibration["scale_log2"],
        "total_rounds": 1,
        "round_offset": 0,
        "shard": {"index": 0, "count": 1},
        "runtime_profile": calibration["runtime_profile"],
        "data_handling": calibration["data_handling"],
    }
    report = cal.build_audit_report(
        bundle,
        audit_host_id="verifier-b",
        margin=8.0,
        evaluation_epsilon=None,
        confidence=0.95,
        max_fp=0.001,
        candidate=candidate,
    )
    assert report["validation"]["epsilon"] == represented
    cal.validate_report(report)


def test_exact_confidence_gate_requires_2995_zero_failure_rounds():
    assert cal.exact_binomial_upper_bound(0, 2994, confidence=0.95) >= 0.001
    assert cal.exact_binomial_upper_bound(0, 2995, confidence=0.95) < 0.001
    assert cal.exact_binomial_upper_bound(
        1, 2995, confidence=0.95
    ) > cal.exact_binomial_upper_bound(0, 2995, confidence=0.95)


def test_epsilon_quantization_always_rounds_up():
    quantized, represented = cal.quantize_epsilon("0.0001220703125", scale=6)
    assert quantized == 123
    assert represented == "0.000123"


def test_candidate_freeze_and_heldout_finalization_emit_chain_policy():
    calibration = _fake_report(phase="calibration", rounds=10)
    candidate = _fit_candidate(calibration)
    cal.validate_candidate(candidate)
    assert candidate["selection_ready"] is True
    assert candidate["epsilon"] == "0.000123"

    validation = _fake_report(
        phase="validation",
        rounds=2995,
        candidate_sha256=candidate["candidate_sha256"],
        epsilon=candidate["epsilon"],
    )
    manifest, policy = cal.finalize_reports(
        [calibration, validation],
        candidate=candidate,
        epsilon_scale=6,
        min_reexecuted_steps=5,
        confidence=0.95,
        max_fp=0.001,
        independent_validation_attested=True,
        production_profile_scope_attested=True,
        epsilon_ceiling="0.001",
    )

    assert manifest["production_eligible"] is True, manifest["blockers"]
    assert policy is not None
    assert policy["production_eligible"] is True
    assert policy["policy"]["epsilonQuantized"] == 123
    assert len(policy["policy"]["modelRuntimeFingerprint"]) == 32
    assert len(policy["policy"]["calibrationManifestHash"]) == 32

    scope_blocked, no_scope_policy = cal.finalize_reports(
        [calibration, validation],
        candidate=candidate,
        epsilon_scale=6,
        min_reexecuted_steps=5,
        confidence=0.95,
        max_fp=0.001,
        independent_validation_attested=True,
        production_profile_scope_attested=False,
        epsilon_ceiling="0.001",
    )
    assert scope_blocked["production_eligible"] is False
    assert no_scope_policy is None
    assert any(
        "checkpoint lifecycle" in blocker for blocker in scope_blocked["blockers"]
    )

    from scripts.check_prod_spec import check_calibration_provenance

    spec = {"flPow": {"defaultAuditPolicy": policy["policy"]}}
    assert check_calibration_provenance(spec, manifest, policy) == []


def test_finalization_rejects_unbound_or_duplicate_validation_trials():
    calibration = _fake_report(phase="calibration", rounds=1)
    candidate = _fit_candidate(calibration)
    first = _fake_report(
        phase="validation",
        rounds=2995,
        candidate_sha256=None,
        epsilon=candidate["epsilon"],
    )
    second = _fake_report(
        phase="validation",
        rounds=1,
        candidate_sha256=candidate["candidate_sha256"],
        epsilon=candidate["epsilon"],
    )
    manifest, policy = cal.finalize_reports(
        [calibration, first, second],
        candidate=candidate,
        epsilon_scale=6,
        min_reexecuted_steps=5,
        confidence=0.95,
        max_fp=0.001,
        independent_validation_attested=True,
        production_profile_scope_attested=True,
        epsilon_ceiling="0.001",
    )

    assert manifest["production_eligible"] is False
    assert policy is None
    assert any("not bound" in blocker for blocker in manifest["blockers"])
    assert any(
        "duplicate validation trial" in blocker for blocker in manifest["blockers"]
    )


def test_report_validator_recomputes_false_positive_from_step_observations():
    report = _fake_report(
        phase="validation",
        rounds=1,
        candidate_sha256="44" * 32,
    )
    report["step_observations"][0]["deviation"] = 1.0
    # Keep the editable derivative fields falsely claiming no failure, then
    # recompute the ordinary content hash as an attacker/operator could.
    report["report_sha256"] = cal._digest_without(report, "report_sha256")

    with pytest.raises(cal.ArtifactError, match="round_results disagree"):
        cal.validate_report(report)


@pytest.mark.parametrize(
    ("field", "value", "message"),
    [
        ("bundle_sha256", "not-a-digest", "bundle_sha256"),
        ("bundle_schema_version", 999, "bundle_schema_version"),
    ],
)
def test_report_validator_rejects_bad_bundle_identity(field, value, message):
    report = _fake_report(phase="calibration", rounds=1)
    report[field] = value
    report["report_sha256"] = cal._digest_without(report, "report_sha256")

    with pytest.raises(cal.ArtifactError, match=message):
        cal.validate_report(report)


def test_validation_plan_requires_every_round_in_each_environment_stratum():
    calibration_ab = _fake_report(
        phase="calibration",
        rounds=1,
        emit_id="host-a",
        audit_id="host-b",
        emit_environment_role="environment-a",
        audit_environment_role="environment-b",
    )
    calibration_ba = _fake_report(
        phase="calibration",
        rounds=1,
        emit_id="host-b",
        audit_id="host-a",
        emit_environment_role="environment-b",
        audit_environment_role="environment-a",
    )
    rounds = 3688
    candidate = cal.fit_calibration_candidate(
        [calibration_ab, calibration_ba],
        epsilon_scale=6,
        epsilon_ceiling="0.001",
        validation_rounds=rounds,
        validation_round_offset=0,
        validation_confidence=0.95,
        validation_max_fp=0.001,
    )
    validation_ab = _fake_report(
        phase="validation",
        rounds=rounds,
        candidate_sha256=candidate["candidate_sha256"],
        emit_id="host-a",
        audit_id="host-b",
        emit_environment_role="environment-a",
        audit_environment_role="environment-b",
    )
    validation_ba = _fake_report(
        phase="validation",
        rounds=rounds,
        candidate_sha256=candidate["candidate_sha256"],
        emit_id="host-b",
        audit_id="host-a",
        emit_environment_role="environment-b",
        audit_environment_role="environment-a",
    )
    manifest, policy = cal.finalize_reports(
        [calibration_ab, calibration_ba, validation_ab, validation_ba],
        candidate=candidate,
        epsilon_scale=6,
        min_reexecuted_steps=5,
        confidence=0.95,
        max_fp=0.001,
        independent_validation_attested=True,
        production_profile_scope_attested=True,
        epsilon_ceiling="0.001",
    )

    assert manifest["production_eligible"] is True, manifest["blockers"]
    assert policy is not None
    assert len(manifest["validation"]["strata"]) == 2

    missing_one = _fake_report(
        phase="validation",
        rounds=rounds - 1,
        candidate_sha256=candidate["candidate_sha256"],
        emit_id="host-b",
        audit_id="host-a",
        emit_environment_role="environment-b",
        audit_environment_role="environment-a",
    )
    incomplete, no_policy = cal.finalize_reports(
        [calibration_ab, calibration_ba, validation_ab, missing_one],
        candidate=candidate,
        epsilon_scale=6,
        min_reexecuted_steps=5,
        confidence=0.95,
        max_fp=0.001,
        independent_validation_attested=True,
        production_profile_scope_attested=True,
        epsilon_ceiling="0.001",
    )
    assert incomplete["production_eligible"] is False
    assert no_policy is None
    assert any("missing precommitted rounds" in item for item in incomplete["blockers"])


def test_same_environment_bidirectional_hosts_share_one_partitioned_stratum():
    calibration_ab = _fake_report(
        phase="calibration",
        rounds=1,
        emit_id="host-a",
        audit_id="host-b",
        emit_environment_role="same-environment",
        audit_environment_role="same-environment",
    )
    calibration_ba = _fake_report(
        phase="calibration",
        rounds=1,
        emit_id="host-b",
        audit_id="host-a",
        emit_environment_role="same-environment",
        audit_environment_role="same-environment",
    )
    candidate = cal.fit_calibration_candidate(
        [calibration_ab, calibration_ba],
        epsilon_scale=6,
        epsilon_ceiling="0.001",
        validation_rounds=2995,
        validation_round_offset=0,
        validation_confidence=0.95,
        validation_max_fp=0.001,
    )
    assert len(candidate["validation_plan"]["environment_strata"]) == 1

    validation_ab = _fake_report(
        phase="validation",
        rounds=1500,
        candidate_sha256=candidate["candidate_sha256"],
        emit_id="host-a",
        audit_id="host-b",
        emit_environment_role="same-environment",
        audit_environment_role="same-environment",
    )
    validation_ba = _fake_report(
        phase="validation",
        rounds=1495,
        round_offset=1500,
        candidate_sha256=candidate["candidate_sha256"],
        emit_id="host-b",
        audit_id="host-a",
        emit_environment_role="same-environment",
        audit_environment_role="same-environment",
    )
    manifest, policy = cal.finalize_reports(
        [calibration_ab, calibration_ba, validation_ab, validation_ba],
        candidate=candidate,
        epsilon_scale=6,
        min_reexecuted_steps=5,
        confidence=0.95,
        max_fp=0.001,
        independent_validation_attested=True,
        production_profile_scope_attested=True,
        epsilon_ceiling="0.001",
    )
    assert manifest["production_eligible"] is True, manifest["blockers"]
    assert policy is not None

    duplicate_full = _fake_report(
        phase="validation",
        rounds=2995,
        candidate_sha256=candidate["candidate_sha256"],
        emit_id="host-b",
        audit_id="host-a",
        emit_environment_role="same-environment",
        audit_environment_role="same-environment",
    )
    blocked, no_policy = cal.finalize_reports(
        [calibration_ab, calibration_ba, duplicate_full, duplicate_full],
        candidate=candidate,
        epsilon_scale=6,
        min_reexecuted_steps=5,
        confidence=0.95,
        max_fp=0.001,
        independent_validation_attested=True,
        production_profile_scope_attested=True,
        epsilon_ceiling="0.001",
    )
    assert blocked["production_eligible"] is False
    assert no_policy is None
    assert any("duplicate validation trial" in item for item in blocked["blockers"])


def test_finalization_rejects_runtime_invalid_or_weakened_statistical_policy():
    calibration = _fake_report(phase="calibration", rounds=1)
    candidate = _fit_candidate(calibration, rounds=1)
    validation = _fake_report(
        phase="validation",
        rounds=1,
        candidate_sha256=candidate["candidate_sha256"],
    )

    with pytest.raises(ValueError, match="AuditedStepsPerRound"):
        cal.finalize_reports(
            [calibration, validation],
            candidate=candidate,
            epsilon_scale=6,
            min_reexecuted_steps=6,
            confidence=0.95,
            max_fp=0.001,
            independent_validation_attested=True,
            production_profile_scope_attested=True,
            epsilon_ceiling="0.001",
        )
    weakened = cal.fit_calibration_candidate(
        [calibration],
        epsilon_scale=6,
        epsilon_ceiling="0.001",
        validation_rounds=1,
        validation_round_offset=0,
        validation_confidence=0.01,
        validation_max_fp=0.99,
    )
    assert weakened["selection_ready"] is False
    assert any("confidence" in item for item in weakened["blockers"])


def test_candidate_above_precommitted_safety_ceiling_is_blocked():
    calibration = _fake_report(phase="calibration", rounds=1)
    candidate = cal.fit_calibration_candidate(
        [calibration],
        epsilon_scale=6,
        epsilon_ceiling="0.0001",
        validation_rounds=2995,
        validation_round_offset=0,
        validation_confidence=0.95,
        validation_max_fp=0.001,
    )
    assert candidate["selection_ready"] is False
    assert any("exceeds safety ceiling" in item for item in candidate["blockers"])

    candidate["selection_ready"] = True
    candidate["blockers"] = []
    candidate["candidate_sha256"] = cal._digest_without(candidate, "candidate_sha256")
    with pytest.raises(cal.ArtifactError, match="safety ceiling"):
        cal.validate_candidate(candidate)


def test_duplicate_calibration_report_cannot_create_ready_candidate():
    calibration = _fake_report(phase="calibration", rounds=1)
    candidate = cal.fit_calibration_candidate(
        [calibration, calibration],
        epsilon_scale=6,
        epsilon_ceiling="0.001",
        validation_rounds=2995,
        validation_round_offset=0,
        validation_confidence=0.95,
        validation_max_fp=0.001,
    )

    cal.validate_candidate(candidate)
    assert candidate["selection_ready"] is False
    assert candidate["calibration_reports"] == [calibration["report_sha256"]]
    assert "duplicate calibration report hash" in candidate["blockers"]


def test_finalizer_rederives_epsilon_from_calibration_reports():
    calibration = _fake_report(phase="calibration", rounds=1)
    candidate = _fit_candidate(calibration)
    candidate["epsilon"] = "0.0005"
    candidate["epsilon_quantized"] = 500
    candidate["candidate_sha256"] = cal._digest_without(candidate, "candidate_sha256")
    validation = _fake_report(
        phase="validation",
        rounds=2995,
        candidate_sha256=candidate["candidate_sha256"],
        epsilon=candidate["epsilon"],
    )

    manifest, policy = cal.finalize_reports(
        [calibration, validation],
        candidate=candidate,
        epsilon_scale=6,
        min_reexecuted_steps=5,
        confidence=0.95,
        max_fp=0.001,
        independent_validation_attested=True,
        production_profile_scope_attested=True,
        epsilon_ceiling="0.001",
    )

    assert manifest["production_eligible"] is False
    assert policy is None
    assert any("not derived" in blocker for blocker in manifest["blockers"])


def test_host_fingerprint_records_backend_without_leaking_hostname():
    _torch()
    fingerprint = cal._host_fingerprint("anonymous-a")
    assert fingerprint["host_id"] == "anonymous-a"
    assert fingerprint["execution_device"] == "cpu"
    assert fingerprint["torch"]["threads"] > 0
    assert "environment_sha256" in fingerprint
    assert "hostname" not in fingerprint and "node" not in fingerprint


def test_calibration_measurement_remains_a_development_smoke():
    _torch()
    deviations = cal.measure(**EMIT_KW)
    report = cal.summarise(deviations, scale_log2=16, margin=8.0)
    assert len(deviations) == 6
    assert report["non_finite"] == 0
    assert report["fp_rate_at_current_default"] == 0.0
    assert report["current_default_epsilon"] >= report["recommended_epsilon"]


def test_cli_artifact_chain_writes_ineligible_tombstone_for_small_corpus(tmp_path):
    """Exercise the documented multi-process artifact contract end to end."""
    _torch()
    script = Path(cal.__file__)
    env = {
        **os.environ,
        "OMP_NUM_THREADS": "1",
        "MKL_NUM_THREADS": "1",
        "OPENBLAS_NUM_THREADS": "1",
        "FLCHAIN_CAL_IMAGE": "registry.example/flchain@sha256:" + "ab" * 32,
    }

    def run(*args: str, expected: int = 0):
        result = subprocess.run(
            [sys.executable, str(script), *args],
            text=True,
            capture_output=True,
            check=False,
            env=env,
        )
        assert result.returncode == expected, result.stderr

    calibration_bundle = tmp_path / "calibration.json.gz"
    calibration_report = tmp_path / "calibration.report.json"
    candidate = tmp_path / "candidate.json"
    validation_bundle = tmp_path / "validation.json.gz"
    validation_report = tmp_path / "validation.report.json"
    manifest_path = tmp_path / "manifest.json"
    policy_path = tmp_path / "policy.json"

    run(
        "--phase",
        "calibration",
        "--campaign-id",
        "cli-smoke",
        "--host-id",
        "host-a",
        "--model",
        "demo",
        "--rounds",
        "1",
        "--steps",
        "8",
        "--audited-steps",
        "5",
        "--batch-size",
        "4",
        "--emit-reveals",
        str(calibration_bundle),
    )
    run(
        "--host-id",
        "host-b",
        "--audit-reveals",
        str(calibration_bundle),
        "--report-out",
        str(calibration_report),
    )
    run(
        "--fit-calibration-reports",
        str(calibration_report),
        "--epsilon-scale",
        "6",
        "--epsilon-ceiling",
        "0.001",
        "--validation-rounds",
        "1",
        "--validation-round-offset",
        "100",
        "--candidate-out",
        str(candidate),
    )
    run(
        "--phase",
        "validation",
        "--campaign-id",
        "cli-smoke",
        "--host-id",
        "host-a",
        "--model",
        "demo",
        "--rounds",
        "1",
        "--round-offset",
        "100",
        "--steps",
        "8",
        "--audited-steps",
        "5",
        "--batch-size",
        "4",
        "--candidate",
        str(candidate),
        "--emit-reveals",
        str(validation_bundle),
    )
    run(
        "--host-id",
        "host-b",
        "--candidate",
        str(candidate),
        "--audit-reveals",
        str(validation_bundle),
        "--report-out",
        str(validation_report),
    )
    run(
        "--finalize-reports",
        str(calibration_report),
        str(validation_report),
        "--candidate",
        str(candidate),
        "--epsilon-scale",
        "6",
        "--epsilon-ceiling",
        "0.001",
        "--min-reexecuted-steps",
        "5",
        "--attest-independent-validation",
        "--attest-production-profile-scope",
        "--manifest-out",
        str(manifest_path),
        "--policy-out",
        str(policy_path),
        expected=1,
    )

    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    tombstone = json.loads(policy_path.read_text(encoding="utf-8"))
    assert manifest["production_eligible"] is False
    assert manifest["validation"]["production_profile_scope_attested"] is True
    assert tombstone["production_eligible"] is False
    assert tombstone["policy"] is None


def test_bundle_records_successor_optimizer_state_for_v3_calibration():
    _torch()
    bundle = cal.emit(**{**EMIT_KW, "rounds": 1, "steps": 4}, audited_steps=4)
    cal.validate_bundle(bundle)
    for entry in bundle["steps"]:
        if entry["index"] == bundle["training_steps_per_round"] - 1:
            assert entry["optimizer_after"] is None
        else:
            # demo uses stateless SGD, so the successor state is empty.
            assert entry["optimizer_after"] == []

    tampered = json.loads(json.dumps(bundle))
    tampered["steps"][0]["optimizer_after"] = None
    tampered.pop("bundle_sha256")
    cal._attach_digest(tampered, "bundle_sha256")
    with pytest.raises(cal.ArtifactError, match="optimizer_after"):
        cal.validate_bundle(tampered)


def test_momentum_calibration_measures_the_combined_deviation():
    _torch()
    bundle = cal.emit(
        **{**EMIT_KW, "model_name": "mnist-cnn", "rounds": 1, "steps": 3},
        audited_steps=3,
    )
    assert any(entry["optimizer_after"] for entry in bundle["steps"])
    assert cal.audit(json.loads(json.dumps(bundle))) == [0.0, 0.0, 0.0]

    # Tamper a step with a single honest execution: on a near-tied max-pool
    # step the closest branch's momentum can legitimately sit nearer the
    # tampered value, so the exact `lr · Δo` holds only without ties.
    observations, *_ = cal._audit_with_context(
        json.loads(json.dumps(bundle)), audit_host_id=None
    )
    untied = {
        (observation["round"], observation["step"])
        for observation in observations
        if observation.get("tie_candidates") == 1
    }
    shifted = json.loads(json.dumps(bundle))
    first = next(
        entry
        for entry in shifted["steps"]
        if entry["optimizer_after"] and (entry["round"], entry["index"]) in untied
    )
    # The last value is a buffer entry; under PoTT v4 the leading fields are
    # the typed layout header (ADR 0052), which must match exactly.
    first["optimizer_after"][-1] += 1.0
    shifted.pop("bundle_sha256")
    cal._attach_digest(shifted, "bundle_sha256")
    deviations = cal.audit(shifted)
    lr = first["hyper_params"]["learning_rate"]
    assert max(deviations) == pytest.approx(lr * 1.0)


def test_state_regime_validates_and_defaults():
    assert cal._state_regime({}) == {"warmup_steps": 0, "parameter_scale": 1.0}
    for regime in (
        {"warmup_steps": -1, "parameter_scale": 1},
        {"warmup_steps": True, "parameter_scale": 1},
        {"warmup_steps": 0, "parameter_scale": float("nan")},
        {"warmup_steps": 0, "parameter_scale": 0},
    ):
        with pytest.raises(cal.ArtifactError):
            cal._state_regime({"state_regime": regime})


def test_emit_replays_warmed_scaled_state_without_claiming_general_coverage():
    _torch()
    bundle = cal.emit(**EMIT_KW, warmup_steps=4, parameter_scale=10.0)
    assert bundle["state_regime"] == {"warmup_steps": 4, "parameter_scale": 10.0}
    cal.validate_bundle(bundle)
    deviations = cal.audit(bundle)
    assert len(deviations) == EMIT_KW["rounds"] * EMIT_KW["steps"]
    assert all(math.isfinite(value) for value in deviations)


def test_candidate_cannot_pool_distinct_state_regimes():
    initial = _fake_report(phase="calibration", rounds=10)
    warmed = _fake_report(phase="calibration", rounds=10, emit_id="worker-c")
    warmed["state_regime"] = {"warmup_steps": 100, "parameter_scale": 10.0}
    warmed = cal._attach_digest(warmed, "report_sha256")
    candidate = cal.fit_calibration_candidate(
        [initial, warmed], epsilon_scale=6, epsilon_ceiling="0.001",
        validation_rounds=2995, validation_round_offset=0,
        validation_confidence=0.95, validation_max_fp=0.001,
    )
    assert not candidate["selection_ready"]
    assert any("state regimes differ" in item for item in candidate["blockers"])


def test_validation_cannot_change_frozen_state_regime():
    calibration = _fake_report(phase="calibration", rounds=10)
    candidate = _fit_candidate(calibration)
    validation = _fake_report(
        phase="validation", rounds=2995,
        candidate_sha256=candidate["candidate_sha256"],
    )
    validation["state_regime"] = {"warmup_steps": 100, "parameter_scale": 10.0}
    validation = cal._attach_digest(validation, "report_sha256")
    manifest, policy = cal.finalize_reports(
        [calibration, validation], candidate=candidate, epsilon_scale=6,
        min_reexecuted_steps=5, confidence=0.95, max_fp=0.001,
        independent_validation_attested=True, production_profile_scope_attested=True,
        epsilon_ceiling="0.001",
    )
    assert policy is None
    assert any("state regime" in item for item in manifest["blockers"])


def test_checkpoint_campaign_binds_trained_model_and_optimizer(tmp_path):
    torch = _torch()
    trainer = cal.build("demo", EMIT_KW["batch_size"], EMIT_KW["max_grad_norm"])
    trainer.train_steps(4)
    checkpoint = tmp_path / "trained.pt"
    torch.save({"model_state_dict": trainer.model.state_dict(), "optimizer_state_dict": trainer.optimizer.state_dict()}, checkpoint)
    bundle = cal.emit(**EMIT_KW, checkpoint=checkpoint)
    assert bundle["state_regime"]["checkpoint_sha256"] == hashlib.sha256(checkpoint.read_bytes()).hexdigest()
    assert all(math.isfinite(value) for value in cal.audit(bundle))
    torch.save({"model_state_dict": trainer.model.state_dict()}, checkpoint)
    with pytest.raises(cal.ArtifactError, match="optimizer_state_dict"):
        cal.emit(**EMIT_KW, checkpoint=checkpoint)


def test_unavailable_rollout_input_produces_valid_inconclusive_report(monkeypatch):
    import flchain_fl.transcript_audit as replay
    bundle = cal.emit(**dict(EMIT_KW, rounds=1, steps=8, audited_steps=5))
    window = cal.audit_rollout_windows([entry["index"] for entry in bundle["steps"]])[0]
    unavailable = next(entry for entry in bundle["steps"] if entry["index"] == window[0])
    original = replay.recompute_candidates_with_optimizer
    def interrupted(*args, **kwargs):
        if kwargs["state_before"] == unavailable["state_before"]:
            raise RuntimeError("injected backend outage")
        return original(*args, **kwargs)
    monkeypatch.setattr(replay, "recompute_candidates_with_optimizer", interrupted)
    report = cal.build_audit_report(bundle, audit_host_id="host-b", margin=1.5, evaluation_epsilon=None, confidence=0.95, max_fp=0.001)
    cal.validate_report(report)
    end = next(item for item in report["step_observations"] if item["step"] == window[-1])
    assert end["status"] == "inconclusive"
    assert end["deviation"] is None


def test_guided_rollout_is_measured_and_records_search_work(monkeypatch):
    from flchain_fl.transcript_audit import RolloutOutcome
    bundle = cal.emit(**dict(EMIT_KW, rounds=1, steps=8, audited_steps=5))
    def guided(*args, **kwargs):
        assert "epsilon" not in kwargs
        return RolloutOutcome(0.002, True, 4, 17)
    monkeypatch.setattr(cal, "continuous_rollout_search", guided)
    observations, *_ = cal._audit_with_context(bundle, audit_host_id="host-b")
    end = next(item for item in observations if "rollout_guided" in item)
    assert end["status"] == "measured"
    assert end["rollout_guided"] is True
    assert end["rollout_expansions"] == 4
    assert end["rollout_replays"] == 17
    assert end["deviation"] >= 0.002
