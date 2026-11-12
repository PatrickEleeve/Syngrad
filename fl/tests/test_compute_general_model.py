import copy

import pytest

from flchain_fl.compute_general_model import (
    MAX_BYTES,
    delivery_members,
    installed_descriptor,
    validate_profile,
)
from flchain_fl.compute_workloads import (
    WorkloadManifest,
    builtin_registry,
    canonical_digest,
)

IMAGE = "localhost:5001/general@sha256:" + "a" * 64


@pytest.fixture
def profile():
    return {
        "id": "general-lm-tiny-gpt2-v1",
        "spec": {
            "model_files": {"config.json": "b" * 64, "model.safetensors": "c" * 64},
            "tokens_sha256": "d" * 64,
            "context": 4,
            "steps": 50,
            "batch_size": 2,
            "learning_rate": 0.0001,
            "max_grad_norm": 1.0,
            "seed": 11,
            "device": "cpu",
            "parallelism": "single",
            "world_size": 1,
        },
        "cpus": 2,
        "memory_mib": 2048,
        "seconds": 120,
        "max_bytes": MAX_BYTES,
    }


def manifest(profile, descriptor, *, files=None, delivery=True):
    if files is None:
        files = {
            "model/" + key: {"manifest_hash": "e" * 64, "sha256": value}
            for key, value in profile["spec"]["model_files"].items()
        }
        files["tokens.npy"] = {"manifest_hash": "f" * 64, "sha256": "d" * 64}
    return WorkloadManifest(
        {
            "id": profile["id"],
            "version": 1,
            "digest": descriptor.digest,
            "params": {"workload": profile["id"], "profile": canonical_digest(profile)},
        },
        files,
        delivery={"version": 2, "max_total_bytes": MAX_BYTES, "shard_bytes": 1024**2}
        if delivery
        else None,
    )


def test_only_installed_exact_profile_and_inputs_admitted(profile):
    registry = builtin_registry(IMAGE, architecture="amd64", general_profiles=[profile])
    descriptor = registry.resolve(profile["id"])
    bound = manifest(profile, descriptor)
    assert registry.resolve_manifest(bound.canonical_bytes())[0] == descriptor
    with pytest.raises(ValueError, match="not installed"):
        builtin_registry(IMAGE, architecture="amd64").resolve_manifest(
            bound.canonical_bytes()
        )
    for target in ("tokens.npy", "model/model.safetensors"):
        changed = copy.deepcopy(bound.files)
        changed[target]["sha256"] = "0" * 64
        with pytest.raises(ValueError, match="input files"):
            registry.resolve_manifest(
                manifest(profile, descriptor, files=changed).canonical_bytes()
            )
    changed = copy.deepcopy(bound.files)
    changed["surprise.py"] = {"manifest_hash": "0" * 64, "sha256": "0" * 64}
    with pytest.raises(ValueError, match="input files"):
        registry.resolve_manifest(
            manifest(profile, descriptor, files=changed).canonical_bytes()
        )
    with pytest.raises(ValueError, match="v2"):
        registry.resolve_manifest(
            manifest(profile, descriptor, delivery=False).canonical_bytes()
        )


def test_profile_digest_binds_training_and_limits(profile):
    descriptor = installed_descriptor(IMAGE, profile, "amd64")
    for field in ("steps", "learning_rate", "max_grad_norm"):
        changed = copy.deepcopy(profile)
        changed["spec"][field] *= 2
        assert descriptor.digest != installed_descriptor(IMAGE, changed, "amd64").digest
    changed = copy.deepcopy(profile)
    changed["seconds"] += 1
    assert descriptor.digest != installed_descriptor(IMAGE, changed, "amd64").digest
    with pytest.raises(ValueError, match="parameters"):
        descriptor.validate_params(
            {
                "workload": profile["id"],
                "profile": canonical_digest(profile),
                "steps": 49,
            }
        )
    profile["spec"]["steps"] = 49
    assert descriptor.profile["spec"]["steps"] == 50


@pytest.mark.parametrize(
    "field,value",
    [("max_bytes", MAX_BYTES + 1), ("seconds", True), ("cpus", 0), ("memory_mib", 1)],
)
def test_resource_bounds(profile, field, value):
    profile[field] = value
    with pytest.raises(ValueError, match="budget"):
        validate_profile(profile)


def test_no_gpu_or_cross_architecture_admission(profile):
    with pytest.raises(ValueError, match="amd64"):
        installed_descriptor(IMAGE, profile, "arm64")
    profile["spec"]["device"] = "cuda"
    with pytest.raises(ValueError, match="CPU"):
        installed_descriptor(IMAGE, profile, "amd64")


def test_allocation_cannot_underfund_reference_profile(profile, tmp_path):
    descriptor = installed_descriptor(IMAGE, profile, "amd64")
    kwargs = dict(
        input_dir=tmp_path / "in",
        output_dir=tmp_path / "out",
        cpus=2,
        memory_mib=2048,
        max_seconds=120,
    )
    assert descriptor.execution_spec(**kwargs).max_seconds == 120
    for field, value in (("cpus", 1), ("memory_mib", 512), ("max_seconds", 119)):
        with pytest.raises(ValueError):
            descriptor.execution_spec(**(kwargs | {field: value}))


def test_delivery_requires_root_checkpoint_and_excludes_logs(profile, tmp_path):
    from flchain_fl.general_lm_checkpoint import snapshot_files

    descriptor = installed_descriptor(IMAGE, profile, "amd64")
    output = tmp_path.resolve()
    prefix = output / "training/step-00000050"
    prefix.mkdir(parents=True)
    for name in snapshot_files(profile["spec"], 2) | {"manifest.json"}:
        (prefix / name).write_bytes(b"fixture")
    for name in ("result.json", "rank-0.json"):
        (output / "training" / name).write_bytes(b"fixture")
    with pytest.raises(ValueError, match="incomplete"):
        delivery_members(output, descriptor)
    (output / "training/checkpoint.json").write_bytes(b"fixture")
    (output / "private.log").write_bytes(b"must not ship")
    selected = delivery_members(output, descriptor)
    assert "training/checkpoint.json" in selected
    assert "private.log" not in selected
    (output / "training/checkpoint.json").unlink()
    (output / "training/checkpoint.json").symlink_to(output / "private.log")
    with pytest.raises(ValueError, match="unsafe"):
        delivery_members(output, descriptor)


def test_reference_recovery_only_reaps_owned_expired_and_requires_confirmed_stop():
    import sqlite3
    import time
    from types import SimpleNamespace
    from flchain_fl.compute_general_model import OCIReference

    db = sqlite3.connect(":memory:")
    db.execute("CREATE TABLE executions(name TEXT,deadline REAL,state TEXT)")
    now = time.time()
    db.executemany(
        "INSERT INTO executions VALUES(?,?,?)",
        [
            ("expired", now - 1, "running"),
            ("unknown", now - 1, "inconclusive"),
            ("live", now + 100, "running"),
            ("done", now - 1, "completed"),
        ],
    )
    calls = []

    def cancel(name):
        calls.append(name)
        return SimpleNamespace(
            status="CANCELLED" if name == "expired" else "INCONCLUSIVE"
        )

    reference = OCIReference(SimpleNamespace(journal=db, _cancel_name=cancel))
    reference.recover()
    assert calls == ["expired", "unknown"]
    assert dict(db.execute("SELECT name,state FROM executions")) == {
        "expired": "expired",
        "unknown": "inconclusive",
        "live": "running",
        "done": "completed",
    }
    reference.close()


@pytest.mark.parametrize(
    "mutation", ["policy", "cpu", "memory", "gpu", "reference", None]
)
def test_service_admission_rejects_unfunded_profile_changes(profile, mutation):
    from types import SimpleNamespace
    from flchain_fl.compute_general_model import POLICY_ID
    from flchain_fl.compute_service_remote import ConfiguredRemoteBase

    registry = builtin_registry(IMAGE, architecture="amd64", general_profiles=[profile])
    descriptor = registry.resolve(profile["id"])
    raw = manifest(profile, descriptor).canonical_bytes()
    resource = SimpleNamespace(architecture="amd64", cpus=2, ram_mib=2048, gpu_count=0)
    spec = SimpleNamespace(
        tenant_id="test",
        verification_policy_id=POLICY_ID,
        resource_profile=resource,
        image_digest="sha256:" + "a" * 64,
        outputs_schema="builtin-result-v1",
    )
    binding = SimpleNamespace(spec=spec, input_manifest_hash="0x" + "e" * 64)
    base = object.__new__(ConfiguredRemoteBase)
    base.registry = registry
    base.artifacts = SimpleNamespace(read=lambda *a, **kw: raw)
    base._chain_unit = lambda _: {
        "terms": {"service": "Compute", "parent_unit": None, "required_audits": 0}
    }
    base.general_reference = object()
    if mutation == "policy":
        spec.verification_policy_id = "different-policy"
    if mutation == "cpu":
        resource.cpus = 1
    if mutation == "memory":
        resource.ram_mib = 1024
    if mutation == "gpu":
        resource.gpu_count = 1
    if mutation == "reference":
        base.general_reference = None
    if mutation:
        with pytest.raises(PermissionError, match="exact funded"):
            base._require_compute(binding)
    else:
        base._require_compute(binding)


def test_service_lease_must_cover_execution_and_reference(profile):
    from flchain_fl.compute_service_remote import configured_remote_port

    with pytest.raises(ValueError, match="complete execution"):
        configured_remote_port(
            {
                "version": 1,
                "deployment": "local-dev",
                "general_profiles": [profile],
                "coordinator_ttl": 200,
                "attempt_ttl": 200,
                "resource_lease_seconds": 200,
            }
        )
