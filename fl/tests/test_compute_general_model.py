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


def test_gpu_registry_is_separate_and_exact(profile):
    from flchain_fl.compute_general_gpu import installed_descriptor as gpu_descriptor, parameters
    gpu = copy.deepcopy(profile)
    gpu["spec"].update(device="cuda", parallelism="ddp", world_size=2)
    with pytest.raises(ValueError, match="CPU"):
        validate_profile(gpu)
    with pytest.raises(ValueError, match="CUDA island"):
        builtin_registry(IMAGE, device="cuda", architecture="amd64", general_gpu_profiles=[gpu])
    descriptor = gpu_descriptor(IMAGE, gpu, "amd64")
    params = parameters(gpu)
    assert descriptor.validate_params(params) == params
    bad = copy.deepcopy(params)
    bad["distributed"]["nodes"] = 1
    with pytest.raises(ValueError, match="installed"):
        descriptor.validate_params(bad)
    with pytest.raises(PermissionError, match="fenced gang"):
        descriptor.execution_spec()
    changed = copy.deepcopy(gpu)
    changed["spec"]["learning_rate"] *= 2
    assert gpu_descriptor(IMAGE, changed, "amd64").digest != descriptor.digest


def test_gpu_reference_missing_cannot_pass(profile, tmp_path):
    from types import SimpleNamespace
    from flchain_fl.compute_general_gpu import installed_descriptor as gpu_descriptor
    from flchain_fl.compute_general_gpu_service import GPUReferenceStore
    gpu = copy.deepcopy(profile)
    gpu["spec"].update(device="cuda", parallelism="ddp", world_size=2)
    store = GPUReferenceStore(tmp_path / "references")
    binding = SimpleNamespace(reservation_id="0x" + "1" * 64, input_manifest_hash="0x" + "2" * 64)
    assert store.verify(binding, gpu_descriptor(IMAGE, gpu, "amd64"), tmp_path)["status"] == "INCONCLUSIVE"


def test_gpu_deployment_pins_separate_reference_endpoints(profile, tmp_path, monkeypatch):
    import sys
    from pathlib import Path
    from dataclasses import asdict
    from flchain_fl.compute_distributed import IslandTrainingPolicy
    sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "scripts"))
    from general_gpu_service_deploy import configure_gpu_service
    monkeypatch.setenv("GENERAL_SERVICE_CASE_DSN", "postgresql://localhost/example")
    (tmp_path / "private").mkdir()
    gpu = copy.deepcopy(profile)
    gpu["spec"].update(device="cuda", parallelism="ddp", world_size=2)
    devices = (("GPU-11111111-1111-1111-1111-111111111111",),
               ("GPU-22222222-2222-2222-2222-222222222222",))
    policy = IslandTrainingPolicy("island", ("a", "b"), ("island", "island"),
                                  "gang", 1000, 1, 1000, 1, 2000, "a" * 64,
                                  node_gpu_devices=devices, docker_network_id="a" * 24)
    plan = {"policy": asdict(policy), "node_rpc_url": "ws://10.88.0.1:29947",
            "control_allowed_cidrs": ["10.88.0.0/24"],
            "nodes": {node: {"gpu_devices": devices[i], "gpu_model": "RTX 3090",
                             "gpu_memory_mib": 24000, "control_address": f"10.88.0.{i+1}"}
                      for i, node in enumerate(policy.node_ids)}}
    config = {"registry_image": IMAGE, "genesis_hash": "0x" + "1" * 64,
              "expected_spec_version": 54, "rpc_url": "ws://127.0.0.1:29947",
              "workers": {"worker-a": {"tls_sha256": "2" * 64}}}
    updated = configure_gpu_service(config, plan, tmp_path, gpu, {"job": {}, "bindings": [{}]}, "provider")
    assert updated["device"] == "cuda" and len(updated["workers"]) == 2
    for node in policy.node_ids:
        measured = updated["workers"][node]["profile"]
        assert measured["fabric"] == policy.docker_network_id
        assert measured["topology_measured_at"] == policy.measured_at
        assert measured["topology_ttl"] == policy.measurement_ttl
        a, b = updated["gang"]["nodes"][node], updated["gang"]["reference_nodes"][node]
        assert a["origin"] != b["origin"]
        assert a["server_sha256"] != b["server_sha256"]
        assert a["client_key_file"] != b["client_key_file"]


@pytest.mark.parametrize("mutation", ["manifest", "descriptor", "reservation", "bytes", "symlink", "missing", "truncated"])
def test_gpu_reference_mutations_never_reach_comparison(profile, tmp_path, monkeypatch, mutation):
    import json
    from types import SimpleNamespace
    from flchain_fl.compute_general_gpu import installed_descriptor as gpu_descriptor, output_names
    from flchain_fl.compute_general_gpu_service import GPUReferenceStore
    from flchain_fl import general_lm_verifier

    gpu = copy.deepcopy(profile)
    gpu["spec"].update(device="cuda", parallelism="ddp", world_size=2)
    descriptor = gpu_descriptor(IMAGE, gpu, "amd64")
    store = GPUReferenceStore(tmp_path / "references")
    reference = store.root / "attempt-1"
    for name in output_names(descriptor):
        path = reference / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(b"bound-reference")
    binding = SimpleNamespace(reservation_id="0x" + "1" * 64, input_manifest_hash="0x" + "2" * 64)
    store.record(binding, descriptor, reference, 1)
    record_path = store.root / ("1" * 64 + ".json")
    record = json.loads(record_path.read_text())
    member = reference / sorted(output_names(descriptor))[0]
    if mutation in ("manifest", "descriptor", "reservation"):
        record[mutation] = "substituted"
        record_path.write_text(json.dumps(record))
    elif mutation == "bytes":
        member.write_bytes(b"tampered")
    elif mutation == "symlink":
        target = tmp_path / "outside"
        target.write_bytes(member.read_bytes())
        member.unlink()
        member.symlink_to(target)
    elif mutation == "missing":
        member.unlink()
    else:
        record_path.write_text("{")
    def forbidden(*args, **kwargs):
        pytest.fail("untrusted reference reached numeric comparison")
    monkeypatch.setattr(general_lm_verifier, "compare_completed", forbidden)
    assert store.verify(binding, descriptor, tmp_path)["status"] == "INCONCLUSIVE"
    if mutation not in ("missing",):
        with pytest.raises(FileExistsError):
            # An existing receipt reference cannot silently be replaced.
            store.record(binding, descriptor, reference, 2)


def test_unqualified_gpu_service_cannot_enable_controlled_network(profile):
    from flchain_fl.compute_service_remote import configured_remote_port
    with pytest.raises(PermissionError, match="local-dev only"):
        configured_remote_port({"version": 1, "deployment": "controlled-network",
                                "general_gpu_profiles": [profile]})


@pytest.mark.parametrize("tamper", [False, True])
def test_gpu_agent_stages_verified_bytes_before_executor(profile, tmp_path, tamper):
    """Exercise the actual staging branch; authorization is a unit-test fixture."""
    import hashlib
    import sqlite3
    import threading
    import time
    from types import SimpleNamespace
    from flchain_fl.compute_general_gpu import installed_descriptor as gpu_descriptor
    from flchain_fl.compute_gang_transport import GangNodeAPI

    gpu = copy.deepcopy(profile)
    gpu["spec"].update(device="cuda", parallelism="ddp", world_size=2)
    source = tmp_path / "source"
    (source / "model").mkdir(parents=True)
    content = b"bound model bytes"
    (source / "model/weights.safetensors").write_bytes(content if not tamper else b"changed")
    task = SimpleNamespace(task_id="sha256:" + "a" * 64, identity={}, lease_until=time.time() + 60)
    approval = SimpleNamespace(
        descriptor=gpu_descriptor(IMAGE, gpu, "amd64"), input_dir=source,
        manifest=SimpleNamespace(files={"model/weights.safetensors": {"sha256": hashlib.sha256(content).hexdigest()}}),
        validate=lambda *_: {}, lease=object(),
    )
    calls = []
    def execute(task, approval, inputs, outputs, record):
        staged = inputs / "model/weights.safetensors"
        assert staged.read_bytes() == content
        assert staged.stat().st_mode & 0o777 == 0o444
        assert staged.parent.stat().st_mode & 0o777 == 0o755
        calls.append(True)
        return SimpleNamespace(status="COMPLETED", returncode=0)
    api = object.__new__(GangNodeAPI)
    api.root = tmp_path / "agent"
    api.clock = time.time
    api.lock = threading.RLock()
    api.fence_check = lambda _: True
    api.runtime = SimpleNamespace(run=execute)
    api.db = sqlite3.connect(":memory:", check_same_thread=False)
    api.db.row_factory = sqlite3.Row
    api.db.execute("CREATE TABLE ranks(id TEXT,state TEXT,identity TEXT,exit_code INTEGER)")
    api.db.execute("INSERT INTO ranks VALUES(?,'intent',NULL,NULL)", (task.task_id,))
    api.db.commit()
    try:
        api._run(task, approval)
        row = api.db.execute("SELECT state,exit_code FROM ranks").fetchone()
        assert tuple(row) == (("failed", 125) if tamper else ("completed", 0))
        assert calls == ([] if tamper else [True])
    finally:
        api.db.close()


def test_general_gang_terminates_handles_even_if_failure_json_fails(
    profile, tmp_path, monkeypatch
):
    from pathlib import Path
    from types import SimpleNamespace
    from flchain_fl.compute_distributed import GangFailure, IslandTrainingPolicy
    from flchain_fl.compute_general_gpu import (
        installed_descriptor as gpu_descriptor,
        parameters as gpu_parameters,
    )
    from flchain_fl.compute_general_gang import run_general_gang

    gpu = copy.deepcopy(profile)
    gpu["spec"].update(device="cuda", parallelism="ddp", world_size=2)
    descriptor = gpu_descriptor(IMAGE, gpu, "amd64")
    devices = (
        ("GPU-11111111-1111-1111-1111-111111111111",),
        ("GPU-22222222-2222-2222-2222-222222222222",),
    )
    policy = IslandTrainingPolicy(
        island_id="island",
        node_ids=("a", "b"),
        node_islands=("island", "island"),
        gang_id="gang",
        gang_expires_at=2000,
        measured_at=1000,
        measurement_ttl=1000,
        rtt_ms=1,
        bandwidth_mbps=1000,
        evidence_sha256="a" * 64,
        node_gpu_devices=devices,
        docker_network_id="a" * 24,
    )
    terminated = []

    class Handle:
        def __init__(self, node):
            self.node = node
            self.killed = False

        def poll(self):
            if self.killed:
                return -15
            return 1 if self.node == "a" else None

        def terminate(self):
            terminated.append(self.node)
            self.killed = True

        def kill(self):
            terminated.append(self.node)
            self.killed = True

        def wait(self, timeout=None):
            return -15

        def recovery_identity(self):
            return {"node": self.node}

    transport = SimpleNamespace(
        descriptor=descriptor,
        manifest=SimpleNamespace(params=gpu_parameters(gpu)),
        policy=policy,
        lease_until=1500,
        bind_session=lambda *a: None,
        check_fence=lambda: None,
        prepare_launch=lambda node, *a: {"node": node},
        start=lambda node, *a: Handle(node),
    )
    out = tmp_path / "attempt-1"
    orig_write = Path.write_text
    disk_full_hit = []

    def fail_disk_full(self, *args, **kwargs):
        if self.name == "failure.json":
            disk_full_hit.append(True)
            raise OSError("No space left on device")
        return orig_write(self, *args, **kwargs)

    monkeypatch.setattr(Path, "write_text", fail_disk_full)
    with pytest.raises(GangFailure):
        run_general_gang(
            transport, out, clock=lambda: 1005, journal_path=tmp_path / "shared.sqlite"
        )
    assert disk_full_hit == [True]
    assert set(terminated) == {"a", "b"}
    assert (tmp_path / "shared.sqlite").is_file()


def test_gpu_main_bounds_master_port_on_resume_restart(profile, tmp_path, monkeypatch):
    import json
    from flchain_fl import compute_general_gpu as mod

    gpu = copy.deepcopy(profile)
    gpu["spec"].update(device="cuda", parallelism="ddp", world_size=2)
    monkeypatch.setenv(mod.PROFILE_ENV, json.dumps(gpu))
    monkeypatch.setenv("LOCAL_WORLD_SIZE", "1")
    monkeypatch.setenv("FLCHAIN_GENERAL_RUN_MODE", "resume")
    monkeypatch.setenv("TORCHELASTIC_RESTART_COUNT", "1")
    monkeypatch.setenv("MASTER_PORT", "65535")
    inputs = tmp_path / "inputs"
    inputs.mkdir()
    (inputs / "config.json").write_text(json.dumps(mod.parameters(gpu)))
    monkeypatch.setattr(mod, "validate_inputs", lambda *a: None)
    orig_path = mod.Path
    monkeypatch.setattr(
        mod,
        "Path",
        lambda p: inputs if str(p) == "/inputs" else orig_path(p),
    )
    with pytest.raises(ValueError, match="65535"):
        mod.main()
