"""Worker recovery tests; chain authorization is explicitly a trusted fixture.

The execution integration runs the actual installed CPU workload in a child
process. Real mTLS/OCI coverage lives in the remote HTTPS integration tests.
"""

from dataclasses import asdict
import base64
import json
import ssl
import subprocess
import sys
import threading
from concurrent.futures import ThreadPoolExecutor
import pytest

from flchain_fl.compute import (
    JobSpec,
    LogicalTask,
    ResourceProfile,
    FinalizedAuthorization,
)
from flchain_fl.compute_chain import AuthorizationBinding
from flchain_fl.compute_artifacts import LocalArtifactStore, digest
from flchain_fl.compute_artifact_transport import manifest_from_dict
from flchain_fl.compute_executor import ExecutionResult
from flchain_fl.compute_remote import RemoteTaskQueue, canonical
from flchain_fl.compute_remote_worker import (
    RemoteWorker,
    WorkerAuthorization,
    artifact_scope,
)
from flchain_fl.compute_workloads import WorkloadManifest, builtin_registry

IMAGE = "python@sha256:" + "a" * 64
H = "sha256:" + "a" * 64
ORIGIN = "https://artifacts.test"


class CPUBackend:
    """Actual trusted local code for tests, not a host isolation claim."""

    def __init__(self):
        self.calls = 0
        self.cancelled = 0

    def run(self, specification, lease):
        self.calls += 1
        command = [
            sys.executable,
            "-m",
            "flchain_fl.compute_workloads",
            "run",
            "--config",
            str(specification.input_dir / "config.json"),
            "--input",
            str(specification.input_dir),
            "--output",
            str(specification.output_dir),
            "--workload",
            "cpu-batch-v1",
            "--device",
            "cpu",
        ]
        result = subprocess.run(
            command, capture_output=True, timeout=lease.remaining(100)
        )
        return ExecutionResult(
            "COMPLETED" if result.returncode == 0 else "EXECUTION_ERROR",
            result.returncode,
            "actual reviewed CPU execution",
        )

    def cancel(self, lease):
        self.cancelled += 1
        return ExecutionResult("CANCELLED", None, "cancelled")


class Artifacts:
    def __init__(self, store):
        self.store = store
        self.uploads = {}
        self.upload_calls = 0

    def download(self, token, destination, *, scope):
        raw = self.store.read(token, tenant=scope.tenant, principal=scope.principal)
        destination.write(raw)
        row = self.store.db.execute(
            "SELECT manifest FROM artifacts WHERE id=?", (token,)
        ).fetchone()
        return manifest_from_dict(json.loads(row[0]))

    def upload(self, token, source, length, *, scope):
        self.upload_calls += 1
        m = self.uploads[token]
        raw = source.read()
        assert len(raw) == length == m.size
        observed = self.store.publish(
            raw,
            tenant=m.tenant,
            readers=m.readers,
            obligations=("payment", "challenge"),
            retain_until=m.retain_until,
            safety_period=m.safety_period,
            format=m.format,
            environment_digest=m.environment_digest,
            chunk_size=m.chunk_size,
        )
        assert observed == m
        return observed


class Transport:
    def __init__(self, queue, artifacts, scope):
        self.queue, self.artifacts, self.scope = queue, artifacts, scope
        self.lose_reply = False
        self.lose_lease_reply = False
        self.active = True
        self.lease_requests = []

    def lease(self, request_id):
        self.lease_requests.append(request_id)
        answer = self.queue.lease("worker", request_id)
        if self.lose_lease_reply:
            self.lose_lease_reply = False
            raise ConnectionError("lost lease reply")
        return answer

    def heartbeat(self, lease_id, identity):
        if not self.active:
            raise PermissionError("cancelled")
        return {"state": "leased", "expires_at": 200, "execution_id": "unused"}

    def output_grant(self, lease_id, identity, manifest, request_id):
        m = manifest_from_dict(manifest)
        self.artifacts.uploads[m.manifest_hash] = m
        return {
            "artifact_url": ORIGIN,
            "token": m.manifest_hash,
            "scope": asdict(self.scope),
            "manifest": manifest,
        }

    def submit_result(self, lease_id, identity, result, request_id):
        ack = self.queue.submit_result("worker", lease_id, identity, result, request_id)
        if self.lose_reply:
            self.lose_reply = False
            raise ConnectionError("remote accepted but reply lost")
        return ack


@pytest.fixture
def setup(tmp_path):
    now = [100]
    store = LocalArtifactStore(tmp_path / "artifacts")
    registry = builtin_registry(IMAGE, architecture="amd64")
    descriptor = registry.resolve("cpu-batch-v1")
    raw = json.dumps([1, 2, 3]).encode()
    dataset = store.publish(
        raw,
        tenant="tenant",
        readers=("worker", "verifier"),
        obligations=("payment",),
        retain_until=200,
        safety_period=7,
        environment_digest=H,
    )
    params = {
        "workload": "cpu-batch-v1",
        "dataset": {"name": "data/dataset.json", "sha256": digest(raw)},
    }
    workload = WorkloadManifest(
        {
            "id": descriptor.workload_id,
            "version": 1,
            "digest": descriptor.digest,
            "params": params,
        },
        {
            "data/dataset.json": {
                "manifest_hash": dataset.manifest_hash,
                "sha256": dataset.content_sha256,
            }
        },
    )
    primary = store.publish(
        workload.canonical_bytes(),
        tenant="tenant",
        readers=("worker", "verifier"),
        obligations=("payment",),
        retain_until=200,
        safety_period=7,
        environment_digest=H,
    )
    spec = JobSpec(
        "0x" + "1" * 64,
        "tenant",
        (LogicalTask("unit"),),
        "independent-cpu-v1",
        H,
        ("sha256:" + primary.manifest_hash,),
        "builtin-result-v1",
        ResourceProfile(1, 128),
        ("island",),
        "identified",
        10,
        "drain",
        "bounded",
    )
    binding = AuthorizationBinding(
        spec,
        "unit",
        "0x" + "2" * 64,
        3,
        "0x" + "4" * 64,
        "0x" + primary.manifest_hash,
        "island",
        "0x" + "5" * 64,
        200,
    )
    auth = FinalizedAuthorization(
        binding.reservation_id,
        3,
        "provider",
        "island",
        binding.quote_hash,
        10,
        200,
        "0x" + "3" * 64,
        100,
        True,
        spec.job_id,
        "unit",
        spec.spec_hash,
        1000,
        900,
    )
    task = {
        "version": 1,
        "job_id": spec.job_id,
        "unit_id": "unit",
        "coordinator_epoch": 1,
        "attempt": 1,
        "generation": 3,
        "reservation_id": binding.reservation_id,
        "lease_until": 200,
        "spec_hash": spec.spec_hash,
        "quote_hash": binding.quote_hash,
        "image_digest": H,
        "input_manifest_hash": "sha256:" + primary.manifest_hash,
        "workload": {
            **workload.workload,
            "manifest_hash": "sha256:" + primary.manifest_hash,
        },
        "resources": {
            "architecture": "amd64",
            "cpus": 1,
            "ram_mib": 128,
            "gpu_count": 0,
            "gpu_memory_mib": 0,
            "gpu_model": "",
            "device_uuids": [],
        },
        "input_artifacts": [],
        "output_capability": {
            "artifact_url": ORIGIN,
            "readers": ["verifier", "worker"],
            "retain_until": 200,
            "safety_period": 7,
            "max_bytes": 1024 * 1024,
        },
        "finalized": {"block_hash": "0x" + "3" * 64, "height": 900},
    }
    scope = artifact_scope(
        task, tenant="tenant", principal="worker", tls_sha256="f" * 64
    )
    for m in (primary, dataset):
        task["input_artifacts"].append(
            {
                "artifact_url": ORIGIN,
                "token": m.manifest_hash,
                "manifest": asdict(m),
                "scope": asdict(scope),
            }
        )
    queue = RemoteTaskQueue(
        tmp_path / "queue.sqlite",
        clock=lambda: now[0],
        fence_check=lambda identity: True,
    )
    task = json.loads(json.dumps(task))
    execution_id = queue.publish(task, "worker")
    artifacts = Artifacts(store)
    transport = Transport(queue, artifacts, scope)
    backend = CPUBackend()
    options = dict(
        transport=transport,
        authorizer=lambda _: WorkerAuthorization(auth, binding),
        registry=registry,
        backend=backend,
        workspace_root=tmp_path / "worker",
        principal="worker",
        worker_id="worker",
        tls_sha256="f" * 64,
        artifact_clients={ORIGIN: artifacts},
        clock=lambda: now[0],
        heartbeat_seconds=1,
    )
    yield dict(
        options=options,
        task=task,
        queue=queue,
        execution_id=execution_id,
        store=store,
        transport=transport,
        backend=backend,
        now=now,
        binding=binding,
        auth=auth,
        artifacts=artifacts,
    )
    queue.close()


def test_actual_cpu_upload_and_lost_result_reply_replays_without_execution(setup):
    p = setup
    p["transport"].lose_reply = True
    worker = RemoteWorker(**p["options"])
    assert worker.run_once()
    row = worker.db.execute("SELECT * FROM assignments").fetchone()
    assert row["state"] == "uploaded"
    saved = row["result"]
    worker.close()
    restarted = RemoteWorker(**p["options"])
    restarted.run_once()
    row = restarted.db.execute("SELECT * FROM assignments").fetchone()
    assert row["state"] == "acknowledged" and row["result"] == saved
    assert p["backend"].calls == 1 and p["artifacts"].upload_calls == 1
    result = p["queue"].result(p["execution_id"])
    assert result["receipt"] is None and result["provider_signature"] is None
    raw = p["store"].read(
        result["output_manifest_hash"][7:], tenant="tenant", principal="verifier"
    )
    bundle = json.loads(raw)
    output = json.loads(base64.b64decode(bundle["files"]["result.json"]["data_base64"]))
    assert output["sum"] == 6 and output["count"] == 3
    assert (
        json.loads(base64.b64decode(bundle["files"]["execution.json"]["data_base64"]))[
            "verification"
        ]
        == "not_performed"
    )
    restarted.close()


def test_lost_lease_reply_request_is_persisted_across_restart(setup):
    p = setup
    p["transport"].lose_lease_reply = True
    worker = RemoteWorker(**p["options"])
    with pytest.raises(ConnectionError):
        worker.run_once()
    request = p["transport"].lease_requests[-1]
    worker.close()
    restarted = RemoteWorker(**p["options"])
    restarted.run_once()
    assert p["transport"].lease_requests[-1] == request
    assert p["backend"].calls == 1
    restarted.close()


def test_accepted_assignment_recovers_before_any_execution_side_effect(setup):
    p = setup
    worker = RemoteWorker(**p["options"])
    envelope = p["transport"].lease("accepted-response")
    worker._accept(envelope)
    worker.close()
    restarted = RemoteWorker(**p["options"])
    restarted.run_once()
    assert p["backend"].calls == 1
    assert (
        restarted.db.execute("SELECT state FROM assignments").fetchone()[0]
        == "acknowledged"
    )
    restarted.close()


def test_ambiguous_preparing_crash_waits_then_expires_without_reexecution(setup):
    p = setup
    worker = RemoteWorker(**p["options"])
    envelope = p["transport"].lease("preparing-response")
    worker._accept(envelope)
    worker.db.execute("UPDATE assignments SET state='preparing'")
    worker.close()
    restarted = RemoteWorker(**p["options"])
    restarted.run_once()
    assert p["backend"].calls == 0
    p["now"][0] = 201
    restarted.run_once()
    assert p["backend"].calls == 0 and p["backend"].cancelled == 1
    assert (
        restarted.db.execute("SELECT state FROM assignments").fetchone()[0] == "expired"
    )
    restarted.close()


def test_same_workspace_two_process_instances_claim_before_staging(setup):
    p = setup
    worker = RemoteWorker(**p["options"])
    envelope = p["transport"].lease("parallel")
    row = worker._accept(envelope)
    worker.close()
    barrier = threading.Barrier(2)
    claimed = []

    def contender():
        local = RemoteWorker(**p["options"])

        def authorized(task):
            claimed.append(1)
            raise SystemExit("crash after claim before staging")

        local.authorizer = authorized
        barrier.wait()
        try:
            local._execute(row)
            return "not-claimed"
        except SystemExit:
            return "claimed"
        finally:
            local.close()

    with ThreadPoolExecutor(max_workers=2) as pool:
        result = list(pool.map(lambda _: contender(), range(2)))
    assert sorted(result) == ["claimed", "not-claimed"] and len(claimed) == 1
    reopened = RemoteWorker(**p["options"])
    assert (
        reopened.db.execute("SELECT state FROM assignments").fetchone()[0]
        == "preparing"
    )
    assert p["backend"].calls == 0
    reopened.close()


def test_detached_params_and_foreign_resource_binding_never_execute(setup):
    p = setup
    worker = RemoteWorker(**p["options"])
    task = json.loads(canonical(p["task"]))
    task["workload"]["params"]["dataset"]["name"] = "substitute.json"
    # Test staging validation independently of transport's immutable identity.
    workdir = worker.root / "rejected"
    workdir.mkdir()
    with pytest.raises(PermissionError, match="detached"):
        worker._stage(task, p["binding"], workdir)
    task = json.loads(canonical(p["task"]))
    task["resources"]["cpus"] = 2
    with pytest.raises(PermissionError, match="resources"):
        worker._authorize(task)
    assert p["backend"].calls == 0
    worker.close()


def test_wrong_ack_cannot_clear_durable_result(setup):
    p = setup
    worker = RemoteWorker(**p["options"])
    real = p["transport"].submit_result

    def wrong(*args):
        response = real(*args)
        response["result_digest"] = "sha256:" + "0" * 64
        return response

    p["transport"].submit_result = wrong
    worker.run_once()
    assert (
        worker.db.execute("SELECT state FROM assignments").fetchone()[0] == "uploaded"
    )
    p["transport"].submit_result = real
    worker.run_once()
    assert (
        worker.db.execute("SELECT state FROM assignments").fetchone()[0]
        == "acknowledged"
    )
    assert p["backend"].calls == 1
    worker.close()


def test_finalized_runtime_requires_exact_supported_version_pin():
    from flchain_fl.compute_remote_worker import require_supported_chain
    from flchain_fl.chain_client import SubstrateRPCClient

    class RPC:
        version = SubstrateRPCClient.MIN_SUPPORTED_SPEC_VERSION
        finalized = "0x" + "2" * 64

        def get_block_hash(self, height):
            return "0x" + "1" * 64

        def get_chain_finalised_head(self):
            return self.finalized

        def get_block_runtime_version(self, block):
            assert block == self.finalized
            return {"specVersion": self.version}

    rpc = RPC()
    arguments = dict(genesis_hash="0x" + "1" * 64, expected_spec_version=rpc.version)
    assert require_supported_chain(rpc, **arguments) == rpc.finalized
    rpc.version += 1
    with pytest.raises(PermissionError, match="runtime"):
        require_supported_chain(rpc, **arguments)
    rpc.version = SubstrateRPCClient.MAX_SUPPORTED_SPEC_VERSION + 1
    with pytest.raises(PermissionError, match="runtime"):
        require_supported_chain(
            rpc,
            genesis_hash=arguments["genesis_hash"],
            expected_spec_version=rpc.version,
        )
    rpc.finalized = None
    with pytest.raises(PermissionError, match="finalized"):
        require_supported_chain(rpc, **arguments)


def test_pending_result_fairness_survives_restart(setup):
    p = setup
    worker = RemoteWorker(**p["options"])
    task = canonical(p["task"])
    for i in range(17):
        worker.db.execute(
            "INSERT INTO assignments(execution_id,identity_hash,task,lease_id,expires,state,result) VALUES(?,?,?,?,?,?,?)",
            (f"{i:064x}", str(i), task, str(i), 200, "uploaded", "{}"),
        )
    visited = []

    def failed_delivery(row):
        visited.append(row["execution_id"])
        raise ConnectionError("persistently unavailable old artifact")

    worker._deliver = failed_delivery
    worker.run_once()
    assert f"{16:064x}" not in visited
    worker.close()
    restarted = RemoteWorker(**p["options"])
    restarted._deliver = failed_delivery
    restarted.run_once()
    assert f"{16:064x}" in visited
    restarted.close()


def test_expiry_filter_skips_long_lived_rows_before_limit(setup):
    p = setup
    worker = RemoteWorker(**p["options"])
    for i in range(17):
        worker.db.execute(
            "INSERT INTO assignments(execution_id,identity_hash,task,lease_id,expires,state) VALUES(?,?,?,?,?,?)",
            (
                f"{i:064x}",
                str(i),
                canonical(p["task"]),
                str(i),
                99 if i == 16 else 200,
                "preparing",
            ),
        )
    worker.run_once()
    assert (
        worker.db.execute(
            "SELECT state FROM assignments WHERE execution_id=?", (f"{16:064x}",)
        ).fetchone()[0]
        == "expired"
    )
    assert p["backend"].cancelled == 1
    worker.close()


def test_cancelled_transport_lease_stops_executor_and_never_publishes_output(setup):
    import time

    p = setup

    class SlowBackend(CPUBackend):
        def run(self, specification, lease):
            self.calls += 1
            time.sleep(0.05)
            return ExecutionResult("COMPLETED", 0, "process exited after cancellation")

    backend = SlowBackend()
    p["transport"].active = False
    options = {**p["options"], "backend": backend, "heartbeat_seconds": 0.01}
    worker = RemoteWorker(**options)
    worker.run_once()
    row = worker.db.execute("SELECT * FROM assignments").fetchone()
    assert backend.cancelled >= 1 and row["manifest"] is None
    assert row["state"] == "cancelling" and row["result"] is None
    worker.run_once()
    assert worker.db.execute("SELECT state FROM assignments").fetchone()[0] == "expired"
    remote = p["queue"].result(p["execution_id"])
    assert remote is None or (
        remote["status"] == "INFRA_ERROR" and remote["output_manifest_hash"] is None
    )
    worker.close()


def test_restrictive_operator_umask_preserves_container_staging_access(setup):
    import os
    import stat

    p = setup
    worker = RemoteWorker(**p["options"])
    workdir = worker.root / "restrictive-umask"
    workdir.mkdir(mode=0o700)
    previous = os.umask(0o077)
    try:
        descriptor, inputs, outputs = worker._stage(p["task"], p["binding"], workdir)
    finally:
        os.umask(previous)
    assert stat.S_IMODE(inputs.stat().st_mode) == 0o755
    assert stat.S_IMODE((inputs / "data").stat().st_mode) == 0o755
    assert stat.S_IMODE((inputs / "config.json").stat().st_mode) == 0o444
    assert stat.S_IMODE((inputs / "data" / "dataset.json").stat().st_mode) == 0o444
    assert stat.S_IMODE(outputs.stat().st_mode) == 0o777
    assert stat.S_IMODE(workdir.stat().st_mode) == 0o700
    worker.close()


def test_live_staging_lock_blocks_second_process_without_result_mutation(
    setup, tmp_path
):
    """A resumable staging row is not permission to steal a live OS owner."""
    from dataclasses import asdict
    import os
    import time
    from pathlib import Path

    p = setup
    worker = RemoteWorker(**p["options"])
    envelope = p["transport"].lease("os-stage-lock")
    worker._accept(envelope)
    config = tmp_path / "child.json"
    binding = {
        key: value for key, value in asdict(p["binding"]).items() if key != "spec"
    }
    config.write_text(
        json.dumps(
            {
                "root": str(worker.root),
                "auth": asdict(p["auth"]),
                "spec": json.loads(p["binding"].spec.storage_json()),
                "binding": binding,
                "task": p["task"],
            }
        )
    )
    reached = tmp_path / "stage-reached"
    release = tmp_path / "stage-release"
    script = tmp_path / "stage_process.py"
    script.write_text("""import json,sys,time
from pathlib import Path
sys.path.insert(0,sys.argv[4])
from test_compute_remote_worker import CPUBackend,IMAGE
from flchain_fl.compute import JobSpec,FinalizedAuthorization
from flchain_fl.compute_chain import AuthorizationBinding
from flchain_fl.compute_remote_worker import RemoteWorker,WorkerAuthorization
from flchain_fl.compute_workloads import builtin_registry
value=json.loads(Path(sys.argv[1]).read_text());spec=JobSpec.from_dict(value['spec']);binding=AuthorizationBinding(spec,**value['binding']);auth=FinalizedAuthorization(**value['auth'])
registry=builtin_registry(IMAGE,architecture='amd64')
worker=RemoteWorker(transport=None,authorizer=lambda _:WorkerAuthorization(auth,binding),registry=registry,backend=CPUBackend(),workspace_root=value['root'],principal='worker',tls_sha256='f'*64,artifact_clients={},clock=lambda:100)
def stage(task,binding,root,**kwargs):
    Path(sys.argv[2]).write_text('ready')
    limit=time.monotonic()+10
    while not Path(sys.argv[3]).exists():
        if time.monotonic()>limit:raise TimeoutError()
        time.sleep(.01)
    inputs=root/'inputs';outputs=root/'outputs';inputs.mkdir();outputs.mkdir();(inputs/'data').mkdir();(inputs/'data/dataset.json').write_text('[1, 2, 3]');(inputs/'config.json').write_text(json.dumps(task['workload']['params']))
    return registry.resolve('cpu-batch-v1'),inputs,outputs
worker._stage=stage
row=worker.db.execute('SELECT * FROM assignments').fetchone()
assert worker._execute(row) is True
worker.close()
""")
    environment = {**os.environ, "PYTHONPATH": str(Path(__file__).resolve().parents[1])}
    child = subprocess.Popen(
        [
            sys.executable,
            str(script),
            str(config),
            str(reached),
            str(release),
            str(Path(__file__).resolve().parent),
        ],
        env=environment,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    try:
        deadline = time.monotonic() + 10
        while not reached.exists():
            assert child.poll() is None
            if time.monotonic() > deadline:
                raise TimeoutError("child never reached staging")
            time.sleep(0.01)
        row = worker.db.execute("SELECT * FROM assignments").fetchone()
        assert row["state"] == "staging"
        assert worker._execute(row) is False
        assert (
            worker.db.execute("SELECT state,result FROM assignments").fetchone()[0]
            == "staging"
        )
        release.write_text("resume")
        stdout, stderr = child.communicate(timeout=15)
        assert child.returncode == 0, stderr.decode()
        row = worker.db.execute("SELECT state,result FROM assignments").fetchone()
        assert (
            row["state"] == "output"
            and json.loads(row["result"])["status"] == "COMPLETED"
        )
        assert p["backend"].calls == 0
    finally:
        if child.poll() is None:
            child.kill()
            child.communicate()
        worker.close()


def test_funded_large_input_materializes_streaming_and_resumes_verified_shards(
    setup, tmp_path, monkeypatch
):
    from dataclasses import replace
    from pathlib import Path
    import hashlib
    from flchain_fl.compute_checkpoint_store import (
        CheckpointMetadata,
        publish_checkpoint,
    )
    from flchain_fl.compute_service_remote import materialize_funded_inputs

    p = setup
    source = tmp_path / "large-model-input"
    expected = hashlib.sha256()
    with source.open("wb") as target:
        for i in range(70):
            block = i.to_bytes(8, "little") + bytes(1024**2 - 8)
            target.write(block)
            expected.update(block)
    cp, root = publish_checkpoint(
        p["store"],
        {"data/dataset.json": source},
        metadata=CheckpointMetadata(
            "model", p["task"]["workload"]["digest"][7:], H[7:], 0, "model-input-v2"
        ),
        tenant="tenant",
        readers=("verifier", "worker"),
        obligations=("payment",),
        retain_until=200,
        safety_period=7,
        shard_size=8 * 1024**2,
    )
    params = {
        "workload": "cpu-batch-v1",
        "dataset": {"name": "data/dataset.json", "sha256": expected.hexdigest()},
    }
    manifest = WorkloadManifest(
        {
            **{k: v for k, v in p["task"]["workload"].items() if k != "manifest_hash"},
            "params": params,
        },
        {
            "data/dataset.json": {
                "manifest_hash": root.manifest_hash,
                "sha256": expected.hexdigest(),
            }
        },
    )
    primary = p["store"].publish(
        manifest.canonical_bytes(),
        tenant="tenant",
        readers=("verifier", "worker"),
        obligations=("payment",),
        retain_until=200,
        safety_period=7,
    )
    spec = replace(p["binding"].spec, inputs=("sha256:" + primary.manifest_hash,))
    binding = replace(
        p["binding"], spec=spec, input_manifest_hash="0x" + primary.manifest_hash
    )
    task = json.loads(canonical(p["task"]))
    task["spec_hash"] = spec.spec_hash
    task["input_manifest_hash"] = "sha256:" + primary.manifest_hash
    task["workload"] = {
        **manifest.workload,
        "manifest_hash": "sha256:" + primary.manifest_hash,
    }
    scope = artifact_scope(
        task, tenant="tenant", principal="worker", tls_sha256="f" * 64
    )
    task["input_artifacts"] = [
        {
            "artifact_url": ORIGIN,
            "token": m.manifest_hash,
            "manifest": json.loads(json.dumps(asdict(m))),
            "scope": asdict(scope),
        }
        for m in (primary, root)
    ]
    calls = {}
    lost = [False]

    def input_grant(lease_id, identity, artifact_id, request_id):
        m = p["store"].manifest(artifact_id[7:])
        assert m in cp.shard_manifests()
        calls[m.manifest_hash] = calls.get(m.manifest_hash, 0) + 1
        if len(calls) == 3 and not lost[0]:
            lost[0] = True
            raise ConnectionError("shard download interrupted")
        return {
            "artifact_url": ORIGIN,
            "token": m.manifest_hash,
            "manifest": json.loads(json.dumps(asdict(m))),
            "scope": asdict(scope),
        }

    p["transport"].input_grant = input_grant
    options = {
        **p["options"],
        "authorizer": lambda _: WorkerAuthorization(
            replace(p["auth"], job_spec_hash=spec.spec_hash), binding
        ),
    }
    worker = RemoteWorker(**options)
    workdir = worker.root / "large-input"
    workdir.mkdir()
    real_read = Path.read_bytes

    def bounded_read(path):
        if path.is_file() and path.stat().st_size > 64 * 1024**2:
            raise AssertionError("whole checkpoint input loaded")
        return real_read(path)

    monkeypatch.setattr(Path, "read_bytes", bounded_read)
    with pytest.raises(ConnectionError):
        worker._stage(
            task, binding, workdir, lease_id="lease", execution_id="sha256:" + "9" * 64
        )
    first_two = set(list(calls)[:2])
    descriptor, inputs, outputs = worker._stage(
        task, binding, workdir, lease_id="lease", execution_id="sha256:" + "9" * 64
    )
    assert all(calls[key] == 1 for key in first_two)
    assert (inputs / "data/dataset.json").stat().st_size == 70 * 1024**2
    actual = hashlib.sha256()
    with (inputs / "data/dataset.json").open("rb") as stream:
        while part := stream.read(64 * 1024):
            actual.update(part)
    assert actual.hexdigest() == expected.hexdigest()
    verifier = tmp_path / "verifier-inputs"
    verifier.mkdir()
    materialize_funded_inputs(
        p["store"],
        manifest.files,
        verifier,
        tenant="tenant",
        principal="verifier",
        resume_dir=tmp_path / "verifier-cache",
    )
    assert (verifier / "data/dataset.json").stat().st_size == source.stat().st_size
    assert p["backend"].calls == 0  # Materialization is never a computation PASS.
    worker.close()


def test_staging_error_is_recorded_before_os_lock_release_and_can_safely_resume(setup):
    import fcntl
    import os

    p = setup
    worker = RemoteWorker(**p["options"])
    row = worker._accept(p["transport"].lease("failure-lock"))

    def interrupted(*args, **kwargs):
        raise ConnectionError("checkpoint download interrupted")

    worker._stage = interrupted
    record = worker._execution_failure
    observed = []

    def checked_record(row, error):
        lock = (
            worker.root / "attempt-locks" / row["execution_id"].removeprefix("sha256:")
        )
        fd = os.open(lock, os.O_RDONLY)
        try:
            with pytest.raises(BlockingIOError):
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        finally:
            os.close(fd)
        record(row, error)
        observed.append(True)

    worker._execution_failure = checked_record
    worker._process(row)
    current = worker.db.execute("SELECT * FROM assignments").fetchone()
    assert (
        observed == [True]
        and current["state"] == "staging"
        and current["result"] is None
    )
    replacement = RemoteWorker(**p["options"])
    assert replacement._execute(current) is True
    current = replacement.db.execute("SELECT * FROM assignments").fetchone()
    assert (
        current["state"] == "output"
        and json.loads(current["result"])["status"] == "COMPLETED"
    )
    assert p["backend"].calls == 1
    replacement.close()
    worker.close()


def test_real_oci_backend_cancel_during_preflight_prevents_late_create(setup):
    """Actual worker/backend composition; recording Docker runner, no workload."""
    import threading
    import subprocess
    from types import SimpleNamespace
    from flchain_fl.compute_executor import DockerOCIBackend, DockerCapabilities

    p = setup
    root = p["options"]["workspace_root"]
    root.mkdir(parents=True, exist_ok=True)
    cancelled = threading.Event()
    calls = []

    def runner(command, **kwargs):
        calls.append(command)
        if "rm" in command:
            cancelled.set()
            raise subprocess.CalledProcessError(1, command)  # pre-create absence
        return SimpleNamespace(returncode=0, stdout="")

    backend = DockerOCIBackend(
        DockerCapabilities(True, True, True, True, architecture="amd64"),
        workspace_root=root,
        runner=runner,
        clock=p["options"]["clock"],
    )
    original = backend.build_command

    def slow_preflight(spec, lease):
        command = original(spec, lease)
        assert cancelled.wait(5), "heartbeat must cancel before preflight completes"
        return command

    backend.build_command = slow_preflight
    p["transport"].active = False
    worker = RemoteWorker(
        **{**p["options"], "backend": backend, "heartbeat_seconds": 0.01}
    )
    worker.run_once()
    assert any("rm" in c for c in calls)
    assert not any(any(op in c for op in ("run", "create", "start")) for c in calls)
    row = worker.db.execute("SELECT * FROM assignments").fetchone()
    assert row["state"] == "cancelling" and row["manifest"] is None
    worker.run_once()
    assert worker.db.execute("SELECT state FROM assignments").fetchone()[0] == "expired"
    worker.close()


def test_unconfirmed_cancel_survives_worker_restart_without_releasing_assignment(setup):
    p = setup

    class UnknownStop(CPUBackend):
        def cancel(self, lease):
            self.cancelled += 1
            return ExecutionResult("INCONCLUSIVE", None, "daemon unavailable")

    backend = UnknownStop()
    options = {**p["options"], "backend": backend}
    worker = RemoteWorker(**options)
    envelope = p["transport"].lease("cancel-restart")
    worker._accept(envelope)
    worker.db.execute("UPDATE assignments SET state='cancelling'")
    worker.run_once()
    assert (
        worker.db.execute("SELECT state FROM assignments").fetchone()[0] == "cancelling"
    )
    worker.close()
    replacement = RemoteWorker(**options)
    replacement.run_once()
    row = replacement.db.execute("SELECT * FROM assignments").fetchone()
    assert row["state"] == "cancelling" and row["result"] is None
    assert backend.calls == 0 and backend.cancelled == 2
    replacement.close()


def test_unconfirmed_cancellations_rotate_durably_and_errors_do_not_starve(setup):
    p = setup

    class UnknownStops(CPUBackend):
        def cancel(self, lease):
            self.cancelled += 1
            if self.cancelled == 1:
                raise OSError("daemon temporarily unavailable")
            return ExecutionResult("INCONCLUSIVE", None, "stop unknown")

    backend = UnknownStops()
    options = {**p["options"], "backend": backend}
    worker = RemoteWorker(**options)
    for i in range(17):
        worker.db.execute(
            "INSERT INTO assignments(execution_id,identity_hash,task,lease_id,expires,state) VALUES(?,?,?,?,?,?)",
            (f"{i:064x}", str(i), canonical(p["task"]), str(i), 99, "cancelling"),
        )
    worker.run_once()
    assert backend.cancelled == 16
    worker.close()
    restarted = RemoteWorker(**options)
    restarted.run_once()
    assert (
        restarted.db.execute(
            "SELECT visits FROM worker_visits WHERE execution_id=?", (f"{16:064x}",)
        ).fetchone()[0]
        == 1
    )
    assert (
        restarted.db.execute(
            "SELECT COUNT(*) FROM assignments WHERE state='expired'"
        ).fetchone()[0]
        == 0
    )
    restarted.close()


def test_daemon_recovers_lost_lease_reply_without_duplicate_execution(setup):
    worker = RemoteWorker(**setup["options"])
    transport = setup["transport"]
    transport.lose_lease_reply = True
    stopped = threading.Event()
    submit = transport.submit_result

    def finish(*args, **kwargs):
        result = submit(*args, **kwargs)
        stopped.set()
        return result

    transport.submit_result = finish
    worker.run_forever(poll_seconds=0.001, stop=stopped)
    assert len(transport.lease_requests) == 2
    assert transport.lease_requests[0] == transport.lease_requests[1]
    assert setup["backend"].calls == 1
    assert worker.db.execute("SELECT count(*) FROM assignments").fetchone()[0] == 1
    assert worker.db.execute("SELECT state,expires FROM assignments").fetchone()[:] == (
        "acknowledged",
        200,
    )
    assert worker.last_poll_error is None
    worker.close()


@pytest.mark.parametrize(
    "error",
    [
        PermissionError("denied"),
        ValueError("invalid protocol"),
        ssl.SSLCertVerificationError("certificate rejected"),
    ],
)
def test_daemon_does_not_retry_security_or_protocol_errors(setup, error):
    worker = RemoteWorker(**setup["options"])
    calls = []

    def fail(_):
        calls.append(True)
        raise error

    setup["transport"].lease = fail
    with pytest.raises(type(error)):
        worker.run_forever(poll_seconds=0.001)
    assert len(calls) == 1
    assert setup["backend"].calls == 0
    worker.close()


def test_daemon_transport_backoff_is_bounded_and_request_scope_is_stable(setup):
    worker = RemoteWorker(**setup["options"])
    requests = []

    class StopAfterRetries:
        pauses = []

        def is_set(self):
            return len(self.pauses) == 7

        def wait(self, seconds):
            self.pauses.append(seconds)

    stop = StopAfterRetries()

    def disconnected(request_id):
        requests.append(request_id)
        raise TimeoutError("offline")

    setup["transport"].lease = disconnected
    try:
        worker.run_forever(poll_seconds=1, stop=stop)
        assert stop.pauses == [1, 2, 4, 8, 16, 30, 30]
        assert len(set(requests)) == 1
        assert worker.last_poll_error == "TimeoutError"
        assert setup["backend"].calls == 0
        assert worker.db.execute("SELECT count(*) FROM assignments").fetchone()[0] == 0
    finally:
        worker.close()


def test_heartbeat_transient_errors_use_retry_grace_before_cancel(setup):
    import time

    p = setup
    attempts = [0]
    original_hb = p["transport"].heartbeat

    def flaky_heartbeat(lease_id, identity):
        attempts[0] += 1
        if attempts[0] <= 2:
            raise ConnectionError("transient network blip")
        return original_hb(lease_id, identity)

    class BriefBackend(CPUBackend):
        def run(self, specification, lease):
            self.calls += 1
            time.sleep(0.06)
            return super().run(specification, lease)

    p["transport"].heartbeat = flaky_heartbeat
    backend = BriefBackend()
    worker = RemoteWorker(
        **{
            **p["options"],
            "backend": backend,
            "heartbeat_seconds": 0.01,
            "heartbeat_retry_grace": 3,
        }
    )
    try:
        worker.run_once()
        assert attempts[0] >= 3
        assert backend.cancelled == 0
        row = worker.db.execute("SELECT state FROM assignments").fetchone()
        assert row["state"] == "acknowledged"
    finally:
        worker.close()


def test_run_forever_retries_ssleoferror_and_503_but_raises_401(setup):
    from flchain_fl.compute_remote import RemoteTransportError

    worker = RemoteWorker(**setup["options"])
    try:
        errors = [
            ssl.SSLEOFError("eof"),
            RemoteTransportError(503, {"error": "unavailable"}),
            RemoteTransportError(401, {"error": "unauthorized"}),
        ]
        seen = []

        def flaky_lease(request_id):
            err = errors.pop(0)
            seen.append(type(err).__name__)
            raise err

        setup["transport"].lease = flaky_lease
        with pytest.raises(RemoteTransportError) as exc:
            worker.run_forever(poll_seconds=0.001)
        assert exc.value.status == 401
        assert seen == ["SSLEOFError", "RemoteTransportError", "RemoteTransportError"]
    finally:
        worker.close()
