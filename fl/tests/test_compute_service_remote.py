"""Concrete composed workflow. Chain acceptance is an explicit trusted fixture;
workload execution runs real installed CPU code, with no Docker/GPU claim.
"""

from dataclasses import replace
import json
from types import SimpleNamespace

import pytest

from flchain_fl.compute import (
    JobSpec,
    LogicalTask,
    ResourceProfile,
    FinalizedAuthorization,
    SQLiteControlPlane,
)
from flchain_fl.compute.service import WorkerLoop
from flchain_fl.compute_artifacts import LocalArtifactStore
from flchain_fl.compute_artifact_transport import (
    GrantAuthority,
    manifest_from_dict,
    _decode,
)
from flchain_fl.compute_chain import AuthorizationBinding
from flchain_fl.compute_protocol import ComputeReceipt
from flchain_fl.compute_remote import RemoteTaskQueue
from flchain_fl.compute_remote_worker import RemoteWorker, WorkerAuthorization
from flchain_fl.compute_service_remote import (
    RemoteCoordinatorPort,
    ConfiguredRemoteBase,
    FundedManifestDispatcher,
    MAX_EXECUTION_METADATA_BYTES,
    PostgreSQLFenceReader,
    configured_remote_port,
    load_execution_metadata,
    materialize_remote_output,
)
from flchain_fl.compute_workloads import WorkloadManifest, builtin_registry
from test_compute_remote_worker import CPUBackend
from test_compute_protocol import vector
from test_compute_control_postgres import postgres as postgres_fixture


class LocalScopedArtifacts:
    def __init__(self, store, authority):
        self.store, self.authority = store, authority

    def _grant(self, token, scope, action):
        value = _decode(token)[0]
        manifest = manifest_from_dict(value["manifest"])
        self.authority.verify(
            token,
            tls_sha256=scope.tls_sha256,
            action=action,
            artifact_id=manifest.manifest_hash,
        )
        return manifest

    def download(self, token, destination, *, scope):
        m = self._grant(token, scope, "download")
        destination.write(
            self.store.read(
                m.manifest_hash, tenant=scope.tenant, principal=scope.principal
            )
        )
        return m

    def upload(self, token, source, length, *, scope):
        m = self._grant(token, scope, "upload")
        raw = source.read()
        assert len(raw) == length
        result = self.store.publish(
            raw,
            tenant=m.tenant,
            readers=m.readers,
            obligations=tuple(_decode(token)[0]["obligations"]),
            retain_until=m.retain_until,
            safety_period=m.safety_period,
            format=m.format,
            environment_digest=m.environment_digest,
            chunk_size=m.chunk_size,
        )
        assert result == m
        return m


class LocalTransport:
    def __init__(self, queue, dispatcher):
        self.queue, self.dispatcher = queue, dispatcher

    def lease(self, request_id):
        return self.queue.lease("worker", request_id)

    def heartbeat(self, lease_id, identity):
        return self.queue.heartbeat("worker", lease_id, identity)

    def status(self, lease_id, identity):
        return self.queue.status("worker", lease_id, identity)

    def submit_result(self, lease_id, identity, result, request_id):
        return self.queue.submit_result(
            "worker", lease_id, identity, result, request_id
        )

    def input_grant(self, lease_id, identity, artifact_id, request_id):
        assignment = self.queue.assignment("worker", lease_id, identity)
        assignment["worker_tls_sha256"] = "f" * 64
        return self.dispatcher.grant_input(assignment, artifact_id)

    def output_grant(self, lease_id, identity, manifest, request_id):
        assignment = self.queue.assignment("worker", lease_id, identity)
        assignment["worker_tls_sha256"] = "f" * 64
        return self.dispatcher.grant_output(assignment, manifest)


@pytest.fixture
def composed(tmp_path, request):
    now = [100]
    r = ComputeReceipt.from_dict(vector()["receipt"])
    image = "python@sha256:" + r.image_digest.hex()
    option = getattr(request, "param", "cpu-batch-v1")
    workload = (
        option.get("workload", "cpu-batch-v1") if isinstance(option, dict) else option
    )
    delivery = option.get("delivery") if isinstance(option, dict) else None
    training_replay = isinstance(option, dict) and option.get("training_replay", False)
    registry = builtin_registry(image, architecture="amd64")
    descriptor = registry.resolve(workload)
    store = LocalArtifactStore(tmp_path / "artifacts")
    raw = (
        b"[1,2,3]"
        if workload == "cpu-batch-v1"
        else b"hello small byte language model. " * 8
    )
    if training_replay:
        from pathlib import Path

        raw = (
            Path(__file__).parents[1] / "examples/compute-workloads/train.txt"
        ).read_bytes()
    dataset = store.publish(
        raw,
        tenant="tenant",
        readers=("worker", "verifier"),
        obligations=("payment",),
        retain_until=1000,
        safety_period=7,
    )
    dataset_name = "train.txt" if training_replay else "numbers.json"
    params = {
        "workload": workload,
        "device": "cpu",
        "dataset": {"name": dataset_name, "sha256": dataset.content_sha256},
    }
    links = {
        dataset_name: {
            "manifest_hash": dataset.manifest_hash,
            "sha256": dataset.content_sha256,
        }
    }
    if workload != "cpu-batch-v1":
        params["model"] = {"context": 8, "width": 8, "heads": 2, "layers": 1, "seed": 0}
        params["training"] = {
            "steps": 2,
            "batch_size": 2,
            "learning_rate": 0.01,
            "max_grad_norm": 1.0,
        }
        if training_replay:
            from flchain_fl.compute_training_verifier import MODEL, TRAINING

            params.update(model=dict(MODEL), training=dict(TRAINING))
        if workload == "byte-lm-infer-v1":
            from flchain_fl.compute_workloads import run_builtin

            initial = dict(params, workload="byte-lm-train-v1")
            staged = tmp_path / "staged"
            staged.mkdir()
            (staged / "numbers.json").write_bytes(raw)
            run_builtin(initial, staged, tmp_path / "initial-checkpoint")
            checkpoint = store.publish(
                (tmp_path / "initial-checkpoint/checkpoint.pt").read_bytes(),
                tenant="tenant",
                readers=("worker", "verifier"),
                obligations=("payment",),
                retain_until=1000,
                safety_period=7,
            )
            params.pop("training")
            params["checkpoint"] = {
                "name": "checkpoint.pt",
                "sha256": checkpoint.content_sha256,
            }
            params["max_new_tokens"] = 2
            links["checkpoint.pt"] = {
                "manifest_hash": checkpoint.manifest_hash,
                "sha256": checkpoint.content_sha256,
            }
    manifest = WorkloadManifest(
        {
            "id": descriptor.workload_id,
            "version": 1,
            "digest": descriptor.digest,
            "params": params,
        },
        links,
        delivery=delivery,
    )
    primary = store.publish(
        manifest.canonical_bytes(),
        tenant="tenant",
        readers=("worker", "verifier"),
        obligations=("payment",),
        retain_until=1000,
        safety_period=7,
    )
    policy = (
        "cpu-batch-full-v1" if workload == "cpu-batch-v1" else "byte-lm-designated-v1"
    )
    if training_replay:
        from flchain_fl.compute_training_verifier import POLICY_ID

        policy = POLICY_ID
    job = JobSpec(
        "0x" + r.job_id.hex(),
        "tenant",
        (LogicalTask("unit"),),
        policy,
        "sha256:" + r.image_digest.hex(),
        ("sha256:" + primary.manifest_hash,),
        "builtin-result-v1",
        ResourceProfile(1, 2048 if training_replay else 128),
        ("island",),
        "identified",
        10,
        "drain",
        "bounded",
    )
    binding = AuthorizationBinding(
        job,
        "unit",
        "0x" + r.unit_id.hex(),
        r.generation,
        "0x" + r.quote_hash.hex(),
        "0x" + primary.manifest_hash,
        "island",
        "0x" + "ab" * 32,
        200,
    )
    auth = FinalizedAuthorization(
        binding.reservation_id,
        binding.generation,
        "0x" + r.provider_key.hex(),
        "island",
        binding.quote_hash,
        10,
        200,
        "0x" + "ac" * 32,
        100,
        True,
        job.job_id,
        "unit",
        job.spec_hash,
        1000,
        900,
    )
    control = SQLiteControlPlane(
        tmp_path / "control.sqlite",
        clock=lambda: now[0],
        authorization_reader=lambda _: auth,
    )
    control.submit_job(job, "request")
    base = object.__new__(ConfiguredRemoteBase)
    base.control, base.artifacts, base.bindings, base.units = (
        control,
        store,
        {binding.reservation_id: binding},
        {(job.job_id, "unit"): binding},
    )
    base.substrate = SimpleNamespace(
        get_block_hash=lambda _: "0x" + r.genesis_hash.hex()
    )
    terms = {
        "service": "Compute",
        "signing_key": "0x" + r.provider_key.hex(),
        "quote_hash": binding.quote_hash,
        "image_digest": job.image_digest.replace("sha256:", "0x"),
        "input_manifest_hash": binding.input_manifest_hash,
        "price": 10,
    }
    base._chain_unit = lambda _: {"state": "Reserved", "terms": terms}
    base.clock = lambda: now[0]
    base.registry = registry
    base._owner = base._epoch = None

    class Signer:
        crypto_type = 1
        public_key = r.provider_key
        calls = 0

        def sign(self, payload):
            # This is an explicit cryptographic port fixture; real crypto has
            # separate native sr25519 journal coverage.
            self.calls += 1
            assert control._unit(job.job_id, "unit")["verification"] == "accepted"
            assert control._unit(job.job_id, "unit")["output"]
            return bytes([42]) * 64

    signer = Signer()
    base.provider_signers = {"unit": signer}
    base.beneficiary_signers = base.provider_signers
    base.prepare = lambda owner, epoch, j, u: control.authorize_unit(
        owner, epoch, j, u, binding.reservation_id
    )
    deliveries = []
    base.deliver_receipt = lambda intent: deliveries.append(intent) or True
    base.reconcile_settlement = lambda *args: False
    base.maintenance = lambda: None
    queue = RemoteTaskQueue(
        tmp_path / "queue.sqlite",
        clock=lambda: now[0],
        fence_check=lambda identity: port.fence_reader(identity),
    )
    port = RemoteCoordinatorPort(control, base, queue, None, None, clock=lambda: now[0])
    authority = GrantAuthority(b"s" * 32, clock=lambda: now[0])
    dispatcher = FundedManifestDispatcher(
        port,
        registry,
        authority,
        {"worker": {"tls_sha256": "f" * 64}},
        {"unit": "worker"},
        artifact_url="https://artifacts.test",
    )
    port.task_builder = dispatcher
    port.worker_for = dispatcher.worker_for
    port.install_signer_journals(tmp_path / "provider-journals")
    backend = CPUBackend()
    worker = RemoteWorker(
        transport=LocalTransport(queue, dispatcher),
        authorizer=lambda task: WorkerAuthorization(auth, binding),
        registry=registry,
        backend=backend,
        workspace_root=tmp_path / "worker",
        principal="worker",
        tls_sha256="f" * 64,
        artifact_clients={
            "https://artifacts.test": LocalScopedArtifacts(store, authority)
        },
        clock=lambda: now[0],
        heartbeat_seconds=30,
    )
    original_result = queue.result

    def pull_result(identifier):
        if original_result(identifier) is None:
            worker.run_once()
        return original_result(identifier)

    queue.result = pull_result
    yield SimpleNamespace(
        control=control,
        port=port,
        base=base,
        queue=queue,
        worker=worker,
        backend=backend,
        signer=signer,
        job=job,
        binding=binding,
        auth=auth,
        now=now,
        deliveries=deliveries,
        dispatcher=dispatcher,
    )
    worker.close()
    port.close()
    store.db.close()
    control.close()


def test_real_worker_to_authoritative_cas_independent_verifier_then_durable_signing(
    composed,
):
    c = composed
    loop = WorkerLoop(
        c.control, c.port, owner="coordinator", coordinator_ttl=60, attempt_ttl=30
    )
    result = loop.run_once()
    assert result.progressed == 1 and result.waiting == 0
    assert c.backend.calls == 1 and c.signer.calls == 1
    assert len(c.deliveries) == 1
    assert c.control._unit(c.job.job_id, "unit")["verification"] == "accepted"
    assert c.base.beneficiary_signers["unit"] is c.signer
    assert c.base.provider_signers["unit"] is not c.signer
    assert (
        c.port.receipt_intent(
            c.job.job_id, "unit", c.control._unit(c.job.job_id, "unit")["output"]
        )
        == c.deliveries[0]
    )
    assert c.signer.calls == 1


def test_remote_result_never_signs_before_cas_and_specific_verification(composed):
    c = composed
    epoch = c.control.acquire_coordinator("coordinator", 60)
    c.port.set_context("coordinator", epoch)
    c.port.prepare("coordinator", epoch, c.job.job_id, "unit")
    attempt = c.control.start_attempt("coordinator", epoch, c.job.job_id, "unit", 30)
    output = c.port.execute(c.job.job_id, "unit", attempt, 130)
    assert c.signer.calls == 0 and not c.control._unit(c.job.job_id, "unit")["output"]
    with pytest.raises(PermissionError, match="committed output"):
        c.port.receipt_intent(c.job.job_id, "unit", output)
    c.control.publish_output(
        "coordinator", epoch, c.job.job_id, "unit", attempt, c.auth.generation, output
    )
    with pytest.raises(PermissionError, match="independent acceptance"):
        c.port.receipt_intent(c.job.job_id, "unit", output)
    assert c.signer.calls == 0


def test_unknown_stronger_policy_never_passes_valid_cpu_output(composed):
    c = composed
    loop = WorkerLoop(c.control, c.port, owner="coordinator")
    loop.run_once()
    output = c.control._unit(c.job.job_id, "unit")["output"]
    changed = replace(c.job, verification_policy_id="arbitrary-stronger-proof")
    binding = replace(c.binding, spec=changed)
    c.base.units[(c.job.job_id, "unit")] = binding
    result = c.base.verify(c.job.job_id, "unit", output)
    assert result.decision == "inconclusive"


def test_dispatch_tampering_rejected_before_worker_launch(composed):
    c = composed
    epoch = c.control.acquire_coordinator("coordinator", 60)
    c.port.set_context("coordinator", epoch)
    c.port.prepare("coordinator", epoch, c.job.job_id, "unit")
    attempt = c.control.start_attempt("coordinator", epoch, c.job.job_id, "unit", 30)
    builder = c.port.task_builder

    def tampered(*args):
        task = builder(*args)
        task["resources"]["cpus"] = 2
        return task

    c.port.task_builder = tampered
    with pytest.raises(PermissionError, match="resources"):
        c.port.execute(c.job.job_id, "unit", attempt, 130)
    assert c.backend.calls == 0 and c.signer.calls == 0


def test_polling_renews_coordinator_without_extending_attempt_cutoff(composed):
    c = composed
    epoch = c.control.acquire_coordinator("coordinator", 3)
    c.port.set_context("coordinator", epoch)
    c.port.prepare("coordinator", epoch, c.job.job_id, "unit")
    attempt = c.control.start_attempt("coordinator", epoch, c.job.job_id, "unit", 10)
    original = c.queue.result
    visits = [0]

    def delayed(identifier):
        visits[0] += 1
        if visits[0] < 3:
            return None
        return original(identifier)

    c.queue.result = delayed
    c.port.sleep = lambda _: c.now.__setitem__(0, c.now[0] + 2)
    output = c.port.execute(c.job.job_id, "unit", attempt, 110)
    assert output.startswith("sha256:") and c.now[0] > 103
    assert c.control._unit(c.job.job_id, "unit")["lease_until"] == 110
    assert c.control.db.execute("SELECT epoch FROM coordinator").fetchone()[0] == epoch


def test_postgresql_fence_reads_real_isolated_authoritative_tables(postgres):
    from test_compute_control_postgres import make
    from test_compute_control import spec

    db = make(postgres)
    db.submit_job(spec(), "request")
    epoch = db.acquire_coordinator("leader", 30)
    db.authorize_unit("leader", epoch, "job", "unit", "unit")
    attempt = db.start_attempt("leader", epoch, "job", "unit", 10)
    reader = PostgreSQLFenceReader(postgres, clock=lambda: 100)
    identity = {
        "job_id": "job",
        "unit_id": "unit",
        "coordinator_epoch": epoch,
        "attempt": attempt,
        "generation": 1,
        "reservation_id": "unit",
    }
    assert reader(identity) is True
    assert reader(dict(identity, attempt=attempt + 1)) is False
    db.publish_output("leader", epoch, "job", "unit", attempt, 1, "sha256:" + "b" * 64)
    assert reader(identity) is False
    db.close()


def test_static_configuration_rejects_invalid_ttls_before_rpc():
    with pytest.raises(ValueError, match="TTLs"):
        configured_remote_port(
            {
                "version": 1,
                "deployment": "controlled-network",
                "coordinator_ttl": 2,
                "attempt_ttl": 3,
            }
        )


@pytest.mark.parametrize(
    "composed", ["byte-lm-train-v1", "byte-lm-infer-v1"], indirect=True
)
def test_actual_model_workload_remote_execution_remains_unverified_without_designated_verifier(
    composed,
):
    pytest.importorskip("torch")
    import subprocess, sys, base64
    from flchain_fl.compute_executor import ExecutionResult

    c = composed

    def run(spec, lease):
        c.backend.calls += 1
        command = [
            sys.executable
            if index == 0
            else str(spec.input_dir)
            if arg == "/inputs"
            else str(spec.output_dir)
            if arg == "/outputs"
            else str(spec.input_dir / "config.json")
            if arg == "/inputs/config.json"
            else arg
            for index, arg in enumerate(spec.argv)
        ]
        completed = subprocess.run(command, capture_output=True, timeout=30)
        assert completed.returncode == 0, completed.stderr.decode()
        return ExecutionResult("COMPLETED", 0, "real installed byteLM child process")

    c.backend.run = run
    result = WorkerLoop(c.control, c.port, owner="coordinator").run_once()
    unit = c.control._unit(c.job.job_id, "unit")
    assert (
        result.waiting == 1
        and unit["output"]
        and unit["verification"] == "inconclusive"
    )
    assert c.backend.calls == 1 and c.signer.calls == 0 and not c.deliveries
    bundle = json.loads(
        c.base.artifacts.read(
            unit["output"].removeprefix("sha256:"),
            tenant="tenant",
            principal="verifier",
        )
    )
    output = json.loads(base64.b64decode(bundle["files"]["result.json"]["data_base64"]))
    assert output["verification"] == "UNVERIFIED"
    if output["workload"] == "byte-lm-train-v1":
        assert output["steps"] == 2 and "checkpoint.pt" in bundle["files"]
    else:
        assert output["new_tokens"] == 2


@pytest.fixture
def postgres():
    yield from postgres_fixture.__wrapped__()


def test_main_once_reads_config_ttls_starts_and_closes_both_services(
    tmp_path, monkeypatch, capsys
):
    import flchain_fl.compute_service_remote as module
    from flchain_fl.compute.service import LoopResult

    events = []

    def server(name):
        return SimpleNamespace(
            serve_forever=lambda: events.append((name, "serve")),
            shutdown=lambda: events.append((name, "shutdown")),
            server_close=lambda: events.append((name, "close")),
        )

    control = SimpleNamespace(close=lambda: events.append(("control", "close")))
    port = SimpleNamespace(
        remote_server=server("remote"),
        artifact_server=server("artifact"),
        close=lambda: events.append(("port", "close")),
        base=SimpleNamespace(
            artifacts=SimpleNamespace(
                db=SimpleNamespace(close=lambda: events.append(("artifacts", "close")))
            )
        ),
    )
    config = {"coordinator_ttl": 120, "attempt_ttl": 90}
    path = tmp_path / "config.json"
    path.write_text(json.dumps(config))

    def factory(received):
        assert received == config
        return control, port

    class Loop:
        def __init__(self, received_control, received_port, **options):
            assert received_control is control and received_port is port
            assert options == {"coordinator_ttl": 120, "attempt_ttl": 90}

        def run_once(self):
            return LoopResult(1, 1, 0)

    monkeypatch.setattr(module, "configured_remote_port", factory)
    monkeypatch.setattr(module, "WorkerLoop", Loop)
    monkeypatch.setattr(
        module.threading,
        "Thread",
        lambda *, target, daemon: SimpleNamespace(start=target),
    )
    module.main(["--config", str(path), "--once"])
    assert json.loads(capsys.readouterr().out) == {
        "queued": 1,
        "progressed": 1,
        "waiting": 0,
    }
    assert events == [
        ("remote", "serve"),
        ("artifact", "serve"),
        ("remote", "shutdown"),
        ("remote", "close"),
        ("artifact", "shutdown"),
        ("artifact", "close"),
        ("port", "close"),
        ("artifacts", "close"),
        ("control", "close"),
    ]


@pytest.mark.parametrize(
    "composed",
    [
        {
            "delivery": {
                "version": 2,
                "max_total_bytes": 80 * 1024**2,
                "shard_bytes": 8 * 1024**2,
            }
        }
    ],
    indirect=True,
)
def test_remote_worker_large_checkpoint_resumes_shards_and_verifier_streams(
    composed, monkeypatch
):
    """Actual worker/coordinator ports, scoped grants, >64MiB, no wholefileload.

    Chain auth, HTTPS transport and signer remain explicit local fixtures here;
    the immutable artifact bytes and installed CPU workload execute for real.
    """
    from pathlib import Path
    import hashlib
    from flchain_fl.compute_checkpoint_store import (
        CHECKPOINT_FORMAT,
        checkpoint_from_bytes,
    )
    c = composed
    original_read = Path.read_bytes

    def bounded_read(path):
        if path.is_file() and path.stat().st_size > 64 * 1024**2:
            raise AssertionError("large file loaded wholesale")
        return original_read(path)

    monkeypatch.setattr(Path, "read_bytes", bounded_read)
    real_run = c.backend.run
    large_size = 70 * 1024**2 + 17
    expected = hashlib.sha256()

    def large_run(spec, lease):
        result = real_run(spec, lease)
        with (spec.output_dir / "checkpoint.bin").open("wb") as target:
            remaining = large_size
            sequence = 0
            while remaining:
                block = sequence.to_bytes(8, "little") + bytes(1024 * 1024 - 8)
                sequence += 1
                part = block[: min(len(block), remaining)]
                target.write(part)
                expected.update(part)
                remaining -= len(part)
        return result

    c.backend.run = large_run
    scoped = c.worker.artifact_clients["https://artifacts.test"]
    real_upload = scoped.upload
    transfers = {}
    transfer_sizes = {}
    lost = [False]
    restarted = [False]

    def lose_chunk_reply(token, source, length, *, scope):
        manifest = scoped._grant(token, scope, "upload")
        transfers[manifest.manifest_hash] = transfers.get(manifest.manifest_hash, 0) + 1
        transfer_sizes[manifest.manifest_hash] = length
        answer = real_upload(token, source, length, scope=scope)
        if manifest.format != CHECKPOINT_FORMAT and not lost[0]:
            lost[0] = True
            raise ConnectionError("uploaded chunk reply lost")
        return answer

    scoped.upload = lose_chunk_reply

    def pull(execution_id):
        result = RemoteTaskQueue.result(c.queue, execution_id)
        if result is None:
            c.worker.run_once()
            failed = c.worker.db.execute(
                "SELECT * FROM assignments WHERE last_error IS NOT NULL"
            ).fetchone()
            if failed and failed["last_error"] != "ConnectionError":
                c.worker._deliver(failed)
            if lost[0] and not restarted[0]:
                old = c.worker
                old.close()
                c.worker = RemoteWorker(
                    transport=old.transport,
                    authorizer=old.authorizer,
                    registry=old.registry,
                    backend=old.backend,
                    workspace_root=old.root,
                    principal=old.principal,
                    worker_id=old.worker_id,
                    tls_sha256=old.tls_sha256,
                    artifact_clients=old.artifact_clients,
                    clock=old.clock,
                    heartbeat_seconds=30,
                )
                restarted[0] = True
            result = RemoteTaskQueue.result(c.queue, execution_id)
        return result

    c.queue.result = pull
    try:
        epoch = c.control.acquire_coordinator("coordinator", 60)
        c.port.set_context("coordinator", epoch)
        c.port.prepare("coordinator", epoch, c.job.job_id, "unit")
        attempt = c.control.start_attempt(
            "coordinator", epoch, c.job.job_id, "unit", 30
        )
        output_hash = c.port.execute(c.job.job_id, "unit", attempt, 130)
        c.control.publish_output(
            "coordinator",
            epoch,
            c.job.job_id,
            "unit",
            attempt,
            c.auth.generation,
            output_hash,
        )
        observation = c.port.verify(c.job.job_id, "unit", output_hash)
        c.control.verify_output(
            "coordinator", epoch, c.job.job_id, "unit", observation=observation
        )
        assert c.backend.calls == 1
        assert restarted[0] and lost[0]
        row = c.control._unit(c.job.job_id, "unit")
        assert row["verification"] == "accepted"
        root = c.base.artifacts.manifest(row["output"][7:])
        assert root.format == CHECKPOINT_FORMAT
        index = checkpoint_from_bytes(
            c.base.artifacts.read(
                root.manifest_hash, tenant="tenant", principal="verifier"
            )
        )
        assert index.file("checkpoint.bin").size == large_size
        assert index.file("checkpoint.bin").content_sha256 == expected.hexdigest()
        assert sum(transfers.values()) == len(transfers) + 1
        assert sum(transfer_sizes.values()) > 64 * 1024**2
        output = c.worker.root / "reconstructed-checkpoint"
        materialize_remote_output(
            c.base.artifacts,
            root.manifest_hash,
            output,
            tenant="tenant",
            principal="verifier",
            resume_dir=c.worker.root / "reconstruct-cache",
        )
        actual = hashlib.sha256()
        with (output / "checkpoint.bin").open("rb") as source:
            while part := source.read(64 * 1024):
                actual.update(part)
        assert actual.hexdigest() == expected.hexdigest()
        obligations = c.base.artifacts.db.execute(
            "SELECT COUNT(*) FROM obligations WHERE artifact=?",
            (index.file("checkpoint.bin").shards[0].manifest.manifest_hash,),
        ).fetchone()[0]
        assert obligations > 0
    finally:
        if restarted[0]:
            c.worker.close()


def test_checkpoint_execution_limit_precedes_shard_fetch(tmp_path, monkeypatch):
    from flchain_fl.compute_checkpoint_store import (
        CheckpointMetadata,
        publish_checkpoint,
    )

    store = LocalArtifactStore(tmp_path / "execution-limit-store")
    source = tmp_path / "execution.json"
    source.write_bytes(b"x" * (MAX_EXECUTION_METADATA_BYTES + 1))
    _, root = publish_checkpoint(
        store,
        {"execution.json": source},
        metadata=CheckpointMetadata(
            "output", "a" * 64, "b" * 64, 0, "flchain-output-v2"
        ),
        tenant="tenant",
        readers=("verifier",),
        obligations=("payment",),
        retain_until=1000,
        safety_period=7,
    )
    fetched = []

    def unexpected_fetch(*args, **kwargs):
        fetched.append((args, kwargs))
        raise AssertionError("oversized execution metadata fetched a shard")

    monkeypatch.setattr(
        "flchain_fl.compute_service_remote.stream_artifact", unexpected_fetch
    )
    with pytest.raises(ValueError, match="execution metadata exceeds"):
        materialize_remote_output(
            store,
            root.manifest_hash,
            tmp_path / "oversized-output",
            tenant="tenant",
            principal="verifier",
            resume_dir=tmp_path / "oversized-cache",
        )
    assert fetched == [] and not (tmp_path / "oversized-output").exists()
    store.db.close()


def test_dense_execution_metadata_does_not_poison_next_parse(tmp_path):
    valid = {
        "version": 1,
        "status": "COMPLETED",
        "returncode": 0,
        "verification": "not_performed",
        "architecture": "amd64",
        "gpu_devices": [],
        "environment_digest": "sha256:" + "a" * 64,
    }
    metadata = tmp_path / "execution.json"
    dense = dict(valid, gpu_devices=["x" * 128 for _ in range(65)])
    metadata.write_text(json.dumps(dense))
    assert metadata.stat().st_size <= MAX_EXECUTION_METADATA_BYTES
    with pytest.raises(ValueError, match="execution GPU devices"):
        load_execution_metadata(metadata)

    metadata.write_text(json.dumps(dict(valid, unexpected={"nested": [0] * 100})))
    with pytest.raises(ValueError, match="execution metadata fields"):
        load_execution_metadata(metadata)

    metadata.write_text(json.dumps(valid))
    assert load_execution_metadata(metadata) == valid


def test_legacy_execution_limit_precedes_base64_decode(tmp_path, monkeypatch):
    import flchain_fl.compute_service_remote as remote

    store = LocalArtifactStore(tmp_path / "legacy-execution-limit-store")
    encoded = "A" * (((MAX_EXECUTION_METADATA_BYTES + 2) // 3) * 4 + 1)
    raw = json.dumps(
        {
            "version": 1,
            "files": {
                "execution.json": {
                    "sha256": "a" * 64,
                    "data_base64": encoded,
                }
            },
        }
    ).encode()
    root = store.publish(
        raw,
        tenant="tenant",
        readers=("verifier",),
        obligations=("payment",),
        retain_until=1000,
        safety_period=7,
        format="application/vnd.flchain.output-bundle+json",
        environment_digest="sha256:" + "b" * 64,
    )
    decoded = []

    def unexpected_decode(*args, **kwargs):
        decoded.append((args, kwargs))
        raise AssertionError("oversized execution metadata reached base64 decoding")

    monkeypatch.setattr(remote.base64, "b64decode", unexpected_decode)
    with pytest.raises(ValueError, match="execution metadata exceeds"):
        materialize_remote_output(
            store,
            root.manifest_hash,
            tmp_path / "legacy-output",
            tenant="tenant",
            principal="verifier",
            resume_dir=tmp_path / "legacy-cache",
        )
    assert decoded == [] and not (tmp_path / "legacy-output").exists()
    store.db.close()


@pytest.mark.parametrize(
    "composed",
    [{"delivery": {"version": 2, "max_total_bytes": 1, "shard_bytes": 8 * 1024**2}}],
    indirect=True,
)
def test_checkpoint_root_grant_enforces_funded_aggregate_before_token_or_catalog(
    composed, tmp_path
):
    from dataclasses import asdict
    from flchain_fl.compute_checkpoint_store import (
        CheckpointMetadata,
        publish_checkpoint,
    )

    c = composed
    epoch = c.control.acquire_coordinator("coordinator", 60)
    c.port.set_context("coordinator", epoch)
    c.port.prepare("coordinator", epoch, c.job.job_id, "unit")
    attempt = c.control.start_attempt("coordinator", epoch, c.job.job_id, "unit", 30)
    task = c.dispatcher(c.job.job_id, "unit", attempt, 130)
    # The root is tiny, but the referenced data exceeds this funded one-byte cap.
    local = LocalArtifactStore(tmp_path / "proposal-store")
    source = tmp_path / "oversized"
    source.write_bytes(b"xx")
    index, root = publish_checkpoint(
        local,
        {"state.bin": source},
        metadata=CheckpointMetadata(
            "output",
            task["workload"]["digest"][7:],
            task["image_digest"][7:],
            0,
            "flchain-output-v2",
        ),
        tenant="tenant",
        readers=("verifier", "worker"),
        obligations=("payment",),
        retain_until=task["output_capability"]["retain_until"],
        safety_period=task["output_capability"]["safety_period"],
    )
    c.queue.publish(task, "worker")
    lease = c.queue.lease("worker", "lease-root-proposal")
    lease["worker_tls_sha256"] = "f" * 64
    proposal = json.loads(
        json.dumps({"artifact": asdict(root), "checkpoint": asdict(index)})
    )
    with pytest.raises(PermissionError, match="aggregate"):
        c.dispatcher.grant_output(lease, proposal)
    assert (
        c.base.artifacts.db.execute(
            "SELECT COUNT(*) FROM checkpoint_output_plans"
        ).fetchone()[0]
        == 0
    )
    assert (
        c.base.artifacts.db.execute(
            "SELECT COUNT(*) FROM obligations WHERE artifact=?", (root.manifest_hash,)
        ).fetchone()[0]
        == 0
    )
    local.db.close()


@pytest.mark.parametrize(
    "composed",
    [{"delivery": {"version": 2, "max_total_bytes": 32, "shard_bytes": 8}}],
    indirect=True,
)
def test_partial_checkpoint_plan_closes_future_pins_and_late_upload_after_terminal(
    composed, tmp_path
):
    from dataclasses import asdict
    from flchain_fl.compute_checkpoint_store import (
        CheckpointMetadata,
        publish_checkpoint,
        pin_checkpoint_manifest,
    )
    from types import SimpleNamespace

    c = composed
    epoch = c.control.acquire_coordinator("coordinator", 60)
    c.port.set_context("coordinator", epoch)
    c.port.prepare("coordinator", epoch, c.job.job_id, "unit")
    attempt = c.control.start_attempt("coordinator", epoch, c.job.job_id, "unit", 30)
    task = c.dispatcher(c.job.job_id, "unit", attempt, 130)
    c.queue.publish(task, "worker")
    assignment = c.queue.lease("worker", "partial-checkpoint")
    assignment["worker_tls_sha256"] = "f" * 64
    local = LocalArtifactStore(tmp_path / "partial-plan-source")
    source = tmp_path / "partial-state"
    source.write_bytes(b"0123456789abcdef")
    index, root = publish_checkpoint(
        local,
        {"state.bin": source},
        metadata=CheckpointMetadata(
            "output",
            task["workload"]["digest"][7:],
            task["image_digest"][7:],
            0,
            "flchain-output-v2",
        ),
        tenant="tenant",
        readers=("verifier", "worker"),
        obligations=("source",),
        retain_until=800,
        safety_period=7,
        shard_size=8,
    )
    proposal = json.loads(
        json.dumps({"artifact": asdict(root), "checkpoint": asdict(index)})
    )
    rootgrant = c.dispatcher.grant_output(assignment, proposal)
    # Mirrors the HTTP rootPUT's atomic future-child pin before publication.
    pin_checkpoint_manifest(
        c.base.artifacts,
        index,
        root.manifest_hash,
        tuple(_decode(rootgrant["token"])[0]["obligations"]),
    )
    client = c.worker.artifact_clients["https://artifacts.test"]
    scope = __import__(
        "flchain_fl.compute_artifact_transport", fromlist=["ArtifactScope"]
    ).ArtifactScope(**rootgrant["scope"])
    with (local.root / root.manifest_hash).open("rb") as data:
        client.upload(rootgrant["token"], data, root.size, scope=scope)
    grants = []
    for shard in index.shard_manifests():
        grants.append(
            (
                shard,
                c.dispatcher.grant_output(
                    assignment, json.loads(json.dumps(asdict(shard)))
                ),
            )
        )
    first, firstgrant = grants[0]
    with (local.root / first.manifest_hash).open("rb") as data:
        client.upload(firstgrant["token"], data, first.size, scope=scope)
    assert not c.control.db.execute(
        "SELECT 1 FROM service_artifacts WHERE manifest_hash=?", (root.manifest_hash,)
    ).fetchone()
    # No remote result/CAS occurred. Finalized terminal rights still release all
    # orphan/future responsibilities; an outstanding token can arrive later.
    c.base._chain_unit = lambda _: {"state": "Refunded"}
    c.base.substrate = SimpleNamespace(
        get_chain_finalised_head=lambda: "final",
        query=lambda *args, **kwargs: SimpleNamespace(value=[]),
    )
    c.now[0] = 110
    ConfiguredRemoteBase.maintenance(c.base)
    assert (
        c.base.artifacts.db.execute(
            "SELECT COUNT(*) FROM obligations WHERE artifact=?", (first.manifest_hash,)
        ).fetchone()[0]
        == 0
    )
    second, secondgrant = grants[1]
    c.now[0] = 115
    with (local.root / second.manifest_hash).open("rb") as data:
        client.upload(secondgrant["token"], data, second.size, scope=scope)
    assert (
        c.base.artifacts.db.execute(
            "SELECT COUNT(*) FROM obligations WHERE artifact=?", (second.manifest_hash,)
        ).fetchone()[0]
        > 0
    )
    ConfiguredRemoteBase.maintenance(c.base)
    assert all(
        c.base.artifacts.db.execute(
            "SELECT COUNT(*) FROM obligations WHERE artifact=?", (m.manifest_hash,)
        ).fetchone()[0]
        == 0
        for m in (root, first, second)
    )
    c.now[0] = 1000
    epoch = c.control.acquire_coordinator("coordinator", 60)
    c.port.set_context("coordinator", epoch)
    ConfiguredRemoteBase.maintenance(c.base)
    assert all(
        not (c.base.artifacts.root / m.manifest_hash).exists()
        for m in (root, first, second)
    )
    local.db.close()
