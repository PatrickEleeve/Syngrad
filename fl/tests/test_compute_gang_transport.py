"""Actual mTLS and torchrun ranks on two logical local agents.

Finalized funding/fence ports are explicit fixtures; no production-chain,
physical multi-host, GPU, NCCL or FSDP acceptance is claimed by these tests.
"""

import json
import os
from pathlib import Path
from dataclasses import replace
import threading
import time

import pytest

from flchain_fl.compute import (
    JobSpec,
    LogicalTask,
    ResourceProfile,
    FinalizedAuthorization,
)
from flchain_fl.compute_chain import AuthorizationBinding
from flchain_fl.compute_cluster_pki import create_cluster_pki
from flchain_fl.compute_executor import ExecutionLease
from flchain_fl.compute_api import serve_mtls
from flchain_fl.compute_gang_transport import (
    GangRankTask,
    GangRankApproval,
    GangNodeAPI,
    GangHTTPSClient,
    HTTPSIslandGangTransport,
    NativeDevelopmentRankRuntime,
)
from flchain_fl.compute_distributed import run_distributed
from flchain_fl.compute_workloads import WorkloadManifest, builtin_registry
from test_compute_distributed import fixture as training_fixture

H = "0x" + "c" * 64
IMAGE = "reviewed-native-fixture@sha256:" + "a" * 64


@pytest.fixture
def cluster(tmp_path):
    inputs, config, policy = training_fixture(tmp_path, steps=2)
    descriptor = builtin_registry(IMAGE, distributed_policy=policy).resolve(
        "byte-lm-ddp-train-v1"
    )
    manifest = WorkloadManifest(
        {
            "id": descriptor.workload_id,
            "version": 1,
            "digest": descriptor.digest,
            "params": config,
        },
        {
            "data.txt": {
                "manifest_hash": "b" * 64,
                "sha256": config["dataset"]["sha256"],
            }
        },
    )
    job = JobSpec(
        "0x" + "d" * 64,
        "tenant",
        (LogicalTask("unit"),),
        "designated-v0",
        "sha256:" + "a" * 64,
        ("sha256:" + "c" * 64,),
        "builtin-result-v1",
        ResourceProfile(1, 256),
        ("island",),
        "identified",
        10,
        "drain",
        "bounded",
    )
    binding = AuthorizationBinding(
        job,
        "unit",
        "0x" + "e" * 64,
        1,
        "0x" + "f" * 64,
        H,
        "island",
        H,
        int(time.time()) + 120,
    )
    identity = dict(
        job_id=job.job_id,
        unit_id="unit",
        reservation_id=binding.reservation_id,
        generation=1,
        coordinator_epoch=1,
        attempt=1,
    )
    now = int(time.time())
    deadline = now + 100
    auth = FinalizedAuthorization(
        binding.reservation_id,
        1,
        "provider",
        "island",
        binding.quote_hash,
        10,
        deadline,
        "0x" + "1" * 64,
        now,
        True,
        job.job_id,
        "unit",
        job.spec_hash,
        1000,
        900,
    )
    lease = ExecutionLease(
        binding.reservation_id,
        1,
        deadline,
        deadline,
        True,
        1,
        1,
        architecture="amd64",
        cpus=1,
        memory_mib=256,
    )
    approval = GangRankApproval(
        auth, binding, descriptor, manifest, policy, inputs, lease
    )
    servers = []
    clients = {}
    apis = []
    for index, node in enumerate(policy.node_ids):
        pki = tmp_path / f"pki-{index}"
        identities = create_cluster_pki(
            pki, server_hosts=["127.0.0.1"], workers=["controller", "intruder"]
        )
        controller = identities["workers"][0]
        api = GangNodeAPI(
            node_id=node,
            root=tmp_path / f"agent-{index}",
            authorizer=lambda task: replace(
                approval, lease=replace(lease, node_id=task.node_id)
            ),
            fence_check=lambda i: i == identity,
            runtime=NativeDevelopmentRankRuntime(),
            coordinators={controller["certificate_sha256"]: "controller"},
            stop_scope=lambda task: (
                task.job_id == job.job_id and task.unit_id == "unit"
            ),
        )
        server = serve_mtls(
            api,
            host="127.0.0.1",
            port=0,
            cert_file=pki / "coordinator/cert.pem",
            key_file=pki / "coordinator/key.pem",
            ca_file=pki / "ca.pem",
        )
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        servers.append((server, thread))
        clients[node] = GangHTTPSClient(
            f"https://127.0.0.1:{server.server_port}",
            cert_file=pki / "workers/controller/cert.pem",
            key_file=pki / "workers/controller/key.pem",
            ca_file=pki / "ca.pem",
            server_sha256=identities["server_certificate_sha256"],
            allowed_cidrs=("127.0.0.0/8",),
        )
        apis.append(api)
    transport = HTTPSIslandGangTransport(
        clients=clients,
        identity=identity,
        spec_hash=job.spec_hash,
        quote_hash=binding.quote_hash,
        image_digest=job.image_digest,
        input_manifest_hash="sha256:" + "c" * 64,
        descriptor=descriptor,
        manifest=manifest,
        policy=policy,
        lease_until=deadline,
        allow_native_development=True,
        fence_check=lambda i: i == identity,
    )
    yield dict(
        inputs=inputs,
        config=config,
        policy=policy,
        transport=transport,
        apis=apis,
        approval=approval,
        servers=servers,
        identity=identity,
        descriptor=descriptor,
    )
    # Snapshot before teardown changes states/exit codes. CI uploads this fixed
    # directory even when pytest fails; never copy task credentials or PKI.
    diagnostics = (
        Path(
            os.environ.get("FLCHAIN_GANG_DIAGNOSTICS_DIR", "test-results/compute-gang")
        )
        / tmp_path.name
    )
    diagnostics.mkdir(parents=True, exist_ok=True)
    report = {
        "thread_limits": {
            key: "1"
            for key in (
                "OMP_NUM_THREADS",
                "OPENBLAS_NUM_THREADS",
                "MKL_NUM_THREADS",
                "NUMEXPR_NUM_THREADS",
                "VECLIB_MAXIMUM_THREADS",
            )
        },
        "agents": [],
    }
    for index, api in enumerate(apis):
        rows = [
            dict(row) for row in api.db.execute("SELECT id,state,exit_code FROM ranks")
        ]
        report["agents"].append({"node": policy.node_ids[index], "ranks": rows})
        for report_path in (tmp_path / f"agent-{index}").rglob("native-python.json"):
            (diagnostics / f"agent-{index}-native-python.json").write_bytes(
                report_path.read_bytes()
            )
        for log in (tmp_path / f"agent-{index}").rglob("agent.log"):
            # Fixed reviewed log only; bound diagnostics independently of output.
            with log.open("rb") as stream:
                stream.seek(max(0, log.stat().st_size - 256 * 1024))
                (
                    diagnostics / f"agent-{index}-{log.parent.parent.name}.log"
                ).write_bytes(stream.read())
    (diagnostics / "agents.json").write_text(json.dumps(report, indent=2))
    print(f"Gang agent diagnostics: {diagnostics.resolve()}")
    for api in apis:
        for row in api.db.execute(
            "SELECT * FROM ranks WHERE state IN ('intent','running','stopping')"
        ).fetchall():
            try:
                api._stop(row)
            except Exception:
                pass
    for server, thread in servers:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)


def test_actual_authenticated_two_node_training_and_bounded_checkpoint_transfer(
    cluster, tmp_path
):
    c = cluster
    result = run_distributed(
        c["config"],
        c["inputs"],
        tmp_path / "remote",
        c["policy"],
        transport=c["transport"],
    )
    assert (
        result["world_size"] == 2
        and result["steps"] == 2
        and result["verification"] == "UNVERIFIED"
    )
    assert result["topology"] == "authenticated-logical-local-agents"
    assert (tmp_path / "remote/checkpoint/COMPLETE.json").is_file()
    import torch

    complete = torch.load(
        tmp_path / "remote/checkpoint/checkpoint.pt",
        map_location="cpu",
        weights_only=True,
    )
    for rank, state in enumerate(complete["state"]["ranks"]):
        assert state["rank"] == rank
        assert state["node"] == c["policy"].node_ids[rank]
        assert state["node_rank"] == rank and state["local_rank"] == 0
    for api in c["apis"]:
        rows = api.db.execute("SELECT task,state,exit_code FROM ranks").fetchall()
        assert (
            len(rows) == 1
            and rows[0]["state"] == "completed"
            and rows[0]["exit_code"] == 0
        )
        task = json.loads(rows[0]["task"])
        assert not {"argv", "environment", "command", "image_tag"} & set(task)
        # Exact replay reconciles immutable task, it does not start another rank.
        fingerprint = next(iter(api.coordinators))
        status, replay = api.handle(
            "POST",
            "/v2/gang/start",
            {"tls-peer-sha256": fingerprint},
            {"version": 2, "task": task},
        )
        assert status == 200 and replay["stopped"] is True
        assert api.db.execute("SELECT COUNT(*) FROM ranks").fetchone()[0] == 1


def test_wire_rejects_commands_identity_or_rank_partition_mutation(cluster):
    c = cluster
    t = c["transport"]
    t.bind_session("2" * 32, 1, c["policy"], c["config"])

    # Derive the approved request without allowing a submitted argv/env surface.
    class Capture:
        def post(self, route, body):
            self.body = body
            task = GangRankTask.parse(json.loads(json.dumps(body["task"])))
            return {
                "version": 2,
                "task_id": task.task_id,
                "runtime": "native-development",
                "state": "intent",
                "exit_code": None,
                "stopped": False,
                "verification": "UNVERIFIED",
            }

    client = Capture()
    node = c["policy"].node_ids[0]
    t.clients[node] = client
    t.start(
        node,
        ["arbitrary-local-interface-argument"],
        {"SECRET": "never serialized"},
        Path("ignored"),
    )
    raw = json.loads(json.dumps(client.body["task"]))
    assert "SECRET" not in json.dumps(raw)
    with pytest.raises(ValueError, match="argv/env"):
        GangRankTask.parse({**raw, "argv": ["/bin/sh"]})
    api = c["apis"][0]
    headers = {"tls-peer-sha256": next(iter(api.coordinators))}
    assert (
        api.handle(
            "POST",
            "/v2/gang/start",
            {"tls-peer-sha256": "0" * 64},
            {"version": 2, "task": raw},
        )[0]
        == 401
    )
    changed = {**raw, "node_rank": 1}
    assert (
        api.handle("POST", "/v2/gang/start", headers, {"version": 2, "task": changed})[
            0
        ]
        == 403
    )
    changed = {**raw, "lease_until": raw["lease_until"] + 1}
    assert (
        api.handle("POST", "/v2/gang/start", headers, {"version": 2, "task": changed})[
            0
        ]
        == 403
    )
    assert api.db.execute("SELECT COUNT(*) FROM ranks").fetchone()[0] == 0


def test_rank_environment_bounds_cpu_library_concurrency(cluster):
    from flchain_fl.compute_gang_transport import rank_environment

    environment = rank_environment(cluster["approval"], cluster["config"])
    for name in (
        "OMP_NUM_THREADS",
        "OPENBLAS_NUM_THREADS",
        "MKL_NUM_THREADS",
        "NUMEXPR_NUM_THREADS",
        "VECLIB_MAXIMUM_THREADS",
    ):
        assert environment[name] == "1"


def test_authenticated_static_ranks_allow_node_one_to_start_first(
    cluster, tmp_path, monkeypatch
):
    from flchain_fl.compute_distributed import LocalGangTransport

    c = cluster
    started = threading.Event()
    original = LocalGangTransport.start
    order = []

    def start(transport, node_id, command, environment, log_path):
        assert command[command.index("--rdzv_backend") + 1] == "static"
        if node_id == c["policy"].node_ids[0]:
            assert started.wait(10), "node one must reach torchrun first"
        handle = original(transport, node_id, command, environment, log_path)
        order.append(node_id)
        if node_id == c["policy"].node_ids[1]:
            started.set()
        return handle

    monkeypatch.setattr(LocalGangTransport, "start", start)
    result = run_distributed(
        c["config"],
        c["inputs"],
        tmp_path / "reversed",
        c["policy"],
        transport=c["transport"],
    )
    assert order == [c["policy"].node_ids[1], c["policy"].node_ids[0]]
    assert result["world_size"] == 2 and result["verification"] == "UNVERIFIED"
    assert (tmp_path / "reversed/checkpoint/COMPLETE.json").is_file()
    import torch

    complete = torch.load(
        tmp_path / "reversed/checkpoint/checkpoint.pt",
        map_location="cpu",
        weights_only=True,
    )
    for rank, state in enumerate(complete["state"]["ranks"]):
        assert state["node"] == c["policy"].node_ids[rank]
        assert state["node_rank"] == rank and state["local_rank"] == 0
    for api in c["apis"]:
        row = api.db.execute("SELECT id FROM ranks").fetchone()
        report = json.loads(
            (api.root / row["id"][7:] / "outputs/native-python.json").read_text()
        )
        assert report["backend"] == "gloo" and report["torch_version"]
