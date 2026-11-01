"""Independent gang-agent adverse cases; no real chain/GPU claims."""

from dataclasses import asdict, replace
import json
import os
from pathlib import Path
import subprocess
import sys
import threading
from types import SimpleNamespace

import pytest

from flchain_fl.compute_gang_transport import GangNodeAPI, GangRankTask, CHUNK_BYTES


def agent(root, now):
    return GangNodeAPI(
        node_id="node-a",
        root=root,
        authorizer=lambda _: None,
        fence_check=lambda _: False,
        runtime=SimpleNamespace(kind="test-inert"),
        coordinators={"a" * 64: "controller", "b" * 64: "intruder"},
        clock=lambda: now[0],
    )


def close_agent(api):
    api.db.close()
    os.close(api._daemon_lock)


def test_second_os_process_cannot_claim_same_canonical_gang_root(tmp_path):
    root = tmp_path / "gang"
    api = agent(root, [100])
    script = tmp_path / "claim.py"
    script.write_text("""import os,sys
from pathlib import Path
from types import SimpleNamespace
from flchain_fl.compute_gang_transport import GangNodeAPI
try:
    api=GangNodeAPI(node_id='node-a',root=Path(sys.argv[1]),authorizer=lambda _:None,fence_check=lambda _:False,runtime=SimpleNamespace(kind='test-inert'),coordinators={'a'*64:'controller'})
except RuntimeError:
    print('blocked');sys.exit(0)
else:
    api.db.close();os.close(api._daemon_lock);print('claimed');sys.exit(2)
""")
    environment = {**os.environ, "PYTHONPATH": str(Path(__file__).resolve().parents[1])}
    try:
        result = subprocess.run(
            [sys.executable, str(script), str(root)],
            capture_output=True,
            text=True,
            env=environment,
            timeout=15,
        )
        assert result.returncode == 0 and result.stdout.strip() == "blocked", (
            result.stderr
        )
    finally:
        close_agent(api)
    # A dead/released daemon does not leave an unbounded ownership tombstone.
    result = subprocess.run(
        [sys.executable, str(script), str(root)],
        capture_output=True,
        text=True,
        env=environment,
        timeout=15,
    )
    assert result.returncode == 2 and result.stdout.strip() == "claimed", result.stderr


def completed_candidate(api, now, *, maximum=1024, expires=110):
    task = GangRankTask(
        version=2,
        job_id="0x" + "1" * 64,
        unit_id="unit",
        reservation_id="0x" + "2" * 64,
        generation=1,
        coordinator_epoch=1,
        attempt=1,
        session="3" * 32,
        session_generation=1,
        node_id="node-a",
        node_rank=0,
        nodes=2,
        ranks_per_node=1,
        world_size=2,
        lease_until=105,
        spec_hash="sha256:" + "4" * 64,
        quote_hash="0x" + "5" * 64,
        image_digest="sha256:" + "6" * 64,
        input_manifest_hash="sha256:" + "7" * 64,
        workload_manifest_sha256="sha256:" + "8" * 64,
        descriptor_digest="sha256:" + "9" * 64,
        policy_sha256="sha256:" + "a" * 64,
        device_uuids=(),
    ).validate()
    api.db.execute(
        "INSERT INTO ranks VALUES(?,?,?,?,?,?,?,?)",
        (
            task.task_id,
            json.dumps(asdict(task)),
            "controller",
            "completed",
            0,
            "{}",
            None,
            maximum,
        ),
    )
    api.db.execute("INSERT INTO rank_access VALUES(?,?)", (task.task_id, expires))
    api.db.commit()
    candidate = api.root / task.task_id[7:] / "outputs/candidate"
    candidate.mkdir(parents=True)
    for name in ("candidate.json", "training.pt", "rank-0.pt", "rank-1.pt"):
        (candidate / name).write_bytes(b"test")
    return task, candidate


def test_cached_checkpoint_read_scope_expires_and_cannot_be_renewed_by_replay(tmp_path):
    now = [100]
    api = agent(tmp_path / "agent", now)
    try:
        task, candidate = completed_candidate(api, now)
        headers = {"tls-peer-sha256": "a" * 64}
        body = {"version": 2, "task_id": task.task_id}
        status, first = api.handle("POST", "/v2/gang/manifest", headers, body)
        assert (
            status == 200
            and first["checkpoint_complete"] is False
            and first["verification"] == "UNVERIFIED"
        )
        assert api.db.execute("SELECT COUNT(*) FROM rank_manifests").fetchone()[0] == 1
        now[0] = 111
        assert api.handle("POST", "/v2/gang/manifest", headers, body)[0] == 403
        assert (
            api.handle(
                "POST",
                "/v2/gang/read",
                headers,
                {**body, "name": "training.pt", "offset": 0, "length": 4},
            )[0]
            == 403
        )
        assert api.db.execute("SELECT expires FROM rank_access").fetchone()[0] == 110
    finally:
        close_agent(api)


def test_checkpoint_reader_enforces_certificate_owner_aggregate_and_chunk_bounds(
    tmp_path,
):
    now = [100]
    api = agent(tmp_path / "agent", now)
    try:
        task, candidate = completed_candidate(api, now)
        body = {"version": 2, "task_id": task.task_id}
        assert (
            api.handle(
                "POST", "/v2/gang/manifest", {"tls-peer-sha256": "b" * 64}, body
            )[0]
            == 403
        )
        headers = {"tls-peer-sha256": "a" * 64}
        assert (
            api.handle(
                "POST",
                "/v2/gang/read",
                headers,
                {**body, "name": "training.pt", "offset": 0, "length": CHUNK_BYTES + 1},
            )[0]
            == 400
        )
        # A different immutable funded limit must reject its first manifest.
        limited = agent(tmp_path / "limited", [100])
        try:
            limited_task, _ = completed_candidate(limited, [100], maximum=3)
            assert (
                limited.handle(
                    "POST",
                    "/v2/gang/manifest",
                    headers,
                    {"version": 2, "task_id": limited_task.task_id},
                )[0]
                == 400
            )
        finally:
            close_agent(limited)
    finally:
        close_agent(api)


# Reuse the owner's immutable funded fixture but supply the newer mandatory
# independent fence explicitly. These callbacks are fixtures, never defaults.
@pytest.fixture
def approved_cluster(tmp_path, monkeypatch):
    import test_compute_gang_transport as fixture_module

    real = fixture_module.HTTPSIslandGangTransport

    def explicit_fence_transport(*args, **kwargs):
        identity = dict(kwargs["identity"])
        kwargs.setdefault("fence_check", lambda candidate: candidate == identity)
        return real(*args, **kwargs)

    monkeypatch.setattr(
        fixture_module, "HTTPSIslandGangTransport", explicit_fence_transport
    )
    generator = fixture_module.cluster.__wrapped__(tmp_path)
    value = next(generator)
    for api in value["apis"]:
        approval = replace(
            value["approval"],
            lease=replace(value["approval"].lease, node_id=api.node_id),
        )
        api.authorizer = lambda task, approval=approval: approval
    value["transport"].bind_session("3" * 32, 1, value["policy"], value["config"])
    yield value
    try:
        next(generator)
    except StopIteration:
        pass
    finally:
        for api in value["apis"]:
            try:
                close_agent(api)
            except OSError:
                pass


def test_revoked_fence_during_input_staging_launches_zero_rank_processes(
    approved_cluster, monkeypatch
):
    import flchain_fl.compute_gang_transport as module
    from flchain_fl.compute_executor import ExecutionResult

    cluster = approved_cluster
    api = cluster["apis"][0]
    task = cluster["transport"]._task(api.node_id)
    entered = threading.Event()
    release = threading.Event()
    real = module.bound_checkpoint

    def staged(*args, **kwargs):
        entered.set()
        if not release.wait(5):
            raise TimeoutError("stage test release missing")
        return real(*args, **kwargs)

    monkeypatch.setattr(module, "bound_checkpoint", staged)

    class NeverLaunch:
        kind = "native-development"
        calls = 0

        def run(self, *args):
            self.calls += 1
            return ExecutionResult("COMPLETED", 0, "unexpected")

        def stop(self, *args):
            return True

    runtime = NeverLaunch()
    api.runtime = runtime
    api._start(task, "controller")
    try:
        assert entered.wait(5)
        api.fence_check = lambda _: False
    finally:
        release.set()
    api.threads[task.task_id].join(timeout=5)
    assert not api.threads[task.task_id].is_alive() and runtime.calls == 0
    row = api.db.execute("SELECT * FROM ranks WHERE id=?", (task.task_id,)).fetchone()
    assert api._status(row)["stopped"] is True
    assert api._status(row)["verification"] == "UNVERIFIED"


def test_revoked_running_fence_retains_claim_until_stop_is_confirmed(approved_cluster):
    from flchain_fl.compute_executor import ExecutionResult

    cluster = approved_cluster
    api = cluster["apis"][0]
    task = cluster["transport"]._task(api.node_id)
    running = threading.Event()
    stop_attempt = threading.Event()
    stopped = threading.Event()
    allow_stop = [False]

    class DelayedStop:
        kind = "native-development"
        calls = 0

        def run(self, task, approval, inputs, outputs, record):
            self.calls += 1
            record({"fixture_process": "running"})
            running.set()
            if not stopped.wait(6):
                raise TimeoutError("supervisor did not confirm stop")
            return ExecutionResult("CANCELLED", None, "stopped")

        def stop(self, *args):
            stop_attempt.set()
            if allow_stop[0]:
                stopped.set()
                return True
            return False

    runtime = DelayedStop()
    api.runtime = runtime
    api._start(task, "controller")
    try:
        assert running.wait(5)
        api.fence_check = lambda _: False
        assert stop_attempt.wait(3)
        row = api.db.execute(
            "SELECT * FROM ranks WHERE id=?", (task.task_id,)
        ).fetchone()
        assert row["state"] == "stopping" and api._status(row)["stopped"] is False
        assert (
            api.db.execute(
                "SELECT COUNT(*) FROM ranks WHERE state IN ('intent','running','stopping')"
            ).fetchone()[0]
            == 1
        )
    finally:
        allow_stop[0] = True
    api.threads[task.task_id].join(timeout=5)
    assert not api.threads[task.task_id].is_alive()
    row = api.db.execute("SELECT * FROM ranks WHERE id=?", (task.task_id,)).fetchone()
    assert (
        row["state"] == "cancelled"
        and api._status(row)["stopped"] is True
        and runtime.calls == 1
    )


@pytest.mark.parametrize("confirmed_stop", [False, True])
def test_lost_start_reply_never_releases_gang_without_confirmed_all_rank_stop(
    approved_cluster, tmp_path, monkeypatch, confirmed_stop
):
    import flchain_fl.compute_gang_transport as module
    from flchain_fl.compute_distributed import (
        GangFailure,
        GangSessionStore,
        run_distributed,
    )

    cluster = approved_cluster
    transport = cluster["transport"]
    journal = GangSessionStore(tmp_path / "lost-start.sqlite")
    calls = []

    class LostStartClient:
        task = None
        stopped = False

        def post(self, path, body):
            if path == "/v2/gang/start":
                self.task = GangRankTask.parse(json.loads(json.dumps(body["task"])))
                # A durable recovery task must precede the ambiguous network call.
                saved = json.loads(
                    journal.db.execute(
                        "SELECT identity FROM training_agents"
                    ).fetchone()[0]
                )
                assert saved["task"] == json.loads(json.dumps(body["task"]))
                calls.append("agent-committed")
                raise ConnectionError("reply lost after rank task commit")
            if path == "/v2/gang/stop":
                assert body["task_id"] == self.task.task_id and body[
                    "task"
                ] == json.loads(json.dumps(asdict(self.task)))
                calls.append("stop-requested")
                self.stopped = confirmed_stop
            return {
                "version": 2,
                "task_id": self.task.task_id,
                "state": "cancelled" if self.stopped else "stopping",
                "exit_code": -15 if self.stopped else None,
                "stopped": self.stopped,
                "verification": "UNVERIFIED",
                "runtime": "native-development",
            }

    clients = {node: LostStartClient() for node in cluster["policy"].node_ids}
    transport.clients = clients

    def bounded_wait(handle, timeout=None):
        code = handle.poll()
        if code is None:
            raise TimeoutError("stop is intentionally unconfirmed")
        return code

    monkeypatch.setattr(module.HTTPSNodeProcess, "wait", bounded_wait)
    with pytest.raises((ConnectionError, GangFailure)):
        run_distributed(
            cluster["config"],
            cluster["inputs"],
            tmp_path / "lost-start-output",
            cluster["policy"],
            transport=transport,
            session_store=journal,
        )
    assert calls[0] == "agent-committed" and "stop-requested" in calls
    state = journal.db.execute("SELECT state FROM training_sessions").fetchone()[0]
    nodes = journal.db.execute("SELECT COUNT(*) FROM training_nodes").fetchone()[0]
    if confirmed_stop:
        assert state == "failed" and nodes == 0
    else:
        assert state == "running" and nodes == len(cluster["policy"].node_ids)
        with pytest.raises(PermissionError):
            journal.acquire(cluster["policy"], "4" * 32)
    journal.db.close()


@pytest.mark.parametrize("confirmed_absence", [False, True])
def test_stop_before_delayed_start_persists_tombstone_even_if_absence_unknown(
    approved_cluster, confirmed_absence
):
    cluster = approved_cluster
    api = cluster["apis"][0]
    task = cluster["transport"]._task(api.node_id)

    class Runtime:
        kind = "native-development"
        calls = 0

        def run(self, *args):
            self.calls += 1
            raise AssertionError("cancelled delayed start launched")

        def stop(self, *args):
            return confirmed_absence

    runtime = Runtime()
    api.runtime = runtime
    api.stop_scope = lambda candidate: candidate == task
    fingerprint = next(iter(api.coordinators))
    headers = {"tls-peer-sha256": fingerprint}
    body = {
        "version": 2,
        "task_id": task.task_id,
        "task": json.loads(json.dumps(asdict(task))),
    }
    code, response = api.handle("POST", "/v2/gang/stop", headers, body)
    assert code == (200 if confirmed_absence else 403)
    durable = api.db.execute(
        "SELECT state FROM ranks WHERE id=?", (task.task_id,)
    ).fetchone()[0]
    assert durable == ("cancelled" if confirmed_absence else "stopping")
    code, response = api.handle(
        "POST", "/v2/gang/start", headers, {"version": 2, "task": body["task"]}
    )
    assert code == 200 and runtime.calls == 0
    assert response["stopped"] is confirmed_absence
    # The same financial execution cannot escape its tombstone by renaming session.
    altered = replace(task, session="4" * 32)
    assert (
        api.handle(
            "POST",
            "/v2/gang/start",
            headers,
            {"version": 2, "task": json.loads(json.dumps(asdict(altered)))},
        )[0]
        == 403
    )
    assert runtime.calls == 0
