"""Grant plans remain authoritative even when no result reaches the coordinator."""

from dataclasses import asdict
import hashlib
import io
import json
import multiprocessing
import ssl
from types import SimpleNamespace


from test_compute_service_remote import composed as composed_fixture
from test_compute_artifact_transport import (
    tls as tls_fixture,
    transport as transport_fixture,
)
from flchain_fl.compute_artifact_transport import ArtifactScope
from flchain_fl.compute_artifacts import LocalArtifactStore
from flchain_fl.compute_service_remote import ConfiguredRemoteBase
from flchain_fl.compute_remote import RemoteAPI, execution_identity

composed = composed_fixture
tls = tls_fixture
transport = transport_fixture


def assignment(c, fingerprint="f" * 64):
    epoch = c.control.acquire_coordinator("coordinator", 60)
    c.port.set_context("coordinator", epoch)
    c.port.prepare("coordinator", epoch, c.job.job_id, "unit")
    attempt = c.control.start_attempt("coordinator", epoch, c.job.job_id, "unit", 30)
    task = c.dispatcher(c.job.job_id, "unit", attempt, 130)
    c.queue.publish(task, "worker")
    value = c.queue.lease("worker", "output-plan")
    value["worker_tls_sha256"] = fingerprint
    c.dispatcher.workers["worker"]["tls_sha256"] = fingerprint
    return value


def manifest(c, tmp_path, raw):
    store = LocalArtifactStore(tmp_path)
    try:
        return store.publish(
            raw,
            tenant="tenant",
            readers=("verifier", "worker"),
            obligations=("source",),
            retain_until=800,
            safety_period=7,
            format="application/vnd.flchain.output-bundle+json",
            environment_digest=c.job.image_digest,
        )
    finally:
        store.db.close()


def test_v1_plan_atomic_across_processes_and_request_ids(composed, tmp_path):
    c = composed
    a = assignment(c)
    candidates = [manifest(c, tmp_path / str(i), bytes([i])) for i in (1, 2)]
    ctx = multiprocessing.get_context("fork")
    start, results = ctx.Event(), ctx.Queue()

    def grant(m):
        start.wait(5)
        try:
            c.dispatcher.grant_output(a, json.loads(json.dumps(asdict(m))))
            results.put((m.manifest_hash, True))
        except PermissionError:
            results.put((m.manifest_hash, False))

    children = [ctx.Process(target=grant, args=(m,)) for m in candidates]
    for child in children:
        child.start()
    start.set()
    outcomes = [results.get(timeout=10) for _ in children]
    for child in children:
        child.join(10)
        assert child.exitcode == 0
    assert sorted(ok for _, ok in outcomes) == [False, True]
    winner = next(m for m in candidates if (m.manifest_hash, True) in outcomes)
    # Exercise the real route cache: new request IDs cannot evade the plan.
    api = RemoteAPI(
        c.queue, workers={"f" * 64: "worker"}, grant_output=c.dispatcher.grant_output
    )

    def request(m, request_id):
        return api.handle(
            "POST",
            "/v1/remote/output-grant",
            {"tls-peer-sha256": "f" * 64},
            {
                "version": 1,
                "lease_id": a["lease_id"],
                "identity": execution_identity(a["task"]),
                "manifest": json.loads(json.dumps(asdict(m))),
                "request_id": request_id,
            },
        )

    for request_id in ("retry-1", "retry-2"):
        assert request(winner, request_id)[0] == 200
    loser = next(m for m in candidates if m != winner)
    assert request(loser, "different-manifest-new-request")[0] == 403


def test_real_https_orphan_refund_and_late_put_preserve_other_rights(
    composed, transport, tls, tmp_path
):
    c = composed
    _, client, _, _, _, _, server, url = transport
    cert = ssl.PEM_cert_to_DER_cert((tls / "worker.pem").read_text())
    a = assignment(c, hashlib.sha256(cert).hexdigest())
    server.root, server.authority = c.base.artifacts.root, c.dispatcher.authority
    c.base.artifacts.db.execute(
        "CREATE TABLE IF NOT EXISTS transport_grants(nonce TEXT PRIMARY KEY,binding TEXT NOT NULL)"
    )
    c.dispatcher.artifact_url = url
    raw = b"uploaded before result; no result ever arrives"
    m = manifest(c, tmp_path / "orphan", raw)
    grant = c.dispatcher.grant_output(a, asdict(m))
    scope = ArtifactScope(**grant["scope"])
    client.upload(grant["token"], io.BytesIO(raw), len(raw), scope=scope)
    assert c.queue.result(a["execution_id"]) is None
    assert not c.control.db.execute(
        "SELECT 1 FROM service_artifacts WHERE manifest_hash=?", (m.manifest_hash,)
    ).fetchone()
    c.base.artifacts.add_obligations(m.manifest_hash, ("independent-audit",))
    c.base._chain_unit = lambda _: {"state": "Reserved"}
    c.base.substrate = SimpleNamespace(
        get_chain_finalised_head=lambda: "final",
        query=lambda *args, **kwargs: SimpleNamespace(value=[]),
    )
    c.now[0] = 110
    ConfiguredRemoteBase.maintenance(c.base)
    assert set(c.base._obligations(c.binding)) <= {
        r[0]
        for r in c.base.artifacts.db.execute(
            "SELECT obligation FROM obligations WHERE artifact=?", (m.manifest_hash,)
        )
    }
    # A terminal main unit is insufficient while a related audit still has rights.
    c.base._chain_unit = lambda _: {"state": "Refunded"}
    c.base.substrate.query = lambda pallet, name, **kwargs: SimpleNamespace(
        value=["child"] if name == "AuditChildren" else {"state": "Pending"}
    )
    ConfiguredRemoteBase.maintenance(c.base)
    assert set(c.base._obligations(c.binding)) <= {
        r[0]
        for r in c.base.artifacts.db.execute(
            "SELECT obligation FROM obligations WHERE artifact=?", (m.manifest_hash,)
        )
    }
    c.base.substrate.query = lambda *args, **kwargs: SimpleNamespace(value=[])
    ConfiguredRemoteBase.maintenance(c.base)
    obligations = lambda: {
        r[0]
        for r in c.base.artifacts.db.execute(
            "SELECT obligation FROM obligations WHERE artifact=?", (m.manifest_hash,)
        )
    }
    assert obligations() == {"independent-audit"}
    # Previously issued grant still valid; maintenance must revisit closed plans.
    c.now[0] = 115
    client.upload(grant["token"], io.BytesIO(raw), len(raw), scope=scope)
    assert set(c.base._obligations(c.binding)) <= obligations()
    ConfiguredRemoteBase.maintenance(c.base)
    assert obligations() == {"independent-audit"}
    c.base.artifacts.close_obligation(m.manifest_hash, "independent-audit", now=115)
    assert not c.base.artifacts.cleanup(m.manifest_hash, now=122)  # retention > grace
    c.now[0] = 1000
    epoch = c.control.acquire_coordinator("coordinator", 60)
    c.port.set_context("coordinator", epoch)
    ConfiguredRemoteBase.maintenance(c.base)
    assert not (c.base.artifacts.root / m.manifest_hash).exists()


def test_bad_first_plan_does_not_starve_healthy_cleanup(composed, tmp_path):
    c = composed
    a = assignment(c)
    raw = b"healthy orphan"
    m = manifest(c, tmp_path / "healthy", raw)
    grant = c.dispatcher.grant_output(a, asdict(m))
    c.worker.artifact_clients["https://artifacts.test"].upload(
        grant["token"], io.BytesIO(raw), len(raw), scope=ArtifactScope(**grant["scope"])
    )
    bad = SimpleNamespace(reservation_id="bad-reservation")
    c.base.bindings[bad.reservation_id] = bad
    with c.base.artifacts.db:
        c.base.artifacts.db.execute(
            "INSERT INTO output_plans VALUES(?,?,?,?,?)",
            (
                "000-bad-first",
                bad.reservation_id,
                m.manifest_hash,
                json.dumps(asdict(m)),
                130,
            ),
        )

    def chain_unit(binding):
        if binding is bad:
            raise OSError(
                "RPC failure with private information which must not be stored"
            )
        return {"state": "Refunded"}

    c.base._chain_unit = chain_unit
    c.base.substrate = SimpleNamespace(
        get_chain_finalised_head=lambda: "final",
        query=lambda *args, **kwargs: SimpleNamespace(value=[]),
    )
    c.now[0] = 110
    ConfiguredRemoteBase.maintenance(c.base)
    assert not c.base.artifacts.db.execute(
        "SELECT 1 FROM obligations WHERE artifact=?", (m.manifest_hash,)
    ).fetchone()
    assert tuple(
        c.base.artifacts.db.execute(
            "SELECT execution_id,error_type FROM output_plan_errors"
        ).fetchone()
    ) == ("000-bad-first", "OSError")
    assert (
        c.base.artifacts.db.execute(
            "SELECT COUNT(*) FROM output_plan_visits WHERE visits=1"
        ).fetchone()[0]
        == 2
    )
