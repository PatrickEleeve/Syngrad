"""Read recovery only: these tests do not certify training or settlement."""

import base64
import hashlib
import http.client
import ssl
from types import SimpleNamespace

import pytest

from flchain_fl.compute_gang_transport import CHUNK_BYTES, HTTPSIslandGangTransport


def fixture(monkeypatch, fault):
    clock = [100.0]
    monkeypatch.setattr("flchain_fl.compute_gang_transport.time.time", lambda: clock[0])
    monkeypatch.setattr(
        "flchain_fl.compute_gang_transport.time.sleep",
        lambda n: clock.__setitem__(0, clock[0] + n),
    )
    payloads = {
        name: bytes([i]) * (CHUNK_BYTES + 31)
        for i, name in enumerate(
            ("candidate.json", "training.pt", "rank-0.pt", "rank-1.pt")
        )
    }
    calls = []

    class Client:
        def post(self, route, body):
            calls.append((route, dict(body)))
            fault(route, body, calls, clock)
            if route.endswith("manifest"):
                return {
                    "task_id": "task",
                    "checkpoint_complete": False,
                    "files": [
                        {
                            "name": name,
                            "size": len(raw),
                            "sha256": hashlib.sha256(raw).hexdigest(),
                        }
                        for name, raw in payloads.items()
                    ],
                }
            raw = payloads[body["name"]][
                body["offset"] : body["offset"] + body["length"]
            ]
            return dict(
                body,
                data=base64.b64encode(raw).decode(),
                sha256=hashlib.sha256(raw).hexdigest(),
            )

    t = object.__new__(HTTPSIslandGangTransport)
    t.clients = {"node": Client()}
    t.handles = {"node": SimpleNamespace(task_id="task")}
    t.manifest = SimpleNamespace(params={"distributed": {"world_size": 2}})
    t.descriptor = None
    t.maximum = 10 * CHUNK_BYTES
    t.lease_until = 200
    t.identity = {}
    t.fence_check = lambda _: True
    return t, payloads, calls, clock


def test_disconnect_mid_member_continues_same_offset(tmp_path, monkeypatch):
    failed = []

    def fault(route, body, calls, clock):
        if body.get("offset") == CHUNK_BYTES and not failed:
            failed.append(True)
            raise http.client.IncompleteRead(b"partial response")

    t, payloads, calls, _ = fixture(monkeypatch, fault)
    t.collect("node", tmp_path)
    assert {p.name: p.read_bytes() for p in tmp_path.iterdir()} == payloads
    reads = [b for r, b in calls if r.endswith("/read")]
    assert reads[1] == reads[2]  # Never skip a lost chunk or append it twice.
    assert all(r in ("/v2/gang/manifest", "/v2/gang/read") for r, _ in calls)


def test_outage_budget_is_shared_across_members(tmp_path, monkeypatch):
    seen = set()

    def fault(route, body, calls, clock):
        name = body.get("name")
        if name and name not in seen:
            seen.add(name)
            raise ConnectionResetError("injected outage")

    t, _, calls, _ = fixture(monkeypatch, fault)
    with pytest.raises(ConnectionResetError):
        t.collect("node", tmp_path)
    assert len(seen) == 4  # Three retries total, not three per file/chunk.
    assert not (tmp_path / "result.json").exists()


@pytest.mark.parametrize(
    "failure",
    [
        PermissionError("403"),
        ssl.SSLCertVerificationError("identity"),
        ValueError("bad response"),
    ],
)
def test_authentication_and_protocol_errors_never_retry(tmp_path, monkeypatch, failure):
    def fault(*_):
        raise failure

    t, _, calls, _ = fixture(monkeypatch, fault)
    with pytest.raises(type(failure)):
        t.collect("node", tmp_path)
    assert len(calls) == 1
    assert list(tmp_path.iterdir()) == []


@pytest.mark.parametrize("expired", [False, True])
def test_lost_fence_or_expired_lease_during_read_cannot_publish(
    tmp_path, monkeypatch, expired
):
    def fault(route, body, calls, clock):
        if expired:
            clock[0] = 200
        else:
            t.fence_check = lambda _: False

    t, _, calls, _ = fixture(monkeypatch, fault)
    with pytest.raises((PermissionError, TimeoutError)):
        t.collect("node", tmp_path)
    assert len(calls) == 1
    assert list(tmp_path.iterdir()) == []


def test_expiry_during_backoff_never_retries(tmp_path, monkeypatch):
    def fault(route, body, calls, clock):
        clock[0] = 199.9
        raise TimeoutError("outage")

    t, _, calls, _ = fixture(monkeypatch, fault)
    with pytest.raises(TimeoutError, match="lease expired"):
        t.collect("node", tmp_path)
    assert len(calls) == 1


@pytest.mark.parametrize(
    "status,length,raw,error",
    [
        (200, 100, b"", http.client.IncompleteRead),
        (200, 2, b"{}", ValueError),
        (403, 100, b"", PermissionError),
        (200, CHUNK_BYTES * 3, b"", ValueError),
    ],
)
def test_http_truncation_is_distinct_from_complete_invalid_response(
    monkeypatch, status, length, raw, error
):
    from flchain_fl.compute_gang_transport import GangHTTPSClient

    cert = b"test certificate"

    class Connection:
        sock = SimpleNamespace(getpeercert=lambda **_: cert)

        def __init__(self, *a, **kw):
            pass

        def connect(self):
            pass

        def request(self, *a, **kw):
            pass

        def getresponse(self):
            return SimpleNamespace(status=status, length=length, read=lambda _: raw)

        def close(self):
            pass

    monkeypatch.setattr(http.client, "HTTPSConnection", Connection)
    client = object.__new__(GangHTTPSClient)
    client.host, client.port, client.timeout, client.context = "127.0.0.1", 1, 1, None
    client.server_sha256 = hashlib.sha256(cert).hexdigest()
    with pytest.raises(error):
        client.post("/v2/gang/read", {})
