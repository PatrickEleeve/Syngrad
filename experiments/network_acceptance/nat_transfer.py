#!/usr/bin/env python3
"""Isolated NAT data-path probe using v2 mTLS reads; NOT training/payment proof.

The source is deliberately synthetic. No receipt signer or chain client exists
in this harness. Run only with throwaway private namespaces and local dev PKI.
"""

import argparse
import hashlib
import json
import os
from pathlib import Path
import time
from types import SimpleNamespace

from flchain_fl.compute_api import serve_mtls
from flchain_fl.compute_cluster_pki import create_cluster_pki
from flchain_fl.compute_gang_transport import GangHTTPSClient, HTTPSIslandGangTransport

p = argparse.ArgumentParser(description=__doc__)
p.add_argument("role", choices=["prepare", "server", "client"])
p.add_argument("--root", type=Path, required=True)
a = p.parse_args()
r = a.root
server_ip, client_ip, port = "10.247.212.10", "10.247.211.10", 38443
if a.role == "prepare":
    r.mkdir(parents=True, exist_ok=True)
    identities = create_cluster_pki(
        r / "pki", server_hosts=[server_ip], workers=["controller"]
    )
    (r / "identity.json").write_text(json.dumps(identities))
    raise SystemExit(0)
identities = json.loads((r / "identity.json").read_text())
payloads = {
    name: bytes([i]) * 150000
    for i, name in enumerate(
        ["candidate.json", "training.pt", "rank-0.pt", "rank-1.pt"]
    )
}
if a.role == "server":
    import base64

    class API:
        request_limit = staticmethod(lambda _: 65536)

        def handle(self, method, path, headers, body=None):
            if (
                headers.get("tls-peer-sha256")
                != identities["workers"][0]["certificate_sha256"]
            ):
                return 403, {"error": "unapproved peer"}
            if method != "POST" or body.get("task_id") != "probe":
                return 400, {"error": "invalid probe"}
            if path == "/v2/gang/manifest":
                return 200, {
                    "version": 2,
                    "task_id": "probe",
                    "checkpoint_complete": False,
                    "files": [
                        {
                            "name": n,
                            "size": len(v),
                            "sha256": hashlib.sha256(v).hexdigest(),
                        }
                        for n, v in payloads.items()
                    ],
                }
            if path == "/v2/gang/read":
                if (
                    os.environ.get("FLCHAIN_NETWORK_PROBE_DROP") == "1"
                    and not (r / "first-read").exists()
                ):
                    (r / "first-read").write_text("ready for router fault")
                    time.sleep(1)
                raw = payloads[body["name"]][
                    body["offset"] : body["offset"] + body["length"]
                ]
                return 200, dict(
                    body,
                    data=base64.b64encode(raw).decode(),
                    sha256=hashlib.sha256(raw).hexdigest(),
                )
            return 404, {"error": "unknown route"}

    server = serve_mtls(
        API(),
        host="0.0.0.0",
        port=port,
        cert_file=r / "pki/coordinator/cert.pem",
        key_file=r / "pki/coordinator/key.pem",
        ca_file=r / "pki/ca.pem",
    )
    (r / "ready").write_text("ready")
    server.serve_forever()
else:
    # An outbound connection through the router; no inbound port publishing.
    c = GangHTTPSClient(
        f"https://{server_ip}:{port}",
        cert_file=r / "pki/workers/controller/cert.pem",
        key_file=r / "pki/workers/controller/key.pem",
        ca_file=r / "pki/ca.pem",
        server_sha256=identities["server_certificate_sha256"],
        allowed_cidrs=("10.247.212.0/24",),
    )
    t = object.__new__(HTTPSIslandGangTransport)
    attempts = []
    original_post = c.post

    def counted_post(route, body):
        attempts.append((route, body.get("name"), body.get("offset")))
        return original_post(route, body)

    c.post = counted_post
    t.clients = {"source": c}
    t.handles = {"source": SimpleNamespace(task_id="probe")}
    t.manifest = SimpleNamespace(params={"distributed": {"world_size": 2}})
    t.descriptor = None
    t.maximum = 1000000
    t.identity = {}
    t.fence_check = lambda _: True
    t.lease_until = int(time.time()) + 90
    out = r / "received"
    out.mkdir()
    started = time.monotonic()
    t.collect("source", out)
    assert {x.name: x.read_bytes() for x in out.iterdir()} == payloads
    repeated_reads = len(attempts) - len(set(attempts))
    if os.environ.get("FLCHAIN_NETWORK_PROBE_DROP") == "1":
        assert repeated_reads > 0 and (r / "fault-injected").exists()
    (r / "nat-transfer.json").write_text(
        json.dumps(
            {
                "status": "PASS",
                "scope": "emulated NAT, synthetic payload, actual v2 collector and mTLS; no training or payment",
                "bytes": sum(map(len, payloads.values())),
                "seconds": time.monotonic() - started,
                "verification": "UNVERIFIED",
                "repeated_read_requests": repeated_reads,
                "router_fault_injected": (r / "fault-injected").exists(),
            },
            indent=2,
        )
    )
