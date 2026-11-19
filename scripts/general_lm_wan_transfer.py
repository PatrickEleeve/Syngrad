"""Development acceptance bridge for real checkpoint bytes over an installed relay.

Not a production gang launcher. Uses production mTLS and bounded immutable read
retry policy, actual control-plane fencing, and pinned pre-transfer member hashes.
The relay holds no TLS keys; no remotely supplied paths or commands are executed.
"""

import base64
import hashlib
import json
from pathlib import Path
import threading
from types import SimpleNamespace

from flchain_fl.compute_api import serve_mtls
from flchain_fl.compute_gang_transport import GangHTTPSClient, HTTPSIslandGangTransport


def transfer(
    source, destination, *, plan, identity, fence, lease_until, permanent=False
):
    source, destination = Path(source), Path(destination)
    destination.mkdir(exist_ok=False)
    members = {}
    for path in sorted(source.rglob("*")):
        if path.is_symlink():
            raise ValueError("symlink forbidden")
        if path.is_file():
            members[path.relative_to(source).as_posix()] = {
                "size": path.stat().st_size,
                "sha256": hashlib.sha256(path.read_bytes()).hexdigest(),
            }
    if not members or sum(x["size"] for x in members.values()) > 64 * 1024**2:
        raise ValueError("nonempty bounded checkpoint required")
    task = hashlib.sha256(
        json.dumps({"identity": identity, "members": members}, sort_keys=True).encode()
    ).hexdigest()
    requests = []

    class API:
        request_limit = staticmethod(lambda _: 65536)

        def handle(self, method, route, headers, body=None):
            if headers.get("tls-peer-sha256") != plan["client_sha256"]:
                return 403, {"error": "unapproved certificate"}
            if (
                method != "POST"
                or not isinstance(body, dict)
                or body.get("task_id") != task
            ):
                return 400, {"error": "wrong task"}
            requests.append(
                {"route": route, "name": body.get("name"), "offset": body.get("offset")}
            )
            if route == "/manifest":
                return 200, {"version": 2, "task_id": task, "members": members}
            name, offset, length = (
                body.get("name"),
                body.get("offset"),
                body.get("length"),
            )
            if (
                route != "/read"
                or name not in members
                or type(offset) is not int
                or type(length) is not int
                or not 0 <= offset < members[name]["size"]
                or not 1 <= length <= 131072
            ):
                return 400, {"error": "invalid bounded member read"}
            with (source / name).open("rb") as stream:
                stream.seek(offset)
                raw = stream.read(length)
            return 200, {
                **body,
                "data": base64.b64encode(raw).decode(),
                "sha256": hashlib.sha256(raw).hexdigest(),
            }

    server = serve_mtls(
        API(),
        host=plan["bind"],
        port=plan["port"],
        cert_file=plan["server_cert"],
        key_file=plan["server_key"],
        ca_file=plan["ca"],
    )
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    client = GangHTTPSClient(
        plan["always_origin" if permanent else "once_origin"],
        cert_file=plan["client_cert"],
        key_file=plan["client_key"],
        ca_file=plan["ca"],
        server_sha256=plan["server_sha256"],
        allowed_cidrs=plan["allowed_cidrs"],
    )
    # Only the immutable read method is reused, not gang launch/admission.
    reader = SimpleNamespace(check_fence=fence, lease_until=lease_until)
    budget = [0]
    evidence = {
        "task_id": task,
        "identity": identity,
        "members": members,
        "requests": requests,
        "source": str(source),
        "destination": str(destination),
        "permanent_fault": permanent,
    }
    try:

        def read(route, body):
            return HTTPSIslandGangTransport._checkpoint_read(
                reader, client, route, {"version": 2, "task_id": task, **body}, budget
            )

        manifest = read("/manifest", {})
        if manifest != {"version": 2, "task_id": task, "members": members}:
            raise ValueError("manifest binding mismatch")
        for name, member in members.items():
            target = destination / name
            target.parent.mkdir(parents=True, exist_ok=True)
            with target.open("xb") as stream:
                offset = 0
                while offset < member["size"]:
                    length = min(131072, member["size"] - offset)
                    chunk = read(
                        "/read", {"name": name, "offset": offset, "length": length}
                    )
                    raw = base64.b64decode(chunk["data"], validate=True)
                    if (chunk["task_id"], chunk["name"], chunk["offset"], len(raw)) != (
                        task,
                        name,
                        offset,
                        length,
                    ) or hashlib.sha256(raw).hexdigest() != chunk["sha256"]:
                        raise ValueError("chunk binding mismatch")
                    stream.write(raw)
                    offset += len(raw)
            if hashlib.sha256(target.read_bytes()).hexdigest() != member["sha256"]:
                raise ValueError("checkpoint hash mismatch")
        evidence["status"] = "PASS"
    except BaseException as exc:
        evidence.update(status="INCONCLUSIVE", error=repr(exc))
        raise
    finally:
        evidence["retries"] = budget[0]
        destination.with_suffix(".transfer.json").write_text(
            json.dumps(evidence, indent=2)
        )
        server.shutdown()
        server.server_close()
        thread.join(5)
    return evidence
