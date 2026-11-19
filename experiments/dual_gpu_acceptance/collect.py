"""Collect evidence over SSH, verify hash, then publish a local deletion receipt."""

import argparse
import hashlib
import json
import shlex
import subprocess
from pathlib import Path


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--ssh", required=True, help="user@host")
    p.add_argument("--port", type=int, default=22)
    p.add_argument("--identity", type=Path)
    p.add_argument("--known-hosts", type=Path)
    p.add_argument(
        "--remote-root", required=True, help="absolute campaign output directory"
    )
    p.add_argument("--instance-id", type=int, required=True)
    p.add_argument("--output", type=Path, required=True)
    a = p.parse_args()
    if a.ssh.startswith("-") or not a.remote_root.startswith("/"):
        p.error("SSH target and absolute remote root required")
    a.output.mkdir(parents=True, exist_ok=False)
    remote = a.remote_root.rstrip("/")
    archive = remote + ".tar.gz"
    command = f"tar -C {shlex.quote(remote)} -czf {shlex.quote(archive)} . && sha256sum {shlex.quote(archive)}"
    ssh = ["ssh", "-o", "BatchMode=yes", "-p", str(a.port)]
    if a.identity:
        ssh += ["-i", str(a.identity), "-o", "IdentitiesOnly=yes"]
    if a.known_hosts:
        ssh += ["-o", "UserKnownHostsFile=" + str(a.known_hosts)]
    ssh += [a.ssh]
    expected = subprocess.check_output(ssh + [command], text=True, timeout=120).split()[
        0
    ]
    destination = a.output / "evidence.tar.gz"
    temporary = a.output / "evidence.tar.gz.partial"
    with temporary.open("wb") as stream:
        subprocess.run(
            ssh + [f"cat {shlex.quote(archive)}"],
            stdout=stream,
            check=True,
            timeout=180,
        )
    digest_state = hashlib.sha256()
    with temporary.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest_state.update(chunk)
    digest = digest_state.hexdigest()
    if digest != expected:
        raise ValueError("remote/local evidence hash mismatch")
    temporary.rename(destination)
    receipt = a.output / "receipt.json.partial"
    receipt.write_text(
        json.dumps(
            {
                "instance_id": a.instance_id,
                "archive": destination.name,
                "sha256": digest,
            },
            indent=2,
        )
    )
    receipt.rename(a.output / "receipt.json")
    print("Evidence verified; external guard may now release this instance.")


if __name__ == "__main__":
    main()
