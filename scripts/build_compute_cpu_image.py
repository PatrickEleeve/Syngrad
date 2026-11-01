#!/usr/bin/env python3
"""Build/hash-verify a CPU image; optional publication is LOOPBACK REGISTRY ONLY.

No daemon restart, external registry push, runtime credentials, or GPU admission.
The Dockerfile uses a pinned base and a hash-locked CPU dependency closure.
"""

from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import re
import subprocess

DOCKER = [
    "env",
    "-u",
    "DOCKER_HOST",
    "-u",
    "DOCKER_CONTEXT",
    "-u",
    "DOCKER_TLS",
    "-u",
    "DOCKER_TLS_VERIFY",
    "-u",
    "DOCKER_CERT_PATH",
    "docker",
    "--host=unix:///var/run/docker.sock",
]
SOURCE_HASH_CODE = """import hashlib,json,sys
from pathlib import Path
root=Path(sys.argv[1]);value=hashlib.sha256()
for path in sorted(root.rglob('*')):
    if '__pycache__' in path.parts or path.suffix in ('.pyc','.pyo') or path.name=='.DS_Store':continue
    if path.is_symlink():raise ValueError('source symlinks are not supported')
    if path.is_file():
        relative=path.relative_to(root).as_posix().encode();raw=path.read_bytes()
        value.update(len(relative).to_bytes(8,'little'));value.update(relative);value.update(len(raw).to_bytes(8,'little'));value.update(raw)
print(value.hexdigest())
"""


def source_hash(root):
    result = subprocess.run(
        ["python3", "-c", SOURCE_HASH_CODE, str(root)],
        check=True,
        capture_output=True,
        text=True,
    )
    return result.stdout.strip()


def docker(*args, capture=False, timeout=None):
    return subprocess.run(
        DOCKER + list(args),
        check=True,
        capture_output=capture,
        text=True,
        timeout=timeout,
    )


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--tag", default="localhost:5001/flchain-compute:cpu-current")
    parser.add_argument(
        "--build-ca", type=Path, default=Path("/etc/ssl/certs/ca-certificates.crt")
    )
    parser.add_argument("--push-local", action="store_true")
    parser.add_argument(
        "--report", type=Path, default=Path("/workspace/compute-cpu-build.json")
    )
    args = parser.parse_args()
    if not re.fullmatch(
        r"(?:localhost|127\.0\.0\.1):5001/flchain-compute:[A-Za-z0-9._-]{1,128}",
        args.tag,
    ):
        parser.error("only the explicit loopback registry/repository is permitted")
    if not args.build_ca.is_file():
        parser.error("a readable combined public CA bundle is required")
    repo = Path(__file__).resolve().parents[1]
    root = repo / "fl/flchain_fl"
    initial = source_hash(root)
    docker("info", "--format", "{{.ServerVersion}}", timeout=15)
    docker(
        "build",
        "--secret",
        "id=build_ca,src=" + str(args.build_ca.resolve()),
        "--build-arg",
        "INSTALL_TORCH=1",
        "--build-arg",
        "COMPUTE_SOURCE_SHA256=" + initial,
        "--tag",
        args.tag,
        "--file",
        str(repo / "docker/Dockerfile.compute"),
        str(repo),
    )
    if source_hash(root) != initial:
        raise RuntimeError(
            "source changed during build; freeze source and repeat before publication"
        )
    common = [
        "run",
        "--rm",
        "--network=none",
        "--read-only",
        "--tmpfs",
        "/tmp:rw,nosuid,size=64m",
        "--cpus=2",
        "--memory=1g",
        "--entrypoint=python",
        args.tag,
    ]
    observed = docker(
        *(common + ["-c", SOURCE_HASH_CODE, "/opt/flchain/flchain_fl"]),
        capture=True,
        timeout=30,
    ).stdout.strip()
    if observed != initial:
        raise RuntimeError("built source differs from reviewed source tree")
    probe_code = "import json,platform,torch,numpy;print(json.dumps({'python':platform.python_version(),'torch':str(torch.__version__),'numpy':numpy.__version__,'gloo':torch.distributed.is_gloo_available(),'cuda_available':torch.cuda.is_available()}))"
    runtime = json.loads(
        docker(*(common + ["-c", probe_code]), capture=True, timeout=60).stdout
    )
    pinned = {}
    for line in (repo / "docker/requirements.compute-cpu.in").read_text().splitlines():
        if "==" in line and not line.startswith("#"):
            name, version = line.split("==", 1)
            pinned[name.lower()] = version
    if (
        runtime["torch"] != pinned["torch"]
        or runtime["numpy"] != pinned["numpy"]
        or runtime["gloo"] is not True
        or runtime["cuda_available"] is not False
    ):
        raise RuntimeError("CPU runtime probe differs from locked requirements")
    if args.push_local:
        docker("push", args.tag)
    metadata = json.loads(
        docker(
            "image", "inspect", args.tag, "--format", "{{json .}}", capture=True
        ).stdout
    )
    report = {
        "schema_version": 1,
        "image_tag": args.tag,
        "image_id": metadata["Id"],
        "repo_digests": metadata.get("RepoDigests", []),
        "published_to_loopback_registry": args.push_local,
        "source_sha256": initial,
        "dockerfile_sha256": hashlib.sha256(
            (repo / "docker/Dockerfile.compute").read_bytes()
        ).hexdigest(),
        "requirements_sha256": hashlib.sha256(
            (repo / "docker/requirements.compute-cpu.lock").read_bytes()
        ).hexdigest(),
        "runtime": runtime,
        "qualification": "CPU build and local runtime only; no GPU or physical multi-host acceptance",
    }
    args.report.parent.mkdir(parents=True, exist_ok=True)
    args.report.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n")
    print(json.dumps(report, sort_keys=True))


if __name__ == "__main__":
    main()
