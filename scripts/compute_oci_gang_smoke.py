#!/usr/bin/env python3
"""Local-only real OCI CPU DDP smoke: one container, one agent, two ranks.

Execution funding/lease is an explicit fixture. This never proves a production
chain authorization, physical multi-host qualification, GPU, or model PASS.
"""

from __future__ import annotations

import argparse
from dataclasses import asdict
import hashlib
import json
from pathlib import Path
import platform
import re
import socket
import subprocess
import sys
import time
import uuid

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "fl"))

from flchain_fl.compute_artifacts import LocalArtifactStore
from flchain_fl.compute_distributed import IslandTrainingPolicy
from flchain_fl.compute_executor import (
    DockerCapabilities,
    DockerOCIBackend,
    ExecutionLease,
)
from flchain_fl.compute_workloads import (
    WorkloadManifest,
    builtin_registry,
    delivery_members,
)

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


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--image", required=True)
    parser.add_argument(
        "--root", type=Path, default=Path("/workspace/compute-oci-gang-smoke")
    )
    parser.add_argument("--timeout", type=int, default=120)
    args = parser.parse_args()
    if not re.fullmatch(
        r"(?:localhost|127\.0\.0\.1):5001/flchain-compute@sha256:[0-9a-f]{64}",
        args.image,
    ):
        parser.error(
            "a loopback-registry digest pin is required; no external pull/publication"
        )
    if not 20 <= args.timeout <= 300:
        parser.error("timeout must be between 20 and 300 seconds")
    root = args.root.resolve() / uuid.uuid4().hex
    root.mkdir(parents=True, mode=0o700)
    inputs, outputs = root / "inputs", root / "outputs"
    inputs.mkdir(mode=0o755)
    inputs.chmod(0o755)
    outputs.mkdir(mode=0o777)
    outputs.chmod(0o777)
    now = int(time.time())
    raw = b"abcdefghijklmnop" * 8
    (inputs / "data.txt").write_bytes(raw)
    (inputs / "data.txt").chmod(0o444)
    config = {
        "workload": "byte-lm-ddp-train-v1",
        "device": "cpu",
        "dataset": {"name": "data.txt", "sha256": hashlib.sha256(raw).hexdigest()},
        "model": {"context": 4, "width": 8, "heads": 2, "layers": 1, "seed": 7},
        "training": {
            "steps": 2,
            "batch_size": 2,
            "learning_rate": 0.01,
            "max_grad_norm": 1.0,
        },
        "distributed": {
            "nodes": 1,
            "ranks_per_node": 2,
            "world_size": 2,
            "backend": "gloo",
            "parallelism": "ddp",
            "timeout_seconds": args.timeout - 10,
        },
    }
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
    observation = {
        "scope": "explicit logical loopback fixture, not measured physical network",
        "island": "local-oci-fixture",
        "nodes": 1,
        "ranks": 2,
        "port": port,
    }
    policy = IslandTrainingPolicy(
        "local-oci-fixture",
        ("oci-node-a",),
        ("local-oci-fixture",),
        "gang-" + root.name,
        now + args.timeout + 30,
        now,
        args.timeout + 30,
        0.1,
        10000,
        hashlib.sha256(json.dumps(observation, sort_keys=True).encode()).hexdigest(),
        rendezvous_port=port,
    )
    architecture = {"x86_64": "amd64", "aarch64": "arm64"}.get(
        platform.machine(), platform.machine()
    )
    registry = builtin_registry(
        args.image, device="cpu", architecture=architecture, distributed_policy=policy
    )
    descriptor = registry.resolve("byte-lm-ddp-train-v1")
    descriptor.validate_params(config)
    store = LocalArtifactStore(root / "artifacts")
    dataset = store.publish(
        raw,
        tenant="oci-fixture",
        readers=("worker", "verifier"),
        obligations=("fixture",),
        retain_until=now + args.timeout,
        safety_period=7,
        environment_digest="sha256:" + args.image.split("sha256:")[1],
    )
    manifest = WorkloadManifest(
        {
            "id": descriptor.workload_id,
            "version": descriptor.version,
            "digest": descriptor.digest,
            "params": config,
        },
        {
            "data.txt": {
                "manifest_hash": dataset.manifest_hash,
                "sha256": dataset.content_sha256,
            }
        },
        delivery={
            "version": 2,
            "max_total_bytes": 64 * 1024**2,
            "shard_bytes": 8 * 1024**2,
        },
    )
    (root / "reviewed-manifest.json").write_bytes(manifest.canonical_bytes())
    (root / "island-policy.json").write_text(
        json.dumps(asdict(policy), sort_keys=True, indent=2)
    )
    (inputs / "config.json").write_text(
        json.dumps(config, sort_keys=True, separators=(",", ":"))
    )
    (inputs / "config.json").chmod(0o444)
    capabilities = DockerCapabilities.probe(admitted_provider=True)
    backend = DockerOCIBackend(capabilities, workspace_root=root)
    spec = descriptor.execution_spec(
        input_dir=inputs,
        output_dir=outputs,
        cpus=2,
        memory_mib=4096,
        max_seconds=args.timeout,
    )
    lease = ExecutionLease(
        "oci-fixture-" + root.name,
        1,
        now + args.timeout,
        now + args.timeout,
        True,
        1,
        1,
        architecture=architecture,
        cpus=2,
        memory_mib=4096,
    )
    report = {
        "schema_version": 1,
        "status": "RUNNING",
        "image": args.image,
        "descriptor_digest": descriptor.digest,
        "manifest_content_sha256": manifest.content_hash,
        "authorization": "explicit local execution-lease fixture; no chain authorization proof",
        "physical_hosts": 1,
        "containers": 1,
        "logical_agents": 1,
        "ranks": 2,
        "gpu_devices": [],
        "network": "none; in-container loopback rendezvous",
        "verification": "UNVERIFIED",
        "payment_authorized": False,
        "policy_observation": observation,
        "root": str(root),
    }
    report_path = root / "result.json"

    def save():
        report_path.write_text(json.dumps(report, sort_keys=True, indent=2) + "\n")

    save()
    print("report=" + str(report_path), flush=True)
    try:
        result = backend.run(spec, lease)
        report["execution"] = asdict(result)
        if result.status != "COMPLETED" or result.returncode != 0:
            raise RuntimeError(
                "bounded OCI execution did not complete; inspect operator-owned fixture output"
            )
        actual = json.loads((outputs / "result.json").read_text())
        complete = json.loads((outputs / "checkpoint/COMPLETE.json").read_text())
        if (
            actual["world_size"] != 2
            or actual["nodes"] != 1
            or actual["steps"] != 2
            or actual["verification"] != "UNVERIFIED"
            or complete["rank_ids"] != [0, 1]
            or complete["node_exit_codes"] != [0]
        ):
            raise RuntimeError("global rank completion does not match fixture")
        members = delivery_members(descriptor.workload_id, outputs)
        hashes = {}
        for name, path in members.items():
            value = hashlib.sha256()
            with path.open("rb") as source:
                while part := source.read(64 * 1024):
                    value.update(part)
            hashes[name] = value.hexdigest()
        query = "import json,sqlite3;d=sqlite3.connect('file:/outputs/.control/gang.sqlite?mode=ro',uri=True);print(json.dumps(d.execute('SELECT state FROM training_sessions').fetchall()))"
        command = DOCKER + [
            "run",
            "--rm",
            "--network=none",
            "--read-only",
            "--cpus=1",
            "--memory=128m",
            "--mount",
            f"type=bind,src={outputs},dst=/outputs,readonly",
            "--entrypoint=python",
            args.image,
            "-c",
            query,
        ]
        inspected = subprocess.run(
            command, check=True, capture_output=True, text=True, timeout=15
        )
        journal = json.loads(inspected.stdout)
        if journal != [["complete"]]:
            raise RuntimeError("container-owned .control journal did not commit")
        report.update(
            status="PASS_LOCAL_OCI_EXECUTION",
            application_result=actual,
            completion=complete,
            delivered_sha256=hashes,
            control_journal_states=journal,
            checkpoint_files_host_readable=True,
        )
    except Exception as error:
        report.update(status="FAILED", error_class=type(error).__name__)
        raise
    finally:
        save()
        store.db.close()
        backend.journal.close()
    print(
        json.dumps(
            {
                "status": report["status"],
                "report": str(report_path),
                "image": args.image,
            },
            sort_keys=True,
        )
    )


if __name__ == "__main__":
    main()
