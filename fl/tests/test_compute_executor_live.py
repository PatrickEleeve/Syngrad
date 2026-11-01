"""Opt-in single-host trusted OCI smoke acceptance, never arbitrary user code."""

import json
import os
import subprocess
import threading
import time

import pytest

from flchain_fl.compute import (
    JobSpec,
    LogicalTask,
    ResourceProfile,
    FinalizedAuthorization,
    SQLiteControlPlane,
)
from flchain_fl.compute.scheduler import VerificationObservation
from flchain_fl.compute_artifacts import LocalArtifactStore, digest
from flchain_fl.compute_executor import (
    DockerCapabilities,
    DockerOCIBackend,
    ExecutionLease,
    ExecutionSpec,
)
from flchain_fl.compute_verification import VerificationPolicy, verify_deterministic

pytestmark = pytest.mark.skipif(
    os.environ.get("FLCHAIN_LIVE_DOCKER") != "1",
    reason="opt-in managed local Docker fixture",
)
IMAGE = "alpine@sha256:2e0b81d60597f449baa56dc25d355367869d2dca4cd57e866f1e2b52af3eb55f"


def backend_fixture(tmp_path):
    inputs, outputs = tmp_path / "inputs", tmp_path / "outputs"
    inputs.mkdir(mode=0o755)
    outputs.mkdir(mode=0o777)
    inputs.chmod(0o755)
    outputs.chmod(0o777)
    (inputs / "numbers").write_bytes(b"1 2 3")
    (inputs / "numbers").chmod(0o444)
    capability = DockerCapabilities.probe(admitted_provider=True)
    backend = DockerOCIBackend(capability, workspace_root=tmp_path)
    spec = ExecutionSpec(
        IMAGE,
        (
            "/bin/sh",
            "-c",
            "awk '{for(i=1;i<=NF;i++) s+=$i} END{printf \"%d\",s}' /inputs/numbers > /outputs/result",
        ),
        1,
        64,
        inputs,
        outputs,
        10,
    )
    return spec, backend


def test_live_simulated_chain_authorization_execute_publish_verify_restart(tmp_path):
    spec, backend = backend_fixture(tmp_path)
    now = int(time.time())
    image_hash = IMAGE.split("@", 1)[1]
    job = JobSpec(
        "job",
        "tenant",
        (LogicalTask("unit"),),
        "sum-v1",
        image_hash,
        ("sha256:" + digest(b"1 2 3"),),
        "integer",
        ResourceProfile(1, 64),
        ("island",),
        "identified-trusted-provider",
        10,
        "drain",
        "bounded",
    )
    auth = FinalizedAuthorization(
        "r",
        1,
        "p",
        "island",
        "quote",
        10,
        now + 120,
        "block",
        now,
        True,
        "job",
        "unit",
        job.spec_hash,
        1000,
        900,
    )
    reports = {}
    path = tmp_path / "control.sqlite"
    plane = SQLiteControlPlane(
        path,
        clock=lambda: int(time.time()),
        authorization_reader=lambda _: auth,
        verification_reader=lambda j, u: reports[(j, u)],
    )
    plane.submit_job(job, "request")
    epoch = plane.acquire_coordinator("coordinator", 120)
    plane.authorize_unit("coordinator", epoch, "job", "unit", "r")
    attempt = plane.start_attempt("coordinator", epoch, "job", "unit", 60)
    row = plane.get_job("job")["units"][0]
    lease = ExecutionLease(
        "r",
        auth.generation,
        row["lease_until"],
        auth.submit_until,
        auth.finalized,
        attempt,
        epoch,
    )
    result = backend.run(spec, lease)
    assert result.status == "COMPLETED", result
    store = LocalArtifactStore(tmp_path / "artifacts")
    manifest = store.publish(
        (spec.output_dir / "result").read_bytes(),
        tenant="tenant",
        readers=("verifier",),
        obligations=("payment", "challenge"),
        retain_until=now + 120,
        safety_period=7,
    )
    output_hash = "sha256:" + manifest.manifest_hash
    plane.publish_output(
        "coordinator", epoch, "job", "unit", attempt, auth.generation, output_hash
    )
    policy = VerificationPolicy("sum-v1", image_hash, digest(b"1 2 3"), "1")
    verdict = verify_deterministic(
        policy,
        input_bytes=b"1 2 3",
        output_bytes=store.read(
            manifest.manifest_hash, tenant="tenant", principal="verifier"
        ),
        actual_image_digest=image_hash,
        recompute=lambda b: str(sum(map(int, b.split()))).encode(),
    )
    assert verdict.status == "PASS"
    reports[("job", "unit")] = VerificationObservation(
        "job",
        "unit",
        output_hash,
        "sum-v1",
        "sha256:" + digest(json.dumps(verdict.__dict__, sort_keys=True).encode()),
        "accepted",
    )
    plane.verify_output("coordinator", epoch, "job", "unit")
    plane.close()
    restored = SQLiteControlPlane(
        path, clock=lambda: int(time.time()), authorization_reader=lambda _: auth
    )
    assert restored.get_job("job")["units"][0]["verification"] == "accepted"
    assert not store.cleanup(manifest.manifest_hash, now=now + 10000)
    restored.close()


def test_live_timeout_and_cancel_remove_container(tmp_path):
    from dataclasses import replace

    spec, backend = backend_fixture(tmp_path)
    lease = ExecutionLease("timeout", 0, time.time() + 30, time.time() + 30, True)
    slow = replace(spec, argv=("/bin/sleep", "20"), max_seconds=1)
    assert backend.run(slow, lease).status == "EXPIRED"

    def absent(lease):
        result = subprocess.run(
            [
                "docker",
                "--host=unix:///var/run/docker.sock",
                "container",
                "inspect",
                backend.container_name(lease),
            ],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        assert result.returncode != 0

    absent(lease)
    lease = ExecutionLease("cancel", 0, time.time() + 30, time.time() + 30, True)
    outcomes = []
    thread = threading.Thread(
        target=lambda: outcomes.append(
            backend.run(replace(slow, max_seconds=20), lease)
        )
    )
    thread.start()
    for _ in range(40):
        running = subprocess.run(
            [
                "docker",
                "--host=unix:///var/run/docker.sock",
                "container",
                "inspect",
                backend.container_name(lease),
            ],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        if running.returncode == 0:
            break
        time.sleep(0.1)
    assert backend.cancel(lease).status in ("CANCELLED", "INCONCLUSIVE")
    thread.join(timeout=10)
    assert not thread.is_alive()
    assert backend.cancel(lease).status == "CANCELLED"
    absent(lease)


def test_live_sigkill_executor_independent_supervisor(tmp_path):
    import signal
    import sys

    spec, backend = backend_fixture(tmp_path)
    lease = ExecutionLease("crash", 0, time.time() + 2, time.time() + 2, True)
    code = """
import sys
from pathlib import Path
from flchain_fl.compute_executor import *
root=Path(sys.argv[1])
backend=DockerOCIBackend(DockerCapabilities.probe(admitted_provider=True),workspace_root=root)
lease=ExecutionLease('crash',0,float(sys.argv[2]),float(sys.argv[2]),True)
spec=ExecutionSpec(sys.argv[3],('/bin/sh','-c','printf checkpoint > /outputs/checkpoint; sleep 20'),1,64,root/'inputs',root/'outputs',20)
backend.run(spec,lease)
"""
    process = subprocess.Popen(
        [sys.executable, "-c", code, str(tmp_path), str(lease.expires_at), IMAGE]
    )
    try:
        for _ in range(40):
            if (spec.output_dir / "checkpoint").exists():
                break
            time.sleep(0.05)
        assert (spec.output_dir / "checkpoint").read_bytes() == b"checkpoint"
        os.kill(process.pid, signal.SIGKILL)
        process.wait(timeout=5)
        while time.time() < lease.expires_at:
            time.sleep(0.05)
        # A fresh independently launched supervisor reconciles the daemon after
        # the worker was killed; persisted output/checkpoint is untouched.
        subprocess.run(
            [
                sys.executable,
                "-m",
                "flchain_fl.compute_executor",
                str(tmp_path),
                "--once",
            ],
            check=True,
            timeout=15,
        )
        assert (spec.output_dir / "checkpoint").read_bytes() == b"checkpoint"
        state = backend.journal.execute(
            "SELECT state FROM executions WHERE name=?",
            (backend.container_name(lease),),
        ).fetchone()
        assert state == ("expired",)
    finally:
        if process.poll() is None:
            process.kill()
        backend.cancel(lease)
