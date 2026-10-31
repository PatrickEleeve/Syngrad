"""Actual localhost torchrun agents; no physical multi-host/GPU qualification."""

from dataclasses import replace
import hashlib
import json
import os
from pathlib import Path
import signal
import socket
import subprocess
import sys
import threading
import time

import pytest

from flchain_fl.compute_distributed import (
    GangFailure,
    GangSessionStore,
    IslandTrainingPolicy,
    LocalGangTransport,
    LocalNodeProcess,
    run_distributed,
    validate_distributed_params,
)


def free_port():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def fixture(tmp_path, steps=2, timeout=45):
    root = tmp_path / "inputs"
    root.mkdir(exist_ok=True)
    raw = b"abcdefghijklmnop" * 8
    (root / "data.txt").write_bytes(raw)
    config = {
        "workload": "byte-lm-ddp-train-v1",
        "device": "cpu",
        "dataset": {"name": "data.txt", "sha256": hashlib.sha256(raw).hexdigest()},
        "model": {"context": 4, "width": 8, "heads": 2, "layers": 1, "seed": 7},
        "training": {
            "steps": steps,
            "batch_size": 2,
            "learning_rate": 0.01,
            "max_grad_norm": 1.0,
        },
        "distributed": {
            "nodes": 2,
            "ranks_per_node": 1,
            "world_size": 2,
            "backend": "gloo",
            "parallelism": "ddp",
            "timeout_seconds": timeout,
        },
    }
    now = int(time.time())
    policy = IslandTrainingPolicy(
        "island",
        ("node-a", "node-b"),
        ("island", "island"),
        "qualified-local-gang",
        now + 300,
        now,
        300,
        0.1,
        10000,
        "a" * 64,
        rendezvous_port=free_port(),
    )
    return root, config, policy


def test_real_two_node_gloo_training_resume_globally_consistent(tmp_path):
    torch = pytest.importorskip("torch")
    root, config, policy = fixture(tmp_path, steps=5)
    first = run_distributed(config, root, tmp_path / "first", policy)
    checkpoint = tmp_path / "first/checkpoint/checkpoint.pt"
    resume = json.loads(json.dumps(config))
    resume["training"]["steps"] = 7
    (root / "resume.pt").write_bytes(checkpoint.read_bytes())
    resume["resume"] = {
        "name": "resume.pt",
        "sha256": hashlib.sha256(checkpoint.read_bytes()).hexdigest(),
    }
    resumed = run_distributed(
        resume, root, tmp_path / "resumed", replace(policy, rendezvous_port=free_port())
    )
    full = json.loads(json.dumps(config))
    full["training"]["steps"] = 12
    complete = run_distributed(
        full, root, tmp_path / "full", replace(policy, rendezvous_port=free_port())
    )
    actual = torch.load(
        tmp_path / "resumed/checkpoint/checkpoint.pt", weights_only=True
    )
    expected = torch.load(tmp_path / "full/checkpoint/checkpoint.pt", weights_only=True)
    assert (
        first["world_size"] == 2
        and first["nodes"] == 2
        and first["verification"] == "UNVERIFIED"
    )
    assert resumed["steps"] == complete["steps"] == 12
    assert actual["identity"] == expected["identity"]
    assert actual["completion"]["rank_ids"] == [0, 1] and actual["completion"][
        "node_exit_codes"
    ] == [0, 0]
    assert actual["state"]["scheduler"] == expected["state"]["scheduler"]
    for name, value in expected["state"]["model"].items():
        assert torch.equal(actual["state"]["model"][name], value)
    for rank in range(2):
        a, b = actual["state"]["ranks"][rank], expected["state"]["ranks"][rank]
        assert (a["rank"], a["world_size"], a["epoch"], a["cursor"], a["step"]) == (
            b["rank"],
            b["world_size"],
            b["epoch"],
            b["cursor"],
            b["step"],
        )
        assert (
            torch.equal(a["cpu_rng"], b["cpu_rng"])
            and a["python_rng"] == b["python_rng"]
        )
    # An unfinished raw candidate is never accepted as a resumable checkpoint.
    raw = tmp_path / "first/checkpoint/training.pt"
    (root / "incomplete.pt").write_bytes(raw.read_bytes())
    bad = json.loads(json.dumps(resume))
    bad["resume"] = {
        "name": "incomplete.pt",
        "sha256": hashlib.sha256(raw.read_bytes()).hexdigest(),
    }
    with pytest.raises(ValueError, match="binding mismatch"):
        run_distributed(
            bad,
            root,
            tmp_path / "incomplete",
            replace(policy, rendezvous_port=free_port()),
        )
    # Restoring a different rank/world placement is not implicit resharding.
    bad = json.loads(json.dumps(resume))
    bad["distributed"].update(nodes=1, ranks_per_node=2)
    with pytest.raises(ValueError, match="binding mismatch"):
        run_distributed(
            bad,
            root,
            tmp_path / "reshard",
            replace(
                policy,
                node_ids=("node-a",),
                node_islands=("island",),
                rendezvous_port=free_port(),
            ),
        )


@pytest.mark.parametrize(
    "change",
    [
        {"node_islands": ("island", "WAN")},
        {"measured_at": 0},
        {"rtt_ms": 50},
        {"bandwidth_mbps": 1},
        {"rendezvous_address": "8.8.8.8"},
        {"gang_expires_at": 1},
    ],
)
def test_topology_never_silently_falls_back_to_wan(tmp_path, change):
    root, config, policy = fixture(tmp_path)
    with pytest.raises((ValueError, PermissionError)):
        replace(policy, **change).validate(nodes=2, now=int(time.time()))


def test_cuda_partition_and_fsdp_cpu_are_explicitly_rejected(tmp_path):
    _, config, policy = fixture(tmp_path)
    config["device"] = "cuda"
    config["distributed"]["backend"] = "nccl"
    with pytest.raises(ValueError, match="partition"):
        policy.rank_bindings(config)
    gpu = "GPU-00000000-0000-0000-0000-000000000001"
    with pytest.raises(ValueError, match="disjoint"):
        replace(policy, node_gpu_devices=((gpu,), (gpu,))).rank_bindings(config)
    other = "GPU-00000000-0000-0000-0000-000000000002"
    binding = replace(policy, node_gpu_devices=((gpu,), (other,))).rank_bindings(config)
    assert binding[0]["gpu_uuid"] == gpu and binding[1]["gpu_uuid"] == other
    config["device"] = "cpu"
    config["workload"] = "byte-lm-fsdp-train-v1"
    config["distributed"].update(backend="gloo", parallelism="fsdp")
    with pytest.raises(ValueError, match="CUDA"):
        validate_distributed_params(config)


class RankSignalTransport(LocalGangTransport):
    def __init__(self, kind):
        self.handles = []
        self.kind = kind
        self.signaled = threading.Event()
        self.error = None

    def start(self, *args):
        handle = super().start(*args)
        self.handles.append(handle)
        if len(self.handles) == 2:

            def act():
                deadline = time.monotonic() + 15
                while time.monotonic() < deadline:
                    self.handles[0]._refresh()
                    children = []
                    for pid in self.handles[0].descendants:
                        try:
                            args = (
                                Path(f"/proc/{pid}/cmdline").read_bytes().split(b"\0")
                            )
                        except OSError:
                            continue
                        if (
                            b"flchain_fl.compute_distributed" in args
                            and b"torch.distributed.run" not in args
                        ):
                            children.append(pid)
                    if children:
                        os.kill(children[0], self.kind)
                        self.signaled.set()
                        return
                    time.sleep(0.01)
                self.error = "rank never appeared"

            threading.Thread(target=act, daemon=True).start()
        return handle


@pytest.mark.parametrize(
    "kind,exception", [(signal.SIGKILL, GangFailure), (signal.SIGSTOP, TimeoutError)]
)
def test_actual_rank_failure_or_timeout_terminates_entire_gang(
    tmp_path, kind, exception
):
    pytest.importorskip("torch")
    root, config, policy = fixture(tmp_path, steps=10000, timeout=12)
    transport = RankSignalTransport(kind)
    with pytest.raises(exception):
        run_distributed(config, root, tmp_path / "failed", policy, transport=transport)
    assert transport.signaled.is_set(), transport.error
    assert not (tmp_path / "failed/checkpoint").exists()
    assert not (tmp_path / "failed/result.json").exists()
    assert all(handle.poll() is not None for handle in transport.handles)
    reports = list((tmp_path / "failed/.control/diagnostics").glob("*/failure.json"))
    assert len(reports) == 1
    report = json.loads(reports[0].read_text())
    assert report["error"] == exception.__name__ and len(report["agents"]) == len(
        policy.node_ids
    )
    assert list(reports[0].parent.glob("node-*.log"))
    journal = GangSessionStore(tmp_path / "failed/.control/gang.sqlite")
    assert journal.db.execute("SELECT COUNT(*) FROM training_nodes").fetchone()[0] == 0


class CorruptCandidate(LocalGangTransport):
    def collect(self, node, stage):
        (stage / "rank-1.pt").chmod(0o600)
        (stage / "rank-1.pt").write_bytes(b"incomplete")


def test_real_completed_ranks_do_not_publish_corrupt_or_mixed_checkpoint(tmp_path):
    pytest.importorskip("torch")
    root, config, policy = fixture(tmp_path)
    with pytest.raises(ValueError, match="integrity"):
        run_distributed(
            config, root, tmp_path / "corrupt", policy, transport=CorruptCandidate()
        )
    assert not (tmp_path / "corrupt/checkpoint").exists()


def test_shared_session_fence_and_recovery_requires_confirmed_stop(tmp_path):
    _, config, policy = fixture(tmp_path)
    journal = GangSessionStore(tmp_path / "shared.sqlite")
    session = "1" * 32
    epoch = journal.acquire(policy, session)
    with pytest.raises(PermissionError):
        journal.acquire(policy, "2" * 32)
    with pytest.raises(PermissionError):
        journal.fence(policy, session, epoch + 1, int(time.time()))
    # A durable launch intent without a backend PID cannot be expired away.
    journal.launch_intent(session, "node-a")
    with pytest.raises(PermissionError, match="stop proof"):
        journal.recover_expired(
            policy.gang_id, LocalGangTransport(), now=policy.gang_expires_at + 1
        )
    assert journal.db.execute("SELECT COUNT(*) FROM training_nodes").fetchone()[0] == 2


def test_recovery_closes_fork_before_journal_refresh_window(tmp_path):
    _, config, policy = fixture(tmp_path)
    journal = GangSessionStore(tmp_path / "recovery.sqlite")
    session = "3" * 32
    journal.acquire(policy, session)
    journal.launch_intent(session, "node-a")
    # Trusted fixture fork obtains a new session after the last stored snapshot.
    # Its argv carries the exact reviewed module/session marker, as torchrun does.
    parent = subprocess.Popen(
        [sys.executable, "-c", "import time;time.sleep(60)"], start_new_session=True
    )
    handle = LocalNodeProcess(parent, session)
    journal.record_agent(session, "node-a", handle)
    child = subprocess.Popen(
        [
            sys.executable,
            "-c",
            "import time;time.sleep(60)",
            "flchain_fl.compute_distributed",
            "--session",
            session,
        ],
        start_new_session=True,
    )
    try:
        parent.kill()
        parent.wait(timeout=5)
        assert child.poll() is None
        assert journal.recover_expired(
            policy.gang_id, LocalGangTransport(), now=policy.gang_expires_at + 1
        )
        child.wait(timeout=5)
        assert (
            journal.db.execute("SELECT COUNT(*) FROM training_nodes").fetchone()[0] == 0
        )
    finally:
        for process in (parent, child):
            if process.poll() is None:
                process.kill()
            process.wait(timeout=5)


def test_nonzero_agent_exit_is_not_a_stop_proof_for_surviving_rank(tmp_path):
    from flchain_fl.compute_distributed import _terminate_group

    session = "4" * 32
    parent = subprocess.Popen(
        [sys.executable, "-c", "import time;time.sleep(60)"], start_new_session=True
    )
    rank = subprocess.Popen(
        [
            sys.executable,
            "-c",
            "import time;time.sleep(60)",
            "flchain_fl.compute_distributed",
            "--session",
            session,
        ],
        start_new_session=True,
    )
    handle = LocalNodeProcess(parent, session)
    try:
        handle._refresh()
        parent.kill()
        parent.wait(timeout=5)
        assert handle.failure_code() != 0
        assert handle.poll() is None

        class NoStop:
            def terminate(self):
                pass

            def kill(self):
                pass

            def wait(self, timeout=None):
                raise subprocess.TimeoutExpired("unconfirmed", timeout)

            def poll(self):
                return handle.poll()

        with pytest.raises(GangFailure, match="stop unconfirmed"):
            _terminate_group([NoStop()])
    finally:
        handle.kill()
        handle.wait(timeout=5)
        rank.wait(timeout=5)
