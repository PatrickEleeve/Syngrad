"""Native supervisor/fence tests; subprocess fixtures do not claim GPU work."""

import os
from pathlib import Path
import sqlite3
import subprocess
import sys
import time

import pytest
from flchain_fl import compute_cuda_reference as native

GPU = "GPU-9fd26de2-4395-06e2-79ad-5617aba4597c"


@pytest.fixture
def reference(tmp_path):
    if not hasattr(os, "pidfd_open"):
        pytest.skip("Linux pidfd supervision required")
    return native.CUDAReference(sys.executable, GPU, str(tmp_path))


@pytest.fixture
def corpus():
    return (
        Path(__file__).parents[1] / "examples/compute-workloads/train.txt"
    ).read_bytes()


def rows(reference):
    with sqlite3.connect(
        Path(reference.workspace_root) / ".execution-journal.sqlite"
    ) as db:
        return db.execute("SELECT uuid,name FROM gpu_allocations").fetchall()


def test_existing_worker_allocation_cannot_be_expired_or_replaced(
    reference, corpus, tmp_path, monkeypatch
):
    db = reference._database()
    db.execute("INSERT INTO gpu_allocations VALUES(?,?,?)", (GPU, "existing-worker", 0))
    db.commit()
    db.close()
    monkeypatch.setattr(
        native.subprocess, "Popen", lambda *a, **k: pytest.fail("occupied GPU launched")
    )
    with pytest.raises(sqlite3.IntegrityError):
        reference.replay(corpus, tmp_path, timeout=1)
    assert rows(reference) == [(GPU, "existing-worker")]


def test_recovery_never_releases_new_owner_or_unknown_launch(reference):
    db = reference._database()
    db.execute(
        "INSERT INTO gpu_allocations VALUES(?,?,?)",
        (GPU, "new-owner", time.time() + 10),
    )
    db.execute(
        "INSERT INTO cuda_references VALUES(?,?,?,?,?,?,?)",
        ("old-owner", 2147483647, "0", 2147483647, "0", 0, native._boot()),
    )
    db.commit()
    db.close()
    reference.recover()
    assert rows(reference) == [(GPU, "new-owner")]
    db = reference._database()
    db.execute("UPDATE gpu_allocations SET name='unknown-owner'")
    db.execute(
        "INSERT INTO cuda_references VALUES(?,?,?,?,?,?,?)",
        ("unknown-owner", 2147483647, "0", 0, None, 0, native._boot()),
    )
    db.commit()
    db.close()
    reference.recover()
    assert rows(reference) == [(GPU, "unknown-owner")]


def test_timeout_stops_real_fixture_process_before_releasing_gpu(
    reference, corpus, tmp_path, monkeypatch
):
    original = subprocess.Popen
    children = []

    def launch(command, **options):
        assert "-I" in command and "CUDA_VISIBLE_DEVICES" in options["env"]
        assert "SHOULD_NOT_LEAK" not in options["env"]
        child = original(
            [sys.executable, "-c", "import time;time.sleep(30)"], **options
        )
        children.append(child)
        return child

    monkeypatch.setenv("SHOULD_NOT_LEAK", "operator-secret")
    monkeypatch.setattr(native.subprocess, "Popen", launch)
    with pytest.raises(TimeoutError):
        reference.replay(corpus, tmp_path, timeout=0.2)
    assert children[0].poll() is not None
    assert rows(reference) == []


def test_transient_exec_telemetry_gap_is_retried_but_not_ignored(
    reference, corpus, tmp_path, monkeypatch
):
    original = subprocess.Popen
    read = Path.read_text
    calls = [0]

    def telemetry(path, *args, **kwargs):
        if str(path).startswith("/proc/") and path.name == "status" and calls[0] < 2:
            calls[0] += 1
            return "State:\tR\n"
        return read(path, *args, **kwargs)

    def launch(command, **options):
        # Explicit supervisor fixture: these are not acceptable tensor artifacts.
        code = "from pathlib import Path;import time;time.sleep(.3);p=Path('output');p.mkdir();(p/'checkpoint.pt').write_bytes(b'fixture');(p/'result.json').write_text('{}')"
        return original([sys.executable, "-c", code], **options)

    monkeypatch.setattr(Path, "read_text", telemetry)
    monkeypatch.setattr(native.subprocess, "Popen", launch)
    reference.replay(corpus, tmp_path, timeout=3)
    assert calls[0] == 2 and rows(reference) == []


def test_rss_guard_stops_reference_and_releases_only_after_exit(
    reference, corpus, tmp_path, monkeypatch
):
    original = subprocess.Popen
    monkeypatch.setattr(native, "HOST_RSS_BYTES", 1)
    monkeypatch.setattr(
        native.subprocess,
        "Popen",
        lambda command, **options: original(
            [sys.executable, "-c", "import time;time.sleep(30)"], **options
        ),
    )
    with pytest.raises(MemoryError):
        reference.replay(corpus, tmp_path, timeout=3)
    assert rows(reference) == []


def test_cpu_installation_cannot_silently_supply_cuda_reference(
    reference, corpus, tmp_path
):
    torch = pytest.importorskip("torch")
    if torch.version.cuda is not None:
        pytest.skip("requires the CPU-only comparison installation")
    with pytest.raises(RuntimeError, match="reviewed PyTorch"):
        reference.replay(corpus, tmp_path, timeout=20)
    assert rows(reference) == []


def test_docker_reaper_cannot_release_expired_native_gpu_ownership(reference):
    from types import SimpleNamespace
    from flchain_fl.compute_executor import DockerCapabilities, DockerOCIBackend

    calls = []

    def docker(command, **options):
        calls.append(command)
        assert "ps" in command, (
            "native ownership must never be cancelled through Docker"
        )
        return SimpleNamespace(returncode=0, stdout="")

    backend = DockerOCIBackend(
        DockerCapabilities(True, True, True, True),
        workspace_root=Path(reference.workspace_root),
        runner=docker,
    )
    owner = "cuda-reference-" + "a" * 32
    with backend.journal:
        backend.journal.execute(
            "INSERT INTO gpu_allocations VALUES(?,?,?)", (GPU, owner, 0)
        )
    backend.reap_expired()
    assert rows(reference) == [(GPU, owner)]
    assert backend._cancel_name(owner).status == "INCONCLUSIVE"
    assert len(calls) == 1
    backend.journal.close()


def test_float_timeout_converted_to_positive_integer_arg(
    reference, corpus, tmp_path, monkeypatch
):
    original = subprocess.Popen
    captured = {}

    def launch(command, **options):
        captured["timeout_arg"] = command[-1]
        captured["env"] = options["env"]
        code = "from pathlib import Path;p=Path('output');p.mkdir();(p/'checkpoint.pt').write_bytes(b'fixture');(p/'result.json').write_text('{}')"
        return original([sys.executable, "-c", code], **options)

    monkeypatch.setattr(native.subprocess, "Popen", launch)
    reference.replay(corpus, tmp_path, timeout=0.25)
    assert captured["timeout_arg"] == "1"
    assert int(captured["timeout_arg"]) == 1
    assert captured["env"]["CUBLAS_WORKSPACE_CONFIG"] == ":4096:8"
