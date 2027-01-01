"""Operator-configured CUDA reference for one fixed, installed training program.

The GPU process never receives or decodes submitted checkpoints. Untrusted tensor
decoding remains in the existing address-space-limited CPU comparison process.
"""

from __future__ import annotations

from dataclasses import dataclass
from contextlib import closing
import ctypes
import math
import os
from pathlib import Path
import re
import shutil
import signal
import sqlite3
import subprocess
import time
import threading
import uuid
import tempfile

HOST_RSS_BYTES = 4 * 1024**3
GPU_ALLOCATOR_BYTES = 2 * 1024**3


def _start(pid):
    try:
        return Path(f"/proc/{pid}/stat").read_text().rsplit(")", 1)[1].split()[19]
    except FileNotFoundError:
        return None


def _boot():
    return Path("/proc/sys/kernel/random/boot_id").read_text().strip()


@dataclass(frozen=True)
class CUDAReference:
    """Trusted service configuration, never obtained from a JobSpec or output."""

    python: str
    gpu_uuid: str
    workspace_root: str

    def __post_init__(self):
        executable = Path(self.python)
        root = Path(self.workspace_root)
        if not executable.is_absolute() or not os.access(executable, os.X_OK):
            raise ValueError("absolute installed CUDA Python interpreter required")
        if not re.fullmatch(
            r"GPU-[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}", self.gpu_uuid
        ):
            raise ValueError("one explicit physical GPU UUID required")
        if not root.is_absolute() or root == Path("/") or root.resolve() != root:
            raise ValueError("canonical shared host executor root required")
        if not Path("/proc/self/stat").is_file():
            raise ValueError("native CUDA reference requires Linux process supervision")
        if not hasattr(os, "pidfd_open") or not hasattr(signal, "pidfd_send_signal"):
            raise ValueError("CUDA reference requires Linux pidfd supervision")
        root.mkdir(parents=True, exist_ok=True, mode=0o700)

    def _database(self):
        root = Path(self.workspace_root)
        path = root / ".execution-journal.sqlite"
        if path.is_symlink():
            raise ValueError("executor journal cannot be a symlink")
        db = sqlite3.connect(path, timeout=1)
        # Exactly the ledger used by DockerOCIBackend. Never expire GPU ownership
        # just because a deadline passed; release only after confirmed termination.
        try:
            db.execute(
                "CREATE TABLE IF NOT EXISTS gpu_allocations(uuid TEXT PRIMARY KEY,name TEXT NOT NULL,deadline REAL NOT NULL)"
            )
            db.execute(
                "CREATE TABLE IF NOT EXISTS cuda_references(name TEXT PRIMARY KEY,parent_pid INTEGER,parent_start TEXT,child_pid INTEGER,child_start TEXT,deadline REAL NOT NULL,boot_id TEXT NOT NULL)"
            )
            db.commit()
        except BaseException:
            db.close()
            raise
        return db

    def recover(self):
        """Reap only this runner's identified processes; uncertainty keeps fences."""
        with closing(self._database()) as db, db:
            rows = db.execute(
                "SELECT name,parent_pid,parent_start,child_pid,child_start,deadline,boot_id FROM cuda_references LIMIT 128"
            ).fetchall()
            budget = time.monotonic() + 5
            for name, parent, parent_start, child, child_start, deadline, boot in rows:
                if time.monotonic() >= budget:
                    break
                if boot == _boot():
                    if _start(parent) == parent_start and time.time() < deadline:
                        continue
                    # A launch intent without an identified child is deliberately
                    # retained for operator investigation, not guessed expired.
                    if not child or not child_start:
                        continue
                    if _start(child) == child_start:
                        # Open a stable kernel process handle before rechecking
                        # identity; PID reuse cannot redirect the kill elsewhere.
                        try:
                            fd = os.pidfd_open(child)
                        except ProcessLookupError:
                            fd = None
                        if fd is not None:
                            try:
                                if _start(child) != child_start:
                                    continue
                                signal.pidfd_send_signal(fd, signal.SIGKILL)
                            except ProcessLookupError:
                                pass
                            finally:
                                os.close(fd)
                        while (
                            _start(child) == child_start and time.monotonic() < budget
                        ):
                            time.sleep(0.05)
                        if _start(child) == child_start:
                            continue
                # Different boot or confirmed vanished/reused PID: the recorded
                # execution cannot still own a CUDA context. Never touch a new
                # allocation with a different owner, even on the same UUID.
                db.execute("DELETE FROM gpu_allocations WHERE name=?", (name,))
                db.execute("DELETE FROM cuda_references WHERE name=?", (name,))

    def replay(self, raw, destination, *, timeout):
        """Execute trusted fixed code, with no worker state or ambient credentials."""
        from .compute_training_verifier import DATASET_SHA256
        import hashlib

        if len(raw) != 149 or hashlib.sha256(raw).hexdigest() != DATASET_SHA256:
            raise ValueError("fixed bound reference input required")
        root = Path(self.workspace_root)
        self.recover()
        owner = "cuda-reference-" + uuid.uuid4().hex
        db = self._database()
        work = None
        try:
            work = Path(tempfile.mkdtemp(prefix=owner + "-", dir=root))
            (work / "inputs").mkdir(mode=0o700)
            (work / "inputs/train.txt").write_bytes(raw)
        except BaseException:
            db.close()
            if work is not None:
                shutil.rmtree(work)
            raise
        if (
            type(timeout) not in (int, float)
            or not math.isfinite(timeout)
            or timeout <= 0
        ):
            raise ValueError("positive finite timeout required")
        cpu_seconds = max(1, int(math.ceil(timeout)))
        deadline = time.time() + timeout
        process = None
        process_fd = None
        claimed = False
        terminated = True
        try:
            db.execute("BEGIN IMMEDIATE")
            db.execute(
                "INSERT INTO gpu_allocations VALUES(?,?,?)",
                (self.gpu_uuid, owner, deadline),
            )
            db.execute(
                "INSERT INTO cuda_references VALUES(?,?,?,?,?,?,?)",
                (owner, os.getpid(), _start(os.getpid()), 0, None, deadline, _boot()),
            )
            db.commit()
            claimed = True
            # -I excludes user site/PYTHONPATH. Only this installed package's
            # trusted root is prepended, not submitted paths or executable text.
            package = str(Path(__file__).resolve().parents[1])
            bootstrap = (
                "import sys;sys.path.insert(0," + repr(package) + ");"
                "from flchain_fl.compute_cuda_reference import _reference_main;"
                "_reference_main()"
            )
            environment = {
                "PATH": "/usr/lib/wsl/lib:/usr/local/bin:/usr/bin:/bin",
                "HOME": str(work),
                "TMPDIR": str(work),
                "OMP_NUM_THREADS": "1",
                "MKL_NUM_THREADS": "1",
                "OPENBLAS_NUM_THREADS": "1",
                "PYTHONDONTWRITEBYTECODE": "1",
                "CUDA_VISIBLE_DEVICES": self.gpu_uuid,
                "CUBLAS_WORKSPACE_CONFIG": ":4096:8",
            }
            with (work / "stderr.log").open("wb") as errors:
                process = subprocess.Popen(
                    [
                        self.python,
                        "-I",
                        "-c",
                        bootstrap,
                        str(os.getpid()),
                        str(threading.get_native_id()),
                        str(work),
                        str(cpu_seconds),
                    ],
                    cwd=work,
                    env=environment,
                    start_new_session=True,
                    stdin=subprocess.DEVNULL,
                    stdout=subprocess.DEVNULL,
                    stderr=errors,
                )
                terminated = False
                process_fd = os.pidfd_open(process.pid)
                db.execute(
                    "UPDATE cuda_references SET child_pid=?,child_start=? WHERE name=?",
                    (process.pid, _start(process.pid), owner),
                )
                db.commit()
                stop = time.monotonic() + timeout
                missing_since = None
                while process.poll() is None:
                    if time.monotonic() >= stop:
                        raise TimeoutError("CUDA reference deadline reached")
                    try:
                        status = Path(f"/proc/{process.pid}/status").read_text()
                        rss = next(
                            int(line.split()[1]) * 1024
                            for line in status.splitlines()
                            if line.startswith("VmRSS:")
                        )
                        missing_since = None
                        if rss > HOST_RSS_BYTES:
                            raise MemoryError(
                                "trusted CUDA reference RSS guard reached"
                            )
                    except (FileNotFoundError, StopIteration):
                        if process.poll() is None:
                            # Linux can transiently expose no mm/VmRSS during
                            # exec/exit. A bounded retry avoids misclassifying
                            # that race; persistent missing telemetry abstains.
                            now = time.monotonic()
                            if missing_since is None:
                                missing_since = now
                            elif now - missing_since > 1:
                                raise RuntimeError(
                                    "CUDA reference supervision unavailable"
                                )
                    time.sleep(0.05)
                terminated = True
                if process.returncode != 0:
                    detail = (
                        (work / "stderr.log")
                        .read_bytes()[-2048:]
                        .decode("utf-8", errors="replace")
                    )
                    raise RuntimeError(
                        "reviewed CUDA reference runtime unavailable: " + detail
                    )
            for name in ("checkpoint.pt", "result.json"):
                source = work / "output" / name
                limit = 128 * 1024**2 if name == "checkpoint.pt" else 8192
                if (
                    source.is_symlink()
                    or not source.is_file()
                    or source.stat().st_size > limit
                ):
                    raise ValueError("bounded reference output unavailable")
                shutil.copyfile(source, Path(destination) / name)
        finally:
            if process is not None and process.poll() is None:
                try:
                    if process_fd is None:
                        raise RuntimeError("reference process identity unavailable")
                    signal.pidfd_send_signal(process_fd, signal.SIGKILL)
                    process.wait(timeout=5)
                    terminated = True
                except (OSError, RuntimeError, subprocess.TimeoutExpired):
                    terminated = False
            elif process is not None:
                terminated = True
            if claimed and terminated:
                with db:
                    db.execute("DELETE FROM gpu_allocations WHERE name=?", (owner,))
                    db.execute("DELETE FROM cuda_references WHERE name=?", (owner,))
            db.close()
            if process_fd is not None:
                os.close(process_fd)
            if terminated:
                shutil.rmtree(work)
            # On unconfirmed termination/crash, preserve ownership and work.
            # Never delete the shared journal to make a subsequent replay run.


def _reference_main():
    """Trusted fixed training only; no submitted result/checkpoint argument."""
    import resource
    import sys

    raw_seconds = float(sys.argv[4])
    if not math.isfinite(raw_seconds) or raw_seconds <= 0:
        raise ValueError("positive finite timeout required")
    parent, thread, work, seconds = (
        int(sys.argv[1]),
        int(sys.argv[2]),
        Path(sys.argv[3]),
        max(1, int(math.ceil(raw_seconds))),
    )
    # Install the death signal before importing Torch; close the parent-death
    # race by checking ppid after prctl. No preexec_fn in a threaded coordinator.
    if ctypes.CDLL(None, use_errno=True).prctl(1, signal.SIGKILL, 0, 0, 0) != 0:
        raise RuntimeError("parent-death supervision unavailable")
    if os.getppid() != parent or not Path(f"/proc/{parent}/task/{thread}").is_dir():
        raise RuntimeError("reference owner exited before launch")
    resource.setrlimit(resource.RLIMIT_CPU, (seconds, seconds))
    resource.setrlimit(resource.RLIMIT_FSIZE, (128 * 1024**2, 128 * 1024**2))
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    os.umask(0o077)
    import torch
    from .compute_training_verifier import DATASET_SHA256, MODEL, TRAINING
    from .compute_workloads import run_builtin

    if (
        torch.__version__ != "2.10.0+cu128"
        or torch.version.cuda != "12.8"
        or not torch.cuda.is_available()
    ):
        raise RuntimeError("reference requires reviewed PyTorch 2.10.0+cu128 profile")
    if torch.cuda.device_count() != 1 or torch.cuda.get_device_capability(0) != (8, 6):
        raise RuntimeError("reference requires one selected sm86 GPU")
    total = torch.cuda.get_device_properties(0).total_memory
    if total < 4 * 1024**3:
        raise RuntimeError("reference GPU capacity unavailable")
    torch.use_deterministic_algorithms(True)
    torch.backends.cudnn.deterministic = True
    torch.backends.cudnn.benchmark = False
    torch.backends.cuda.matmul.allow_tf32 = False
    torch.backends.cudnn.allow_tf32 = False
    torch.cuda.set_per_process_memory_fraction(GPU_ALLOCATOR_BYTES / total, 0)
    config = {
        "workload": "byte-lm-train-v1",
        "device": "cuda",
        "dataset": {"name": "train.txt", "sha256": DATASET_SHA256},
        "model": dict(MODEL),
        "training": dict(TRAINING),
    }
    run_builtin(config, work / "inputs", work / "output")
    torch.cuda.synchronize()
