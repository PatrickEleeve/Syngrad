"""Cross-process test-port reservations, independent of torchrun timing."""

import os
from pathlib import Path
import subprocess
import sys

from network_ports import ephemeral_range, reserved_rendezvous_port


def test_test_ports_avoid_ephemeral_clients_and_each_other():
    low, high = ephemeral_range()
    first, second = reserved_rendezvous_port(), reserved_rendezvous_port()
    assert first != second
    assert all(not low <= port <= high for port in (first, second))


def test_independent_test_process_cannot_take_live_reservation():
    env = dict(os.environ, PYTHONPATH=str(Path(__file__).parent))
    child = subprocess.Popen(
        [
            sys.executable,
            "-c",
            "from network_ports import reserved_rendezvous_port; import sys; print(reserved_rendezvous_port(),flush=True); sys.stdin.read()",
        ],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        env=env,
        text=True,
    )
    try:
        first = int(child.stdout.readline())
        second = reserved_rendezvous_port()
        assert first != second
    finally:
        child.communicate("", timeout=10)
        assert child.returncode == 0
