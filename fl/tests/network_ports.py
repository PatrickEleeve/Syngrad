"""Process-scoped rendezvous reservations for concurrent native Linux CI tests.

A port selected with bind(..., 0) is immediately returned to the ephemeral
client pool when closed. In reverse-start tests rank zero has not listened yet,
so another outgoing connection can occupy that port. Use non-ephemeral ports
and advisory reservations shared by processes using the same runner account instead.
"""

import fcntl
import os
from pathlib import Path
import socket

# Keep reservations until process exit. Python file descriptors are close-on-exec,
# so torchrun children do not prolong the reservations after pytest exits.
_reservations = []


def ephemeral_range():
    source = Path("/proc/sys/net/ipv4/ip_local_port_range")
    if source.exists():
        low, high = map(int, source.read_text().split())
        return low, high
    return 49152, 65535  # Darwin; native Windows gang tests are unsupported.


def reserved_rendezvous_port():
    low, high = ephemeral_range()
    root = Path("/tmp") / f"flchain-test-ports-{os.getuid()}"
    root.mkdir(mode=0o700, exist_ok=True)
    for port in range(10240, 49152):
        if low <= port <= high:
            continue
        reservation = (root / str(port)).open("a+b")
        try:
            fcntl.flock(reservation, fcntl.LOCK_EX | fcntl.LOCK_NB)
            with socket.socket() as probe:
                probe.bind(("127.0.0.1", port))
        except OSError:
            reservation.close()
            continue
        _reservations.append(reservation)
        return port
    raise RuntimeError("no reservable non-ephemeral rendezvous test port")
