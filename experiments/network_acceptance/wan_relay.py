#!/usr/bin/env python3
"""Operator-only opaque TCP fault relay. No TLS keys or task API on this host."""

import argparse
import json
import selectors
import signal
import socket
import socketserver
import threading
import time


VALID_MODES = frozenset({"once", "always", "stale-fence"})


def relay(bind, target, peer, mode, record):
    if mode not in VALID_MODES:
        raise ValueError(f"unsupported relay mode: {mode!r}")
    lock = threading.Lock()
    cuts = [0]

    class Handler(socketserver.BaseRequestHandler):
        def handle(self):
            if self.client_address[0] != peer:
                return
            self.request.settimeout(10)
            downstream = 0
            with (
                socket.create_connection(target, timeout=10) as upstream,
                selectors.DefaultSelector() as selector,
            ):
                upstream.settimeout(10)
                selector.register(self.request, selectors.EVENT_READ, upstream)
                selector.register(upstream, selectors.EVENT_READ, self.request)
                deadline = time.monotonic() + 120
                try:
                    while time.monotonic() < deadline:
                        for key, _ in selector.select(0.1):
                            data = key.fileobj.recv(4096)
                            if not data:
                                return
                            if key.fileobj is upstream:
                                downstream += len(data)
                                with lock:
                                    should_cut = mode == "always" or (
                                        mode in {"once", "stale-fence"} and cuts[0] == 0
                                    )
                                    if downstream > 16000 and should_cut:
                                        cuts[0] += 1
                                        record(
                                            {
                                                "event": "tcp_cut",
                                                "time": time.time(),
                                                "mode": mode,
                                                "peer": self.client_address[0],
                                                "downstream_bytes": downstream,
                                                "cut_number": cuts[0],
                                                "listen_port": bind[1],
                                            }
                                        )
                                        self.request.shutdown(socket.SHUT_RDWR)
                                        return
                            key.data.sendall(data)
                except (ConnectionError, OSError):
                    return

    class Server(socketserver.ThreadingTCPServer):
        daemon_threads = True
        allow_reuse_address = True

    return Server(bind, Handler)


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--bind", required=True)
    p.add_argument("--peer", required=True)
    p.add_argument("--target", required=True)
    p.add_argument("--target-port", type=int, required=True)
    p.add_argument("--once-port", type=int, required=True)
    p.add_argument("--always-port", type=int, required=True)
    p.add_argument("--seconds", type=int, default=1800)
    args = p.parse_args()
    if not 1 <= args.seconds <= 3600:
        p.error("bounded lifetime of 1..3600 seconds required")
    signal.alarm(args.seconds)
    output_lock = threading.Lock()

    def emit(event):
        with output_lock:
            print(json.dumps(event), flush=True)

    servers = []
    try:
        for mode, port in (("once", args.once_port), ("always", args.always_port)):
            server = relay(
                (args.bind, port),
                (args.target, args.target_port),
                args.peer,
                mode,
                emit,
            )
            servers.append(server)
            threading.Thread(target=server.serve_forever, daemon=True).start()
        emit({"event": "ready", "deadline": time.time() + args.seconds})
        threading.Event().wait(args.seconds)
    finally:
        for server in servers:
            server.shutdown()
            server.server_close()


if __name__ == "__main__":
    main()
