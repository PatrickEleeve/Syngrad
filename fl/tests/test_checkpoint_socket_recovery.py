"""Real TCP interruption during mTLS checkpoint transfer; logical local agents.

Funding/fence authorizers are fixtures. This is not household NAT, physical
multi-host or chain settlement evidence.
"""

import selectors
import socket
import socketserver
import threading
import time

from flchain_fl.compute_distributed import run_distributed
from test_compute_gang_transport import cluster as cluster


def test_mtls_checkpoint_recovers_from_tcp_cut(cluster, tmp_path):
    client = cluster["transport"].clients[cluster["policy"].node_ids[0]]
    target = (client.host, client.port)
    cut = threading.Event()
    transferred = []

    class Handler(socketserver.BaseRequestHandler):
        def handle(self):
            downstream = 0
            with (
                socket.create_connection(target, timeout=5) as upstream,
                selectors.DefaultSelector() as selector,
            ):
                selector.register(self.request, selectors.EVENT_READ, upstream)
                selector.register(upstream, selectors.EVENT_READ, self.request)
                deadline = time.monotonic() + 30
                try:
                    while time.monotonic() < deadline:
                        for key, _ in selector.select(0.1):
                            data = key.fileobj.recv(4096)
                            if not data:
                                return
                            if key.fileobj is upstream:
                                downstream += len(data)
                                # TLS handshake/status are small; cut a larger
                                # encrypted checkpoint response halfway through.
                                if downstream > 16000 and not cut.is_set():
                                    cut.set()
                                    transferred.append(downstream)
                                    self.request.shutdown(socket.SHUT_RDWR)
                                    return
                            time.sleep(0.002)  # bounded injected per-chunk delay
                            key.data.sendall(data)
                except (ConnectionError, OSError):
                    return

    class Proxy(socketserver.ThreadingTCPServer):
        daemon_threads = True
        allow_reuse_address = True

    with Proxy(("127.0.0.1", 0), Handler) as proxy:
        thread = threading.Thread(target=proxy.serve_forever, daemon=True)
        thread.start()
        client.port = proxy.server_address[1]
        try:
            result = run_distributed(
                cluster["config"],
                cluster["inputs"],
                tmp_path / "result",
                cluster["policy"],
                transport=cluster["transport"],
            )
            assert cut.is_set() and transferred[0] > 16000
            assert result["verification"] == "UNVERIFIED"
            assert (tmp_path / "result/checkpoint/COMPLETE.json").is_file()
            # Retrying reads must not create another rank attempt.
            assert all(
                api.db.execute("SELECT COUNT(*) FROM ranks").fetchone()[0] == 1
                for api in cluster["apis"]
            )
        finally:
            client.port = target[1]
            proxy.shutdown()
            thread.join(5)
