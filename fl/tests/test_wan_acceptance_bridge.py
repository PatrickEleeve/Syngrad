"""Actual TLS transport faults in the operator bridge, no training/payment claim."""

import http.client
import importlib.util
from pathlib import Path
import sys
import threading
import time

import pytest

from flchain_fl.compute_cluster_pki import create_cluster_pki
from network_ports import reserved_rendezvous_port as free_port

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts"))
from general_lm_wan_transfer import transfer

spec = importlib.util.spec_from_file_location(
    "wan_relay", ROOT / "experiments/network_acceptance/wan_relay.py"
)
relay_module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(relay_module)


@pytest.mark.parametrize("mode", ["once", "always", "stale-fence"])
def test_checkpoint_relay_recovery_and_nonpayment_boundary(tmp_path, mode):
    pki = tmp_path / "pki"
    ids = create_cluster_pki(pki, server_hosts=["127.0.0.1"], workers=["client"])
    source = tmp_path / "source"
    source.mkdir()
    (source / "state.pt").write_bytes(bytes(range(256)) * 1024)
    server_port, relay_port = free_port(), free_port()
    plan = dict(
        bind="127.0.0.1",
        port=server_port,
        server_cert=str(pki / "coordinator/cert.pem"),
        server_key=str(pki / "coordinator/key.pem"),
        client_cert=str(pki / "workers/client/cert.pem"),
        client_key=str(pki / "workers/client/key.pem"),
        ca=str(pki / "ca.pem"),
        server_sha256=ids["server_certificate_sha256"],
        client_sha256=ids["workers"][0]["certificate_sha256"],
        allowed_cidrs=["127.0.0.1/32"],
        once_origin=f"https://127.0.0.1:{relay_port}",
        always_origin=f"https://127.0.0.1:{relay_port}",
    )
    cuts = []
    server = relay_module.relay(
        ("127.0.0.1", relay_port),
        ("127.0.0.1", server_port),
        "127.0.0.1",
        mode,
        cuts.append,
    )
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()

    def fence():
        if mode == "stale-fence" and cuts:
            raise PermissionError("fence lost after interruption")

    try:
        kwargs = dict(
            plan=plan,
            identity={"job": "test", "attempt": 1},
            fence=fence,
            lease_until=time.time() + 30,
        )
        if mode == "once":
            evidence = transfer(source, tmp_path / "received", **kwargs)
            assert evidence["retries"] == 1 and len(cuts) == 1
            assert (tmp_path / "received/state.pt").read_bytes() == (
                source / "state.pt"
            ).read_bytes()
        elif mode == "always":
            with pytest.raises((ConnectionError, http.client.IncompleteRead)):
                transfer(source, tmp_path / "received", permanent=True, **kwargs)
            assert len(cuts) == 4
        else:
            with pytest.raises(PermissionError, match="fence lost"):
                transfer(source, tmp_path / "received", **kwargs)
            assert len(cuts) == 1
        # The bridge never creates signed receipts or a completed checkpoint marker.
        assert not (tmp_path / "received/manifest.json").exists()
    finally:
        server.shutdown()
        server.server_close()
        thread.join(5)
