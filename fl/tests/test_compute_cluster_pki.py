import json
import socket
import ssl
import stat
from concurrent.futures import ThreadPoolExecutor

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.x509.oid import ExtendedKeyUsageOID
from flchain_fl.compute_cluster_pki import create_cluster_pki


def test_generated_identities_complete_strict_mutual_tls(tmp_path):
    root = tmp_path / "strict-pki"
    create_cluster_pki(root, server_hosts=["localhost"], workers=["worker"])
    server = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    server.load_cert_chain(root / "coordinator/cert.pem", root / "coordinator/key.pem")
    server.load_verify_locations(root / "ca.pem")
    server.verify_mode = ssl.CERT_REQUIRED
    server.verify_flags |= ssl.VERIFY_X509_STRICT
    client = ssl.create_default_context(cafile=str(root / "ca.pem"))
    client.load_cert_chain(
        root / "workers/worker/cert.pem", root / "workers/worker/key.pem"
    )
    client.verify_flags |= ssl.VERIFY_X509_STRICT
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        listener.listen(1)
        listener.settimeout(5)

        def serve():
            connection, _ = listener.accept()
            connection.settimeout(5)
            with server.wrap_socket(connection, server_side=True) as secured:
                assert secured.getpeercert()
                assert secured.recv(1) == b"x"
                secured.sendall(b"y")

        with ThreadPoolExecutor(max_workers=1) as executor:
            future = executor.submit(serve)
            with socket.create_connection(
                listener.getsockname(), timeout=5
            ) as connection, client.wrap_socket(
                connection, server_hostname="localhost"
            ) as secured:
                secured.sendall(b"x")
                assert secured.recv(1) == b"y"
            future.result(timeout=10)


def test_identities_have_distinct_roles_keys_and_pinned_fingerprints(tmp_path):
    root = tmp_path / "pki"
    manifest = create_cluster_pki(
        root,
        server_hosts=["localhost", "127.0.0.1"],
        workers=["gpu-worker", "cpu-worker"],
    )
    assert json.loads((root / "identities.json").read_text()) == manifest
    assert stat.S_IMODE((root / "ca/key.pem").stat().st_mode) == 0o600
    ca = x509.load_pem_x509_certificate((root / "ca.pem").read_bytes())
    issuer_key_id = ca.extensions.get_extension_for_class(
        x509.SubjectKeyIdentifier
    ).value.digest
    certs = []
    for worker in manifest["workers"]:
        directory = root / "workers" / worker["worker_id"]
        cert = x509.load_pem_x509_certificate((directory / "cert.pem").read_bytes())
        cert.verify_directly_issued_by(ca)
        assert cert.extensions.get_extension_for_class(
            x509.AuthorityKeyIdentifier
        ).value.key_identifier == issuer_key_id
        assert cert.fingerprint(hashes.SHA256()).hex() == worker["certificate_sha256"]
        assert cert.extensions.get_extension_for_class(
            x509.ExtendedKeyUsage
        ).value == x509.ExtendedKeyUsage([ExtendedKeyUsageOID.CLIENT_AUTH])
        assert not (directory / "ca/key.pem").exists()
        assert stat.S_IMODE((directory / "key.pem").stat().st_mode) == 0o600
        certs.append(cert.fingerprint(hashes.SHA256()))
    assert len(set(certs)) == 2
    server = x509.load_pem_x509_certificate(
        (root / "coordinator/cert.pem").read_bytes()
    )
    server.verify_directly_issued_by(ca)
    assert server.extensions.get_extension_for_class(
        x509.AuthorityKeyIdentifier
    ).value.key_identifier == issuer_key_id
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(root / "coordinator/cert.pem", root / "coordinator/key.pem")
    context.load_verify_locations(root / "ca.pem")
    with pytest.raises(FileExistsError):
        create_cluster_pki(root, server_hosts=["localhost"], workers=["gpu-worker"])
    assert json.loads((root / "identities.json").read_text()) == manifest


@pytest.mark.parametrize(
    "hosts,workers",
    [
        (["https://host"], ["worker"]),
        (["localhost"], ["../escape"]),
        (["localhost"], ["worker", "worker"]),
        (["*.example.com"], ["worker"]),
    ],
)
def test_invalid_identities_never_create_partial_pki(tmp_path, hosts, workers):
    root = tmp_path / "pki"
    with pytest.raises(ValueError):
        create_cluster_pki(root, server_hosts=hosts, workers=workers)
    assert not root.exists()
