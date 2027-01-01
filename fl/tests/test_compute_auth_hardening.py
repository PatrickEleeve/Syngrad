"""Security hardening regressions for Compute API auth, pre-journal verification, and mTLS."""

from __future__ import annotations

from dataclasses import asdict
import datetime
from io import BytesIO
import os
import socket
import ssl
import stat
import threading
import time

import pytest

from flchain_fl.compute import SQLiteControlPlane
from flchain_fl.compute_api import (
    ComputeAPI,
    IdempotencyJournal,
    Principal,
    Quote,
    chain_unit_id,
    configured_api,
    namespaced_id,
    serve_mtls,
)
from flchain_fl.compute_chain import Submission
from flchain_fl.compute_protocol import (
    ComputeReceipt,
    canonical_quote_hash,
    provider_registration_payload,
    reservation_id,
)
from test_compute_control import spec
from test_compute_protocol import vector


GENESIS = "0x" + "01" * 32


class _Settlement:
    def __init__(self):
        self.calls = []

    def is_customer(self, ledger):
        return True

    def snapshot(self, job, units=()):
        return {"finalized": True, "block_hash": "0xfinal", "ledger": {"available": 10}}

    def create_job(self, *args):
        self.calls.append(("create", args))
        return Submission("0xfunding")

    def reserve(self, *args):
        self.calls.append(("reserve", args))
        return Submission("0xoffer")

    def cancel(self, *args):
        self.calls.append(("cancel", args))
        return Submission("0xcancel")

    def submit_receipt(self, *args):
        self.calls.append(("receipt", args))
        return Submission("0xreceipt")


def _build_api(tmp_path, *, signature_verifier=None, trusted_proxy_headers=False):
    control = SQLiteControlPlane(
        tmp_path / "control.db", clock=lambda: 100, authorization_reader=lambda _: None
    )
    journal = IdempotencyJournal(tmp_path / "api.db")
    chain = _Settlement()
    principals = {
        "a": Principal("tenant", "alice", frozenset({"compute:read", "compute:write"})),
        "b": Principal("tenant", "bob", frozenset({"compute:read", "compute:write"})),
        "ab" * 32: Principal(
            "tenant", "alice", frozenset({"compute:read", "compute:write"})
        ),
    }
    api = ComputeAPI(
        control=control,
        authenticate=lambda h: principals.get(
            h.get("tls-peer-sha256") or h.get("authorization")
        ),
        settlement_for=lambda _: chain,
        quote_reader=lambda tenant, key: Quote(
            tenant,
            "job",
            "unit",
            {
                "generation": 1,
                "quote_hash": "0x" + "12" * 32,
                "price": 10,
                "input_manifest_hash": "0x" + "34" * 32,
            },
        ),
        journal=journal,
        genesis_hash=GENESIS,
        signature_verifier=signature_verifier,
        trusted_proxy_headers=trusted_proxy_headers,
    )
    return api, control, chain, journal


def _make_receipt_fixture(api, *, signing_key_hex, price=10):
    assert (
        api.handle(
            "POST",
            "/v1/jobs",
            {"authorization": "a"},
            {"spec": asdict(spec(tenant_id="tenant")), "client_request_id": "create"},
        )[0]
        == 202
    )
    job = namespaced_id("tenant", "job", "job")
    unit = chain_unit_id("tenant", "job", "unit", 1)
    terms = {
        **vector()["quote_example"]["terms"],
        "generation": 1,
        "price": price,
        "signing_key": signing_key_hex,
    }
    terms["quote_hash"] = canonical_quote_hash(GENESIS, job, unit, terms)
    quote = Quote("tenant", "job", "unit", terms)
    api.journal.retain_quote(
        {
            "tenant_id": "tenant",
            "job_id": "job",
            "unit_id": "unit",
            "quote_id": terms["quote_hash"],
            "terms": terms,
        }
    )
    api.journal.register_contract(quote, terms["quote_hash"])
    data = dict(vector()["receipt"])
    data.update(
        genesis_hash=GENESIS,
        job_id=job,
        unit_id=unit,
        reservation_id="0x" + reservation_id(job, unit, 1).hex(),
        provider_key=signing_key_hex,
        generation=1,
        quote_hash=terms["quote_hash"],
        charge_raw=price,
        usage_counter=0,
    )
    return data


def test_forged_signature_and_bad_fields_never_poison_receipt_journal(tmp_path):
    valid_sig = bytes([0xAA]) * 64
    forged_sig = bytes([0xBB]) * 64
    signing_key = "0x" + "44" * 32

    def verifier(public_key, payload, signature):
        return public_key == bytes.fromhex(signing_key[2:]) and signature == valid_sig

    api, control, chain, journal = _build_api(tmp_path, signature_verifier=verifier)
    try:
        data = _make_receipt_fixture(api, signing_key_hex=signing_key, price=10)
        # 1. Forged signature must be rejected BEFORE touching IdempotencyJournal.
        forged_body = {
            "job_id": "job",
            "receipt": data,
            "provider_signature": "0x" + forged_sig.hex(),
        }
        assert api.handle("POST", "/v1/receipts", {"authorization": "a"}, forged_body)[0] == 403
        assert (
            journal.db.execute(
                "SELECT COUNT(*) FROM api_requests WHERE route='/v1/receipts'"
            ).fetchone()[0]
            == 0
        )

        # 2. Non-zero usage_counter rejected before journal write.
        bad_usage = {
            "job_id": "job",
            "receipt": {**data, "usage_counter": 5},
            "provider_signature": "0x" + valid_sig.hex(),
        }
        assert api.handle("POST", "/v1/receipts", {"authorization": "a"}, bad_usage)[0] == 400

        # 3. Wrong genesis_hash rejected before journal write.
        bad_genesis = {
            "job_id": "job",
            "receipt": {**data, "genesis_hash": "0x" + "99" * 32},
            "provider_signature": "0x" + valid_sig.hex(),
        }
        assert api.handle("POST", "/v1/receipts", {"authorization": "a"}, bad_genesis)[0] == 400

        # 4. Wrong charge_raw != price rejected before journal write.
        bad_charge = {
            "job_id": "job",
            "receipt": {**data, "charge_raw": 11},
            "provider_signature": "0x" + valid_sig.hex(),
        }
        assert api.handle("POST", "/v1/receipts", {"authorization": "a"}, bad_charge)[0] == 400

        # 5. Wrong provider_key != signing_key rejected before journal write.
        bad_key = {
            "job_id": "job",
            "receipt": {**data, "provider_key": "0x" + "55" * 32},
            "provider_signature": "0x" + valid_sig.hex(),
        }
        assert api.handle("POST", "/v1/receipts", {"authorization": "a"}, bad_key)[0] == 403

        assert (
            journal.db.execute(
                "SELECT COUNT(*) FROM api_requests WHERE route='/v1/receipts'"
            ).fetchone()[0]
            == 0
        )

        # 6. Now honest provider submits the EXACT SAME receipt_id with valid signature.
        honest_body = {
            "job_id": "job",
            "receipt": data,
            "provider_signature": "0x" + valid_sig.hex(),
        }
        status, result = api.handle(
            "POST", "/v1/receipts", {"authorization": "a"}, honest_body
        )
        assert status == 202
        assert result["receipt_id"] == ComputeReceipt.from_dict(data).receipt_id
        assert len([c for c in chain.calls if c[0] == "receipt"]) == 1
    finally:
        control.close()
        journal.close()


def test_wsgi_strips_spoofed_tls_peer_header_unless_trusted_proxy(tmp_path):
    api, control, _, journal = _build_api(tmp_path, trusted_proxy_headers=False)
    try:
        assert (
            api.handle(
                "POST",
                "/v1/jobs",
                {"authorization": "a"},
                {"spec": asdict(spec(tenant_id="tenant")), "client_request_id": "c1"},
            )[0]
            == 202
        )
        spoofed_env = {
            "REQUEST_METHOD": "GET",
            "PATH_INFO": "/v1/jobs/job",
            "HTTP_TLS_PEER_SHA256": "ab" * 32,
            "CONTENT_LENGTH": "0",
            "wsgi.input": BytesIO(b""),
        }
        statuses = []
        api(spoofed_env, lambda s, h: statuses.append(s))
        assert statuses == ["401 Unauthorized"]

        # When trusted_proxy_headers=True is explicitly enabled, the header is honored.
        api.trusted_proxy_headers = True
        statuses.clear()
        api(spoofed_env, lambda s, h: statuses.append(s))
        assert statuses == ["200 OK"]
    finally:
        control.close()
        journal.close()


def test_journal_wal_mode_permissions_and_subject_scoping(tmp_path):
    api, control, chain, journal = _build_api(tmp_path)
    try:
        db_path = tmp_path / "api.db"
        assert stat.S_IMODE(os.stat(db_path).st_mode) == 0o600
        assert journal.db.execute("PRAGMA journal_mode").fetchone()[0].lower() == "wal"
        assert journal.db.execute("PRAGMA busy_timeout").fetchone()[0] >= 10000
        # Symlink journal rejected via O_NOFOLLOW.
        link = tmp_path / "symlink.db"
        link.symlink_to(db_path)
        with pytest.raises(OSError):
            IdempotencyJournal(link)

        # Two distinct subjects in the same tenant get isolated journal scopes.
        assert (
            api.handle(
                "POST",
                "/v1/jobs",
                {"authorization": "a"},
                {"spec": asdict(spec(tenant_id="tenant")), "client_request_id": "c1"},
            )[0]
            == 202
        )
        assert (
            api.handle(
                "POST",
                "/v1/jobs/job/cancel",
                {"authorization": "a"},
                {"client_request_id": "shared-cancel", "note": "alice"},
            )[0]
            == 200
        )
        # Bob reusing the same client_request_id with different payload does NOT 409 on Alice's entry.
        assert (
            api.handle(
                "POST",
                "/v1/jobs/job/cancel",
                {"authorization": "b"},
                {"client_request_id": "shared-cancel", "note": "bob"},
            )[0]
            == 200
        )
    finally:
        control.close()
        journal.close()


def test_job_spec_rejects_zero_budget():
    with pytest.raises(ValueError, match="budget_raw"):
        spec(budget_raw=0)


def test_provider_registration_payload_supports_ss58():
    ss58 = pytest.importorskip("flchain_fl._substrate.utils.ss58")
    provider_hex = "0x" + "11" * 32
    beneficiary_hex = "0x" + "22" * 32
    operator_hex = "0x" + "33" * 32
    island_hex = "0x" + "44" * 32
    provider_ss58 = ss58.ss58_encode(provider_hex[2:], ss58_format=42)
    beneficiary_ss58 = ss58.ss58_encode(beneficiary_hex[2:], ss58_format=0)
    assert provider_registration_payload(
        GENESIS, provider_ss58, beneficiary_ss58, operator_hex, island_hex
    ) == provider_registration_payload(
        GENESIS, provider_hex, beneficiary_hex, operator_hex, island_hex
    )


def test_configured_api_wires_read_reconnect_and_signature_verifier(tmp_path, monkeypatch):
    substrateinterface = pytest.importorskip("flchain_fl._substrate")
    from flchain_fl.chain_client import SubstrateRPCClient
    from flchain_fl.compute_protocol import verify_sr25519

    class Transport:
        auto_reconnect = True

        def rpc_request(self, payload, result_handler=None):
            return {"result": None}

        def close(self):
            pass

        def connect(self):
            pass

    class RPC:
        def __init__(self):
            self.transport = Transport()

        def get_block_hash(self, number):
            assert number == 0
            return GENESIS

        def get_chain_finalised_head(self):
            return "0x" + "aa" * 32

        def get_block_runtime_version(self, block):
            return {"specVersion": SubstrateRPCClient.MIN_SUPPORTED_SPEC_VERSION}

    monkeypatch.setattr(substrateinterface, "SubstrateInterface", lambda **_: RPC())
    key = tmp_path / "key"
    key.write_text("//Alice")
    key.chmod(0o600)
    quotes = tmp_path / "quotes.json"
    quotes.write_text("[]")
    config = {
        "rpc_url": "ws://test",
        "genesis_hash": GENESIS,
        "quotes_file": str(quotes),
        "state_db": str(tmp_path / "control.db"),
        "journal_db": str(tmp_path / "journal.db"),
        "identities": [
            {
                "certificate_sha256": "ab" * 32,
                "tenant_id": "tenant",
                "subject": "alice",
                "permissions": ["compute:read", "compute:write"],
                "key_uri_file": str(key),
            }
        ],
    }
    api = configured_api(config)
    try:
        assert getattr(api.rpc.transport, "_flchain_read_reconnect", False) is True
        assert api.rpc.transport.auto_reconnect is False
        assert api.signature_verifier is verify_sr25519
        assert api.genesis_hash == bytes.fromhex(GENESIS[2:])
    finally:
        api.control.close()
        api.journal.close()


def _make_mtls_certs(tmp_path):
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

    now = datetime.datetime.now(datetime.timezone.utc)
    ca_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    ca_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "testCA")])
    ca = (
        x509.CertificateBuilder()
        .subject_name(ca_name)
        .issuer_name(ca_name)
        .public_key(ca_key.public_key())
        .serial_number(1)
        .not_valid_before(now - datetime.timedelta(days=1))
        .not_valid_after(now + datetime.timedelta(days=1))
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=False,
                content_commitment=False,
                key_encipherment=False,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=True,
                crl_sign=True,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
        .add_extension(
            x509.SubjectKeyIdentifier.from_public_key(ca_key.public_key()),
            critical=False,
        )
        .sign(ca_key, hashes.SHA256())
    )
    ca_path = tmp_path / "ca.pem"
    ca_path.write_bytes(ca.public_bytes(serialization.Encoding.PEM))

    def issue(name, serial, usage):
        key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        cert = (
            x509.CertificateBuilder()
            .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name)]))
            .issuer_name(ca_name)
            .public_key(key.public_key())
            .serial_number(serial)
            .not_valid_before(now - datetime.timedelta(days=1))
            .not_valid_after(now + datetime.timedelta(days=1))
            .add_extension(
                x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_key.public_key()),
                critical=False,
            )
            .add_extension(x509.ExtendedKeyUsage([usage]), critical=False)
            .add_extension(
                x509.SubjectAlternativeName([x509.DNSName("localhost")]), critical=False
            )
            .sign(ca_key, hashes.SHA256())
        )
        cert_path = tmp_path / f"{name}.pem"
        key_path = tmp_path / f"{name}.key"
        cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
        key_path.write_bytes(
            key.private_bytes(
                serialization.Encoding.PEM,
                serialization.PrivateFormat.PKCS8,
                serialization.NoEncryption(),
            )
        )
        return cert_path, key_path

    sc, sk = issue("server", 2, ExtendedKeyUsageOID.SERVER_AUTH)
    cc, ck = issue("client", 3, ExtendedKeyUsageOID.CLIENT_AUTH)
    return ca_path, sc, sk, cc, ck


def test_serve_mtls_rejects_duplicate_content_length_and_enforces_deadline(tmp_path):
    from http.server import ThreadingHTTPServer

    ca_path, sc, sk, cc, ck = _make_mtls_certs(tmp_path)

    class API:
        def handle(self, method, path, headers, body):
            return 200, {"ok": True}

    try:
        server = serve_mtls(
            API(),
            host="127.0.0.1",
            port=0,
            cert_file=sc,
            key_file=sk,
            ca_file=ca_path,
            max_concurrency=4,
            request_timeout=0.5,
        )
    except PermissionError:
        pytest.skip("sandbox blocks loopback sockets")
    assert isinstance(server, ThreadingHTTPServer)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        ctx = ssl.create_default_context(cafile=str(ca_path))
        ctx.load_cert_chain(cc, ck)
        # 1. Duplicate Content-Length header must be rejected with 400.
        with socket.create_connection(("127.0.0.1", server.server_port), timeout=3) as raw:
            with ctx.wrap_socket(raw, server_hostname="localhost") as tls_sock:
                tls_sock.sendall(
                    b"POST /v1/jobs HTTP/1.1\r\n"
                    b"Host: localhost\r\n"
                    b"Content-Length: 2\r\n"
                    b"Content-Length: 2\r\n"
                    b"\r\n{}"
                )
                response = tls_sock.recv(4096)
                assert b"400 " in response.splitlines()[0]

        # 2. Trickled incomplete body hits the total request deadline and closes promptly.
        started = time.monotonic()
        with socket.create_connection(("127.0.0.1", server.server_port), timeout=3) as raw:
            with ctx.wrap_socket(raw, server_hostname="localhost") as tls_sock:
                tls_sock.settimeout(3)
                tls_sock.sendall(
                    b"POST /v1/jobs HTTP/1.1\r\n"
                    b"Host: localhost\r\n"
                    b"Content-Length: 100\r\n"
                    b"\r\n{"
                )
                data = tls_sock.recv(1024)
                assert data == b""
        assert time.monotonic() - started < 2.5
    finally:
        server.shutdown()
        server.server_close()
        thread.join(3)
