"""Local development mTLS identities. Never sends keys or changes host services."""

from __future__ import annotations

import argparse
from datetime import datetime, timedelta, timezone
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import re

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID


def create_cluster_pki(
    output: Path, *, server_hosts: list[str], workers: list[str], days: int = 30
):
    """Create a new directory, private CA, server and distinct client identities.

    Existing directories are never overwritten. The CA key stays in ``ca/``;
    distribute only each endpoint's directory plus the public CA certificate.
    Fingerprints identify client certificates, not mutable common names.
    """
    if type(days) is not int or not 1 <= days <= 90:
        raise ValueError("development certificate lifetime must be 1..90 days")
    if not server_hosts or not workers or len(workers) > 64:
        raise ValueError("server hosts and 1..64 workers are required")
    if len(set(workers)) != len(workers) or any(
        not isinstance(name, str) or not re.fullmatch(r"[a-z][a-z0-9-]{0,62}", name)
        for name in workers
    ):
        raise ValueError("worker names must be unique lowercase safe identifiers")
    sans = []
    for host in server_hosts:
        if not isinstance(host, str):
            raise ValueError("server host must be a DNS name or IP address")
        try:
            sans.append(x509.IPAddress(ipaddress.ip_address(host)))
        except ValueError:
            if len(host) > 253 or any(
                not re.fullmatch(
                    r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?", label
                )
                for label in host.split(".")
            ):
                raise ValueError("invalid server DNS name") from None
            sans.append(x509.DNSName(host))
    output = Path(output)
    output.mkdir(mode=0o700, parents=False, exist_ok=False)
    now = datetime.now(timezone.utc)
    end = now + timedelta(days=days)
    ca_key = ec.generate_private_key(ec.SECP256R1())
    ca_name = x509.Name(
        [x509.NameAttribute(NameOID.COMMON_NAME, "FLChain development compute CA")]
    )
    ca_cert = (
        x509.CertificateBuilder()
        .subject_name(ca_name)
        .issuer_name(ca_name)
        .public_key(ca_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=1))
        .not_valid_after(end)
        .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
        .add_extension(
            x509.SubjectKeyIdentifier.from_public_key(ca_key.public_key()),
            critical=False,
        )
        .add_extension(
            x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_key.public_key()),
            critical=False,
        )
        .add_extension(
            x509.KeyUsage(False, False, False, False, False, True, True, None, None),
            critical=True,
        )
        .sign(ca_key, hashes.SHA256())
    )

    def write(path, data, mode):
        descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, mode)
        with os.fdopen(descriptor, "wb") as stream:
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())

    def write_key(path, key):
        write(
            path,
            key.private_bytes(
                serialization.Encoding.PEM,
                serialization.PrivateFormat.PKCS8,
                serialization.NoEncryption(),
            ),
            0o600,
        )

    (output / "ca").mkdir(mode=0o700)
    write_key(output / "ca" / "key.pem", ca_key)
    ca_pem = ca_cert.public_bytes(serialization.Encoding.PEM)
    write(output / "ca.pem", ca_pem, 0o644)

    def endpoint(relative, name, usage, names=None):
        directory = output / relative
        directory.mkdir(mode=0o700, parents=True)
        key = ec.generate_private_key(ec.SECP256R1())
        builder = (
            x509.CertificateBuilder()
            .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name)]))
            .issuer_name(ca_name)
            .public_key(key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - timedelta(minutes=1))
            .not_valid_after(end)
            .add_extension(
                x509.BasicConstraints(ca=False, path_length=None), critical=True
            )
            .add_extension(
                x509.SubjectKeyIdentifier.from_public_key(key.public_key()),
                critical=False,
            )
            .add_extension(
                x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_key.public_key()),
                critical=False,
            )
            .add_extension(
                x509.KeyUsage(
                    True, False, False, False, False, False, False, None, None
                ),
                critical=True,
            )
            .add_extension(x509.ExtendedKeyUsage([usage]), critical=False)
            .add_extension(
                x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_key.public_key()),
                critical=False,
            )
            .add_extension(
                x509.SubjectKeyIdentifier.from_public_key(key.public_key()),
                critical=False,
            )
        )
        if names is not None:
            builder = builder.add_extension(
                x509.SubjectAlternativeName(names), critical=False
            )
        cert = builder.sign(ca_key, hashes.SHA256())
        write_key(directory / "key.pem", key)
        write(
            directory / "cert.pem", cert.public_bytes(serialization.Encoding.PEM), 0o644
        )
        write(directory / "ca.pem", ca_pem, 0o644)
        return hashlib.sha256(cert.public_bytes(serialization.Encoding.DER)).hexdigest()

    server_fingerprint = endpoint(
        "coordinator", "compute-coordinator", ExtendedKeyUsageOID.SERVER_AUTH, sans
    )
    identities = [
        {
            "worker_id": name,
            "certificate_sha256": endpoint(
                "workers/" + name, name, ExtendedKeyUsageOID.CLIENT_AUTH
            ),
        }
        for name in workers
    ]
    manifest = {
        "version": 1,
        "purpose": "development-only",
        "server_hosts": server_hosts,
        "expires_at": end.isoformat(),
        "server_certificate_sha256": server_fingerprint,
        "workers": identities,
    }
    write(
        output / "identities.json",
        (json.dumps(manifest, indent=2, sort_keys=True) + "\n").encode(),
        0o644,
    )
    return manifest


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", required=True, type=Path)
    parser.add_argument("--server-host", required=True, action="append")
    parser.add_argument("--worker", required=True, action="append")
    parser.add_argument("--days", type=int, default=30)
    args = parser.parse_args()
    result = create_cluster_pki(
        args.output, server_hosts=args.server_host, workers=args.worker, days=args.days
    )
    print(json.dumps(result, sort_keys=True))


if __name__ == "__main__":
    main()
