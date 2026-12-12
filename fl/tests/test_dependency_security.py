"""Prevent regression of the affected versions in the two release lockfiles."""

import tomllib
from pathlib import Path

import pytest
from packaging.version import Version

ROOT = Path(__file__).resolve().parents[2]

# Check every resolved version. In particular, an older copy can coexist
# with a patched one. The 0.7 LRU used by tracing is outside GHSA's range.
FLOORS = {
    "Cargo.lock": {
        "wasmtime": "36.0.19",
        "hickory-proto": "0.26.1",
        "hickory-resolver": "0.26.2",
        "libp2p-quic": "0.13.1",
        "lru": "0.16.3",
        "pyo3": "0.29.0",
        "ring": "0.17.12",
        "rpassword": "7.5.0",
        "rustls-webpki": "0.103.13",
        "yamux": "0.13.10",
    },
    "fl/uv.lock": {
        "cryptography": "50.0.0",
        "torch": "2.13.0",
        "transformers": "5.10.0",
        "ecdsa": None,  # GHSA-wj6h-64fc-37mp has no patched release.
    },
}


@pytest.mark.parametrize("manifest", FLOORS)
def test_security_floors(manifest):
    packages = tomllib.loads((ROOT / manifest).read_text(encoding="utf-8"))["package"]
    assert packages
    for package in packages:
        name = package["name"]
        if name not in FLOORS[manifest]:
            continue
        version = Version(package["version"])
        if name == "lru" and version < Version("0.9.0"):
            continue
        minimum = FLOORS[manifest][name]
        assert minimum is not None and version >= Version(minimum), (name, version)
