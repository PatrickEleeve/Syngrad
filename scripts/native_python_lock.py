#!/usr/bin/env python3
"""Validate the release Python lock and emit hash-checked native requirements.

The native aggregator/worker installers use this script with the exact
``uv.lock`` copy listed in ``release-manifest.json``.  It deliberately excludes
Torch itself: Linux/Windows workers install the fixed CPU wheel from PyTorch's
CPU index, whose cross-platform hashes are not present in the PyPI-generated
lock.  That remaining gap is why native worker setup is a convenience path and
the digest-pinned worker image is the production contract.
"""

from __future__ import annotations

import argparse
import hashlib
import re
import sys
import tomllib
from pathlib import Path
from typing import Any


RELEASE_RE = re.compile(r"^v(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)$")
HASH_RE = re.compile(r"^sha256:[0-9a-f]{64}$")
TORCH_VERSION = "2.13.0"

AGGREGATOR_ROOTS = {
    "cffi",
    "cryptography",
    "grpcio",
    "numpy",
    "protobuf",
    "base58",
    "certifi",
    "eth-keys",
    "eth-utils",
    "idna",
    "py-bip39-bindings",
    "py-ed25519-zebra-bindings",
    "py-sr25519-bindings",
    "pycryptodome",
    "pynacl",
    "requests",
    "scalecodec",
    "websocket-client",
    "xxhash",
}
WORKER_SUPPORT_ROOTS = AGGREGATOR_ROOTS | {
    "filelock",
    "fsspec",
    "jinja2",
    "networkx",
    "setuptools",
    "sympy",
    "typing-extensions",
}
FORBIDDEN_CPU_SUPPORT = {"cuda-bindings", "triton"}
NATIVE_CPYTHON_TRUE_MARKERS = {
    "implementation_name != 'PyPy'",
    "platform_python_implementation != 'PyPy'",
    "implementation_name == 'cpython'",
    "platform_python_implementation == 'CPython'",
}
NATIVE_CPYTHON_FALSE_MARKERS = {
    "implementation_name == 'pypy'",
    "platform_python_implementation == 'PyPy'",
}


class LockError(ValueError):
    """The release lock cannot safely drive a native installation."""


def _fail(message: str) -> None:
    raise LockError(message)


def _load(path: Path) -> dict[str, Any]:
    try:
        value = tomllib.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeError, tomllib.TOMLDecodeError) as exc:
        _fail(f"cannot read native Python lock {path}: {exc}")
    if not isinstance(value, dict):
        _fail("native Python lock must be a TOML object")
    return value


def _packages(lock: dict[str, Any], release_version: str) -> dict[str, dict[str, Any]]:
    if lock.get("version") != 1 or lock.get("requires-python") != ">=3.11":
        _fail("native Python lock must use uv schema 1 and requires-python >=3.11")
    values = lock.get("package")
    if not isinstance(values, list) or not values:
        _fail("native Python lock contains no packages")

    packages: dict[str, dict[str, Any]] = {}
    for index, package in enumerate(values):
        if not isinstance(package, dict):
            _fail(f"native Python lock package[{index}] must be an object")
        name = package.get("name")
        version = package.get("version")
        if not isinstance(name, str) or not name or not isinstance(version, str) or not version:
            _fail(f"native Python lock package[{index}] has no exact name/version")
        if name in packages:
            _fail(f"native Python lock repeats package {name}")
        packages[name] = package

    project = packages.get("flchain-fl")
    expected_version = release_version.removeprefix("v")
    if project is None or project.get("version") != expected_version:
        _fail(f"flchain-fl lock version must be {expected_version}")
    torch = packages.get("torch")
    if torch is None or torch.get("version") != TORCH_VERSION:
        _fail(f"native worker Torch version must be exactly {TORCH_VERSION}")
    return packages


def _closure(packages: dict[str, dict[str, Any]], roots: set[str]) -> set[str]:
    found: set[str] = set()
    pending = list(roots)
    while pending:
        name = pending.pop()
        if name in found:
            continue
        package = packages.get(name)
        if package is None:
            _fail(f"native Python lock is missing required package {name}")
        source = package.get("source")
        if not isinstance(source, dict) or "registry" not in source:
            _fail(f"native dependency {name} is not locked to a registry version")
        found.add(name)
        dependencies = package.get("dependencies", [])
        if not isinstance(dependencies, list):
            _fail(f"native dependency {name} has an invalid dependency list")
        for dependency in dependencies:
            if not isinstance(dependency, dict) or not isinstance(dependency.get("name"), str):
                _fail(f"native dependency {name} contains an invalid dependency")
            marker = dependency.get("marker")
            if marker is not None:
                if not isinstance(marker, str):
                    _fail(f"native dependency {name} contains a non-string marker")
                if marker in NATIVE_CPYTHON_FALSE_MARKERS:
                    continue
                if marker not in NATIVE_CPYTHON_TRUE_MARKERS:
                    _fail(
                        f"native dependency {name} uses an unevaluated marker: {marker}"
                    )
            pending.append(dependency["name"])
    return found


def _wheel_hashes(package: dict[str, Any]) -> list[str]:
    name = package["name"]
    wheels = package.get("wheels")
    if not isinstance(wheels, list) or not wheels:
        _fail(f"native dependency {name} has no locked binary wheels")
    hashes: set[str] = set()
    for wheel in wheels:
        if not isinstance(wheel, dict):
            _fail(f"native dependency {name} has invalid wheel metadata")
        url = wheel.get("url")
        digest = wheel.get("hash")
        if not isinstance(url, str) or not url.startswith("https://"):
            _fail(f"native dependency {name} has a non-HTTPS wheel URL")
        if not isinstance(digest, str) or HASH_RE.fullmatch(digest) is None:
            _fail(f"native dependency {name} has an invalid wheel hash")
        hashes.add(digest)
    return sorted(hashes)


def validate_lock(path: Path, release_version: str) -> dict[str, dict[str, Any]]:
    if RELEASE_RE.fullmatch(release_version) is None:
        _fail("release version must be an exact stable vX.Y.Z tag")
    packages = _packages(_load(path), release_version)
    aggregator = _closure(packages, AGGREGATOR_ROOTS)
    worker = _closure(packages, WORKER_SUPPORT_ROOTS)
    for name in sorted(aggregator | worker):
        if name == "torch" or name.startswith("nvidia-") or name in FORBIDDEN_CPU_SUPPORT:
            _fail(f"GPU/runtime package leaked into native CPU support lock: {name}")
        _wheel_hashes(packages[name])
    return packages


def _role_names(packages: dict[str, dict[str, Any]], role: str) -> set[str]:
    if role not in {"aggregator", "worker"}:
        _fail(f"unknown native Python role: {role}")
    roots = AGGREGATOR_ROOTS if role == "aggregator" else WORKER_SUPPORT_ROOTS
    return _closure(packages, roots)


def role_locked_versions(
    lock_path: Path, release_version: str, role: str
) -> dict[str, str]:
    """Return the exact dependency closure used by one native runtime role."""
    packages = validate_lock(lock_path, release_version)
    return {
        name: str(packages[name]["version"])
        for name in sorted(_role_names(packages, role))
    }


def write_requirements(
    lock_path: Path,
    release_version: str,
    role: str,
    output: Path,
) -> None:
    packages = validate_lock(lock_path, release_version)
    names = _role_names(packages, role)
    lines = [
        f"# FLChain {release_version} native {role} dependency lock",
        f"# source-lock-sha256: {hashlib.sha256(lock_path.read_bytes()).hexdigest()}",
        "# Generated locally from the manifest-verified uv lock; do not edit.",
    ]
    for name in sorted(names):
        package = packages[name]
        requirement = f"{name}=={package['version']}"
        for digest in _wheel_hashes(package):
            requirement += f" --hash={digest}"
        lines.append(requirement)
    try:
        output.write_text("\n".join(lines) + "\n", encoding="utf-8")
    except OSError as exc:
        _fail(f"cannot write native requirements {output}: {exc}")


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    subparsers = parser.add_subparsers(dest="command", required=True)
    check = subparsers.add_parser("check")
    check.add_argument("--lock", type=Path, required=True)
    check.add_argument("--release-version", required=True)
    requirements = subparsers.add_parser("requirements")
    requirements.add_argument("--lock", type=Path, required=True)
    requirements.add_argument("--release-version", required=True)
    requirements.add_argument("--role", choices=("aggregator", "worker"), required=True)
    requirements.add_argument("--output", type=Path, required=True)
    return parser


def main(argv: list[str] | None = None) -> int:
    args = _parser().parse_args(argv)
    try:
        if args.command == "check":
            validate_lock(args.lock, args.release_version)
            print("native Python lock: OK")
        else:
            write_requirements(args.lock, args.release_version, args.role, args.output)
            print(f"native {args.role} hash requirements written: {args.output}")
    except LockError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
