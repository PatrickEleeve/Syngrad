#!/usr/bin/env python3
"""Fail-closed validation for an installed FLChain Python role.

This check deliberately uses only the Python standard library.  In release
mode it rejects stale packages and editable installs that resolve outside the
selected interpreter's prefix.  Source mode remains an explicit developer
opt-in and therefore only checks that the requested modules are available.
"""

from __future__ import annotations

import argparse
import base64
import csv
import hashlib
import importlib.metadata
import importlib.util
import io
import json
import pathlib
import re
import sys
import urllib.parse

from native_python_lock import LockError, role_locked_versions


ROLE_MODULES = {
    "aggregator": ("flchain_fl", "flchain_privacy", "grpc", "flchain_fl._substrate"),
    "worker": (
        "flchain_fl",
        "flchain_privacy",
        "grpc",
        "flchain_fl._substrate",
        "torch",
    ),
}


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--role", choices=sorted(ROLE_MODULES), required=True)
    parser.add_argument("--expected-version", required=True)
    parser.add_argument("--source-mode", choices=("0", "1"), default="0")
    parser.add_argument("--expected-prefix", type=pathlib.Path)
    parser.add_argument("--receipt", type=pathlib.Path)
    parser.add_argument("--lock", type=pathlib.Path)
    parser.add_argument("--print-fingerprint", action="store_true")
    return parser


def _inside(path: pathlib.Path, parent: pathlib.Path) -> bool:
    try:
        path.relative_to(parent)
    except ValueError:
        return False
    return True


def _distribution_file_paths(
    distribution: importlib.metadata.Distribution,
) -> set[pathlib.Path]:
    files = distribution.files
    if files is None:
        raise SystemExit(
            f"{distribution.metadata['Name']} has no installed-file inventory"
        )
    return {pathlib.Path(distribution.locate_file(item)).resolve() for item in files}


def _reject_editable(distribution: importlib.metadata.Distribution) -> str:
    direct_url_text = distribution.read_text("direct_url.json") or ""
    if not direct_url_text:
        return ""
    try:
        direct_url = json.loads(direct_url_text)
    except (TypeError, ValueError) as exc:
        raise SystemExit(
            f"{distribution.metadata['Name']} has malformed direct_url.json"
        ) from exc
    if not isinstance(direct_url, dict):
        raise SystemExit(
            f"{distribution.metadata['Name']} has malformed direct_url.json"
        )
    directory = direct_url.get("dir_info")
    if isinstance(directory, dict) and directory.get("editable") is True:
        raise SystemExit(
            f"{distribution.metadata['Name']} is an editable install; rerun release setup"
        )
    return direct_url_text


def _direct_url_asset(
    direct_url_text: str, distribution: importlib.metadata.Distribution
) -> tuple[str, str]:
    if not direct_url_text:
        raise SystemExit(
            f"{distribution.metadata['Name']} is not bound to a release wheel URL"
        )
    try:
        direct_url = json.loads(direct_url_text)
    except (TypeError, ValueError) as exc:
        raise SystemExit(
            f"{distribution.metadata['Name']} has malformed direct_url.json"
        ) from exc
    url = direct_url.get("url") if isinstance(direct_url, dict) else None
    archive = direct_url.get("archive_info") if isinstance(direct_url, dict) else None
    if not isinstance(url, str) or not url.startswith("file:") or not isinstance(archive, dict):
        raise SystemExit(
            f"{distribution.metadata['Name']} is not installed from a local release wheel"
        )
    hashes = archive.get("hashes")
    digest = hashes.get("sha256") if isinstance(hashes, dict) else None
    legacy_hash = archive.get("hash")
    if digest is None and isinstance(legacy_hash, str) and legacy_hash.startswith("sha256="):
        digest = legacy_hash.removeprefix("sha256=")
    if not isinstance(digest, str) or re.fullmatch(r"[0-9a-f]{64}", digest) is None:
        raise SystemExit(
            f"{distribution.metadata['Name']} wheel URL has no SHA-256 binding"
        )
    filename = pathlib.PurePosixPath(
        urllib.parse.unquote(urllib.parse.urlparse(url).path)
    ).name
    if not filename:
        raise SystemExit(f"{distribution.metadata['Name']} wheel URL has no filename")
    return filename, digest


def _read_receipt(
    path: pathlib.Path, expected_release: str, requested_role: str
) -> dict[str, object]:
    try:
        value = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeError, ValueError) as exc:
        raise SystemExit("FLChain native install receipt is missing or malformed") from exc
    required = {"schema_version", "release_version", "role", "assets", "torch"}
    if not isinstance(value, dict) or set(value) != required:
        raise SystemExit("FLChain native install receipt fields differ from schema")
    if type(value.get("schema_version")) is not int or value["schema_version"] != 1:
        raise SystemExit("FLChain native install receipt schema_version must be 1")
    if value.get("release_version") != expected_release:
        raise SystemExit("FLChain native install receipt release does not match")
    receipt_role = value.get("role")
    if receipt_role not in {"aggregator", "worker"}:
        raise SystemExit("FLChain native install receipt has an invalid role")
    if requested_role == "worker" and receipt_role != "worker":
        raise SystemExit("worker runtime requires a worker install receipt")
    # A worker environment is a strict superset and is intentionally used to
    # host the local aggregator during one-machine smoke tests.
    if requested_role == "aggregator" and receipt_role not in {"aggregator", "worker"}:
        raise SystemExit("aggregator runtime has an incompatible install receipt")

    assets = value.get("assets")
    asset_keys = {"fl_wheel", "privacy_wheel", "python_lock"}
    if not isinstance(assets, dict) or set(assets) != asset_keys:
        raise SystemExit("FLChain native install receipt asset fields differ from schema")
    hash_pattern = re.compile(r"[0-9a-f]{64}")
    for key in sorted(asset_keys):
        asset = assets.get(key)
        if not isinstance(asset, dict) or set(asset) != {"name", "sha256"}:
            raise SystemExit(f"FLChain native install receipt {key} is malformed")
        name, digest = asset.get("name"), asset.get("sha256")
        if (
            not isinstance(name, str)
            or re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._+\-]*", name) is None
            or not isinstance(digest, str)
            or hash_pattern.fullmatch(digest) is None
        ):
            raise SystemExit(f"FLChain native install receipt {key} is invalid")

    version = expected_release.removeprefix("v")
    if assets["fl_wheel"]["name"] != f"flchain_fl-{version}-py3-none-any.whl":
        raise SystemExit("FLChain native install receipt FL wheel name is invalid")
    if not re.fullmatch(
        r"flchain_privacy_python-[A-Za-z0-9._+\-]+\.whl",
        str(assets["privacy_wheel"]["name"]),
    ):
        raise SystemExit("FLChain native install receipt privacy wheel name is invalid")
    if assets["python_lock"]["name"] != f"flchain-native-python-lock-{expected_release}.toml":
        raise SystemExit("FLChain native install receipt Python lock name is invalid")

    torch = value.get("torch")
    if receipt_role == "aggregator":
        if torch is not None:
            raise SystemExit("aggregator install receipt must not contain Torch")
    else:
        if not isinstance(torch, dict) or set(torch) != {
            "version",
            "cpu_only",
            "hash_verified",
        }:
            raise SystemExit("worker install receipt Torch fields differ from schema")
        if (
            not isinstance(torch.get("version"), str)
            or re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+", torch["version"]) is None
            or torch.get("cpu_only") is not True
            or torch.get("hash_verified") is not False
        ):
            raise SystemExit("worker install receipt Torch contract is invalid")
    return value


def _verify_record(
    distribution: importlib.metadata.Distribution,
    required_origin: pathlib.Path,
    expected_prefix: pathlib.Path,
) -> tuple[str, set[pathlib.Path]]:
    record_text = distribution.read_text("RECORD")
    if not record_text:
        raise SystemExit(f"{distribution.metadata['Name']} has no wheel RECORD")

    checked = 0
    origin_checked = False
    hashed_paths: set[pathlib.Path] = set()
    try:
        rows = csv.reader(io.StringIO(record_text))
        for row in rows:
            if len(row) != 3:
                raise SystemExit(
                    f"{distribution.metadata['Name']} has a malformed wheel RECORD"
                )
            relative_name, recorded_hash, _size = row
            if not recorded_hash:
                relative_path = pathlib.PurePosixPath(relative_name)
                if not (
                    relative_path.name == "RECORD"
                    and relative_path.parent.name.endswith(".dist-info")
                ):
                    raise SystemExit(
                        f"{distribution.metadata['Name']} has an unhashed installed file"
                    )
                continue
            algorithm, separator, encoded = recorded_hash.partition("=")
            if separator != "=" or algorithm != "sha256" or not encoded:
                raise SystemExit(
                    f"{distribution.metadata['Name']} uses an unsupported RECORD hash"
                )
            path = pathlib.Path(distribution.locate_file(relative_name)).resolve()
            if not _inside(path, expected_prefix):
                raise SystemExit(
                    f"{distribution.metadata['Name']} RECORD resolves outside the selected environment"
                )
            try:
                actual = hashlib.sha256(path.read_bytes()).digest()
            except OSError as exc:
                raise SystemExit(
                    f"{distribution.metadata['Name']} has a missing installed file"
                ) from exc
            actual_encoded = base64.urlsafe_b64encode(actual).rstrip(b"=").decode("ascii")
            if actual_encoded != encoded:
                raise SystemExit(
                    f"{distribution.metadata['Name']} failed installed-file verification"
                )
            checked += 1
            hashed_paths.add(path)
            if path == required_origin:
                origin_checked = True
    except csv.Error as exc:
        raise SystemExit(
            f"{distribution.metadata['Name']} has a malformed wheel RECORD"
        ) from exc
    if checked == 0:
        raise SystemExit(f"{distribution.metadata['Name']} RECORD has no file hashes")
    if not origin_checked:
        raise SystemExit(
            f"{distribution.metadata['Name']} import origin is not hash-bound by RECORD"
        )
    return record_text, hashed_paths


def _verify_package_tree(
    module: str,
    spec: importlib.machinery.ModuleSpec,
    hashed_paths: set[pathlib.Path],
) -> None:
    locations = spec.submodule_search_locations
    if locations is None:
        return
    roots = [pathlib.Path(location).resolve() for location in locations]
    if len(roots) != 1:
        raise SystemExit(f"{module} has an ambiguous installed package root")
    root = roots[0]
    for candidate in root.rglob("*"):
        if candidate.is_symlink():
            raise SystemExit(f"{module} contains an unverified symlink")
        if not candidate.is_file():
            continue
        if "__pycache__" in candidate.parts or candidate.suffix in {".pyc", ".pyo"}:
            continue
        if candidate.resolve() not in hashed_paths:
            raise SystemExit(f"{module} contains a file not listed in wheel RECORD")


def _locked_dependency_versions(
    lock_path: pathlib.Path,
    receipt_assets: dict[str, object],
    expected_release: str,
    role: str,
) -> dict[str, str]:
    lock_asset = receipt_assets["python_lock"]
    assert isinstance(lock_asset, dict)
    if lock_path.name != lock_asset["name"]:
        raise SystemExit("native Python lock filename does not match install receipt")
    try:
        lock_bytes = lock_path.read_bytes()
    except OSError as exc:
        raise SystemExit("manifest-verified native Python lock is missing") from exc
    if hashlib.sha256(lock_bytes).hexdigest() != lock_asset["sha256"]:
        raise SystemExit("native Python lock does not match install receipt")
    try:
        return role_locked_versions(lock_path, expected_release, role)
    except LockError as exc:
        raise SystemExit(f"native Python lock is invalid: {exc}") from exc


def _distribution_version(name: str) -> str:
    try:
        return importlib.metadata.version(name)
    except importlib.metadata.PackageNotFoundError as exc:
        raise SystemExit(f"{name} distribution metadata is missing") from exc


def main() -> int:
    args = _parser().parse_args()
    expected = args.expected_version.removeprefix("v")
    if re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+", expected) is None:
        raise SystemExit("expected release version must be vX.Y.Z or X.Y.Z")
    if sys.version_info < (3, 11):
        raise SystemExit("FLChain Python roles require Python >= 3.11")
    if args.expected_prefix is not None:
        expected_prefix = args.expected_prefix.resolve()
        actual_prefix = pathlib.Path(sys.prefix).resolve()
        base_prefix = pathlib.Path(sys.base_prefix).resolve()
        if actual_prefix != expected_prefix or actual_prefix == base_prefix:
            raise SystemExit(
                "selected Python is not the setup-managed FLChain virtual environment"
            )
    if args.source_mode == "0" and (
        args.expected_prefix is None or args.receipt is None or args.lock is None
    ):
        raise SystemExit(
            "prebuilt Python roles require the setup-managed prefix, receipt, and lock"
        )

    specs: dict[str, importlib.machinery.ModuleSpec] = {}
    missing: list[str] = []
    for module in ROLE_MODULES[args.role]:
        try:
            spec = importlib.util.find_spec(module)
        except ModuleNotFoundError:
            spec = None
        if spec is None:
            missing.append(module)
        else:
            specs[module] = spec
    if missing:
        raise SystemExit("missing modules: " + ", ".join(missing))

    fingerprint: dict[str, object] = {
        "executable": str(pathlib.Path(sys.executable).resolve()),
        "expected_version": expected,
        "prefix": str(pathlib.Path(sys.prefix).resolve()),
        "role": args.role,
        "source_mode": args.source_mode,
    }

    if args.source_mode == "1":
        origins: dict[str, str] = {}
        for module in ("flchain_fl", "flchain_privacy"):
            origin_text = specs[module].origin
            if not origin_text:
                raise SystemExit(f"{module} has no verifiable package origin")
            origins[module] = str(pathlib.Path(origin_text).resolve())
        fingerprint["origins"] = origins
    else:
        expected_release = f"v{expected}"
        assert args.receipt is not None
        receipt = _read_receipt(args.receipt.resolve(), expected_release, args.role)
        receipt_assets = receipt["assets"]
        assert isinstance(receipt_assets, dict)
        assert args.lock is not None
        locked_versions = _locked_dependency_versions(
            args.lock.resolve(), receipt_assets, expected_release, args.role
        )
        distributions = {
            "flchain_fl": importlib.metadata.distribution("flchain-fl"),
            "flchain_privacy": importlib.metadata.distribution(
                "flchain-privacy-python"
            ),
        }
        installed = distributions["flchain_fl"].version
        if installed != expected:
            raise SystemExit(
                f"flchain-fl version mismatch: expected {expected}, found {installed}"
            )

        prefix = pathlib.Path(sys.prefix).resolve()
        package_fingerprints: dict[str, dict[str, str]] = {}
        receipt_keys = {
            "flchain_fl": "fl_wheel",
            "flchain_privacy": "privacy_wheel",
        }
        for module, distribution in distributions.items():
            origin_text = specs[module].origin
            if not origin_text:
                raise SystemExit(f"{module} has no verifiable package origin")
            origin = pathlib.Path(origin_text).resolve()
            if not _inside(origin, prefix):
                raise SystemExit(
                    f"{module} resolves outside the selected Python environment; "
                    "remove editable/checkout installs and rerun setup"
                )
            if origin not in _distribution_file_paths(distribution):
                raise SystemExit(
                    f"{module} import origin is not owned by its installed distribution"
                )
            direct_url_text = _reject_editable(distribution)
            wheel_name, wheel_hash = _direct_url_asset(direct_url_text, distribution)
            receipt_asset = receipt_assets[receipt_keys[module]]
            assert isinstance(receipt_asset, dict)
            if (
                wheel_name != receipt_asset["name"]
                or wheel_hash != receipt_asset["sha256"]
            ):
                raise SystemExit(
                    f"{module} installed wheel does not match the FLChain install receipt"
                )
            record_text, hashed_paths = _verify_record(distribution, origin, prefix)
            _verify_package_tree(module, specs[module], hashed_paths)
            package_fingerprints[module] = {
                "archive_sha256": wheel_hash,
                "direct_url_sha256": hashlib.sha256(
                    direct_url_text.encode("utf-8")
                ).hexdigest(),
                "record_sha256": hashlib.sha256(
                    record_text.encode("utf-8")
                ).hexdigest(),
                "version": distribution.version,
            }
        fingerprint["packages"] = package_fingerprints
        dependency_versions: dict[str, str] = {}
        for name, locked_version in locked_versions.items():
            installed_version = _distribution_version(name)
            if installed_version != locked_version:
                raise SystemExit(
                    f"{name} version mismatch: expected {locked_version}, found {installed_version}"
                )
            dependency_versions[name] = installed_version
        if args.role == "worker":
            torch_receipt = receipt["torch"]
            assert isinstance(torch_receipt, dict)
            actual_torch = _distribution_version("torch").split("+", 1)[0]
            if actual_torch != torch_receipt["version"]:
                raise SystemExit("installed Torch does not match the FLChain install receipt")
            dependency_versions["torch"] = _distribution_version("torch")
        fingerprint["dependencies"] = dependency_versions
        fingerprint["lock_sha256"] = hashlib.sha256(args.lock.read_bytes()).hexdigest()
        fingerprint["receipt_sha256"] = hashlib.sha256(
            args.receipt.read_bytes()
        ).hexdigest()

    if args.print_fingerprint:
        canonical = json.dumps(fingerprint, sort_keys=True, separators=(",", ":"))
        print(hashlib.sha256(canonical.encode("utf-8")).hexdigest())

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
