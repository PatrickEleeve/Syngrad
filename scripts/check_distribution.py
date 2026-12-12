#!/usr/bin/env python3
"""Fail-closed checks for FLChain's binary/image distribution contract.

This script deliberately uses only the Python standard library.  The default
command checks that the ordinary Compose entry points consume pinned images
and that source builds are confined to the explicit developer overlays.

Release automation also uses this file to build and verify
``release-manifest.json``.  The manifest binds every downloadable asset and
multi-architecture OCI image to one Git commit and one protocol capability
manifest.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
import tempfile
import zipfile
from email.parser import Parser
from pathlib import Path
from typing import Any, Iterable

try:
    from native_python_lock import LockError as NativeLockError
    from native_python_lock import TORCH_VERSION
    from native_python_lock import validate_lock as validate_native_python_lock
except ModuleNotFoundError:  # Support ``python -m scripts.check_distribution``.
    from scripts.native_python_lock import LockError as NativeLockError
    from scripts.native_python_lock import TORCH_VERSION
    from scripts.native_python_lock import validate_lock as validate_native_python_lock


SCHEMA_VERSION = 1
RELEASE_RE = re.compile(r"^v(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)$")
SHA_RE = re.compile(r"^[0-9a-f]{40}$")
SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
DIGEST_RE = re.compile(r"^sha256:[0-9a-f]{64}$")
SAFE_ASSET_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._+-]*$")

DEFAULT_COMPOSES = (
    Path("docker/docker-compose.yml"),
    Path("docker/docker-compose.host.yml"),
)
DEFAULT_SERVICE_IMAGES: dict[Path, dict[str, str]] = {
    Path("docker/docker-compose.yml"): {
        "node": "ghcr.io/patrickeleeve/flchain-node",
        "node-bob": "ghcr.io/patrickeleeve/flchain-node",
        "node-charlie": "ghcr.io/patrickeleeve/flchain-node",
        "node-dave": "ghcr.io/patrickeleeve/flchain-node",
        "aggregator": "ghcr.io/patrickeleeve/flchain-aggregator",
        "worker": "ghcr.io/patrickeleeve/flchain-worker",
        "worker-1": "ghcr.io/patrickeleeve/flchain-worker",
        "worker-2": "ghcr.io/patrickeleeve/flchain-worker",
        "worker-3": "ghcr.io/patrickeleeve/flchain-worker",
        "worker-4": "ghcr.io/patrickeleeve/flchain-worker",
        "leader": "ghcr.io/patrickeleeve/flchain-worker",
        "operator": "ghcr.io/patrickeleeve/flchain-worker",
        "verifier": "ghcr.io/patrickeleeve/flchain-worker",
        "ops-health": "ghcr.io/patrickeleeve/flchain-monitor",
        "monitor": "ghcr.io/patrickeleeve/flchain-monitor",
        "prometheus": "prom/prometheus:v3.5.0",
        "grafana": "grafana/grafana-oss:11.6.1",
    },
    Path("docker/docker-compose.host.yml"): {
        "node": "ghcr.io/patrickeleeve/flchain-node",
        "aggregator": "ghcr.io/patrickeleeve/flchain-aggregator",
        "worker": "ghcr.io/patrickeleeve/flchain-worker",
        "verifier": "ghcr.io/patrickeleeve/flchain-worker",
    },
}
BUILD_OVERLAYS = {
    Path("docker/docker-compose.build.yml"): {
        "node",
        "node-bob",
        "node-charlie",
        "node-dave",
        "aggregator",
        "worker",
        "worker-1",
        "worker-2",
        "worker-3",
        "worker-4",
        "leader",
        "operator",
        "verifier",
        "ops-health",
        "monitor",
    },
    Path("docker/docker-compose.host.build.yml"): {
        "node",
        "aggregator",
        "worker",
        "verifier",
    },
}
BUILD_OVERLAY_IMAGES: dict[str, str] = {
    "node": "flchain-local-node:dev",
    "node-bob": "flchain-local-node:dev",
    "node-charlie": "flchain-local-node:dev",
    "node-dave": "flchain-local-node:dev",
    "aggregator": "flchain-local-aggregator:dev",
    "worker": "flchain-local-worker:dev",
    "worker-1": "flchain-local-worker:dev",
    "worker-2": "flchain-local-worker:dev",
    "worker-3": "flchain-local-worker:dev",
    "worker-4": "flchain-local-worker:dev",
    "leader": "flchain-local-worker:dev",
    "operator": "flchain-local-worker:dev",
    "verifier": "flchain-local-worker:dev",
    "ops-health": "flchain-local-monitor:dev",
    "monitor": "flchain-local-monitor:dev",
}
CALIBRATED_OVERLAYS = {
    Path("docker/docker-compose.calibrated.yml"): {
        "worker",
        "leader",
        "operator",
        "verifier",
    },
    Path("docker/docker-compose.host.calibrated.yml"): {"worker", "verifier"},
}

OCI_REPOSITORIES = {
    component: f"ghcr.io/patrickeleeve/flchain-{component}"
    for component in ("node", "worker", "aggregator", "monitor")
}

# Raw Linux nodes are ordinary GNU dynamically linked executables, not generic
# "Linux" binaries. Their filenames make the minimum glibc ABI explicit so an
# installer can reject musl and older hosts before downloading the wrong asset.
LINUX_NODE_GLIBC_BASELINES = {
    "x86_64": "2.35",  # ubuntu-22.04
    "aarch64": "2.39",  # ubuntu-24.04-arm
}
NODE_ASSET_TARGETS = {
    "flchain-node-linux-gnu-glibc2.35-x86_64": ("linux", "x86_64"),
    "flchain-node-linux-gnu-glibc2.39-aarch64": ("linux", "aarch64"),
    "flchain-node-macos-x86_64": ("macos", "x86_64"),
    "flchain-node-macos-aarch64": ("macos", "aarch64"),
}


class DistributionError(ValueError):
    """A release input violates the distribution contract."""


def _fail(message: str) -> None:
    raise DistributionError(message)


def _without_yaml_comment(line: str) -> str:
    """Remove an unquoted YAML comment from a single line."""

    quote: str | None = None
    escaped = False
    for index, char in enumerate(line):
        if escaped:
            escaped = False
            continue
        if char == "\\" and quote == '"':
            escaped = True
            continue
        if quote:
            if char == quote:
                quote = None
            continue
        if char in ("'", '"'):
            quote = char
        elif char == "#" and (index == 0 or line[index - 1].isspace()):
            return line[:index]
    return line


def _yaml_lines(path: Path) -> list[str]:
    try:
        text = path.read_text(encoding="utf-8")
    except (OSError, UnicodeError) as exc:
        _fail(f"cannot read {path}: {exc}")
    if "\t" in text:
        _fail(f"{path}: tabs are not allowed in Compose YAML")
    return [_without_yaml_comment(line).rstrip() for line in text.splitlines()]


def _single_version_match(path: Path, pattern: str, label: str) -> str:
    try:
        text = path.read_text(encoding="utf-8")
    except (OSError, UnicodeError) as exc:
        _fail(f"cannot read {label} {path}: {exc}")
    matches = re.findall(pattern, text, flags=re.MULTILINE)
    if len(matches) != 1 or not RELEASE_RE.fullmatch(matches[0]):
        _fail(
            f"{label} must contain exactly one stable default release version; "
            f"found {matches!r}"
        )
    return matches[0]


def _single_literal_match(path: Path, pattern: str, label: str) -> str:
    try:
        text = path.read_text(encoding="utf-8")
    except (OSError, UnicodeError) as exc:
        _fail(f"cannot read {label} {path}: {exc}")
    matches = re.findall(pattern, text, flags=re.MULTILINE)
    if len(matches) != 1:
        _fail(f"{label} must occur exactly once; found {matches!r}")
    return matches[0]


def _top_level_anchors(lines: list[str]) -> dict[str, dict[str, str]]:
    starts: list[tuple[int, str]] = []
    pattern = re.compile(r"^[A-Za-z0-9_.-]+:\s*&([A-Za-z0-9_.-]+)\s*$")
    for index, line in enumerate(lines):
        match = pattern.fullmatch(line)
        if match:
            starts.append((index, match.group(1)))

    anchors: dict[str, dict[str, str]] = {}
    for position, (start, name) in enumerate(starts):
        end = len(lines)
        for index in range(start + 1, len(lines)):
            if lines[index] and not lines[index].startswith(" "):
                end = index
                break
        properties: dict[str, str] = {}
        for line in lines[start + 1 : end]:
            match = re.fullmatch(r"  (image|build|pull_policy):(?:\s*(.*))?", line)
            if match:
                properties[match.group(1)] = (match.group(2) or "").strip()
        anchors[name] = properties
    return anchors


def _service_blocks(lines: list[str], path: Path) -> dict[str, list[str]]:
    try:
        start = next(index for index, line in enumerate(lines) if line == "services:")
    except StopIteration:
        _fail(f"{path}: missing top-level services mapping")

    end = len(lines)
    for index in range(start + 1, len(lines)):
        if lines[index] and not lines[index].startswith(" "):
            end = index
            break

    blocks: dict[str, list[str]] = {}
    current: str | None = None
    service_re = re.compile(r"^  ([A-Za-z0-9_.-]+):\s*$")
    for line in lines[start + 1 : end]:
        match = service_re.fullmatch(line)
        if match:
            current = match.group(1)
            if current in blocks:
                _fail(f"{path}: duplicate service {current!r}")
            blocks[current] = []
        elif current is not None:
            blocks[current].append(line)
    if not blocks:
        _fail(f"{path}: services mapping is empty or has unsupported indentation")
    return blocks


def _direct_property(block: Iterable[str], name: str) -> str | None:
    pattern = re.compile(rf"^    {re.escape(name)}:(?:\s*(.*))?")
    found: str | None = None
    for line in block:
        match = pattern.fullmatch(line)
        if match:
            if found is not None:
                _fail(f"duplicate service property {name!r}")
            found = (match.group(1) or "").strip()
    return found


def _merged_anchors(block: Iterable[str]) -> list[str]:
    anchors: list[str] = []
    for line in block:
        match = re.fullmatch(r"    <<:\s*\*([A-Za-z0-9_.-]+)\s*", line)
        if match:
            anchors.append(match.group(1))
    return anchors


def _effective_property(
    block: list[str], anchors: dict[str, dict[str, str]], name: str
) -> str | None:
    direct = _direct_property(block, name)
    if direct is not None:
        return direct
    values = [anchors[item][name] for item in _merged_anchors(block) if name in anchors.get(item, {})]
    if len(values) > 1 and len(set(values)) > 1:
        _fail(f"conflicting inherited {name!r} values: {values}")
    return values[-1] if values else None


def _uses_latest(image: str) -> bool:
    return bool(re.search(r":latest(?:[}\"']|$)", image, flags=re.IGNORECASE))


def _unquote(value: str) -> str:
    if len(value) >= 2 and value[0] == value[-1] and value[0] in {"'", '"'}:
        return value[1:-1]
    return value


def check_compose_contract(root: Path, expected_release: str | None = None) -> str:
    root = root.resolve()
    first_party_versions: set[str] = set()
    for relative in DEFAULT_COMPOSES:
        path = root / relative
        lines = _yaml_lines(path)
        anchors = _top_level_anchors(lines)
        services = _service_blocks(lines, path)
        expected_images = DEFAULT_SERVICE_IMAGES[relative]
        if set(services) != set(expected_images):
            _fail(
                f"{relative}: service inventory mismatch; "
                f"missing={sorted(set(expected_images) - set(services))}, "
                f"unexpected={sorted(set(services) - set(expected_images))}"
            )

        build_lines = [line for line in lines if re.match(r"^\s*build\s*:", line)]
        if build_lines:
            _fail(f"{relative}: default Compose must not contain build: {build_lines[0].strip()}")

        for service, block in services.items():
            image = _effective_property(block, anchors, "image")
            if not image:
                _fail(f"{relative}: service {service!r} has no image")
            if _uses_latest(image):
                _fail(f"{relative}: service {service!r} uses forbidden latest tag: {image}")
            expected = expected_images[service]
            resolved = _unquote(image)
            if expected.startswith("ghcr.io/"):
                if re.search(rf"{re.escape(expected)}(?=[:@}}])", resolved) is None:
                    _fail(
                        f"{relative}: service {service!r} must default to repository {expected}; "
                        f"got {image}"
                    )
                version_match = re.search(
                    rf"{re.escape(expected)}:\$\{{FLCHAIN_VERSION:-"
                    rf"(v(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)\."
                    rf"(?:0|[1-9][0-9]*))\}}(?=[}}\"']|$)",
                    resolved,
                )
                if version_match is None:
                    _fail(
                        f"{relative}: service {service!r} must carry an exact semantic "
                        "default image tag selected by FLCHAIN_VERSION"
                    )
                first_party_versions.add(version_match.group(1))
            elif resolved != expected:
                _fail(
                    f"{relative}: third-party service {service!r} image changed; "
                    f"expected {expected}, got {image}"
                )

    for relative, expected_services in BUILD_OVERLAYS.items():
        path = root / relative
        lines = _yaml_lines(path)
        services = _service_blocks(lines, path)
        actual = {
            service
            for service, block in services.items()
            if _direct_property(block, "build") is not None
        }
        if actual != expected_services:
            missing = sorted(expected_services - actual)
            unexpected = sorted(actual - expected_services)
            _fail(
                f"{relative}: build service set mismatch; "
                f"missing={missing}, unexpected={unexpected}"
            )
        for service, block in services.items():
            image = _direct_property(block, "image")
            expected_image = BUILD_OVERLAY_IMAGES[service]
            if _unquote(image or "") != expected_image:
                _fail(
                    f"{relative}: build service {service!r} must use isolated local "
                    f"image {expected_image!r}; got {image!r}"
                )
            if _unquote(image or "").startswith("ghcr.io/"):
                _fail(
                    f"{relative}: build service {service!r} must not reuse a release "
                    "repository tag"
                )

    for relative, expected_services in CALIBRATED_OVERLAYS.items():
        path = root / relative
        lines = _yaml_lines(path)
        anchors = _top_level_anchors(lines)
        services = _service_blocks(lines, path)
        if set(services) != expected_services:
            _fail(
                f"{relative}: calibrated service set mismatch; "
                f"missing={sorted(expected_services - set(services))}, "
                f"unexpected={sorted(set(services) - expected_services)}"
            )
        if any(re.match(r"^\s*build\s*:", line) for line in lines):
            _fail(f"{relative}: calibrated production overlay must never contain build")
        for service, block in services.items():
            image = _effective_property(block, anchors, "image")
            if not image:
                _fail(f"{relative}: calibrated service {service!r} has no digest image override")
            resolved = _unquote(image)
            if not (
                resolved.startswith("${FLCHAIN_CAL_IMAGE:?")
                and "@sha256:digest" in resolved
                and resolved.endswith("}")
            ):
                _fail(
                    f"{relative}: calibrated service {service!r} must require "
                    "FLCHAIN_CAL_IMAGE as a registry digest"
                )
            pull_policy = _effective_property(block, anchors, "pull_policy")
            if _unquote(pull_policy or "") != "always":
                _fail(f"{relative}: calibrated service {service!r} must pull_policy: always")

    if len(first_party_versions) != 1:
        _fail(f"default Compose files use inconsistent release tags: {sorted(first_party_versions)}")
    actual_release = next(iter(first_party_versions))

    release_assets_path = root / "scripts/lib/release-assets.sh"
    installer_release = _single_version_match(
        release_assets_path,
        r'^FLCHAIN_DEFAULT_VERSION="(v[0-9]+\.[0-9]+\.[0-9]+)"$',
        "Unix installer default",
    )
    for architecture, expected_glibc in LINUX_NODE_GLIBC_BASELINES.items():
        variable = f"FLCHAIN_LINUX_{architecture.upper()}_MIN_GLIBC"
        configured_glibc = _single_literal_match(
            release_assets_path,
            rf'^{re.escape(variable)}="([0-9]+\.[0-9]+)"$',
            f"Unix installer {architecture} glibc baseline",
        )
        if configured_glibc != expected_glibc:
            _fail(
                f"Unix installer {architecture} glibc baseline {configured_glibc} "
                f"does not match release asset contract {expected_glibc}"
            )
    powershell_release = _single_version_match(
        root / "scripts/setup.ps1",
        r'^\$Version\s*=.*?else\s*\{\s*"(v[0-9]+\.[0-9]+\.[0-9]+)"\s*\}\s*$',
        "PowerShell installer default",
    )
    compose_env_release = _single_version_match(
        root / "docker/compose.env.example",
        r'^FLCHAIN_VERSION=(v[0-9]+\.[0-9]+\.[0-9]+)$',
        "Compose example default",
    )
    defaults = {
        "Compose": actual_release,
        "Unix installer": installer_release,
        "PowerShell installer": powershell_release,
        "Compose example": compose_env_release,
    }
    if len(set(defaults.values())) != 1:
        _fail(f"distribution default versions disagree: {defaults}")

    if expected_release is not None:
        if not RELEASE_RE.fullmatch(expected_release):
            _fail("expected Compose release must be an exact stable semantic tag")
        if actual_release != expected_release:
            _fail(
                f"default Compose release {actual_release} does not match "
                f"requested release {expected_release}"
            )
    return actual_release


def _load_json(path: Path, label: str) -> Any:
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeError, json.JSONDecodeError) as exc:
        _fail(f"cannot load {label} {path}: {exc}")


def _capabilities(path: Path) -> tuple[int, int]:
    value = _load_json(path, "protocol capability manifest")
    if not isinstance(value, dict):
        _fail("protocol capability manifest must be a JSON object")
    runtime = value.get("runtime_spec_version")
    protocol = value.get("fl_protocol_version")
    if not isinstance(runtime, int) or isinstance(runtime, bool) or runtime <= 0:
        _fail("protocol capability manifest has invalid runtime_spec_version")
    if not isinstance(protocol, int) or isinstance(protocol, bool) or protocol <= 0:
        _fail("protocol capability manifest has invalid fl_protocol_version")
    return runtime, protocol


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    try:
        with path.open("rb") as handle:
            for chunk in iter(lambda: handle.read(1024 * 1024), b""):
                digest.update(chunk)
    except OSError as exc:
        _fail(f"cannot hash {path}: {exc}")
    return digest.hexdigest()


def _wheel_platform(filename: str) -> tuple[str, str, str]:
    if not filename.endswith(".whl"):
        _fail(f"privacy wheel has non-wheel filename: {filename}")
    try:
        distribution, _version, python_tag, _abi_tag, platform = filename[:-4].rsplit("-", 4)
    except ValueError:
        _fail(f"cannot parse wheel filename: {filename}")
    if distribution != "flchain_privacy_python":
        _fail(f"unexpected wheel distribution {distribution!r} in {filename}")
    if not re.fullmatch(r"cp[0-9]{3,}", python_tag):
        _fail(f"wheel {filename} does not carry an exact CPython ABI tag")

    if platform == "win_amd64":
        return "windows", "x86_64", python_tag
    if platform == "win_arm64":
        return "windows", "aarch64", python_tag
    if platform.startswith("macosx_"):
        if platform.endswith("_arm64"):
            return "macos", "aarch64", python_tag
        if platform.endswith("_x86_64"):
            return "macos", "x86_64", python_tag
    if platform.startswith(("manylinux", "musllinux", "linux")):
        if platform.endswith("_aarch64"):
            return "linux", "aarch64", python_tag
        if platform.endswith("_x86_64"):
            return "linux", "x86_64", python_tag
    _fail(f"unsupported privacy wheel platform in {filename}: {platform}")


def _expected_fl_wheel_name(release_version: str) -> str:
    if not RELEASE_RE.fullmatch(release_version):
        _fail("release version must be an exact stable semantic tag")
    return f"flchain_fl-{release_version.removeprefix('v')}-py3-none-any.whl"


def _expected_python_lock_name(release_version: str) -> str:
    if not RELEASE_RE.fullmatch(release_version):
        _fail("release version must be an exact stable semantic tag")
    return f"flchain-native-python-lock-{release_version}.toml"


def _validate_python_lock(path: Path, release_version: str) -> None:
    expected_name = _expected_python_lock_name(release_version)
    if path.name != expected_name:
        _fail(f"native Python lock must be named {expected_name}; got {path.name}")
    try:
        validate_native_python_lock(path, release_version)
    except NativeLockError as exc:
        _fail(f"invalid native Python lock: {exc}")


def _validate_fl_wheel(path: Path, release_version: str) -> None:
    expected_name = _expected_fl_wheel_name(release_version)
    if path.name != expected_name:
        _fail(f"flchain-fl wheel must be named {expected_name}; got {path.name}")

    package_version = release_version.removeprefix("v")
    dist_info = f"flchain_fl-{package_version}.dist-info"
    metadata_name = f"{dist_info}/METADATA"
    wheel_name = f"{dist_info}/WHEEL"
    try:
        with zipfile.ZipFile(path) as archive:
            names = archive.namelist()
            if names.count(metadata_name) != 1 or names.count(wheel_name) != 1:
                _fail(
                    f"{path.name} must contain exactly one {metadata_name} and {wheel_name}"
                )
            metadata_bytes = archive.read(metadata_name)
            wheel_bytes = archive.read(wheel_name)
    except (OSError, zipfile.BadZipFile, KeyError) as exc:
        _fail(f"cannot inspect flchain-fl wheel {path}: {exc}")

    try:
        metadata = Parser().parsestr(metadata_bytes.decode("utf-8"))
        wheel_metadata = Parser().parsestr(wheel_bytes.decode("utf-8"))
    except UnicodeDecodeError as exc:
        _fail(f"flchain-fl wheel metadata is not UTF-8: {exc}")
    if metadata.get("Name") != "flchain-fl":
        _fail(f"{path.name} METADATA Name must be flchain-fl")
    if metadata.get("Version") != package_version:
        _fail(f"{path.name} METADATA Version must be {package_version}")
    if metadata.get("Requires-Python") != ">=3.11":
        _fail(f"{path.name} METADATA Requires-Python must be >=3.11")
    if wheel_metadata.get_all("Tag", []) != ["py3-none-any"]:
        _fail(f"{path.name} WHEEL Tag must be exactly py3-none-any")


def _classify_asset(path: Path, release_version: str) -> dict[str, Any]:
    name = path.name
    if not SAFE_ASSET_RE.fullmatch(name):
        _fail(f"unsafe release asset name: {name!r}")

    if name in NODE_ASSET_TARGETS:
        os_name, arch = NODE_ASSET_TARGETS[name]
        return {
            "kind": "node",
            "os": os_name,
            "arch": arch,
            "python_abi": None,
            "name": name,
            "sha256": _sha256(path),
        }

    expected_spec = f"flchain-public-testnet-raw-{release_version}.json"
    if name == expected_spec:
        value = _load_json(path, "canonical public-testnet raw spec")
        if not isinstance(value, dict) or "genesis" not in value:
            _fail(f"canonical public-testnet raw spec is not a chain-spec JSON object: {name}")
        return {
            "kind": "chain-spec",
            "os": "any",
            "arch": "any",
            "python_abi": None,
            "name": name,
            "sha256": _sha256(path),
        }

    if name == _expected_fl_wheel_name(release_version):
        _validate_fl_wheel(path, release_version)
        return {
            "kind": "fl-wheel",
            "os": "any",
            "arch": "any",
            "python_abi": None,
            "name": name,
            "sha256": _sha256(path),
        }

    if name == _expected_python_lock_name(release_version):
        _validate_python_lock(path, release_version)
        return {
            "kind": "python-lock",
            "os": "any",
            "arch": "any",
            "python_abi": None,
            "name": name,
            "sha256": _sha256(path),
        }

    if name.startswith("flchain_privacy_python-") and name.endswith(".whl"):
        os_name, arch, python_abi = _wheel_platform(name)
        return {
            "kind": "privacy-wheel",
            "os": os_name,
            "arch": arch,
            "python_abi": python_abi,
            "name": name,
            "sha256": _sha256(path),
        }

    _fail(f"unrecognized release asset: {name}")


def _validate_asset_shape(asset: Any, index: int) -> None:
    if not isinstance(asset, dict):
        _fail(f"assets[{index}] must be an object")
    required = {"kind", "os", "arch", "python_abi", "name", "sha256"}
    if set(asset) != required:
        _fail(
            f"assets[{index}] fields differ from schema; "
            f"missing={sorted(required - set(asset))}, extra={sorted(set(asset) - required)}"
        )
    if not isinstance(asset["kind"], str) or asset["kind"] not in {
        "node",
        "fl-wheel",
        "python-lock",
        "privacy-wheel",
        "chain-spec",
    }:
        _fail(f"assets[{index}] has unsupported kind {asset['kind']!r}")
    for field in ("os", "arch", "name", "sha256"):
        if not isinstance(asset[field], str) or not asset[field]:
            _fail(f"assets[{index}].{field} must be a non-empty string")
    if not SAFE_ASSET_RE.fullmatch(asset["name"]):
        _fail(f"assets[{index}].name is unsafe: {asset['name']!r}")
    if not SHA256_RE.fullmatch(asset["sha256"]):
        _fail(f"assets[{index}].sha256 must be 64 lowercase hex characters")

    kind = asset["kind"]
    if kind == "node":
        if asset["os"] not in {"linux", "macos"} or asset["arch"] not in {
            "x86_64",
            "aarch64",
        }:
            _fail(f"assets[{index}] has unsupported node platform")
        if asset["python_abi"] is not None:
            _fail(f"assets[{index}] node python_abi must be null")
        expected_names = {
            target: name for name, target in NODE_ASSET_TARGETS.items()
        }
        expected_name = expected_names.get((asset["os"], asset["arch"]))
        if asset["name"] != expected_name:
            _fail(f"assets[{index}] node must be named {expected_name}")
    elif kind in {"chain-spec", "fl-wheel", "python-lock"}:
        if (asset["os"], asset["arch"], asset["python_abi"]) != ("any", "any", None):
            _fail(f"assets[{index}] {kind} platform must be any/any/null")
        if kind == "fl-wheel" and not re.fullmatch(
            r"flchain_fl-[0-9]+\.[0-9]+\.[0-9]+-py3-none-any\.whl", asset["name"]
        ):
            _fail(f"assets[{index}] has invalid flchain-fl wheel name")
        if kind == "python-lock" and not re.fullmatch(
            r"flchain-native-python-lock-v[0-9]+\.[0-9]+\.[0-9]+\.toml",
            asset["name"],
        ):
            _fail(f"assets[{index}] has invalid native Python lock name")
    else:
        if asset["os"] not in {"linux", "macos", "windows"}:
            _fail(f"assets[{index}] has unsupported wheel OS")
        if asset["arch"] not in {"x86_64", "aarch64"}:
            _fail(f"assets[{index}] has unsupported wheel architecture")
        if not isinstance(asset["python_abi"], str) or not re.fullmatch(
            r"cp[0-9]{3,}", asset["python_abi"]
        ):
            _fail(f"assets[{index}] wheel python_abi must be an exact CPython tag")
        parsed_platform = _wheel_platform(asset["name"])
        declared_platform = (asset["os"], asset["arch"], asset["python_abi"])
        if parsed_platform != declared_platform:
            _fail(
                f"assets[{index}] wheel filename platform {parsed_platform} "
                f"does not match declared {declared_platform}"
            )


def _validate_image_shape(image: Any, index: int, release_version: str, git_sha: str) -> None:
    if not isinstance(image, dict):
        _fail(f"oci_images[{index}] must be an object")
    required = {"component", "repository", "tags", "digest"}
    if set(image) != required:
        _fail(
            f"oci_images[{index}] fields differ from schema; "
            f"missing={sorted(required - set(image))}, extra={sorted(set(image) - required)}"
        )
    component = image.get("component")
    if not isinstance(component, str):
        _fail(f"oci_images[{index}].component must be a string")
    if component not in OCI_REPOSITORIES:
        _fail(f"oci_images[{index}] has unsupported component {component!r}")
    if image.get("repository") != OCI_REPOSITORIES[component]:
        _fail(f"oci_images[{index}] repository does not match component {component}")
    expected_tags = [release_version, f"sha-{git_sha}"]
    if image.get("tags") != expected_tags:
        _fail(f"oci_images[{index}] tags must be exactly {expected_tags}")
    if not isinstance(image.get("digest"), str) or not DIGEST_RE.fullmatch(image["digest"]):
        _fail(f"oci_images[{index}] digest must be a sha256 OCI digest")


def release_image_digests(images: Any, release_version: str, git_sha: str) -> dict[str, str]:
    if not isinstance(images, list):
        _fail("release manifest oci_images must be an array")
    digests: dict[str, str] = {}
    for index, image in enumerate(images):
        _validate_image_shape(image, index, release_version, git_sha)
        component = image["component"]
        if component in digests:
            _fail(f"duplicate OCI component {component}")
        digests[component] = image["digest"]
    if digests.keys() != OCI_REPOSITORIES.keys():
        _fail(
            "OCI component set mismatch; "
            f"missing={sorted(OCI_REPOSITORIES.keys() - digests.keys())}, "
            f"unexpected={sorted(digests.keys() - OCI_REPOSITORIES.keys())}"
        )
    return digests


def validate_manifest(
    manifest: Any,
    capabilities_path: Path,
    assets_dir: Path | None = None,
    expected_release: str | None = None,
    expected_git_sha: str | None = None,
) -> None:
    if not isinstance(manifest, dict):
        _fail("release manifest must be a JSON object")
    required = {
        "schema_version",
        "release_version",
        "git_sha",
        "runtime_spec_version",
        "fl_protocol_version",
        "assets",
        "oci_images",
    }
    if set(manifest) != required:
        _fail(
            "release manifest fields differ from schema; "
            f"missing={sorted(required - set(manifest))}, extra={sorted(set(manifest) - required)}"
        )
    if manifest["schema_version"] != SCHEMA_VERSION:
        _fail(f"unsupported release manifest schema_version {manifest['schema_version']!r}")

    release_version = manifest["release_version"]
    git_sha = manifest["git_sha"]
    if not isinstance(release_version, str) or not RELEASE_RE.fullmatch(release_version):
        _fail("release_version must be an exact stable semantic tag such as v0.4.0")
    if not isinstance(git_sha, str) or not SHA_RE.fullmatch(git_sha):
        _fail("git_sha must be the full 40-character lowercase commit SHA")
    if expected_release is not None and release_version != expected_release:
        _fail(f"release_version {release_version!r} does not match expected {expected_release!r}")
    if expected_git_sha is not None and git_sha != expected_git_sha:
        _fail(f"git_sha {git_sha!r} does not match expected {expected_git_sha!r}")

    runtime, protocol = _capabilities(capabilities_path)
    if manifest["runtime_spec_version"] != runtime:
        _fail(
            "release manifest runtime_spec_version does not match "
            f"{capabilities_path}: {manifest['runtime_spec_version']!r} != {runtime}"
        )
    if manifest["fl_protocol_version"] != protocol:
        _fail(
            "release manifest fl_protocol_version does not match "
            f"{capabilities_path}: {manifest['fl_protocol_version']!r} != {protocol}"
        )

    assets = manifest["assets"]
    if not isinstance(assets, list) or not assets:
        _fail("release manifest assets must be a non-empty array")
    names: set[str] = set()
    platform_keys: set[tuple[Any, ...]] = set()
    for index, asset in enumerate(assets):
        _validate_asset_shape(asset, index)
        if asset["name"] in names:
            _fail(f"duplicate release asset name: {asset['name']}")
        names.add(asset["name"])
        key = (asset["kind"], asset["os"], asset["arch"], asset["python_abi"])
        if key in platform_keys:
            _fail(f"duplicate release asset platform selector: {key}")
        platform_keys.add(key)

    expected_nodes = {
        ("node", "linux", "x86_64", None),
        ("node", "linux", "aarch64", None),
        ("node", "macos", "x86_64", None),
        ("node", "macos", "aarch64", None),
    }
    if not expected_nodes.issubset(platform_keys):
        _fail(f"release is missing node platforms: {sorted(expected_nodes - platform_keys)}")
    spec_key = ("chain-spec", "any", "any", None)
    if spec_key not in platform_keys:
        _fail("release is missing the canonical public-testnet raw chain spec")
    spec_name = f"flchain-public-testnet-raw-{release_version}.json"
    if spec_name not in names:
        _fail(f"canonical chain-spec asset must be named {spec_name}")

    fl_wheel_key = ("fl-wheel", "any", "any", None)
    if fl_wheel_key not in platform_keys:
        _fail("release is missing the pure-Python flchain-fl wheel")
    fl_wheel_name = _expected_fl_wheel_name(release_version)
    if fl_wheel_name not in names:
        _fail(f"flchain-fl wheel asset must be named {fl_wheel_name}")

    python_lock_key = ("python-lock", "any", "any", None)
    if python_lock_key not in platform_keys:
        _fail("release is missing the native Python dependency lock")
    python_lock_name = _expected_python_lock_name(release_version)
    if python_lock_name not in names:
        _fail(f"native Python lock asset must be named {python_lock_name}")

    wheel_abis = {asset["python_abi"] for asset in assets if asset["kind"] == "privacy-wheel"}
    required_abis = {"cp311", "cp312", "cp313"}
    if not required_abis.issubset(wheel_abis):
        _fail("release must contain privacy wheels for CPython 3.11, 3.12, and 3.13")
    required_wheel_platforms = {
        ("linux", "x86_64"),
        ("linux", "aarch64"),
        ("macos", "x86_64"),
        ("macos", "aarch64"),
        ("windows", "x86_64"),
    }
    for abi in sorted(required_abis):
        for os_name, arch in sorted(required_wheel_platforms):
            if not any(
                asset["kind"] == "privacy-wheel"
                and asset["python_abi"] == abi
                and asset["os"] == os_name
                and asset["arch"] == arch
                for asset in assets
            ):
                _fail(f"release is missing a {os_name}/{arch} privacy wheel for {abi}")

    release_image_digests(manifest["oci_images"], release_version, git_sha)

    if assets_dir is not None:
        assets_dir = assets_dir.resolve()
        if not assets_dir.is_dir():
            _fail(f"asset directory does not exist: {assets_dir}")
        entries = list(assets_dir.iterdir())
        unsupported = [path.name for path in entries if path.is_symlink() or not path.is_file()]
        if unsupported:
            _fail(f"asset directory contains unsupported entries: {sorted(unsupported)}")
        actual_names = {path.name for path in entries}
        if actual_names != names:
            _fail(
                "asset directory differs from manifest; "
                f"missing={sorted(names - actual_names)}, unlisted={sorted(actual_names - names)}"
            )
        for asset in assets:
            path = assets_dir / asset["name"]
            if path.is_symlink() or not path.is_file():
                _fail(f"release asset is missing or a symlink: {path}")
            actual_hash = _sha256(path)
            if actual_hash != asset["sha256"]:
                _fail(
                    f"SHA-256 mismatch for {asset['name']}: "
                    f"manifest={asset['sha256']} actual={actual_hash}"
                )
            if asset["kind"] == "fl-wheel":
                _validate_fl_wheel(path, release_version)
            elif asset["kind"] == "python-lock":
                _validate_python_lock(path, release_version)


def _load_oci_metadata(directory: Path) -> list[dict[str, Any]]:
    if not directory.is_dir():
        _fail(f"OCI metadata directory does not exist: {directory}")
    entries = sorted(directory.iterdir(), key=lambda path: path.name)
    invalid = [path.name for path in entries if path.is_symlink() or path.suffix != ".json"]
    if invalid:
        _fail(f"OCI metadata directory contains unsupported entries: {invalid}")
    files = [path for path in entries if path.is_file()]
    if len(files) != len(OCI_REPOSITORIES):
        _fail(
            f"OCI metadata directory must contain exactly {len(OCI_REPOSITORIES)} JSON files; "
            f"found {[path.name for path in files]}"
        )
    values: list[dict[str, Any]] = []
    for path in files:
        value = _load_json(path, "OCI metadata")
        if not isinstance(value, dict):
            _fail(f"OCI metadata {path} must be a JSON object")
        values.append(value)
    return sorted(values, key=lambda item: str(item.get("component", "")))


def build_manifest(
    release_version: str,
    git_sha: str,
    capabilities_path: Path,
    assets_dir: Path,
    oci_dir: Path,
) -> dict[str, Any]:
    if not RELEASE_RE.fullmatch(release_version):
        _fail("release tag must be an exact stable semantic tag such as v0.4.0")
    if not SHA_RE.fullmatch(git_sha):
        _fail("git SHA must be the full 40-character lowercase commit SHA")
    runtime, protocol = _capabilities(capabilities_path)
    if not assets_dir.is_dir():
        _fail(f"asset directory does not exist: {assets_dir}")
    entries = list(assets_dir.iterdir())
    unsupported = [path.name for path in entries if path.is_symlink() or not path.is_file()]
    if unsupported:
        _fail(f"release asset directory contains unsupported entries: {sorted(unsupported)}")
    asset_paths = sorted(
        entries,
        key=lambda path: path.name,
    )
    if not asset_paths:
        _fail("release asset directory is empty")
    assets = [_classify_asset(path, release_version) for path in asset_paths]
    assets.sort(key=lambda item: (item["kind"], item["name"]))
    manifest: dict[str, Any] = {
        "schema_version": SCHEMA_VERSION,
        "release_version": release_version,
        "git_sha": git_sha,
        "runtime_spec_version": runtime,
        "fl_protocol_version": protocol,
        "assets": assets,
        "oci_images": _load_oci_metadata(oci_dir),
    }
    validate_manifest(
        manifest,
        capabilities_path,
        assets_dir=assets_dir,
        expected_release=release_version,
        expected_git_sha=git_sha,
    )
    return manifest


def _write_json(path: Path, value: Any) -> None:
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(value, indent=2, sort_keys=False) + "\n", encoding="utf-8")
    except OSError as exc:
        _fail(f"cannot write {path}: {exc}")


def _expect_failure(action: Any, label: str) -> None:
    try:
        action()
    except DistributionError:
        return
    _fail(f"self-test expected failure: {label}")


def _checked_in_flchain_version(lock_path: Path) -> str:
    """flchain-fl version recorded in the checked-in uv.lock."""
    match = re.search(
        r'name = "flchain-fl"\s*\nversion = "([0-9]+\.[0-9]+\.[0-9]+)"',
        lock_path.read_text(encoding="utf-8"),
    )
    if match is None:
        _fail("checked-in uv.lock does not pin a flchain-fl version")
    return match.group(1)


def self_test() -> None:
    checked_in_lock = Path(__file__).resolve().parents[1] / "fl/uv.lock"
    # The fixture release must track the checked-in package version: the lock
    # is copied verbatim into the synthetic release below, and the manifest
    # contract requires lock version == release tag.
    release = f"v{_checked_in_flchain_version(checked_in_lock)}"
    git_sha = "1" * 40
    with tempfile.TemporaryDirectory(prefix="flchain-distribution-test-") as temp:
        root = Path(temp)
        docker = root / "docker"
        docker.mkdir()
        for relative, expected_images in DEFAULT_SERVICE_IMAGES.items():
            target = root / relative
            target.parent.mkdir(parents=True, exist_ok=True)
            content = ""
            inherited_node = relative == Path("docker/docker-compose.yml")
            if inherited_node:
                content += (
                    "x-node: &node\n"
                    "  image: ghcr.io/patrickeleeve/flchain-node:"
                    f"${{FLCHAIN_VERSION:-{release}}}\n"
                )
            content += "services:\n"
            for service, expected_image in expected_images.items():
                content += f"  {service}:\n"
                if inherited_node and service == "node":
                    content += "    <<: *node\n"
                else:
                    image = (
                        f"{expected_image}:${{FLCHAIN_VERSION:-{release}}}"
                        if expected_image.startswith("ghcr.io/")
                        else expected_image
                    )
                    content += f"    image: {image}\n"
            target.write_text(content, encoding="utf-8")
        for relative, services in BUILD_OVERLAYS.items():
            target = root / relative
            target.write_text(
                "services:\n"
                + "".join(
                    f"  {service}:\n"
                    f"    image: {BUILD_OVERLAY_IMAGES[service]}\n"
                    "    build: *local\n"
                    for service in sorted(services)
                ),
                encoding="utf-8",
            )
        for relative, services in CALIBRATED_OVERLAYS.items():
            target = root / relative
            target.write_text(
                "x-calibrated: &calibrated\n"
                "  image: ${FLCHAIN_CAL_IMAGE:?set image@sha256:digest}\n"
                "  pull_policy: always\n"
                "services:\n"
                + "".join(
                    f"  {service}:\n    <<: *calibrated\n" for service in sorted(services)
                ),
                encoding="utf-8",
            )
        release_lib = root / "scripts/lib/release-assets.sh"
        release_lib.parent.mkdir(parents=True)
        release_lib.write_text(
            f'FLCHAIN_DEFAULT_VERSION="{release}"\n'
            'FLCHAIN_LINUX_X86_64_MIN_GLIBC="2.35"\n'
            'FLCHAIN_LINUX_AARCH64_MIN_GLIBC="2.39"\n',
            encoding="utf-8",
        )
        (root / "scripts/setup.ps1").write_text(
            f'$Version = if ($env:FLCHAIN_VERSION) {{ $env:FLCHAIN_VERSION }} else {{ "{release}" }}\n',
            encoding="utf-8",
        )
        (docker / "compose.env.example").write_text(
            f"FLCHAIN_VERSION={release}\n", encoding="utf-8"
        )
        check_compose_contract(root, release)
        default_path = root / DEFAULT_COMPOSES[0]
        valid_default = default_path.read_text(encoding="utf-8")
        default_path.write_text(
            valid_default.replace(f":-{release}}}", ":-latest}"), encoding="utf-8"
        )
        _expect_failure(lambda: check_compose_contract(root), "latest Compose image")
        default_path.write_text(valid_default, encoding="utf-8")

        capabilities = root / "protocol.json"
        _write_json(capabilities, {"runtime_spec_version": 38, "fl_protocol_version": 6})
        assets_dir = root / "assets"
        assets_dir.mkdir()
        (assets_dir / "flchain-node-linux-gnu-glibc2.35-x86_64").write_bytes(b"node-x86")
        (assets_dir / "flchain-node-linux-gnu-glibc2.39-aarch64").write_bytes(b"node-arm")
        (assets_dir / "flchain-node-macos-x86_64").write_bytes(b"node-macos-x86")
        (assets_dir / "flchain-node-macos-aarch64").write_bytes(b"node-macos-arm")
        _write_json(
            assets_dir / f"flchain-public-testnet-raw-{release}.json",
            {"genesis": {"raw": {"top": {}}}},
        )
        fl_wheel = assets_dir / _expected_fl_wheel_name(release)
        package_version = release.removeprefix("v")
        dist_info = f"flchain_fl-{package_version}.dist-info"
        with zipfile.ZipFile(fl_wheel, "w") as archive:
            archive.writestr(
                f"{dist_info}/METADATA",
                "Metadata-Version: 2.4\n"
                "Name: flchain-fl\n"
                f"Version: {package_version}\n"
                "Requires-Python: >=3.11\n",
            )
            archive.writestr(
                f"{dist_info}/WHEEL",
                "Wheel-Version: 1.0\n"
                "Generator: flchain-distribution-self-test\n"
                "Root-Is-Purelib: true\n"
                "Tag: py3-none-any\n",
            )
        python_lock = assets_dir / _expected_python_lock_name(release)
        python_lock.write_bytes(checked_in_lock.read_bytes())
        wheel_platforms = (
            "manylinux_2_34_x86_64",
            "manylinux_2_34_aarch64",
            "macosx_14_0_x86_64",
            "macosx_14_0_arm64",
            "win_amd64",
        )
        for abi in ("cp311", "cp312", "cp313"):
            for platform in wheel_platforms:
                (
                    assets_dir
                    / f"flchain_privacy_python-0.1.0-{abi}-{abi}-{platform}.whl"
                ).write_bytes(f"{abi}-{platform}".encode())
        oci_dir = root / "oci"
        oci_dir.mkdir()
        for index, (component, repository) in enumerate(OCI_REPOSITORIES.items(), start=1):
            _write_json(
                oci_dir / f"{component}.json",
                {
                    "component": component,
                    "repository": repository,
                    "tags": [release, f"sha-{git_sha}"],
                    "digest": f"sha256:{index:064x}",
                },
            )
        manifest = build_manifest(release, git_sha, capabilities, assets_dir, oci_dir)
        validate_manifest(manifest, capabilities, assets_dir, release, git_sha)

        missing_path = assets_dir / "flchain-node-macos-aarch64"
        missing_content = missing_path.read_bytes()
        missing_path.unlink()
        _expect_failure(
            lambda: validate_manifest(manifest, capabilities, assets_dir, release, git_sha),
            "missing asset",
        )
        missing_path.write_bytes(missing_content)

        node_asset = next(item for item in manifest["assets"] if item["kind"] == "node")
        node_path = assets_dir / node_asset["name"]
        original = node_path.read_bytes()
        node_path.write_bytes(original + b"tampered")
        _expect_failure(
            lambda: validate_manifest(manifest, capabilities, assets_dir, release, git_sha),
            "tampered asset",
        )
        node_path.write_bytes(original)

        invalid_fl_wheel = json.loads(json.dumps(manifest))
        next(
            item for item in invalid_fl_wheel["assets"] if item["kind"] == "fl-wheel"
        )["name"] = "flchain_fl-9.9.9-py3-none-any.whl"
        _expect_failure(
            lambda: validate_manifest(invalid_fl_wheel, capabilities, expected_release=release),
            "flchain-fl release version mismatch",
        )

        original_fl_wheel = fl_wheel.read_bytes()
        with zipfile.ZipFile(fl_wheel, "w") as archive:
            archive.writestr(
                f"{dist_info}/METADATA",
                "Metadata-Version: 2.4\n"
                "Name: flchain-fl\n"
                "Version: 9.9.9\n"
                "Requires-Python: >=3.11\n",
            )
            archive.writestr(
                f"{dist_info}/WHEEL",
                "Wheel-Version: 1.0\nRoot-Is-Purelib: true\nTag: py3-none-any\n",
            )
        tampered_fl_manifest = json.loads(json.dumps(manifest))
        next(
            item
            for item in tampered_fl_manifest["assets"]
            if item["kind"] == "fl-wheel"
        )["sha256"] = _sha256(fl_wheel)
        _expect_failure(
            lambda: validate_manifest(
                tampered_fl_manifest, capabilities, assets_dir, release, git_sha
            ),
            "flchain-fl wheel metadata mismatch",
        )
        fl_wheel.write_bytes(original_fl_wheel)

        original_python_lock = python_lock.read_bytes()
        # Universal newline handling also covers existing CRLF checkouts.
        lock_text = python_lock.read_text(encoding="utf-8")
        torch_pin = f'name = "torch"\nversion = "{TORCH_VERSION}"'
        if lock_text.count(torch_pin) != 1:
            _fail("self-test requires exactly one Torch version to mutate")
        python_lock.write_text(
            lock_text.replace(torch_pin, 'name = "torch"\nversion = "9.9.9"'),
            encoding="utf-8",
        )
        tampered_lock_manifest = json.loads(json.dumps(manifest))
        next(
            item
            for item in tampered_lock_manifest["assets"]
            if item["kind"] == "python-lock"
        )["sha256"] = _sha256(python_lock)
        _expect_failure(
            lambda: validate_manifest(
                tampered_lock_manifest, capabilities, assets_dir, release, git_sha
            ),
            "native Python lock Torch mismatch",
        )
        python_lock.write_bytes(original_python_lock)

        unknown_platform = json.loads(json.dumps(manifest))
        unknown_wheel = next(
            item for item in unknown_platform["assets"] if item["kind"] == "privacy-wheel"
        )
        unknown_wheel["arch"] = "riscv64"
        _expect_failure(
            lambda: validate_manifest(unknown_platform, capabilities, expected_release=release),
            "unknown platform",
        )

        _write_json(capabilities, {"runtime_spec_version": 39, "fl_protocol_version": 6})
        _expect_failure(
            lambda: validate_manifest(manifest, capabilities, assets_dir, release, git_sha),
            "runtime spec compatibility mismatch",
        )
        _write_json(capabilities, {"runtime_spec_version": 38, "fl_protocol_version": 7})
        _expect_failure(
            lambda: validate_manifest(manifest, capabilities, assets_dir, release, git_sha),
            "FL protocol compatibility mismatch",
        )


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    subparsers = parser.add_subparsers(dest="command")

    check = subparsers.add_parser("check-composes", help="check image-only Compose defaults")
    check.add_argument("--root", type=Path, default=Path(__file__).resolve().parents[1])
    check.add_argument("--expected-release")

    build = subparsers.add_parser("build-manifest", help="create a verified release manifest")
    build.add_argument("--release-version", required=True)
    build.add_argument("--git-sha", required=True)
    build.add_argument("--capabilities", type=Path, required=True)
    build.add_argument("--assets-dir", type=Path, required=True)
    build.add_argument("--oci-dir", type=Path, required=True)
    build.add_argument("--output", type=Path, required=True)

    verify = subparsers.add_parser("verify-manifest", help="verify compatibility and asset hashes")
    verify.add_argument("--manifest", type=Path, required=True)
    verify.add_argument("--capabilities", type=Path, required=True)
    verify.add_argument("--assets-dir", type=Path)
    verify.add_argument("--expected-release")
    verify.add_argument("--expected-git-sha")

    verify_fl_wheel = subparsers.add_parser(
        "verify-fl-wheel", help="verify the pure-Python package wheel metadata"
    )
    verify_fl_wheel.add_argument("--wheel", type=Path, required=True)
    verify_fl_wheel.add_argument("--release-version", required=True)

    verify_python_lock = subparsers.add_parser(
        "verify-python-lock", help="verify the versioned native Python dependency lock"
    )
    verify_python_lock.add_argument("--lock", type=Path, required=True)
    verify_python_lock.add_argument("--release-version", required=True)

    subparsers.add_parser("self-test", help="run dependency-free negative-path checks")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = _parser().parse_args(argv)
    command = args.command or "check-composes"
    try:
        if command == "check-composes":
            root = getattr(args, "root", Path(__file__).resolve().parents[1])
            check_compose_contract(root, getattr(args, "expected_release", None))
            print("distribution Compose contract: OK")
        elif command == "build-manifest":
            manifest = build_manifest(
                args.release_version,
                args.git_sha,
                args.capabilities,
                args.assets_dir,
                args.oci_dir,
            )
            _write_json(args.output, manifest)
            print(f"release manifest written and verified: {args.output}")
        elif command == "verify-manifest":
            manifest = _load_json(args.manifest, "release manifest")
            validate_manifest(
                manifest,
                args.capabilities,
                args.assets_dir,
                args.expected_release,
                args.expected_git_sha,
            )
            print("release manifest compatibility and hashes: OK")
        elif command == "verify-fl-wheel":
            _validate_fl_wheel(args.wheel, args.release_version)
            print("flchain-fl wheel metadata: OK")
        elif command == "verify-python-lock":
            _validate_python_lock(args.lock, args.release_version)
            print("native Python dependency lock: OK")
        elif command == "self-test":
            self_test()
            print("distribution checker self-test: OK")
        else:  # pragma: no cover - argparse owns this path
            _fail(f"unknown command {command!r}")
    except DistributionError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
