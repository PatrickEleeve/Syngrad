#!/usr/bin/env python3
"""Static deployment-safety checks for FLChain Docker, scripts, and docs."""

from __future__ import annotations

import re
import sys
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
CHECK_ROOTS = ("docker", "scripts", "docs")
EXTRA_FILES = ("README.md",)
TEXT_SUFFIXES = {
    ".env",
    ".example",
    ".json",
    ".md",
    ".py",
    ".sh",
    ".tex",
    ".toml",
    ".yml",
    ".yaml",
}


def iter_files() -> list[Path]:
    files: list[Path] = []
    for root_name in CHECK_ROOTS:
        root = ROOT / root_name
        if root.exists():
            files.extend(path for path in root.rglob("*") if path.is_file())
    files.extend(ROOT / name for name in EXTRA_FILES if (ROOT / name).exists())
    return sorted(
        path
        for path in files
        if path.suffix in TEXT_SUFFIXES or path.name.endswith(".env.example")
    )


def rel(path: Path) -> str:
    return str(path.relative_to(ROOT))


def check_no_remote_script_pipe(path: Path, text: str) -> list[str]:
    findings: list[str] = []
    if path.name == "security_audit.py":
        return findings
    for line_no, line in enumerate(text.splitlines(), start=1):
        if re.search(r"\b(curl|wget)\b\s+(https?://|\S*https?://).*?\|\s*(sh|bash)\b", line):
            findings.append(f"{rel(path)}:{line_no}: remote script piped to shell")
    return findings


def check_docker_images(path: Path, text: str) -> list[str]:
    if path.name not in {"docker-compose.yml", "docker-compose.lowmem.yml"} and not path.name.startswith("Dockerfile"):
        return []
    findings: list[str] = []
    for line_no, line in enumerate(text.splitlines(), start=1):
        stripped = line.strip()
        if stripped.startswith("FROM "):
            image = stripped.split()[1]
            if ":" not in image and "@" not in image:
                findings.append(f"{rel(path)}:{line_no}: Docker base image is not version-tagged: {image}")
            if image.endswith(":latest"):
                findings.append(f"{rel(path)}:{line_no}: Docker base image uses latest tag")
        image_match = re.match(r"image:\s*([^#\s]+)", stripped)
        if image_match:
            image = image_match.group(1)
            if ":" not in image and "@" not in image:
                findings.append(f"{rel(path)}:{line_no}: Compose image is not version-tagged: {image}")
            if image.endswith(":latest"):
                findings.append(f"{rel(path)}:{line_no}: Compose image uses latest tag")
    return findings


def check_plain_http_mirrors(path: Path, text: str) -> list[str]:
    findings: list[str] = []
    for line_no, line in enumerate(text.splitlines(), start=1):
        if re.search(r"\bDEBIAN(_SECURITY)?_MIRROR=http://", line):
            findings.append(f"{rel(path)}:{line_no}: Debian mirror must use HTTPS")
    return findings


def check_obvious_secret_defaults(path: Path, text: str) -> list[str]:
    findings: list[str] = []
    for line_no, line in enumerate(text.splitlines(), start=1):
        stripped = line.strip()
        if stripped.startswith("#"):
            continue
        if re.match(r"FLCHAIN_GRAFANA_ADMIN_PASSWORD\s*=\s*\S+", stripped):
            findings.append(f"{rel(path)}:{line_no}: Grafana admin password is set in a tracked example")
        if re.match(r".*(PASSWORD|SECRET|TOKEN|PRIVATE_KEY)\s*=\s*(admin|password|changeme|flchain-dev)\s*$", stripped, re.I):
            findings.append(f"{rel(path)}:{line_no}: tracked default secret value")
    return findings


def check_compose_exposure(text: str) -> list[str]:
    findings: list[str] = []
    for line_no, line in enumerate(text.splitlines(), start=1):
        if "privileged: true" in line:
            findings.append(f"docker/docker-compose.yml:{line_no}: privileged container is not allowed")
        if re.search(r"\$\{FLCHAIN_[A-Z0-9_]+_BIND_HOST:-0\.0\.0\.0\}", line):
            findings.append(f"docker/docker-compose.yml:{line_no}: published port defaults to 0.0.0.0")
    return findings


def main() -> int:
    findings: list[str] = []
    for path in iter_files():
        text = path.read_text(encoding="utf-8")
        findings.extend(check_no_remote_script_pipe(path, text))
        findings.extend(check_docker_images(path, text))
        findings.extend(check_plain_http_mirrors(path, text))
        findings.extend(check_obvious_secret_defaults(path, text))

    compose_path = ROOT / "docker/docker-compose.yml"
    if compose_path.exists():
        findings.extend(check_compose_exposure(compose_path.read_text(encoding="utf-8")))

    if findings:
        print("Security audit failed:", file=sys.stderr)
        for finding in findings:
            print(f"  - {finding}", file=sys.stderr)
        return 1

    print("Security audit passed.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
