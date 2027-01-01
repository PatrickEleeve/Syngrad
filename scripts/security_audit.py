#!/usr/bin/env python3
"""Static deployment-safety checks for FLChain Docker, scripts, and docs."""

from __future__ import annotations

import re
import sys
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
CHECK_ROOTS = ("docker", "scripts", "docs", ".github/workflows")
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
# Multi-host devnet compose intentionally publishes only P2P gossip and the
# aggregator endpoint across hosts (documented in docker-compose.host.yml).
_MULTIHOST_ALLOWED_PUBLIC_BIND_VARS = frozenset(
    {
        "FLCHAIN_P2P_BIND_HOST",
        "FLCHAIN_AGGREGATOR_BIND_HOST",
    }
)


def _is_dockerfile(path: Path) -> bool:
    return path.name == "Dockerfile" or path.name.startswith("Dockerfile.")


def _is_compose_file(path: Path) -> bool:
    return path.name.startswith("docker-compose") and path.suffix in {".yml", ".yaml"}


def iter_files() -> list[Path]:
    files: list[Path] = []
    for root_name in CHECK_ROOTS:
        root = ROOT / root_name
        if root.exists():
            files.extend(path for path in root.rglob("*") if path.is_file())
    files.extend(ROOT / name for name in EXTRA_FILES if (ROOT / name).exists())
    return sorted(
        {
            path
            for path in files
            if path.suffix in TEXT_SUFFIXES
            or path.name.endswith(".env.example")
            or _is_dockerfile(path)
        }
    )


def rel(path: Path) -> str:
    try:
        return str(path.relative_to(ROOT))
    except ValueError:
        return str(path)


def check_no_remote_script_pipe(path: Path, text: str) -> list[str]:
    findings: list[str] = []
    if path.name == "security_audit.py":
        return findings
    for line_no, line in enumerate(text.splitlines(), start=1):
        if re.search(r"\b(curl|wget)\b.*?https?://\S+.*?\|\s*(sh|bash)\b", line):
            findings.append(f"{rel(path)}:{line_no}: remote script piped to shell")
    return findings


def _check_image_ref(image: str, *, kind: str, location: str) -> list[str]:
    findings: list[str] = []
    cleaned = image.strip().strip('"').strip("'")
    if not cleaned:
        return findings
    if ":" not in cleaned and "@" not in cleaned:
        findings.append(f"{location}: {kind} image is not version-tagged: {cleaned}")
    if re.search(r":latest(?:[\"'}\s]|$)", cleaned, re.I):
        findings.append(f"{location}: {kind} image uses latest tag")
    return findings


def check_docker_images(path: Path, text: str) -> list[str]:
    is_dockerfile = _is_dockerfile(path)
    is_compose = _is_compose_file(path)
    if not is_dockerfile and not is_compose:
        return []
    findings: list[str] = []
    global_args: dict[str, str | None] = {}
    stages: set[str] = set()
    in_stage = False
    stage_user: str | None = None
    stage_user_line: int | None = None

    for line_no, line in enumerate(text.splitlines(), start=1):
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        if is_dockerfile:
            arg_match = re.match(
                r"^ARG\s+([A-Za-z_][A-Za-z0-9_]*)(?:=(.*))?$", stripped, re.I
            )
            if arg_match and not in_stage:
                arg_name = arg_match.group(1)
                arg_val = arg_match.group(2)
                global_args[arg_name] = (
                    arg_val.strip().strip('"').strip("'") if arg_val is not None else None
                )
                continue
            from_match = re.match(r"^FROM\s+(.+)$", stripped, re.I)
            if from_match:
                in_stage = True
                stage_user = None
                stage_user_line = None
                tokens = from_match.group(1).split()
                while tokens and tokens[0].startswith("--"):
                    tokens.pop(0)
                if not tokens:
                    continue
                image = tokens[0]
                if len(tokens) >= 3 and tokens[1].upper() == "AS":
                    stages.add(tokens[2].lower())
                if image.lower() == "scratch" or image.lower() in stages:
                    continue
                var_match = re.fullmatch(r"\$\{?([A-Za-z_][A-Za-z0-9_]*)\}?", image)
                if var_match:
                    var_name = var_match.group(1)
                    if var_name in global_args:
                        default_val = global_args[var_name]
                        if default_val:
                            findings.extend(
                                _check_image_ref(
                                    default_val,
                                    kind="Docker base",
                                    location=f"{rel(path)}:{line_no}",
                                )
                            )
                        continue
                findings.extend(
                    _check_image_ref(
                        image,
                        kind="Docker base",
                        location=f"{rel(path)}:{line_no}",
                    )
                )
                continue
            user_match = re.match(r"^USER\s+([^\s#]+)", stripped, re.I)
            if user_match:
                stage_user = user_match.group(1).strip().strip('"').strip("'")
                stage_user_line = line_no
                continue

        if is_compose:
            image_match = re.match(r"image:\s*([^#]+)", stripped)
            if image_match:
                image = image_match.group(1).strip().strip('"').strip("'")
                findings.extend(
                    _check_image_ref(
                        image,
                        kind="Compose",
                        location=f"{rel(path)}:{line_no}",
                    )
                )

    if is_dockerfile and stage_user is not None:
        user_part = stage_user.split(":", 1)[0].lower()
        if user_part in {"root", "0"}:
            findings.append(
                f"{rel(path)}:{stage_user_line}: Dockerfile final stage runs as root (USER {stage_user})"
            )
    return findings


def check_plain_http_mirrors(path: Path, text: str) -> list[str]:
    findings: list[str] = []
    for line_no, line in enumerate(text.splitlines(), start=1):
        if re.search(r"\bDEBIAN(_SECURITY)?_MIRROR=http://", line, re.I):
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


def check_compose_exposure(text: str, path: Path | None = None) -> list[str]:
    location = rel(path) if path is not None else "docker/docker-compose.yml"
    is_multihost = path is not None and path.name == "docker-compose.host.yml"
    findings: list[str] = []
    for line_no, line in enumerate(text.splitlines(), start=1):
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        if re.match(r"^privileged:\s*true\b", stripped, re.I):
            findings.append(f"{location}:{line_no}: privileged container is not allowed")
        if re.match(r"^network_mode:\s*[\"']?host[\"']?(?:\s|#|$)", stripped, re.I):
            findings.append(f"{location}:{line_no}: network_mode: host is not allowed")
        if re.match(r"^user:\s*[\"']?(?:root|0)(?::[^\s\"']+)?[\"']?(?:\s|#|$)", stripped, re.I):
            findings.append(f"{location}:{line_no}: compose service runs as root user")
        if re.match(r"^-\s*[\"']?(?:0\.0\.0\.0|\[::\]|::):[0-9$]", stripped) or re.match(
            r"^host_ip:\s*[\"']?(?:0\.0\.0\.0|::)[\"']?(?:\s|#|$)", stripped
        ):
            findings.append(f"{location}:{line_no}: published port binds directly to 0.0.0.0/::")
        for match in re.finditer(
            r"\$\{([A-Z0-9_]+_BIND_HOST):-(0\.0\.0\.0|::)\}", stripped
        ):
            var_name = match.group(1)
            if is_multihost and var_name in _MULTIHOST_ALLOWED_PUBLIC_BIND_VARS:
                continue
            findings.append(
                f"{location}:{line_no}: published port {var_name} defaults to {match.group(2)}"
            )
    return findings


def main() -> int:
    findings: list[str] = []
    for path in iter_files():
        text = path.read_text(encoding="utf-8")
        findings.extend(check_no_remote_script_pipe(path, text))
        findings.extend(check_docker_images(path, text))
        findings.extend(check_plain_http_mirrors(path, text))
        findings.extend(check_obvious_secret_defaults(path, text))
        if _is_compose_file(path):
            findings.extend(check_compose_exposure(text, path))

    if findings:
        print("Security audit failed:", file=sys.stderr)
        for finding in findings:
            print(f"  - {finding}", file=sys.stderr)
        return 1

    print("Security audit passed.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
