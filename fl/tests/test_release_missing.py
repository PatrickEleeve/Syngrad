"""A pinned release that was never published must fail fast and say so.

`scripts/setup.sh` and `scripts/lib/release-assets.sh` resolve fixed GitHub
Release assets. When the Release (or asset) returns HTTP 404 the helpers must
exit non-zero with a "not published" message, not blame the host platform,
and not trip `set -u` in their cleanup trap.
"""

from __future__ import annotations

import http.server
import os
import shutil
import subprocess
import threading
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]

pytestmark = pytest.mark.skipif(
    shutil.which("bash") is None, reason="release helpers are bash scripts"
)

# Stands in for curl: writes a body to --output and prints the status that
# `--write-out '%{http_code}'` would, so the HTTPS-only curl path is testable
# without network access.
_CURL_STUB = """#!/bin/sh
out=""
while [ "$#" -gt 0 ]; do
  if [ "$1" = "--output" ]; then out="$2"; shift; fi
  shift
done
[ -n "$out" ] && printf 'stub body' >"$out"
printf '%s' "$FLCHAIN_TEST_HTTP_STATUS"
"""


def _setup_env(tmp_path: Path, status: str) -> dict[str, str]:
    stub_dir = tmp_path / "bin"
    stub_dir.mkdir()
    stub = stub_dir / "curl"
    stub.write_text(_CURL_STUB, encoding="utf-8")
    stub.chmod(0o755)
    tmp_dir = tmp_path / "tmp"
    tmp_dir.mkdir()
    env = {
        key: value
        for key, value in os.environ.items()
        if not key.startswith("FLCHAIN_")
    }
    env.update(
        PATH=f"{stub_dir}{os.pathsep}{env.get('PATH', '')}",
        HOME=str(tmp_path / "home"),
        TMPDIR=str(tmp_dir),
        FLCHAIN_RELEASE_CACHE_ROOT=str(tmp_path / "cache"),
        FLCHAIN_TEST_HTTP_STATUS=status,
    )
    return env


def _run_setup(env: dict[str, str]) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["bash", "scripts/setup.sh"],
        cwd=str(ROOT),
        env=env,
        text=True,
        capture_output=True,
        check=False,
        timeout=60,
    )


def test_node_setup_reports_unpublished_release_and_exits_nonzero(tmp_path):
    env = _setup_env(tmp_path, "404")
    result = _run_setup(env)
    output = result.stdout + result.stderr

    assert result.returncode != 0
    assert "is not published" in output
    assert "FLCHAIN_BUILD_FROM_SOURCE=1" in output
    # Not misattributed to the host platform.
    assert "no compatible" not in output
    # The cleanup trap must not trip `set -u`, and must remove its temp dir.
    assert "unbound variable" not in output
    assert list((tmp_path / "tmp").iterdir()) == []
    assert not (tmp_path / "cache").exists() or not any(
        (tmp_path / "cache").rglob("flchain-node-*")
    )


def test_node_setup_other_http_errors_are_not_reported_as_unpublished(tmp_path):
    env = _setup_env(tmp_path, "503")
    result = _run_setup(env)
    output = result.stdout + result.stderr

    assert result.returncode != 0
    assert "HTTP 503" in output
    assert "is not published" not in output
    assert "unbound variable" not in output


class _NotFoundHandler(http.server.BaseHTTPRequestHandler):
    def do_GET(self) -> None:  # noqa: N802 - stdlib handler API
        self.send_error(404)

    def log_message(self, *_args) -> None:
        pass


def test_python_role_fetch_returns_missing_release_status(tmp_path):
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _NotFoundHandler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        env = _setup_env(tmp_path, "unused")
        env.update(
            FLCHAIN_RELEASE_BASE_URL=f"http://127.0.0.1:{server.server_port}",
            FLCHAIN_ALLOW_INSECURE_RELEASE_URL="1",
        )
        script = (
            "set -euo pipefail\n"
            'source scripts/lib/release-assets.sh\n'
            'rc=0\n'
            'flchain_fetch_release_asset "$PYTHON" "$PWD" fl-wheel any any - || rc=$?\n'
            'echo "rc=$rc"\n'
        )
        env["PYTHON"] = shutil.which("python3") or "python3"
        result = subprocess.run(
            ["bash", "-c", script],
            cwd=str(ROOT),
            env=env,
            text=True,
            capture_output=True,
            check=False,
            timeout=60,
        )
    finally:
        server.shutdown()
        server.server_close()

    assert "rc=3" in result.stdout, result.stdout + result.stderr
    assert "is not published" in result.stderr
    assert "unbound variable" not in result.stderr
    assert list((tmp_path / "tmp").iterdir()) == []
