"""Keep package metadata, release guards and installers on the same repository."""

import tomllib
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
PROJECT = tomllib.loads((ROOT / "fl/pyproject.toml").read_text(encoding="utf-8"))["project"]
REPOSITORY = PROJECT["urls"]["Repository"]


@pytest.mark.parametrize("workflow", ["release.yml", "images.yml"])
def test_release_guard_matches_repository(workflow):
    owner_repo = REPOSITORY.removeprefix("https://github.com/").lower()
    source = (ROOT / ".github/workflows" / workflow).read_text(encoding="utf-8")
    assert f'[[ "${{GITHUB_REPOSITORY,,}}" == "{owner_repo}" ]] ||' in source


@pytest.mark.parametrize("installer", ["scripts/lib/release-assets.sh", "scripts/setup.ps1"])
def test_installer_downloads_from_canonical_repository(installer):
    source = (ROOT / installer).read_text(encoding="utf-8")
    assert f'"{REPOSITORY}/releases/download"' in source


def test_release_download_enforces_https_under_or_list_and_caps_size(tmp_path):
    import http.server
    import os
    import shutil
    import subprocess
    import sys
    import threading

    if shutil.which("bash") is None:
        pytest.skip("bash required")

    class Handler(http.server.BaseHTTPRequestHandler):
        def do_GET(self):  # noqa: N802
            if self.path == "/big":
                body = b"x" * 2048
                self.send_response(200)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                return
            if self.path == "/redir-file":
                self.send_response(302)
                self.send_header("Location", "file:///etc/passwd")
                self.end_headers()
                return
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b"ok")

        def log_message(self, *_args):
            pass

    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    base = f"http://127.0.0.1:{server.server_port}"
    try:
        # 1. Under `|| rc=$?` (which suppresses set -e), http:// without opt-in MUST fail
        #    and MUST NOT download the file.
        dest = tmp_path / "blocked.bin"
        script = (
            "set -euo pipefail\n"
            "source scripts/lib/release-assets.sh\n"
            "rc=0\n"
            f'flchain_download_file "{sys.executable}" "{base}/ok" "{dest}" || rc=$?\n'
            'echo "rc=$rc"\n'
        )
        res = subprocess.run(
            ["bash", "-c", script],
            cwd=str(ROOT),
            env={k: v for k, v in os.environ.items() if not k.startswith("FLCHAIN_")},
            capture_output=True,
            text=True,
            check=False,
        )
        assert "rc=1" in res.stdout, res.stdout + res.stderr
        assert "require HTTPS" in res.stderr
        assert not dest.exists()

        # 2. Even with FLCHAIN_ALLOW_INSECURE_RELEASE_URL=1, size cap rejects > max bytes
        big_dest = tmp_path / "big.bin"
        env = {k: v for k, v in os.environ.items() if not k.startswith("FLCHAIN_")}
        env["FLCHAIN_ALLOW_INSECURE_RELEASE_URL"] = "1"
        env["FLCHAIN_RELEASE_MAX_BYTES"] = "512"
        script_big = (
            "set -euo pipefail\n"
            "source scripts/lib/release-assets.sh\n"
            "rc=0\n"
            f'flchain_download_file "{sys.executable}" "{base}/big" "{big_dest}" || rc=$?\n'
            'echo "rc=$rc"\n'
        )
        res_big = subprocess.run(
            ["bash", "-c", script_big],
            cwd=str(ROOT),
            env=env,
            capture_output=True,
            text=True,
            check=False,
        )
        assert "rc=1" in res_big.stdout, res_big.stdout + res_big.stderr
        assert "size limit" in res_big.stderr
        assert not big_dest.exists()

        # 3. Redirect to file:// is rejected even with FLCHAIN_ALLOW_INSECURE_RELEASE_URL=1
        redir_dest = tmp_path / "redir.bin"
        script_redir = (
            "set -euo pipefail\n"
            "source scripts/lib/release-assets.sh\n"
            "rc=0\n"
            f'flchain_download_file "{sys.executable}" "{base}/redir-file" "{redir_dest}" || rc=$?\n'
            'echo "rc=$rc"\n'
        )
        res_redir = subprocess.run(
            ["bash", "-c", script_redir],
            cwd=str(ROOT),
            env=env,
            capture_output=True,
            text=True,
            check=False,
        )
        assert "rc=1" in res_redir.stdout, res_redir.stdout + res_redir.stderr
        assert not redir_dest.exists()
    finally:
        server.shutdown()
        server.server_close()
