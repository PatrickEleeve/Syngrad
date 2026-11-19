#!/usr/bin/env python3
"""Verify anonymous Git mirror access or run local public-distribution preflight."""

import argparse
import json
import os
import re
import subprocess
import sys
import tempfile
from pathlib import Path, PurePosixPath
from urllib.parse import urlsplit


DEFAULT_MIRROR = "https://github.com/PatrickEleeve/FLChain.git"
OID = re.compile(r"(?:[0-9a-f]{40}|[0-9a-f]{64})")
TIMEOUT = 120


def run(*command, cwd=None, env=None):
    if env is None:
        env = {key: value for key, value in os.environ.items() if key not in {"GH_TOKEN", "GITHUB_TOKEN"}}
    return subprocess.run(
        command, cwd=cwd, env=env, stdin=subprocess.DEVNULL, capture_output=True,
        encoding="utf-8", errors="replace", timeout=TIMEOUT,
    )


def mirror_protocol(url):
    if any(char.isspace() or ord(char) < 32 for char in url):
        raise ValueError("mirror URL must not contain whitespace or control characters")
    parsed = urlsplit(url)
    if parsed.username is not None or parsed.password is not None or "?" in url or "#" in url:
        raise ValueError("mirror URL must not contain credentials, a query, or a fragment")
    if parsed.scheme == "https" and parsed.hostname and parsed.path.strip("/"):
        return "https"
    if parsed.scheme == "file" and not parsed.netloc and parsed.path.startswith("/"):
        return "file"
    raise ValueError("mirror URL must be HTTPS (or a local file:// URL for testing)")


def anonymous_git(scratch, protocol, *arguments):
    env = {
        "PATH": os.environ.get("PATH", os.defpath),
        "HOME": str(scratch / "home"),
        "XDG_CONFIG_HOME": str(scratch / "xdg"),
        "GIT_CEILING_DIRECTORIES": str(scratch.parent),
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_CONFIG_SYSTEM": os.devnull,
        "GIT_CONFIG_GLOBAL": os.devnull,
        "GIT_TERMINAL_PROMPT": "0",
        "LC_ALL": "C",
    }
    if "SystemRoot" in os.environ:
        env["SystemRoot"] = os.environ["SystemRoot"]
    return run(
        "git", "-c", "credential.helper=", "-c", "protocol.allow=never",
        "-c", f"protocol.{protocol}.allow=always", "-c", "http.followRedirects=false",
        *arguments, cwd=scratch, env=env,
    )


def remote_error(result, stage):
    stderr = result.stderr.lower()
    if any(marker in stderr for marker in (
        "401", "terminal prompts disabled", "authentication failed", "could not read username",
    )):
        return f"auth required ({stage})"
    return f"{stage} failed; anonymous access could not be verified"


def advertised_oid(stdout, ref):
    matches = {}
    for line in stdout.splitlines():
        oid, tab, name = line.partition("\t")
        if not tab or not OID.fullmatch(oid):
            return None
        if name in (ref, ref + "^{}"):
            if name in matches:
                return None
            matches[name] = oid
    if ref not in matches:
        return None
    return matches.get(ref + "^{}", matches[ref])


def verify(url, protocol, ref, expected, clone):
    report = {"mode": "mirror", "ref": ref, "expected_commit": expected, "transport": protocol}
    try:
        with tempfile.TemporaryDirectory(prefix="flchain-mirror-") as directory:
            scratch = Path(directory)
            (scratch / "home").mkdir()
            (scratch / "xdg").mkdir()
            advertised = anonymous_git(
                scratch, protocol, "ls-remote", "--exit-code", "--", url, ref, ref + "^{}",
            )
            if advertised.returncode == 2:
                return 1, dict(report, reason="remote ref not found")
            if advertised.returncode:
                return 1, dict(report, reason=remote_error(advertised, "ls-remote"))
            observed = advertised_oid(advertised.stdout, ref)
            if observed is None:
                return 1, dict(report, reason="remote ref missing or ambiguous")
            report["observed_commit"] = observed
            if observed != expected:
                return 1, dict(report, reason="remote ref does not match expected commit")
            if clone:
                object_format = "sha256" if len(expected) == 64 else "sha1"
                initialized = anonymous_git(
                    scratch, protocol, "init", "--bare", "--template=",
                    f"--object-format={object_format}", "probe",
                )
                if initialized.returncode:
                    return 2, dict(report, reason="could not initialize local scratch repository")
                downloaded = anonymous_git(
                    scratch, protocol, "-C", "probe", "fetch", "--depth=1", "--no-tags",
                    "--no-recurse-submodules", "--", url, ref,
                )
                if downloaded.returncode:
                    return 1, dict(report, reason=remote_error(downloaded, "shallow fetch"))
                fetched = anonymous_git(
                    scratch, protocol, "-C", "probe", "rev-parse", "--verify", "FETCH_HEAD^{commit}",
                )
                if fetched.returncode or fetched.stdout.strip() != expected:
                    return 1, dict(report, reason="fetched ref does not resolve to expected commit")
                connected = anonymous_git(
                    scratch, protocol, "-C", "probe", "fsck", "--connectivity-only", "--no-dangling",
                    expected,
                )
                if connected.returncode:
                    return 1, dict(report, reason="fetched commit tree is incomplete")
    except subprocess.TimeoutExpired:
        return 1, dict(report, reason="mirror probe timed out; anonymous access could not be verified")
    report["tree_checked"] = clone
    return 0, report


def obvious_secret(path):
    name = path.name.lower()
    if name.startswith(".env."):
        return not name.endswith((".example", ".sample", ".template", ".dist"))
    return (
        name in {".env", ".netrc", ".git-credentials", "id_rsa", "id_ed25519", "id_ecdsa", "id_dsa"}
        or path.suffix.lower() in {".pem", ".key", ".p12", ".pfx"}
        or (path.parent.name.lower(), name) in {(".aws", "credentials"), (".ssh", "config")}
    )


def preflight():
    report = {"mode": "preflight"}
    top = run("git", "rev-parse", "--show-toplevel")
    if top.returncode:
        return 2, dict(report, reason="preflight requires a local Git checkout")
    root = Path(top.stdout.rstrip("\r\n"))
    tracked = run("git", "ls-files", "-z", cwd=root)
    if tracked.returncode:
        return 2, dict(report, reason="could not list tracked files")
    paths = sorted(set(PurePosixPath(path) for path in tracked.stdout.split("\0") if path))
    licenses = ("LICENSE", "LICENSE.md", "LICENSE.txt", "COPYING")
    license_present = any(PurePosixPath(name) in paths and (root / name).is_file() for name in licenses)
    flagged = [str(path) for path in paths if obvious_secret(path)]
    distribution = run(
        sys.executable, "-B", str(Path(__file__).resolve().with_name("check_distribution.py")),
        "check-composes", "--root", str(root), cwd=root,
    )
    report["checks"] = {
        "tracked_root_license": license_present,
        "obvious_secret_filenames": flagged,
        "distribution_compose_contract": distribution.returncode == 0,
    }
    if not license_present or flagged or distribution.returncode:
        return 1, dict(report, reason="local preflight checks failed")
    return 0, report


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--mirror-url", help=f"mirror URL (default: {DEFAULT_MIRROR})")
    parser.add_argument("--ref", help="HEAD (default), a branch name, or a full Git ref")
    parser.add_argument("--expected-commit", help="full commit ID (default: local commit at --ref)")
    parser.add_argument("--clone", action="store_true", help="also shallow-fetch and check the commit tree")
    parser.add_argument("--preflight", action="store_true", help="run only local readiness checks")
    parser.add_argument("--json", action="store_true", help="print one JSON result")
    args = parser.parse_args(argv)
    mode = "preflight" if args.preflight else "mirror"
    try:
        if args.preflight:
            if any(value is not None for value in (args.mirror_url, args.ref, args.expected_commit)) or args.clone:
                raise ValueError("--preflight cannot be combined with mirror options")
            code, report = preflight()
        else:
            url = args.mirror_url if args.mirror_url is not None else DEFAULT_MIRROR
            protocol = mirror_protocol(url)
            ref = args.ref if args.ref is not None else "HEAD"
            if ref != "HEAD":
                if not ref.startswith("refs/"):
                    ref = "refs/heads/" + ref
                if run("git", "check-ref-format", ref).returncode:
                    raise ValueError("invalid Git ref")
            expected = args.expected_commit
            if expected is None:
                local = run("git", "rev-parse", "--verify", "--end-of-options", ref + "^{commit}")
                if local.returncode:
                    raise ValueError("local ref does not resolve to a commit; supply --expected-commit")
                expected = local.stdout.strip()
            if not OID.fullmatch(expected):
                raise ValueError("expected commit must be a full lowercase Git commit ID")
            code, report = verify(url, protocol, ref, expected, args.clone)
    except ValueError as error:
        code, report = 2, {"mode": mode, "reason": str(error)}
    except (OSError, subprocess.TimeoutExpired):
        code, report = 2, {"mode": mode, "reason": "local command or scratch setup failed"}
    report["status"] = "PASS" if code == 0 else "FAIL"
    if args.json:
        print(json.dumps(report, sort_keys=True))
    else:
        print(f"{report['status']}: {report.get('reason', mode + ' verification completed')}")
        for key, value in report.items():
            if key not in {"status", "reason", "mode"}:
                print(f"  {key}: {value}")
    return code


if __name__ == "__main__":
    raise SystemExit(main())
