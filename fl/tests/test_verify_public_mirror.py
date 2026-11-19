import importlib.util
import json
import os
import subprocess
from pathlib import Path

import pytest


SCRIPT = Path(__file__).resolve().parents[2] / "scripts" / "verify_public_mirror.py"
SPEC = importlib.util.spec_from_file_location("verify_public_mirror", SCRIPT)
mirror = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(mirror)
EXPECTED = "a" * 40
DIFFERENT = "b" * 40


def outcome(code=0, stdout="", stderr=""):
    return subprocess.CompletedProcess([], code, stdout, stderr)


def test_default_verifier_has_no_access_to_host_credentials(monkeypatch, capsys):
    for name in (
        "GH_TOKEN", "GITHUB_TOKEN", "GIT_CONFIG_COUNT", "GIT_ASKPASS",
        "SSH_AUTH_SOCK", "HTTPS_PROXY", "XDG_CONFIG_HOME",
    ):
        monkeypatch.setenv(name, "must-not-be-inherited")

    def fake_run(command, **kwargs):
        env = kwargs["env"]
        assert "GH_TOKEN" not in env and "GITHUB_TOKEN" not in env
        if command[1] == "rev-parse":
            assert command[-1] == "HEAD^{commit}"
            return outcome(stdout=EXPECTED + "\n")
        for name in ("GH_TOKEN", "GITHUB_TOKEN", "GIT_CONFIG_COUNT", "GIT_ASKPASS",
                     "SSH_AUTH_SOCK", "HTTPS_PROXY"):
            assert name not in env
        for name in ("HOME", "XDG_CONFIG_HOME"):
            directory = Path(env[name])
            assert directory.parent == kwargs["cwd"]
            assert not list(directory.iterdir())
        assert env["GIT_CONFIG_NOSYSTEM"] == "1"
        assert env["GIT_CONFIG_GLOBAL"] == os.devnull
        assert env["GIT_TERMINAL_PROMPT"] == "0"
        assert "credential.helper=" in command
        assert "http.followRedirects=false" in command
        assert command[-5:] == ("--exit-code", "--", mirror.DEFAULT_MIRROR, "HEAD", "HEAD^{}")
        assert kwargs["stdin"] == subprocess.DEVNULL
        return outcome(stdout=f"{EXPECTED}\tHEAD\n")

    monkeypatch.setattr(subprocess, "run", fake_run)
    assert mirror.main(["--json"]) == 0
    assert json.loads(capsys.readouterr().out) == {
        "mode": "mirror", "ref": "HEAD", "status": "PASS", "transport": "https",
        "expected_commit": EXPECTED, "observed_commit": EXPECTED, "tree_checked": False,
    }


@pytest.mark.parametrize(
    "result,reason",
    [
        (outcome(128, stderr="The requested URL returned error: 401"), "auth required"),
        (outcome(128, stderr="Could not resolve host"), "could not be verified"),
        (outcome(2), "remote ref not found"),
        (outcome(stdout=""), "missing or ambiguous"),
        (outcome(stdout=f"{EXPECTED}\trefs/heads/HEAD\n"), "missing or ambiguous"),
        (outcome(stdout=f"{EXPECTED}\tHEAD\n{DIFFERENT}\tHEAD\n"), "missing or ambiguous"),
        (outcome(stdout=f"{DIFFERENT}\tHEAD\n"), "does not match expected commit"),
    ],
)
def test_inaccessible_unknown_or_mismatched_ref_fails(monkeypatch, capsys, result, reason):
    monkeypatch.setattr(subprocess, "run", lambda *args, **kwargs: result)
    assert mirror.main(["--expected-commit", EXPECTED, "--json"]) == 1
    report = json.loads(capsys.readouterr().out)
    assert report["status"] == "FAIL"
    assert reason in report["reason"]


@pytest.mark.parametrize("url", ["ssh://example.com/repo", "https://user@example.com/repo",
                                 "https://example.com/repo?secret=redacted"])
def test_unsafe_url_is_rejected_before_git_runs(monkeypatch, capsys, url):
    monkeypatch.setattr(subprocess, "run", lambda *args, **kwargs: pytest.fail("must not run Git"))
    assert mirror.main(["--mirror-url", url, "--expected-commit", EXPECTED, "--json"]) == 2
    assert json.loads(capsys.readouterr().out)["status"] == "FAIL"


@pytest.mark.parametrize("fetched,fsck,reason", [
    (DIFFERENT, 0, "fetched ref does not resolve to expected commit"),
    (EXPECTED, 1, "fetched commit tree is incomplete"),
])
def test_clone_fails_if_ref_moved_or_tree_is_incomplete(monkeypatch, capsys, fetched, fsck, reason):
    results = iter([
        outcome(stdout=f"{EXPECTED}\tHEAD\n"), outcome(), outcome(),
        outcome(stdout=fetched + "\n"), outcome(fsck),
    ])
    monkeypatch.setattr(subprocess, "run", lambda *args, **kwargs: next(results))
    assert mirror.main(["--expected-commit", EXPECTED, "--clone", "--json"]) == 1
    assert json.loads(capsys.readouterr().out)["reason"] == reason


@pytest.mark.parametrize("license_present,flagged,distribution_passes", [
    (True, False, True), (False, False, True), (True, True, True), (True, False, False),
])
def test_preflight_is_local_and_fails_closed(
    monkeypatch, tmp_path, capsys, license_present, flagged, distribution_passes,
):
    files = ["docs/example/.env.example", ".gitignore"]
    if license_present:
        files.append("LICENSE")
        (tmp_path / "LICENSE").touch()
    if flagged:
        files.extend(["docker/.env.production", "id_ed25519"])
    results = iter([
        outcome(stdout=str(tmp_path) + "\n"), outcome(stdout="\0".join(files) + "\0"),
        outcome(0 if distribution_passes else 1),
    ])

    def fake_run(command, **kwargs):
        assert command[1] in {"rev-parse", "ls-files", "-B"}
        return next(results)

    monkeypatch.setattr(subprocess, "run", fake_run)
    expected_status = 0 if license_present and not flagged and distribution_passes else 1
    assert mirror.main(["--preflight", "--json"]) == expected_status
    assert json.loads(capsys.readouterr().out)["checks"] == {
        "tracked_root_license": license_present,
        "obvious_secret_filenames": ["docker/.env.production", "id_ed25519"] if flagged else [],
        "distribution_compose_contract": distribution_passes,
    }


def test_shallow_fetch_from_bare_file_mirror(tmp_path, monkeypatch, capsys):
    source = tmp_path / "source"
    bare = tmp_path / "mirror with spaces.git"

    def git(*args, cwd=tmp_path):
        return subprocess.check_output(["git", *args], cwd=cwd, text=True).strip()

    git("init", "--initial-branch=main", str(source))
    (source / "tree.txt").write_text("mirror fixture\n", encoding="utf-8")
    git("add", "tree.txt", cwd=source)
    git("-c", "user.name=Fixture", "-c", "user.email=fixture@example.invalid",
        "-c", "commit.gpgsign=false", "commit", "-m", "fixture", cwd=source)
    git("-c", "user.name=Fixture", "-c", "user.email=fixture@example.invalid",
        "-c", "tag.gpgsign=false", "tag", "-am", "fixture", "v1.0.0", cwd=source)
    git("clone", "--bare", str(source), str(bare))
    monkeypatch.chdir(source)
    for ref in ("main", "refs/tags/v1.0.0"):
        assert mirror.main(["--mirror-url", bare.as_uri(), "--ref", ref, "--clone", "--json"]) == 0
        report = json.loads(capsys.readouterr().out)
        assert report["status"] == "PASS"
        assert report["observed_commit"] == git("rev-parse", "HEAD", cwd=source)
        assert report["tree_checked"] is True
