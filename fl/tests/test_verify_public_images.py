import hashlib
import importlib
import json
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

import pytest


@pytest.fixture
def verifier(monkeypatch):
    monkeypatch.syspath_prepend(str(Path(__file__).resolve().parents[2] / "scripts"))
    return importlib.import_module("verify_public_images")


BODY = b'{"schemaVersion":2,"manifests":[]}'
DIGEST = "sha256:" + hashlib.sha256(BODY).hexdigest()
VERSION = "v0.5.0"
SHA = "a" * 40
TOKEN = "anonymous-test-token"


def write_manifest(verifier, tmp_path, corrupt=False):
    images = [
        {"component": component, "repository": repository, "tags": [VERSION, f"sha-{SHA}"],
         "digest": DIGEST}
        for component, repository in verifier.OCI_REPOSITORIES.items()
    ]
    path = tmp_path / "release-manifest.json"
    path.write_text(json.dumps({
        "schema_version": 1, "release_version": VERSION, "git_sha": SHA,
        "oci_images": images[:-1] if corrupt else images,
    }), encoding="utf-8")
    return path


def test_verifies_all_four_by_tag_and_digest(verifier, monkeypatch, capsys, tmp_path):
    calls = []
    for variable in ("GH_TOKEN", "GITHUB_TOKEN", "DOCKER_CONFIG", "HTTPS_PROXY"):
        monkeypatch.setenv(variable, "must-not-be-used")

    def request(path, headers, limit):
        calls.append(path)
        if path.startswith("/token?"):
            assert headers == {"Accept": "application/json"}
            assert parse_qs(urlsplit(path).query)["service"] == ["ghcr.io"]
            return 200, {}, json.dumps({"token": TOKEN}).encode()
        assert headers["Authorization"] == f"Bearer {TOKEN}"
        assert verifier.MEDIA_TYPES[0] in headers["Accept"]
        return 200, {"Content-Type": verifier.MEDIA_TYPES[0], "Docker-Content-Digest": DIGEST}, BODY

    monkeypatch.setattr(verifier, "request", request)
    manifest = write_manifest(verifier, tmp_path)
    assert verifier.main(["--manifest", str(manifest), "--json"]) == 0
    output = capsys.readouterr().out
    assert TOKEN not in output
    report = json.loads(output)
    assert report["status"] == "PASS"
    assert report["registry_url"] == "https://ghcr.io"
    for index, (component, repository) in enumerate(verifier.OCI_REPOSITORIES.items()):
        token_path, tag_path, digest_path = calls[index * 3:index * 3 + 3]
        name = repository.split("/", 1)[1]
        assert parse_qs(urlsplit(token_path).query)["scope"] == [f"repository:{name}:pull"]
        assert tag_path == f"/v2/{name}/manifests/{VERSION}"
        assert digest_path == f"/v2/{name}/manifests/{DIGEST}"
        image = report["images"][index]
        assert image["component"] == component
        assert image["reference"] == f"{repository}:{VERSION}@{DIGEST}"
        assert image["registry_url"] == "https://ghcr.io"
        for key in ("tag", "digest"):
            assert image[key] == {"http_status": 200, "observed_digest": DIGEST, "status": "PASS"}


@pytest.mark.parametrize("status", [301, 401, 403, 404])
def test_token_denial_is_not_a_pass(verifier, monkeypatch, status):
    def request(path, headers, limit):
        assert path.startswith("/token?")
        return status, {}, b""

    monkeypatch.setattr(verifier, "request", request)
    report = verifier.verify_image("node", verifier.OCI_REPOSITORIES["node"], VERSION, DIGEST)
    assert report["status"] == "FAIL"
    assert report["token_http_status"] == status
    assert report["tag"] is None and report["digest"] is None


@pytest.mark.parametrize("ref", [VERSION, DIGEST])
@pytest.mark.parametrize("status", [401, 403, 404])
def test_both_manifest_requests_must_succeed(verifier, monkeypatch, ref, status):
    def request(path, headers, limit):
        if path.startswith("/token?"):
            return 200, {}, b'{"token":"test"}'
        if path.endswith("/" + ref):
            return status, {}, b""
        return 200, {"Content-Type": verifier.MEDIA_TYPES[0]}, BODY

    monkeypatch.setattr(verifier, "request", request)
    report = verifier.verify_image("node", verifier.OCI_REPOSITORIES["node"], VERSION, DIGEST)
    assert report["status"] == "FAIL"
    assert report["tag" if ref == VERSION else "digest"]["http_status"] == status
    assert report["digest" if ref == VERSION else "tag"]["status"] == "PASS"


@pytest.mark.parametrize("expected,header,reason", [
    (None, DIGEST, "expected digest is unknown"),
    ("sha256:" + "0" * 64, DIGEST, "manifest digest does not match expected digest"),
    (DIGEST, "sha256:" + "0" * 64, "registry digest header does not match the response body"),
])
def test_digest_must_be_known_and_match_payload(verifier, monkeypatch, expected, header, reason):
    monkeypatch.setattr(verifier, "request", lambda *args: (
        200, {"Content-Type": verifier.MEDIA_TYPES[0], "Docker-Content-Digest": header}, BODY,
    ))
    result = verifier.manifest_probe("patrickeleeve/flchain-node", VERSION, TOKEN, expected)
    assert result["status"] == "FAIL"
    assert result["observed_digest"] == DIGEST
    assert result["reason"] == reason


def test_unknown_expected_digest_probes_tag_but_does_not_probe_digest(verifier, monkeypatch, capsys):
    def request(path, headers, limit):
        if path.startswith("/token?"):
            return 200, {}, b'{"token":"test"}'
        assert path.endswith("/" + VERSION)
        return 200, {"Content-Type": verifier.MEDIA_TYPES[0]}, BODY

    monkeypatch.setattr(verifier, "request", request)
    assert verifier.main(["--version", VERSION, "--json"]) == 1
    for image in json.loads(capsys.readouterr().out)["images"]:
        assert image["reference"].endswith(":" + VERSION)
        assert image["expected_digest"] is None and image["digest"] is None
        assert image["tag"]["observed_digest"] == DIGEST
        assert image["status"] == "FAIL"


def test_invalid_manifest_rejected_without_network(verifier, monkeypatch, tmp_path, capsys):
    monkeypatch.setattr(verifier, "request", lambda *args: pytest.fail("must not run network probe"))
    assert verifier.main(["--manifest", str(write_manifest(verifier, tmp_path, corrupt=True)), "--json"]) == 2
    assert "OCI component set mismatch" in json.loads(capsys.readouterr().out)["reason"]


def test_text_reports_full_pinned_reference_and_url(verifier, monkeypatch, capsys):
    monkeypatch.setattr(verifier, "request", lambda *args: (403, {}, b""))
    args = [entry for component in verifier.OCI_REPOSITORIES for entry in ("--digest", f"{component}={DIGEST}")]
    assert verifier.main(["--version", VERSION, *args]) == 1
    output = capsys.readouterr().out
    assert "https://ghcr.io" in output
    for repository in verifier.OCI_REPOSITORIES.values():
        assert f"{repository}:{VERSION}@{DIGEST}" in output
