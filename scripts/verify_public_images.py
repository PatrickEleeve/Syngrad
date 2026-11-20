#!/usr/bin/env python3
"""Verify anonymous GHCR access to the four versioned FLChain OCI manifests."""

import argparse
from contextlib import closing
import hashlib
from http.client import HTTPException, HTTPSConnection
import json
from pathlib import Path
import re
import sys
from urllib.parse import urlencode

from check_distribution import (
    DIGEST_RE,
    OCI_REPOSITORIES,
    RELEASE_RE,
    SCHEMA_VERSION,
    SHA_RE,
    check_compose_contract,
    release_image_digests,
)


REGISTRY = "ghcr.io"
REGISTRY_URL = f"https://{REGISTRY}"
ROOT = Path(__file__).resolve().parents[1]
MEDIA_TYPES = (
    "application/vnd.oci.image.index.v1+json",
    "application/vnd.oci.image.manifest.v1+json",
    "application/vnd.docker.distribution.manifest.list.v2+json",
    "application/vnd.docker.distribution.manifest.v2+json",
)
MAX_BODY = 4 * 1024 * 1024
BEARER_RE = re.compile(r"[A-Za-z0-9._~+/=-]{1,8192}")


def request(path, headers, limit):
    with closing(HTTPSConnection(REGISTRY, timeout=15)) as connection:
        connection.request("GET", path, headers=headers)
        with connection.getresponse() as response:
            body = response.read(limit + 1) if response.status == 200 else b""
            return response.status, response.headers, body


def manifest_probe(repository, ref, token, expected):
    result = {"http_status": None, "observed_digest": None, "status": "FAIL"}
    try:
        status, headers, body = request(
            f"/v2/{repository}/manifests/{ref}",
            {"Accept": ", ".join(MEDIA_TYPES), "Authorization": f"Bearer {token}"},
            MAX_BODY,
        )
        result["http_status"] = status
        if status != 200:
            return dict(result, reason=f"manifest request returned HTTP {status}")
        if len(body) > MAX_BODY:
            return dict(result, reason="manifest exceeds read limit")
        observed = "sha256:" + hashlib.sha256(body).hexdigest()
        result["observed_digest"] = observed
        if headers.get("Content-Type", "").split(";", 1)[0].strip().lower() not in MEDIA_TYPES:
            return dict(result, reason="unexpected manifest media type")
        document = json.loads(body)
        if not isinstance(document, dict) or document.get("schemaVersion") != 2:
            return dict(result, reason="invalid OCI manifest")
        declared = headers.get("Docker-Content-Digest")
        if declared is not None and declared != observed:
            return dict(result, reason="registry digest header does not match the response body")
        if expected is None:
            return dict(result, reason="expected digest is unknown")
        if observed != expected:
            return dict(result, reason="manifest digest does not match expected digest")
    except (OSError, HTTPException, ValueError, RecursionError):
        return dict(result, reason="manifest response could not be verified")
    return dict(result, status="PASS")


def verify_image(component, repository, version, expected):
    reference = f"{repository}:{version}"
    if expected is not None:
        reference += f"@{expected}"
    result = {
        "component": component, "reference": reference, "registry_url": REGISTRY_URL,
        "expected_digest": expected, "token_http_status": None, "tag": None,
        "digest": None, "status": "FAIL",
    }
    path = repository.removeprefix(REGISTRY + "/")
    scope = urlencode({"service": REGISTRY, "scope": f"repository:{path}:pull"})
    try:
        status, _, body = request(f"/token?{scope}", {"Accept": "application/json"}, 65536)
        result["token_http_status"] = status
        if status != 200:
            return dict(result, reason=f"anonymous token request returned HTTP {status}")
        if len(body) > 65536:
            return dict(result, reason="anonymous token response exceeds read limit")
        document = json.loads(body)
        token = document.get("token") if isinstance(document, dict) else None
        if not isinstance(token, str) or not BEARER_RE.fullmatch(token):
            return dict(result, reason="anonymous token missing or invalid")
    except (OSError, HTTPException, ValueError, RecursionError):
        return dict(result, reason="anonymous token request could not be verified")
    result["tag"] = manifest_probe(path, version, token, expected)
    if expected is None:
        return dict(result, reason="expected digest is unknown; digest request not made")
    result["digest"] = manifest_probe(path, expected, token, expected)
    if result["tag"]["status"] != "PASS" or result["digest"]["status"] != "PASS":
        return dict(result, reason="tag or digest verification failed")
    return dict(result, status="PASS")


def inputs(args):
    if args.manifest:
        if args.digest:
            raise ValueError("--manifest and --digest cannot be combined")
        document = json.loads(args.manifest.read_text(encoding="utf-8"))
        if not isinstance(document, dict) or document.get("schema_version") != SCHEMA_VERSION:
            raise ValueError("unsupported release manifest schema")
        version, sha = document.get("release_version"), document.get("git_sha")
        if not isinstance(version, str) or not RELEASE_RE.fullmatch(version):
            raise ValueError("release manifest must specify an exact stable version")
        if not isinstance(sha, str) or not SHA_RE.fullmatch(sha):
            raise ValueError("release manifest must specify a full Git commit SHA")
        if args.version is not None and args.version != version:
            raise ValueError("--version does not match release manifest")
        return version, release_image_digests(document.get("oci_images"), version, sha)

    version = args.version if args.version is not None else check_compose_contract(ROOT)
    if not RELEASE_RE.fullmatch(version):
        raise ValueError("--version must be an exact stable tag such as v0.5.0")
    digests = {}
    for spec in args.digest:
        component, _, digest = spec.partition("=")
        if component not in OCI_REPOSITORIES or not DIGEST_RE.fullmatch(digest):
            raise ValueError("--digest must be a known component=sha256:<64 lowercase hex digits>")
        if component in digests:
            raise ValueError(f"duplicate digest for {component}")
        digests[component] = digest
    return version, digests


def emit(report, as_json):
    if as_json:
        print(json.dumps(report, sort_keys=True))
        return
    print(f"{report['status']}: {report['registry_url']}")
    if "reason" in report:
        print(f"  {report['reason']}")
    for image in report.get("images", []):
        print(f"  {image['status']}: {image['reference']} ({image['registry_url']})")
        print(f"    expected digest: {image['expected_digest'] or 'unknown'}")
        print(f"    token: HTTP {image['token_http_status'] or 'unknown'}")
        for name in ("tag", "digest"):
            probe = image[name]
            if probe is None:
                print(f"    {name}: not queried")
                continue
            print(
                f"    {name}: {probe['status']}; HTTP {probe['http_status'] or 'unknown'}; "
                f"observed digest: {probe['observed_digest'] or 'unknown'}"
            )
            if "reason" in probe:
                print(f"      {probe['reason']}")
        if "reason" in image:
            print(f"    {image['reason']}")


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--version", help="stable version tag (defaults to manifest or Compose)")
    parser.add_argument("--manifest", type=Path, help="trusted local release-manifest.json")
    parser.add_argument("--digest", action="append", default=[], metavar="COMPONENT=SHA256:DIGEST",
                        help="expected image digest; repeat once per component")
    parser.add_argument("--json", action="store_true", help="emit one JSON result")
    args = parser.parse_args(argv)
    report = {"registry_url": REGISTRY_URL}
    try:
        version, digests = inputs(args)
    except (OSError, ValueError, RecursionError) as exc:
        emit(dict(report, status="FAIL", reason=str(exc)), args.json)
        return 2
    images = [
        verify_image(component, repository, version, digests.get(component))
        for component, repository in OCI_REPOSITORIES.items()
    ]
    passed = all(image["status"] == "PASS" for image in images)
    emit(dict(report, status="PASS" if passed else "FAIL", version=version, images=images), args.json)
    return 0 if passed else 1


if __name__ == "__main__":
    sys.exit(main())
