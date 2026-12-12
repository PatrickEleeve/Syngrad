"""Offline Terraform and read-only REST trust-boundary checks, without GCP SDKs."""

from __future__ import annotations

import copy
import json
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from scripts.check_audit_reveal_gcs import (  # noqa: E402
    BASE_TEMPLATE,
    WRITER_TEMPLATE,
    audit_reveal_bucket_findings,
    main,
    terraform_template_findings,
)

BUCKET = "flchain-audit-reveals"
PROJECT = "123456789012"
KMS = "projects/flchain-project/locations/us-central1/keyRings/audit/cryptoKeys/reveals"
GENESIS = "ab" * 32
SCOPE = f"projects/_/buckets/{BUCKET}/objects/audit-reveals/{GENESIS}/workers/"
READER = "serviceAccount:reader-sa@flchain-project.iam.gserviceaccount.com"
JANITOR = "serviceAccount:janitor-sa@flchain-project.iam.gserviceaccount.com"
WRITER = "serviceAccount:worker-one@flchain-project.iam.gserviceaccount.com"
AGENT = f"serviceAccount:service-{PROJECT}@gs-project-accounts.iam.gserviceaccount.com"
ROLES = {
    r: "projects/flchain-project/roles/flchainAudit" + r.title()
    for r in ("reader", "janitor", "writer", "bucket_metadata")
}
BUCKET_URL = f"https://storage.googleapis.com/storage/v1/b/{BUCKET}"
KEY_URL = f"https://cloudkms.googleapis.com/v1/{KMS}"


def _set(value, path, replacement):
    for key in path[:-1]:
        value = value[key]
    value[path[-1]] = replacement


@pytest.mark.parametrize("writer", [False, True])
def test_checked_in_templates_pass(writer):
    template = json.loads((WRITER_TEMPLATE if writer else BASE_TEMPLATE).read_text())
    assert terraform_template_findings(template, writer=writer) == []


def test_offline_rotation_rule_rejects_sub_day_minimum():
    template = json.loads(BASE_TEMPLATE.read_text())
    validation = template["variable"]["rotation_period"]["validation"][0]
    assert ">= 86400" in validation["condition"]
    validation["condition"] = validation["condition"].replace(">= 86400", ">= 1")
    assert any("rotation_period" in f for f in terraform_template_findings(template))


@pytest.mark.parametrize(
    "writer,path,value,expected",
    [
        (
            False,
            ("resource", "google_project_iam_custom_role", "writer", "permissions"),
            ["storage.objects.create", "storage.objects.get", "storage.objects.delete"],
            "writer",
        ),
        (
            False,
            (
                "resource",
                "google_storage_bucket",
                "audit_reveals",
                "retention_policy",
                "is_locked",
            ),
            False,
            "retention_policy",
        ),
        (
            False,
            (
                "resource",
                "google_storage_bucket",
                "audit_reveals",
                "public_access_prevention",
            ),
            "inherited",
            "public_access_prevention",
        ),
        (
            False,
            ("resource", "google_storage_bucket", "audit_reveals", "encryption"),
            {},
            "encryption",
        ),
        (
            False,
            (
                "resource",
                "google_storage_bucket",
                "audit_reveals",
                "versioning",
                "enabled",
            ),
            False,
            "versioning",
        ),
        (
            False,
            (
                "resource",
                "google_storage_bucket",
                "audit_reveals",
                "uniform_bucket_level_access",
            ),
            False,
            "uniform_bucket_level_access",
        ),
        (
            False,
            ("resource", "google_kms_crypto_key_iam_binding", "gcs", "members"),
            ["user:someone@example.com"],
            "service agent",
        ),
        (
            False,
            ("resource", "google_kms_crypto_key", "audit", "purpose"),
            "ASYMMETRIC_SIGN",
            "ENCRYPT_DECRYPT",
        ),
        (
            False,
            (
                "resource",
                "google_kms_crypto_key",
                "audit",
                "lifecycle",
                "prevent_destroy",
            ),
            False,
            "prevent_destroy",
        ),
        (
            False,
            (
                "resource",
                "google_storage_bucket",
                "audit_reveals",
                "lifecycle",
                "precondition",
                0,
                "condition",
            ),
            "true",
            "distinct",
        ),
        (
            False,
            ("resource", "google_storage_bucket_iam_member", "janitor", "member"),
            "serviceAccount:${var.reader_service_account}",
            "janitor",
        ),
        (
            False,
            ("variable", "genesis_hash", "validation", 0, "condition"),
            "true",
            "genesis_hash",
        ),
        (
            False,
            ("variable", "rotation_period", "default"),
            "99999999s",
            "rotation_period",
        ),
        (
            False,
            ("variable", "retention_days", "validation", 0, "condition"),
            "true",
            "retention_days",
        ),
        (
            False,
            ("variable", "reader_service_account", "default"),
            "same@example.com",
            "reader_service_account",
        ),
        (False, ("module",), {"unreviewed": {}}, "top-level"),
        (False, ("output", "kms_key_name", "value"), "other", "outputs"),
        (
            True,
            ("resource", "google_storage_bucket_iam_member", "writer", "condition"),
            {},
            "condition",
        ),
        (
            True,
            (
                "resource",
                "google_storage_bucket_iam_member",
                "writer",
                "lifecycle",
                "precondition",
                0,
                "condition",
            ),
            "true",
            "distinct",
        ),
        (
            True,
            ("resource", "google_storage_bucket_iam_member", "writer_metadata", "role"),
            "roles/storage.admin",
            "metadata",
        ),
        (
            True,
            ("variable", "worker_prefix", "validation", 0, "condition"),
            "true",
            "worker_prefix",
        ),
    ],
)
def test_template_security_mutations_fail(writer, path, value, expected):
    template = json.loads((WRITER_TEMPLATE if writer else BASE_TEMPLATE).read_text())
    _set(template, path, value)
    assert any(
        expected in f for f in terraform_template_findings(template, writer=writer)
    )


@pytest.mark.parametrize("template", [None, [], {}, {"resource": []}])
def test_empty_or_malformed_template_fails(template):
    assert terraform_template_findings(template)


def _binding(role, member, suffix=None):
    result = {"role": ROLES[role], "members": [member]}
    if suffix is not None:
        result["condition"] = {
            "title": "flchain-audit-" + role,
            "expression": f'resource.name.startsWith("{SCOPE}{suffix}")',
        }
    return result


class FakeHTTPError(OSError):
    pass


class FakeResponse:
    def __init__(self, value, error=None):
        self.value, self.error = value, error

    def raise_for_status(self):
        if self.error:
            raise self.error

    def json(self):
        return copy.deepcopy(self.value)


class FakeSession:
    def __init__(self):
        self.calls = []
        self.error_url = None
        self.responses = {
            BUCKET_URL: {
                "projectNumber": PROJECT,
                "location": "US-CENTRAL1",
                "iamConfiguration": {
                    "uniformBucketLevelAccess": {"enabled": True},
                    "publicAccessPrevention": "enforced",
                },
                "versioning": {"enabled": True},
                "encryption": {"defaultKmsKeyName": KMS},
                "retentionPolicy": {
                    "retentionPeriod": str(30 * 86400),
                    "isLocked": True,
                },
            },
            BUCKET_URL + "/iam": {
                "version": 3,
                "bindings": [
                    _binding("reader", READER, ""),
                    _binding("janitor", JANITOR, ""),
                    _binding("writer", WRITER, "cd" * 32 + "/"),
                    *[
                        _binding("bucket_metadata", m)
                        for m in (READER, JANITOR, WRITER)
                    ],
                ],
            },
            KEY_URL: {
                "name": KMS,
                "purpose": "ENCRYPT_DECRYPT",
                "primary": {"state": "ENABLED"},
                "rotationPeriod": "7776000s",
            },
            KEY_URL + ":getIamPolicy": {
                "bindings": [
                    {
                        "role": "roles/cloudkms.cryptoKeyEncrypterDecrypter",
                        "members": [AGENT],
                    }
                ]
            },
        }
        permissions = {
            "reader": ["storage.objects.get"],
            "janitor": ["storage.objects.get", "storage.objects.delete"],
            "writer": ["storage.objects.create", "storage.objects.get"],
            "bucket_metadata": ["storage.buckets.get"],
        }
        for role, included in permissions.items():
            self.responses["https://iam.googleapis.com/v1/" + ROLES[role]] = {
                "name": ROLES[role],
                "stage": "GA",
                "includedPermissions": included,
            }

    def get(self, url, **kwargs):
        self.calls.append((url, kwargs))
        assert kwargs["timeout"] == 30
        if url.endswith("/iam"):
            assert kwargs["params"] == {"optionsRequestedPolicyVersion": 3}
        return FakeResponse(
            self.responses[url], FakeHTTPError("403") if url == self.error_url else None
        )


def findings(session, **kwargs):
    config = dict(
        bucket=BUCKET,
        project_number=PROJECT,
        kms_key_name=KMS,
        location="us-central1",
        prefix="audit-reveals",
        genesis_hash=GENESIS,
        min_retention_days=30,
    )
    config.update(kwargs)
    return audit_reveal_bucket_findings(session, **config)


def test_compliant_live_controls_pass_read_only():
    session = FakeSession()
    assert findings(session) == []
    assert (
        len(session.calls) == 8
    )  # four controls plus four actual custom role definitions


@pytest.mark.parametrize(
    "period,accepted",
    [
        ("3600s", False),
        ("86399s", False),
        ("86400s", True),
        ("7776000s", True),
        ("7776001s", False),
    ],
)
def test_live_rotation_period_boundaries(period, accepted):
    session = FakeSession()
    session.responses[KEY_URL]["rotationPeriod"] = period
    result = findings(session)
    if accepted:
        assert result == []
    else:
        assert any("rotationPeriod" in f for f in result)


@pytest.mark.parametrize(
    "url,path,value,expected",
    [
        (BUCKET_URL, ("projectNumber",), "999", "project number"),
        (BUCKET_URL, ("location",), "EU", "location"),
        (
            BUCKET_URL,
            ("iamConfiguration", "uniformBucketLevelAccess", "enabled"),
            False,
            "uniform",
        ),
        (
            BUCKET_URL,
            ("iamConfiguration", "publicAccessPrevention"),
            "inherited",
            "public access",
        ),
        (BUCKET_URL, ("versioning", "enabled"), False, "versioning"),
        (BUCKET_URL, ("encryption",), {}, "CMEK"),
        (BUCKET_URL, ("retentionPolicy", "retentionPeriod"), "1", "retention"),
        (BUCKET_URL, ("retentionPolicy", "isLocked"), False, "locked"),
        (BUCKET_URL + "/iam", ("version",), 1, "version 3"),
        (BUCKET_URL + "/iam", ("bindings", 0, "members"), ["allUsers"], "public"),
        (BUCKET_URL + "/iam", ("bindings", 1, "members"), [READER], "disjoint"),
        (BUCKET_URL + "/iam", ("bindings", 0, "condition"), {}, "reader condition"),
        (BUCKET_URL + "/iam", ("bindings", 1, "condition"), {}, "janitor condition"),
        (BUCKET_URL + "/iam", ("bindings", 2, "condition"), {}, "writer condition"),
        (BUCKET_URL + "/iam", ("bindings", 2, "members"), [READER], "disjoint"),
        (
            BUCKET_URL + "/iam",
            ("bindings", 2, "members"),
            [WRITER, READER],
            "one distinct",
        ),
        (BUCKET_URL + "/iam", ("bindings", 5, "members"), [READER], "bucket-metadata"),
        (KEY_URL, ("name",), "other", "pinned"),
        (KEY_URL, ("purpose",), "ASYMMETRIC_SIGN", "ENCRYPT_DECRYPT"),
        (KEY_URL, ("primary", "state"), "DISABLED", "ENABLED"),
        (KEY_URL, ("rotationPeriod",), None, "rotationPeriod"),
        (KEY_URL, ("rotationPeriod",), "7776001s", "90 days"),
        (
            KEY_URL + ":getIamPolicy",
            ("bindings", 0, "members"),
            ["user:somebody@example.com"],
            "service agent",
        ),
        (
            KEY_URL + ":getIamPolicy",
            ("bindings", 0, "members"),
            ["allAuthenticatedUsers"],
            "public",
        ),
        (
            KEY_URL + ":getIamPolicy",
            ("bindings", 0, "role"),
            "roles/cloudkms.cryptoKeyDecrypter",
            "encrypterDecrypter",
        ),
    ],
)
def test_live_control_violations_are_findings(url, path, value, expected):
    session = FakeSession()
    _set(session.responses[url], path, value)
    assert any(expected in f for f in findings(session))


@pytest.mark.parametrize(
    "role",
    [
        "roles/storage.admin",
        "roles/storage.objectAdmin",
        "roles/storage.objectCreator",
        "roles/storage.objectUser",
        "roles/storage.legacyBucketWriter",
        "roles/storage.legacyObjectOwner",
        "roles/owner",
        "roles/editor",
    ],
)
def test_live_unsafe_predefined_roles_fail(role):
    session = FakeSession()
    session.responses[BUCKET_URL + "/iam"]["bindings"].append(
        {"role": role, "members": [WRITER]}
    )
    assert any("predefined" in f for f in findings(session))


@pytest.mark.parametrize("role", ["reader", "janitor", "writer", "bucket_metadata"])
def test_live_custom_role_permissions_are_read_not_trusted_by_name(role):
    session = FakeSession()
    session.responses["https://iam.googleapis.com/v1/" + ROLES[role]][
        "includedPermissions"
    ].append("storage.objects.list")
    assert any("unsafe permissions" in f for f in findings(session))


@pytest.mark.parametrize("reuse", ["prefix", "principal"])
def test_live_writer_principals_and_prefixes_are_unique(reuse):
    session = FakeSession()
    bindings = session.responses[BUCKET_URL + "/iam"]["bindings"]
    other = "serviceAccount:worker-two@flchain-project.iam.gserviceaccount.com"
    bindings.append(
        _binding(
            "writer",
            WRITER if reuse == "principal" else other,
            ("ef" if reuse == "principal" else "cd") * 32 + "/",
        )
    )
    bindings.append(_binding("bucket_metadata", other))
    assert any("distinct" in f for f in findings(session))


@pytest.mark.parametrize("which", range(8))
def test_http_failure_never_passes(which):
    session = FakeSession()
    session.error_url = list(session.responses)[which]
    assert any("could not complete" in f for f in findings(session))


@pytest.mark.parametrize(
    "url", [BUCKET_URL, BUCKET_URL + "/iam", KEY_URL, KEY_URL + ":getIamPolicy"]
)
def test_malformed_http_response_fails(url):
    session = FakeSession()
    session.responses[url] = []
    assert findings(session)


@pytest.mark.parametrize(
    "field,value",
    [
        ("project_number", "id"),
        ("genesis_hash", "bad"),
        ("prefix", "../reveals"),
        ("location", "europe-west1"),
        ("min_retention_days", 0),
        ("bucket", "UPPER"),
    ],
)
def test_bad_live_arguments_fail_before_network(field, value):
    session = FakeSession()
    assert findings(session, **{field: value})
    assert not session.calls


def test_main_live_with_injected_session_and_http_error(capsys):
    args = [
        "--bucket",
        BUCKET,
        "--project-number",
        PROJECT,
        "--kms-key-name",
        KMS,
        "--location",
        "us-central1",
        "--genesis-hash",
        GENESIS,
    ]
    assert main(args, session=FakeSession()) == 0
    assert "not multi-host" in capsys.readouterr().out
    session = FakeSession()
    session.error_url = BUCKET_URL
    assert main(args, session=session) == 1
    output = capsys.readouterr()
    assert "preflight failed" in output.err
    assert "preflight passed" not in output.out


def test_main_offline_and_missing_live_pins(capsys):
    assert main(["--offline-template-only"]) == 0
    output = capsys.readouterr().out
    assert "fleet-acceptance" in output and "encryption-only" in output
    assert main([]) == 1
    assert "--genesis-hash" in capsys.readouterr().err
