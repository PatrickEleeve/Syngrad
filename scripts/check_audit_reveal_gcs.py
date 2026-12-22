#!/usr/bin/env python3
"""Read-only GCS/KMS/IAM preflight; never a fleet or IAM-denial acceptance test.

Project/folder/organization inherited grants and service-account impersonation
must be reviewed separately. Bucket-default CMEK is not an encryption-only
policy: this provider template does not enforce upload encryption selection.
The adapter rejects objects lacking the pinned CMEK. No probes write or delete.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from collections.abc import Mapping
from pathlib import Path
from typing import Any
from urllib.parse import quote

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "fl"))

from flchain_fl.audit_object_store_gcs import (  # noqa: E402
    _validate_gcs_bucket,
    _validate_gcs_kms_key_name,
)

BASE_TEMPLATE = ROOT / "scripts/audit-reveal-gcs-base.tf.json"
WRITER_TEMPLATE = ROOT / "scripts/audit-reveal-gcs-writer.tf.json"
PERMISSIONS = {
    "reader": {"storage.objects.get"},
    "janitor": {"storage.objects.get", "storage.objects.delete"},
    "writer": {"storage.objects.create", "storage.objects.get"},
    "bucket_metadata": {"storage.buckets.get"},
}
SA_PATTERN = r"^[a-z][a-z0-9-]{4,28}[a-z0-9]@[a-z][a-z0-9-]{4,28}[a-z0-9]\.iam\.gserviceaccount\.com$"
READER_SEPARATION = "${var.reader_service_account != var.janitor_service_account}"
WRITER_SEPARATION = (
    "${var.writer_service_account != var.reader_service_account && "
    "var.writer_service_account != var.janitor_service_account && "
    "var.reader_service_account != var.janitor_service_account}"
)
ROLE_PROJECT = (
    '${startswith(var.writer_role_id, "projects/${var.project_id}/roles/") && '
    'startswith(var.bucket_metadata_role_id, "projects/${var.project_id}/roles/") && '
    "var.writer_role_id != var.bucket_metadata_role_id}"
)
TEMPLATE_SCOPE = (
    'resource.name.startsWith("projects/_/buckets/${var.bucket_name}/objects/'
    '${var.audit_reveal_prefix}/${var.genesis_hash}/workers/")'
)
TEMPLATE_WRITER_SCOPE = TEMPLATE_SCOPE.replace(
    '/workers/")', '/workers/${var.worker_prefix}/")'
)
TERRAFORM = {
    "required_version": ">= 1.5, < 2.0",
    "required_providers": {
        "google": {"source": "hashicorp/google", "version": "~> 6.0"}
    },
}
BUCKET_RULE = (
    '${can(regex("^[a-z0-9][a-z0-9._-]{1,220}[a-z0-9]$", var.bucket_name)) && '
    'alltrue([for p in split(".", var.bucket_name) : length(p) <= 63]) && '
    '!can(regex("^[0-9]+\\\\.[0-9]+\\\\.[0-9]+\\\\.[0-9]+$", var.bucket_name)) && '
    '!strcontains(var.bucket_name, "..") && !strcontains(var.bucket_name, ".-") && '
    '!strcontains(var.bucket_name, "-.") && !startswith(var.bucket_name, "goog") && '
    '!strcontains(var.bucket_name, "google") && !strcontains(var.bucket_name, "g00gle")}'
)
PREFIX_RULE = (
    '${can(regex("^[A-Za-z0-9][A-Za-z0-9._/-]*$", var.audit_reveal_prefix)) && '
    'alltrue([for p in split("/", var.audit_reveal_prefix) : !contains(["", ".", ".."], p)])}'
)
RETENTION_RULE = (
    "${var.retention_days >= 1 && var.retention_days <= 3650 && "
    "floor(var.retention_days) == var.retention_days}"
)
ROTATION_RULE = (
    '${can(regex("^[1-9][0-9]*s$", var.rotation_period)) && '
    'try(tonumber(trimsuffix(var.rotation_period, "s")), 0) >= 86400 && '
    'try(tonumber(trimsuffix(var.rotation_period, "s")), 0) <= 7776000}'
)


def _at(value: Any, *path: str) -> Any:
    for key in path:
        if not isinstance(value, Mapping):
            return None
        value = value.get(key)
    return value


def _regex_rule(pattern: str, name: str) -> str:
    return "${can(regex(" + json.dumps(pattern) + ", var." + name + "))}"


def _variable_findings(template: Mapping[str, Any], *, writer: bool) -> list[str]:
    rules = {
        "project_id": _regex_rule(r"^[a-z][a-z0-9-]{4,28}[a-z0-9]$", "project_id"),
        "bucket_name": BUCKET_RULE,
        "audit_reveal_prefix": PREFIX_RULE,
        "genesis_hash": _regex_rule("^[0-9a-f]{64}$", "genesis_hash"),
        **{
            f"{r}_service_account": _regex_rule(SA_PATTERN, f"{r}_service_account")
            for r in ("reader", "janitor")
        },
    }
    if writer:
        rules.update(
            {
                "writer_service_account": _regex_rule(
                    SA_PATTERN, "writer_service_account"
                ),
                "worker_prefix": _regex_rule("^[0-9a-f]{64}$", "worker_prefix"),
                **{
                    r: _regex_rule("^projects/[^/]+/roles/[A-Za-z0-9_.]{3,64}$", r)
                    for r in ("writer_role_id", "bucket_metadata_role_id")
                },
            }
        )
    else:
        rules.update(
            {
                "location": _regex_rule("^[a-z][a-z0-9-]*$", "location"),
                "key_ring_name": _regex_rule("^[A-Za-z0-9_-]{1,63}$", "key_ring_name"),
                "crypto_key_name": _regex_rule(
                    "^[A-Za-z0-9_-]{1,63}$", "crypto_key_name"
                ),
                "retention_days": RETENTION_RULE,
                "rotation_period": ROTATION_RULE,
            }
        )
    variables = template.get("variable")
    if not isinstance(variables, Mapping) or set(variables) != set(rules):
        return ["template must declare exactly the required deployment variables"]
    findings = []
    for name, rule in rules.items():
        variable = variables[name]
        validations = _at(variable, "validation")
        if (
            not isinstance(validations, list)
            or len(validations) != 1
            or _at(validations[0], "condition") != rule
            or not _at(validations[0], "error_message")
            or _at(variable, "type")
            != ("number" if name == "retention_days" else "string")
        ):
            findings.append(f"{name} must enforce its exact fail-closed validation")
        expected_default = {
            "audit_reveal_prefix": "audit-reveals",
            "rotation_period": "7776000s",
        }.get(name)
        if _at(variable, "default") != expected_default:
            findings.append(f"{name} has an unsafe default")
    return findings


def _preconditions(value: Any, expected: list[str]) -> bool:
    if not isinstance(value, list) or len(value) != len(expected):
        return False
    return all(
        _at(item, "condition") == condition and _at(item, "error_message")
        for item, condition in zip(value, expected)
    )


def terraform_template_findings(
    template: Mapping[str, Any], *, writer: bool = False
) -> list[str]:
    """Check exact IAM permissions, scopes, resource inventory and security controls."""
    if not isinstance(template, Mapping):
        return ["Terraform JSON template must be an object"]
    findings = _variable_findings(template, writer=writer)
    expected_sections = {"terraform", "provider", "variable", "resource", "output"}
    if not writer:
        expected_sections.add("data")
    if set(template) != expected_sections:
        findings.append("template must not introduce unreviewed top-level sections")
    expected_outputs = (
        {
            "worker_prefix": {"value": "${var.worker_prefix}"},
            "writer_service_account": {"value": "${var.writer_service_account}"},
        }
        if writer
        else {
            "bucket": {"value": "${google_storage_bucket.audit_reveals.name}"},
            "project_number": {"value": "${data.google_project.current.number}"},
            "kms_key_name": {"value": "${google_kms_crypto_key.audit.id}"},
            "prefix": {"value": "${var.audit_reveal_prefix}"},
            "genesis": {"value": "${var.genesis_hash}"},
            **{
                role + "_role_id": {
                    "value": "${google_project_iam_custom_role." + role + ".name}"
                }
                for role in PERMISSIONS
            },
        }
    )
    if template.get("output") != expected_outputs:
        findings.append(
            "template outputs must expose the exact chain, key and role references"
        )
    if template.get("terraform") != TERRAFORM:
        findings.append("Terraform and hashicorp/google provider constraints differ")
    if template.get("provider") != {"google": {"project": "${var.project_id}"}}:
        findings.append("provider must use only the configured Google project")
    resources = template.get("resource")
    expected_inventory = (
        {"google_storage_bucket_iam_member": {"writer", "writer_metadata"}}
        if writer
        else {
            "google_kms_key_ring": {"audit"},
            "google_kms_crypto_key": {"audit"},
            "google_kms_crypto_key_iam_binding": {"gcs"},
            "google_storage_bucket": {"audit_reveals"},
            "google_project_iam_custom_role": set(PERMISSIONS),
            "google_storage_bucket_iam_member": {
                "reader",
                "janitor",
                "reader_metadata",
                "janitor_metadata",
            },
        }
    )
    if (
        not isinstance(resources, Mapping)
        or set(resources) != set(expected_inventory)
        or any(
            not isinstance(resources.get(k), Mapping) or set(resources[k]) != v
            for k, v in expected_inventory.items()
        )
    ):
        return findings + [
            "template resource inventory differs from least-privilege contract"
        ]
    members = resources["google_storage_bucket_iam_member"]
    for role in ["writer"] if writer else ["reader", "janitor"]:
        bucket = (
            "${var.bucket_name}"
            if writer
            else "${google_storage_bucket.audit_reveals.name}"
        )
        expected = {
            "bucket": bucket,
            "role": "${var.writer_role_id}"
            if writer
            else "${google_project_iam_custom_role." + role + ".name}",
            "member": "serviceAccount:${var." + role + "_service_account}",
            "condition": {
                "title": "flchain-audit-" + role,
                "expression": TEMPLATE_WRITER_SCOPE if writer else TEMPLATE_SCOPE,
            },
        }
        observed = dict(members[role]) if isinstance(members[role], Mapping) else {}
        lifecycle = observed.pop("lifecycle", None)
        if observed != expected:
            findings.append(
                f"{role} IAM binding must have the exact prefix condition, role and principal"
            )
        if writer and (
            not isinstance(lifecycle, Mapping)
            or set(lifecycle) != {"precondition"}
            or not _preconditions(
                lifecycle.get("precondition"), [WRITER_SEPARATION, ROLE_PROJECT]
            )
        ):
            findings.append(
                "writer requires distinct service-account and same-project role preconditions"
            )
        if not writer and lifecycle is not None:
            findings.append(f"unexpected {role} IAM lifecycle")
        metadata = {
            "bucket": bucket,
            "role": "${var.bucket_metadata_role_id}"
            if writer
            else "${google_project_iam_custom_role.bucket_metadata.name}",
            "member": expected["member"],
        }
        if members[role + "_metadata"] != metadata:
            findings.append(
                f"{role} must have only unconditional bucket metadata access"
            )
    if writer:
        if "data" in template:
            findings.append("per-worker template must not introduce data sources")
        return findings

    bucket = resources["google_storage_bucket"]["audit_reveals"]
    expected_bucket = {
        "project": "${var.project_id}",
        "name": "${var.bucket_name}",
        "location": "${var.location}",
        "uniform_bucket_level_access": True,
        "public_access_prevention": "enforced",
        "versioning": {"enabled": True},
        "encryption": {"default_kms_key_name": "${google_kms_crypto_key.audit.id}"},
        "retention_policy": {
            "retention_period": "${var.retention_days * 86400}",
            "is_locked": True,
        },
        "depends_on": ["google_kms_crypto_key_iam_binding.gcs"],
    }
    observed_bucket = dict(bucket) if isinstance(bucket, Mapping) else {}
    lifecycle = observed_bucket.pop("lifecycle", None)
    for key, value in expected_bucket.items():
        if observed_bucket.get(key) != value:
            findings.append(
                f"bucket {key} must match the locked-retention/CMEK contract"
            )
    if set(observed_bucket) != set(expected_bucket):
        findings.append("bucket has unexpected or missing configuration")
    if (
        not isinstance(lifecycle, Mapping)
        or set(lifecycle) != {"prevent_destroy", "precondition"}
        or lifecycle.get("prevent_destroy") is not True
        or not _preconditions(lifecycle.get("precondition"), [READER_SEPARATION])
    ):
        findings.append(
            "bucket must prevent_destroy and require distinct reader/janitor service accounts"
        )
    if resources["google_kms_key_ring"]["audit"] != {
        "project": "${var.project_id}",
        "name": "${var.key_ring_name}",
        "location": "${var.location}",
        "lifecycle": {"prevent_destroy": True},
    }:
        findings.append("KMS ring must use the configured project and bucket location")
    if resources["google_kms_crypto_key"]["audit"] != {
        "name": "${var.crypto_key_name}",
        "key_ring": "${google_kms_key_ring.audit.id}",
        "purpose": "ENCRYPT_DECRYPT",
        "rotation_period": "${var.rotation_period}",
        "lifecycle": {"prevent_destroy": True},
    }:
        findings.append(
            "KMS key must enable bounded rotation, ENCRYPT_DECRYPT and prevent_destroy"
        )
    if resources["google_kms_crypto_key_iam_binding"]["gcs"] != {
        "crypto_key_id": "${google_kms_crypto_key.audit.id}",
        "role": "roles/cloudkms.cryptoKeyEncrypterDecrypter",
        "members": [
            "serviceAccount:${data.google_storage_project_service_account.gcs.email_address}"
        ],
    }:
        findings.append(
            "KMS encrypterDecrypter binding must grant only the GCS service agent"
        )
    for role, permissions in PERMISSIONS.items():
        actual = resources["google_project_iam_custom_role"][role]
        expected_id = (
            "flchainAudit_"
            + role
            + "_${substr(var.genesis_hash, 0, 12)}_${substr(sha256(var.location), 0, 12)}"
        )
        if (
            not isinstance(actual, Mapping)
            or set(actual)
            != {"project", "role_id", "title", "description", "permissions"}
            or actual.get("project") != "${var.project_id}"
            or actual.get("role_id") != expected_id
            or not isinstance(actual.get("permissions"), list)
            or set(actual["permissions"]) != permissions
            or len(actual["permissions"]) != len(permissions)
        ):
            findings.append(
                f"custom {role} role must have exactly {sorted(permissions)}; writer must never delete"
            )
    if template.get("data") != {
        "google_project": {"current": {"project_id": "${var.project_id}"}},
        "google_storage_project_service_account": {
            "gcs": {"project": "${var.project_id}"}
        },
    }:
        findings.append(
            "data sources must resolve only the pinned project and its GCS service agent"
        )
    return findings


def _read(session: Any, url: str, **kwargs: Any) -> dict[str, Any]:
    response = session.get(url, timeout=30, **kwargs)
    response.raise_for_status()
    value = response.json()
    if not isinstance(value, dict):
        raise ValueError("API response is not an object")
    return value


def _rotation_valid(value: Any) -> bool:
    return (
        isinstance(value, str)
        and re.fullmatch(r"[1-9][0-9]{0,6}s", value) is not None
        and 86400 <= int(value[:-1]) <= 7776000
    )


def _bindings(policy: Any) -> list[dict[str, Any]]:
    bindings = _at(policy, "bindings")
    if not isinstance(bindings, list) or any(not isinstance(b, dict) for b in bindings):
        raise ValueError("IAM bindings must be a list of objects")
    return bindings


def _policy_findings(
    session: Any,
    policy: dict[str, Any],
    *,
    bucket: str,
    project_number: str,
    project_id: str | None = None,
    prefix: str,
    genesis_hash: str,
) -> list[str]:
    findings = []
    if policy.get("version") != 3:
        findings.append("bucket IAM policy must be version 3")
    scope = f"projects/_/buckets/{bucket}/objects/{prefix}/{genesis_hash}/workers/"
    expression = 'resource.name.startsWith("' + scope + '")'
    identities: dict[str, set[str]] = {role: set() for role in PERMISSIONS}
    workers: set[str] = set()
    role_cache: dict[str, str | None] = {}
    allowed_projects = {project_number}
    if project_id:
        allowed_projects.add(project_id)
    for binding in _bindings(policy):
        role = binding.get("role", "")
        members = binding.get("members")
        if (
            not isinstance(members, list)
            or not members
            or any(not isinstance(m, str) for m in members)
        ):
            findings.append("bucket IAM binding has missing/malformed members")
            continue
        if any(m in {"allUsers", "allAuthenticatedUsers"} for m in members):
            findings.append("bucket IAM must not grant public access")
        role_match = (
            re.fullmatch(r"projects/([^/]+)/roles/[A-Za-z0-9_.]{3,64}", role)
            if isinstance(role, str)
            else None
        )
        if role_match is None:
            findings.append(
                f"bucket must not grant basic/legacy/predefined or unknown role {role}"
            )
            continue
        if role_match.group(1) not in allowed_projects:
            findings.append(
                f"custom role {role} must belong to the pinned owning project"
            )
            continue
        if role not in role_cache:
            definition = _read(
                session, "https://iam.googleapis.com/v1/" + quote(role, safe="/")
            )
            permissions = definition.get("includedPermissions")
            definition_name = definition.get("name")
            kind = None
            if (
                (definition_name is None or definition_name == role)
                and isinstance(permissions, list)
                and all(isinstance(p, str) for p in permissions)
                and len(permissions) == len(set(permissions))
                and not definition.get("deleted")
                and definition.get("stage") not in {"DISABLED", "DEPRECATED"}
            ):
                kind = next(
                    (
                        k
                        for k, expected in PERMISSIONS.items()
                        if set(permissions) == expected
                    ),
                    None,
                )
            role_cache[role] = kind
        kind = role_cache[role]
        if kind is None:
            findings.append(
                f"custom role {role} has unrecognized or unsafe permissions"
            )
            continue
        for member in members:
            if not member.startswith("serviceAccount:") or not re.fullmatch(
                SA_PATTERN, member.removeprefix("serviceAccount:")
            ):
                findings.append(
                    f"{kind} principal must be a user-managed service account"
                )
        actual_expression = _at(binding, "condition", "expression")
        if kind == "bucket_metadata":
            if "condition" in binding:
                findings.append("bucket-metadata access must be unconditional")
        elif kind == "writer":
            match = re.fullmatch(
                re.escape('resource.name.startsWith("' + scope) + r'([0-9a-f]{64})/"\)',
                str(actual_expression),
            )
            if match is None:
                findings.append(
                    "writer condition must scope exactly one chain-bound worker prefix"
                )
            elif match[1] in workers:
                findings.append("writer worker prefixes must be distinct")
            else:
                workers.add(match[1])
            if len(members) != 1 or identities[kind].intersection(members):
                findings.append(
                    "each worker requires one distinct writer service account"
                )
        elif actual_expression != expression:
            findings.append(
                f"{kind} condition must match the exact chain-bound worker scope"
            )
        identities[kind].update(members)
    for kind in ("reader", "janitor"):
        if len(identities[kind]) != 1:
            findings.append(f"exactly one {kind} service account binding is required")
    if not identities["writer"]:
        findings.append("at least one conditioned writer binding is required")
    if any(
        identities[a] & identities[b]
        for a, b in (("reader", "janitor"), ("writer", "reader"), ("writer", "janitor"))
    ):
        findings.append("writer/reader/janitor service accounts must be disjoint")
    expected_metadata = (
        identities["writer"] | identities["reader"] | identities["janitor"]
    )
    if identities["bucket_metadata"] != expected_metadata:
        findings.append(
            "bucket-metadata role must cover exactly the FLChain service accounts"
        )
    return findings


def audit_reveal_bucket_findings(
    session: Any,
    *,
    bucket: str,
    project_number: str,
    kms_key_name: str,
    location: str,
    prefix: str,
    genesis_hash: str,
    min_retention_days: int,
    project_id: str | None = None,
) -> list[str]:
    """Read bucket, key and actual custom-role definitions; errors are findings."""
    findings: list[str] = []
    try:
        _validate_gcs_bucket(bucket)
        key_match = _validate_gcs_kms_key_name(kms_key_name)
        kms_project = kms_key_name.split("/")[1]
        if project_id is not None:
            if not re.fullmatch(r"[a-z][a-z0-9-]{4,28}[a-z0-9]", project_id):
                raise ValueError("project_id must be a valid GCP project ID")
            if kms_project not in {project_id, project_number}:
                raise ValueError("KMS key project must match the pinned owning project")
        if not re.fullmatch(r"[0-9]+", project_number):
            raise ValueError("project number must be numeric")
        if not re.fullmatch(r"[0-9a-f]{64}", genesis_hash):
            raise ValueError("genesis hash must be lowercase 64-hex")
        if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._/-]*", prefix) or any(
            p in {"", ".", ".."} for p in prefix.split("/")
        ):
            raise ValueError("prefix is unsafe")
        if not location or location.lower() != key_match["location"].lower():
            raise ValueError("configured and KMS locations must match")
        if type(min_retention_days) is not int or not 1 <= min_retention_days <= 3650:
            raise ValueError("minimum retention days must be in 1..3650")
        bucket_url = "https://storage.googleapis.com/storage/v1/b/" + quote(
            bucket, safe=""
        )
        observed = _read(session, bucket_url)
        if str(observed.get("projectNumber")) != project_number:
            findings.append("bucket project number differs from expected owner")
        if str(observed.get("location", "")).lower() != location.lower():
            findings.append("bucket location must equal configured and KMS locations")
        if (
            _at(observed, "iamConfiguration", "uniformBucketLevelAccess", "enabled")
            is not True
        ):
            findings.append("bucket must enable uniform bucket-level access")
        if _at(observed, "iamConfiguration", "publicAccessPrevention") != "enforced":
            findings.append("bucket public access prevention must be enforced")
        if _at(observed, "versioning", "enabled") is not True:
            findings.append("bucket must enable versioning")
        if _at(observed, "encryption", "defaultKmsKeyName") != kms_key_name:
            findings.append("bucket default CMEK differs or is missing")
        retention = _at(observed, "retentionPolicy", "retentionPeriod")
        if not str(retention).isdigit() or int(retention) < min_retention_days * 86400:
            findings.append(
                "bucket retention is missing or shorter than configured minimum"
            )
        if _at(observed, "retentionPolicy", "isLocked") is not True:
            findings.append("bucket retention must be locked")
        policy = _read(
            session, bucket_url + "/iam", params={"optionsRequestedPolicyVersion": 3}
        )
        findings.extend(
            _policy_findings(
                session,
                policy,
                bucket=bucket,
                project_number=project_number,
                project_id=project_id or kms_project,
                prefix=prefix,
                genesis_hash=genesis_hash,
            )
        )
        key_url = "https://cloudkms.googleapis.com/v1/" + quote(kms_key_name, safe="/")
        key = _read(session, key_url)
        if key.get("name") != kms_key_name or key.get("purpose") != "ENCRYPT_DECRYPT":
            findings.append("KMS key must be the pinned ENCRYPT_DECRYPT key")
        if _at(key, "primary", "state") != "ENABLED":
            findings.append("KMS primary must be ENABLED")
        if not _rotation_valid(key.get("rotationPeriod")):
            findings.append("KMS rotationPeriod must be set between 24 hours and 90 days")
        service_agent = f"serviceAccount:service-{project_number}@gs-project-accounts.iam.gserviceaccount.com"
        kms_policy = _read(session, key_url + ":getIamPolicy")
        found_agent = False
        for binding in _bindings(kms_policy):
            members = binding.get("members")
            if not isinstance(members, list) or not members:
                raise ValueError("KMS IAM members must be non-empty")
            if any(m in {"allUsers", "allAuthenticatedUsers"} for m in members):
                findings.append("KMS policy must not grant public access")
            role = binding.get("role", "")
            if role in {
                "roles/cloudkms.cryptoKeyEncrypterDecrypter",
                "roles/cloudkms.cryptoKeyDecrypter",
                "roles/cloudkms.cryptoKeyEncrypter",
            }:
                if members != [service_agent] or "condition" in binding:
                    findings.append(
                        "KMS encryption/decryption must be granted only to the GCS service agent"
                    )
                elif role == "roles/cloudkms.cryptoKeyEncrypterDecrypter":
                    found_agent = True
            elif role != "roles/cloudkms.admin":
                findings.append(f"KMS policy has an unverified role {role}")
        if not found_agent:
            findings.append(
                "KMS must grant encrypterDecrypter to the GCS service agent"
            )
    except Exception as exc:  # noqa: BLE001 - unknown is never PASS
        findings.append(
            f"read-only GCS/KMS/IAM preflight could not complete: {type(exc).__name__}"
        )
    return findings


def main(argv: list[str] | None = None, *, session: Any = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--offline-template-only", action="store_true")
    parser.add_argument("--template", type=Path, default=BASE_TEMPLATE)
    parser.add_argument("--writer-template", type=Path, default=WRITER_TEMPLATE)
    for name in (
        "bucket",
        "project-number",
        "kms-key-name",
        "location",
        "genesis-hash",
    ):
        parser.add_argument("--" + name)
    parser.add_argument("--prefix", default="audit-reveals")
    parser.add_argument("--min-retention-days", type=int, default=30)
    parser.add_argument("--credentials", type=Path)
    args = parser.parse_args(argv)
    findings = []
    for path, writer in ((args.template, False), (args.writer_template, True)):
        try:
            findings.extend(
                terraform_template_findings(json.loads(path.read_text()), writer=writer)
            )
        except (OSError, ValueError, TypeError, KeyError) as exc:
            findings.append(
                f"template {path.name} could not be validated: {type(exc).__name__}"
            )
    if not args.offline_template_only:
        for name in (
            "bucket",
            "project_number",
            "kms_key_name",
            "location",
            "genesis_hash",
        ):
            if not getattr(args, name):
                findings.append("live preflight requires --" + name.replace("_", "-"))
        if not findings:
            try:
                if session is None:
                    import google.auth
                    from google.auth.transport.requests import AuthorizedSession

                    scopes = ["https://www.googleapis.com/auth/cloud-platform"]
                    if args.credentials:
                        credentials, _ = google.auth.load_credentials_from_file(
                            str(args.credentials), scopes=scopes
                        )
                    else:
                        credentials, _ = google.auth.default(scopes=scopes)
                    session = AuthorizedSession(credentials)
                findings.extend(
                    audit_reveal_bucket_findings(
                        session,
                        bucket=args.bucket,
                        project_number=args.project_number,
                        kms_key_name=args.kms_key_name,
                        location=args.location,
                        prefix=args.prefix,
                        genesis_hash=args.genesis_hash,
                        min_retention_days=args.min_retention_days,
                    )
                )
            except ImportError:
                findings.append("live preflight requires `pip install flchain-fl[gcs]`")
            except Exception as exc:
                findings.append(
                    f"GCP credentials/session unavailable: {type(exc).__name__}"
                )
    if findings:
        print("Audit-reveal GCS preflight failed:", file=sys.stderr)
        for finding in findings:
            print(f"  - {finding}", file=sys.stderr)
        return 1
    print(
        "Audit-reveal GCS preflight passed for offline base and per-worker policy templates"
        + (
            "."
            if args.offline_template_only
            else " and live read-only bucket/KMS/IAM controls."
        )
    )
    print("This is not multi-host, soak, IAM-denial, or fleet-acceptance evidence.")
    print(
        "Actual IAM bindings, inherited grants and service-account impersonation require independent audit."
    )
    print("Locked retention: 403 is expected until expiry; janitor cleanup must retry.")
    print(
        "Default CMEK does not enforce encryption-only uploads; the adapter rejects non-pinned encryption."
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
