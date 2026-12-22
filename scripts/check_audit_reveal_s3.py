#!/usr/bin/env python3
"""Read-only preflight for the FLChain V5 audit-reveal S3 boundary.

The live path performs only S3/KMS read operations. It verifies deployment
controls; it is not multi-host, soak, IAM-denial, or fleet-acceptance evidence.
With COMPLIANCE retention, the janitor's version-specific delete is expected
to return 403 until retention expires; cleanup must remain queued for retry.
The base stack is deployed once and the same-account writer stack once per
worker. Cross-account writers require an independently reviewed KMS key policy
and are outside these templates. Use ``--offline-template-only`` in CI to
validate both checked-in least-privilege templates without AWS credentials.

Custom S3-compatible endpoints require independent conditional-write,
current-version and policy-condition-key acceptance. HTTPS, a CA bundle, fake
clients, and MinIO-style unit tests do not establish AWS S3 equivalence.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from collections.abc import Callable, Mapping
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

ROOT = Path(__file__).resolve().parents[1]
DEFAULT_BASE_TEMPLATE = ROOT / "scripts" / "audit-reveal-s3-cloudformation.json"
DEFAULT_WRITER_TEMPLATE = (
    ROOT / "scripts" / "audit-reveal-s3-writer-cloudformation.json"
)
ACCOUNT_ID_RE = re.compile(r"^[0-9]{12}$")
REGION_RE = re.compile(r"^[a-z]{2}(?:-gov)?-[a-z0-9-]+-[0-9]+$")
BUCKET_RE = re.compile(
    r"^(?![0-9]+(?:\.[0-9]+){3}$)(?!.*\.\.)(?!.*\.-)(?!.*-\.)"
    r"[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$"
)
PREFIX_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._/-]*$")
KMS_KEY_ARN_RE = re.compile(
    r"^arn:(?P<partition>aws(?:-[a-z0-9-]+)?):kms:(?P<region>[a-z0-9-]+):"
    r"(?P<account>[0-9]{12}):key/[A-Za-z0-9-]+$"
)
PUBLIC_ACCESS_KEYS = (
    "BlockPublicAcls",
    "BlockPublicPolicy",
    "IgnorePublicAcls",
    "RestrictPublicBuckets",
)


def _actions(policy: Mapping[str, Any]) -> set[str]:
    actions: set[str] = set()
    statements = policy.get("Statement")
    if not isinstance(statements, list):
        return actions
    for statement in statements:
        if not isinstance(statement, Mapping):
            continue
        raw = statement.get("Action")
        if isinstance(raw, str):
            actions.add(raw)
        elif isinstance(raw, list):
            actions.update(item for item in raw if isinstance(item, str))
    return actions


def _index_statements_strict(
    statements: Any, label: str, findings: list[str]
) -> dict[str, Mapping[str, Any]]:
    by_sid: dict[str, Mapping[str, Any]] = {}
    if not isinstance(statements, list):
        findings.append(f"{label} Statement must be a list")
        return by_sid
    for statement in statements:
        if not isinstance(statement, Mapping):
            findings.append(f"{label} contains a non-object statement")
            continue
        sid = statement.get("Sid")
        if not isinstance(sid, str) or not sid:
            findings.append(f"{label} statement is missing a string Sid")
            continue
        if sid in by_sid:
            findings.append(f"{label} contains duplicate Sid {sid}")
            continue
        by_sid[sid] = statement
    return by_sid


def _same_json_multiset(actual: Any, expected: list[Any]) -> bool:
    if not isinstance(actual, list) or len(actual) != len(expected):
        return False
    actual_serialized = sorted(json.dumps(item, sort_keys=True) for item in actual)
    expected_serialized = sorted(json.dumps(item, sort_keys=True) for item in expected)
    return actual_serialized == expected_serialized


def cloudformation_template_findings(template: Mapping[str, Any]) -> list[str]:
    """Check the shared bucket/KMS base template without cloud access."""

    findings: list[str] = []
    resources = template.get("Resources")
    if not isinstance(resources, Mapping):
        return ["CloudFormation template Resources must be an object"]

    required_resources = {
        "AuditRevealKey",
        "AuditRevealBucket",
        "AuditRevealBucketPolicy",
        "ReaderPolicy",
        "JanitorPolicy",
    }
    missing = sorted(required_resources - set(resources))
    if missing:
        findings.append(
            "CloudFormation template is missing resources: " + ", ".join(missing)
        )
        return findings

    parameters = template.get("Parameters")
    if not isinstance(parameters, Mapping):
        findings.append("base template Parameters must be an object")
    else:
        for required_parameter in (
            "BucketName",
            "AuditRevealPrefix",
            "GenesisHash",
            "ReaderRoleName",
            "JanitorRoleName",
            "RetentionDays",
        ):
            if required_parameter not in parameters:
                findings.append(
                    f"base template is missing parameter {required_parameter}"
                )
        for forbidden_parameter in (
            "WorkerPrefix",
            "WriterPrincipalArn",
            "ReaderPrincipalArn",
            "JanitorPrincipalArn",
        ):
            if forbidden_parameter in parameters:
                findings.append(
                    f"base template must not retain per-worker/principal parameter "
                    f"{forbidden_parameter}"
                )
    if "WriterPolicy" in resources:
        findings.append("shared base template must not create a writer policy")

    expected_separation_rule = {
        "Assertions": [
            {
                "Assert": {
                    "Fn::Not": [
                        {
                            "Fn::Equals": [
                                {"Ref": "ReaderRoleName"},
                                {"Ref": "JanitorRoleName"},
                            ]
                        }
                    ]
                },
                "AssertDescription": (
                    "ReaderRoleName and JanitorRoleName must be distinct "
                    "least-privilege roles."
                ),
            }
        ]
    }
    rules = template.get("Rules")
    if (
        not isinstance(rules, Mapping)
        or rules.get("SeparateReaderAndJanitorRoles") != expected_separation_rule
    ):
        findings.append(
            "base template must fail closed when ReaderRoleName equals JanitorRoleName"
        )

    key = resources["AuditRevealKey"]
    key_properties = key.get("Properties", {}) if isinstance(key, Mapping) else {}
    if (
        key.get("DeletionPolicy") != "Retain"
        or key.get("UpdateReplacePolicy") != "Retain"
    ):
        findings.append("audit reveal KMS key must be retained on delete/replace")
    if key_properties.get("EnableKeyRotation") is not True:
        findings.append("audit reveal KMS key must enable automatic rotation")
    if key_properties.get("KeyUsage") != "ENCRYPT_DECRYPT":
        findings.append("audit reveal KMS key must be encryption-only")
    key_policy = key_properties.get("KeyPolicy")
    key_statements = (
        key_policy.get("Statement") if isinstance(key_policy, Mapping) else None
    )
    expected_key_statement = {
        "Sid": "EnableSameAccountIamDelegation",
        "Effect": "Allow",
        "Principal": {
            "AWS": {"Fn::Sub": "arn:${AWS::Partition}:iam::${AWS::AccountId}:root"}
        },
        "Action": "kms:*",
        "Resource": "*",
    }
    if key_statements != [expected_key_statement]:
        findings.append(
            "base KMS key policy must contain only same-account IAM delegation"
        )

    bucket = resources["AuditRevealBucket"]
    bucket_properties = (
        bucket.get("Properties", {}) if isinstance(bucket, Mapping) else {}
    )
    if (
        bucket.get("DeletionPolicy") != "Retain"
        or bucket.get("UpdateReplacePolicy") != "Retain"
    ):
        findings.append("audit reveal bucket must be retained on delete/replace")
    if bucket_properties.get("VersioningConfiguration") != {"Status": "Enabled"}:
        findings.append("audit reveal bucket must enable versioning")
    public_access = bucket_properties.get("PublicAccessBlockConfiguration")
    if not isinstance(public_access, Mapping) or any(
        public_access.get(key_name) is not True for key_name in PUBLIC_ACCESS_KEYS
    ):
        findings.append("audit reveal bucket must block every public-access path")
    ownership = bucket_properties.get("OwnershipControls")
    if ownership != {"Rules": [{"ObjectOwnership": "BucketOwnerEnforced"}]}:
        findings.append("audit reveal bucket must enforce bucket-owner ownership")

    encryption = bucket_properties.get("BucketEncryption")
    configurations = (
        encryption.get("ServerSideEncryptionConfiguration")
        if isinstance(encryption, Mapping)
        else None
    )
    if not isinstance(configurations, list) or len(configurations) != 1:
        findings.append("audit reveal bucket must have one SSE-KMS default")
    else:
        configuration = configurations[0]
        default = (
            configuration.get("ServerSideEncryptionByDefault")
            if isinstance(configuration, Mapping)
            else None
        )
        if not isinstance(default, Mapping) or default.get("SSEAlgorithm") != "aws:kms":
            findings.append("audit reveal bucket default encryption must be aws:kms")
        if not isinstance(default, Mapping) or "KMSMasterKeyID" not in default:
            findings.append("audit reveal bucket must pin its customer-managed KMS key")
        if (
            not isinstance(configuration, Mapping)
            or configuration.get("BucketKeyEnabled") is not False
        ):
            findings.append(
                "audit reveal bucket must disable S3 Bucket Keys so KMS "
                "encryption-context prefixes remain enforceable"
            )

    object_lock = bucket_properties.get("ObjectLockConfiguration")
    retention = (
        object_lock.get("Rule", {}).get("DefaultRetention", {})
        if isinstance(object_lock, Mapping)
        else {}
    )
    if bucket_properties.get("ObjectLockEnabled") is not True:
        findings.append("audit reveal bucket must be created with Object Lock")
    if (
        not isinstance(object_lock, Mapping)
        or object_lock.get("ObjectLockEnabled") != "Enabled"
    ):
        findings.append("audit reveal bucket Object Lock must be enabled")
    if not isinstance(retention, Mapping) or retention.get("Mode") != "COMPLIANCE":
        findings.append("audit reveal default retention must use COMPLIANCE mode")
    if not isinstance(retention, Mapping) or "Days" not in retention:
        findings.append("audit reveal default retention must be specified in days")
    description = template.get("Description")
    if not isinstance(description, str) or not all(
        marker in description
        for marker in (
            "403",
            "deferred",
            "retention",
            "same-account",
            "Deploy exactly once",
            "Cross-account",
        )
    ):
        findings.append(
            "CloudFormation description must document deferred janitor deletion"
        )

    bucket_policy = resources["AuditRevealBucketPolicy"]
    bucket_document = (
        bucket_policy.get("Properties", {}).get("PolicyDocument", {})
        if isinstance(bucket_policy, Mapping)
        else {}
    )
    statements = bucket_document.get("Statement")
    statements_by_sid = _index_statements_strict(
        statements, "audit reveal bucket policy", findings
    )
    if isinstance(statements, list):
        for statement in statements:
            if isinstance(statement, Mapping) and statement.get("Effect") != "Deny":
                findings.append(
                    "audit reveal bucket policy must not contain Allow or non-Deny statements"
                )
    expected_template_conditions: dict[str, Mapping[str, Any]] = {
        "DenyInsecureTransport": {"Bool": {"aws:SecureTransport": "false"}},
        "DenyMissingKmsKeyHeader": {
            "Null": {"s3:x-amz-server-side-encryption-aws-kms-key-id": "true"}
        },
        "DenyNonConditionalObjectCreation": {
            "Bool": {"s3:ObjectCreationOperation": "true"},
            "Null": {"s3:if-none-match": "true"},
        },
        "DenyWrongEncryptionAlgorithm": {
            "StringNotEquals": {"s3:x-amz-server-side-encryption": "aws:kms"}
        },
        "DenyWrongKmsKey": {
            "StringNotEquals": {
                "s3:x-amz-server-side-encryption-aws-kms-key-id": {
                    "Fn::GetAtt": ["AuditRevealKey", "Arn"]
                }
            }
        },
    }
    extra_bucket_sids = sorted(set(statements_by_sid) - set(expected_template_conditions))
    if extra_bucket_sids:
        findings.append(
            "audit reveal bucket policy contains unexpected statements: "
            + ", ".join(extra_bucket_sids)
        )
    expected_tls_resources = [
        {"Fn::GetAtt": ["AuditRevealBucket", "Arn"]},
        {"Fn::Sub": "${AuditRevealBucket.Arn}/*"},
    ]
    for sid, expected_condition in expected_template_conditions.items():
        statement = statements_by_sid.get(sid)
        expected_action = "s3:*" if sid == "DenyInsecureTransport" else "s3:PutObject"
        if not isinstance(statement, Mapping) or not (
            statement.get("Effect") == "Deny"
            and statement.get("Principal") == "*"
            and statement.get("Action") == expected_action
            and statement.get("Condition") == expected_condition
        ):
            findings.append(
                f"audit reveal bucket policy {sid} is absent or weaker than required"
            )
            continue
        if sid == "DenyInsecureTransport":
            if not _same_json_multiset(
                statement.get("Resource"), expected_tls_resources
            ):
                findings.append(
                    "audit reveal bucket policy DenyInsecureTransport must cover both "
                    "the bucket ARN and all bucket objects"
                )
        elif "${AuditRevealPrefix}" not in json.dumps(
            statement.get("Resource"), sort_keys=True
        ):
            findings.append(
                f"audit reveal bucket policy {sid} must cover the reveal prefix"
            )

    expected_actions = {
        "ReaderPolicy": {
            "kms:Decrypt",
            "s3:GetObject",
        },
        "JanitorPolicy": {
            "s3:DeleteObjectVersion",
            "s3:GetObject",
        },
    }
    expected_reader_kms_resource = {"Fn::GetAtt": ["AuditRevealKey", "Arn"]}
    expected_reader_kms_condition = {
        "StringEquals": {
            "kms:ViaService": {
                "Fn::Sub": "s3.${AWS::Region}.${AWS::URLSuffix}"
            }
        },
        "StringLike": {
            "kms:EncryptionContext:aws:s3:arn": {
                "Fn::Sub": "arn:${AWS::Partition}:s3:::${BucketName}/${AuditRevealPrefix}/${GenesisHash}/workers/*"
            }
        },
    }
    for policy_name, expected in expected_actions.items():
        policy = resources[policy_name]
        properties = policy.get("Properties", {}) if isinstance(policy, Mapping) else {}
        document = (
            properties.get("PolicyDocument", {})
            if isinstance(properties, Mapping)
            else {}
        )
        actual = _actions(document) if isinstance(document, Mapping) else set()
        if actual != expected:
            findings.append(
                f"{policy_name} actions are not the audited least-privilege set"
            )
        role_parameter = (
            "ReaderRoleName" if policy_name == "ReaderPolicy" else "JanitorRoleName"
        )
        expected_roles = [{"Ref": role_parameter}]
        if (
            not isinstance(properties, Mapping)
            or properties.get("Roles") != expected_roles
        ):
            findings.append(
                f"{policy_name} must attach to the explicit {role_parameter}"
            )
        policy_statements = document.get("Statement")
        _index_statements_strict(policy_statements, policy_name, findings)
        kms_statements_checked = 0
        for statement in policy_statements if isinstance(policy_statements, list) else []:
            if not isinstance(statement, Mapping):
                continue
            if statement.get("Effect") != "Allow":
                findings.append(f"{policy_name} statements must be explicit Allows")
            if statement.get("Resource") == "*":
                findings.append(f"{policy_name} must not use wildcard resources")
            statement_actions = _actions({"Statement": [statement]})
            if any(action.startswith("s3:") for action in statement_actions):
                resource = json.dumps(statement.get("Resource"), sort_keys=True)
                if "${GenesisHash}" not in resource or "/workers/" not in resource:
                    findings.append(
                        f"{policy_name} S3 access must be scoped to the chain and workers"
                    )
            if policy_name == "ReaderPolicy" and any(
                action.startswith("kms:") for action in statement_actions
            ):
                kms_statements_checked += 1
                if statement.get("Resource") != expected_reader_kms_resource:
                    findings.append(
                        "ReaderPolicy KMS decrypt must pin AuditRevealKey ARN"
                    )
                if statement.get("Condition") != expected_reader_kms_condition:
                    findings.append(
                        "ReaderPolicy KMS decrypt condition must bind kms:ViaService "
                        "and kms:EncryptionContext:aws:s3:arn to the chain worker prefix"
                    )
        if policy_name == "ReaderPolicy" and kms_statements_checked != 1:
            findings.append(
                "ReaderPolicy must contain exactly one scoped KMS decrypt statement"
            )
        serialized = json.dumps(document, sort_keys=True)
        if "${WorkerPrefix}" in serialized:
            findings.append(f"{policy_name} must not depend on one writer prefix")
        if policy_name == "JanitorPolicy" and "s3:DeleteObject" in actual:
            findings.append(
                "JanitorPolicy must never authorize unversioned s3:DeleteObject"
            )

    outputs = template.get("Outputs")
    required_exports = {
        "BucketName",
        "BucketArn",
        "BucketOwnerAccountId",
        "KmsKeyArn",
        "AuditRevealPrefix",
        "GenesisHash",
    }
    if not isinstance(outputs, Mapping):
        findings.append("base template Outputs must be an object")
    else:
        for output_name in sorted(required_exports):
            output = outputs.get(output_name)
            export = output.get("Export") if isinstance(output, Mapping) else None
            expected_export = {
                "Name": {"Fn::Sub": f"${{AWS::StackName}}-{output_name}"}
            }
            if export != expected_export:
                findings.append(
                    f"base output {output_name} must export a stack-scoped value"
                )

    return findings


def writer_cloudformation_template_findings(
    template: Mapping[str, Any],
) -> list[str]:
    """Check the per-worker, same-account IAM template without cloud access."""

    findings: list[str] = []
    resources = template.get("Resources")
    if not isinstance(resources, Mapping):
        return ["writer CloudFormation template Resources must be an object"]
    if set(resources) != {"WriterPolicy"}:
        findings.append(
            "writer template must create exactly one WriterPolicy and no shared "
            "bucket/KMS resources"
        )
        if "WriterPolicy" not in resources:
            return findings

    parameters = template.get("Parameters")
    required_parameters = {
        "BaseStackName",
        "WorkerPrefix",
        "WriterRoleName",
    }
    if not isinstance(parameters, Mapping):
        findings.append("writer template Parameters must be an object")
    elif set(parameters) != required_parameters:
        findings.append(
            "writer template parameters must be exactly BaseStackName, "
            "WorkerPrefix and WriterRoleName; chain/prefix values must be imported"
        )

    description = template.get("Description")
    if not isinstance(description, str) or not all(
        marker in description
        for marker in (
            "Same-account",
            "once per worker",
            "Cross-account",
            "GenesisHash",
            "AuditRevealPrefix",
            "must not be reused",
            "audited",
        )
    ):
        findings.append(
            "writer template must document one-stack-per-worker, same-account "
            "scope, base imports and role-attachment separation"
        )

    policy = resources.get("WriterPolicy")
    properties = policy.get("Properties", {}) if isinstance(policy, Mapping) else {}
    if properties.get("Roles") != [{"Ref": "WriterRoleName"}]:
        findings.append("WriterPolicy must attach to the explicit WriterRoleName")
    document = properties.get("PolicyDocument")
    if not isinstance(document, Mapping):
        findings.append("WriterPolicy PolicyDocument must be an object")
        return findings
    expected_actions = {
        "kms:Decrypt",
        "kms:GenerateDataKey",
        "s3:GetObject",
        "s3:PutObject",
    }
    if _actions(document) != expected_actions:
        findings.append("WriterPolicy actions are not the audited least-privilege set")

    statements = document.get("Statement")
    if not isinstance(statements, list):
        findings.append("WriterPolicy Statement must be a list")
        return findings
    by_sid = _index_statements_strict(statements, "WriterPolicy", findings)
    if set(by_sid) != {
        "ReadBackOwnReveal",
        "PutOwnConditionalKmsReveal",
        "UseRevealKeyForOwnPrefix",
    }:
        findings.append("WriterPolicy statements differ from the audited set")

    serialized = json.dumps(document, sort_keys=True)
    for marker in (
        "${BaseStackName}-BucketName",
        "${BaseStackName}-BucketArn",
        "${BaseStackName}-BucketOwnerAccountId",
        "${BaseStackName}-KmsKeyArn",
        "${BaseStackName}-AuditRevealPrefix",
        "${BaseStackName}-GenesisHash",
        "${ImportedAuditRevealPrefix}",
        "${ImportedGenesisHash}",
        "${WorkerPrefix}",
    ):
        if marker not in serialized:
            findings.append(f"WriterPolicy is missing imported/scoped marker {marker}")
    if "AWS::KMS::Key" in serialized or "AWS::S3::Bucket" in serialized:
        findings.append("WriterPolicy must import rather than recreate bucket/KMS")

    for statement in statements:
        if not isinstance(statement, Mapping):
            continue
        if statement.get("Effect") != "Allow":
            findings.append("WriterPolicy statements must be explicit Allows")
        if statement.get("Resource") == "*":
            findings.append("WriterPolicy must not use wildcard resources")
        statement_actions = _actions({"Statement": [statement]})
        if statement_actions & {
            "s3:DeleteObject",
            "s3:DeleteObjectVersion",
            "s3:ListBucket",
        }:
            findings.append("WriterPolicy must not list or delete reveal objects")
        if any(action.startswith("s3:") for action in statement_actions):
            resource = json.dumps(statement.get("Resource"), sort_keys=True)
            if not all(
                marker in resource
                for marker in (
                    "${BaseStackName}-BucketArn",
                    "${BaseStackName}-AuditRevealPrefix",
                    "${BaseStackName}-GenesisHash",
                    "${ImportedAuditRevealPrefix}",
                    "${ImportedGenesisHash}",
                    "${WorkerPrefix}",
                    "/workers/",
                )
            ):
                findings.append(
                    "WriterPolicy S3 access must bind base bucket, chain and one "
                    "opaque worker prefix"
                )

    put_statement = by_sid.get("PutOwnConditionalKmsReveal")
    put_condition = (
        put_statement.get("Condition") if isinstance(put_statement, Mapping) else None
    )
    if not isinstance(put_condition, Mapping) or put_condition.get("Null") != {
        "s3:if-none-match": "false"
    }:
        findings.append("WriterPolicy PutObject must require If-None-Match")
    put_condition_serialized = json.dumps(put_condition, sort_keys=True)
    for marker in (
        "aws:ResourceAccount",
        "${BaseStackName}-BucketOwnerAccountId",
        "s3:x-amz-server-side-encryption",
        "aws:kms",
        "s3:x-amz-server-side-encryption-aws-kms-key-id",
        "${BaseStackName}-KmsKeyArn",
    ):
        if marker not in put_condition_serialized:
            findings.append(f"WriterPolicy PutObject condition is missing {marker}")

    kms_statement = by_sid.get("UseRevealKeyForOwnPrefix")
    kms_serialized = json.dumps(kms_statement, sort_keys=True)
    for marker in (
        "kms:CallerAccount",
        "kms:ViaService",
        "kms:EncryptionContext:aws:s3:arn",
        "${BaseStackName}-BucketOwnerAccountId",
        "${BaseStackName}-KmsKeyArn",
        "${BaseStackName}-BucketName",
        "${BaseStackName}-AuditRevealPrefix",
        "${BaseStackName}-GenesisHash",
        "${ImportedAuditRevealPrefix}",
        "${ImportedGenesisHash}",
        "${WorkerPrefix}",
    ):
        if marker not in kms_serialized:
            findings.append(f"WriterPolicy KMS scope is missing {marker}")

    return findings


def _read_response(
    findings: list[str],
    label: str,
    operation: Callable[..., Any],
    **kwargs: Any,
) -> Mapping[str, Any] | None:
    try:
        response = operation(**kwargs)
    except Exception as exc:  # noqa: BLE001 - SDK exception classes are optional
        findings.append(f"{label} could not be read: {type(exc).__name__}")
        return None
    if not isinstance(response, Mapping):
        findings.append(f"{label} response is malformed")
        return None
    return response


def bucket_policy_findings(
    document: Mapping[str, Any],
    *,
    bucket: str,
    prefix: str,
    kms_key_id: str,
    partition: str = "aws",
) -> list[str]:
    """Require explicit deny controls; arbitrary equivalent policies fail closed."""

    findings: list[str] = []
    raw_statements = document.get("Statement")
    if not isinstance(raw_statements, list):
        return ["audit reveal bucket policy Statement must be a list"]
    by_sid = _index_statements_strict(
        raw_statements, "audit reveal bucket policy", findings
    )
    for statement in raw_statements:
        if isinstance(statement, Mapping) and statement.get("Effect") != "Deny":
            findings.append(
                "audit reveal bucket policy must not contain Allow or non-Deny statements"
            )
    bucket_arn = f"arn:{partition}:s3:::{bucket}"
    all_objects_arn = f"arn:{partition}:s3:::{bucket}/*"
    object_arn = f"arn:{partition}:s3:::{bucket}/{prefix}/*"

    tls = by_sid.get("DenyInsecureTransport")
    tls_resource = tls.get("Resource") if isinstance(tls, Mapping) else None
    tls_resource_ok = (
        isinstance(tls_resource, list)
        and len(tls_resource) == 2
        and set(tls_resource) == {bucket_arn, all_objects_arn}
    )
    if not isinstance(tls, Mapping) or not (
        tls.get("Effect") == "Deny"
        and tls.get("Principal") == "*"
        and tls.get("Action") == "s3:*"
        and tls_resource_ok
        and tls.get("Condition") == {"Bool": {"aws:SecureTransport": "false"}}
    ):
        findings.append("bucket policy must deny all insecure transport")

    expected = {
        "DenyMissingKmsKeyHeader": {
            "Null": {"s3:x-amz-server-side-encryption-aws-kms-key-id": "true"}
        },
        "DenyNonConditionalObjectCreation": {
            "Bool": {"s3:ObjectCreationOperation": "true"},
            "Null": {"s3:if-none-match": "true"},
        },
        "DenyWrongEncryptionAlgorithm": {
            "StringNotEquals": {"s3:x-amz-server-side-encryption": "aws:kms"}
        },
        "DenyWrongKmsKey": {
            "StringNotEquals": {
                "s3:x-amz-server-side-encryption-aws-kms-key-id": kms_key_id
            }
        },
    }
    for sid, condition in expected.items():
        statement = by_sid.get(sid)
        if not isinstance(statement, Mapping) or not (
            statement.get("Effect") == "Deny"
            and statement.get("Principal") == "*"
            and statement.get("Action") == "s3:PutObject"
            and statement.get("Resource") == object_arn
            and statement.get("Condition") == condition
        ):
            findings.append(f"bucket policy {sid} is absent or weaker than required")
    return findings


def audit_reveal_bucket_findings(
    s3_client: Any,
    kms_client: Any,
    *,
    bucket: str,
    expected_bucket_owner: str,
    kms_key_id: str,
    region: str,
    prefix: str = "audit-reveals",
    min_retention_days: int = 1,
) -> list[str]:
    """Inspect bucket and KMS controls using read-only SDK operations."""

    findings: list[str] = []
    common = {"Bucket": bucket, "ExpectedBucketOwner": expected_bucket_owner}
    _read_response(findings, "bucket ownership", s3_client.head_bucket, **common)

    location = _read_response(
        findings,
        "bucket region",
        s3_client.get_bucket_location,
        **common,
    )
    if location is not None:
        observed_region = location.get("LocationConstraint") or "us-east-1"
        if observed_region == "EU":
            observed_region = "eu-west-1"
        if observed_region != region:
            findings.append("audit reveal bucket region differs from configured region")

    versioning = _read_response(
        findings,
        "bucket versioning",
        s3_client.get_bucket_versioning,
        **common,
    )
    if versioning is not None and versioning.get("Status") != "Enabled":
        findings.append("audit reveal bucket versioning is not Enabled")

    public_access = _read_response(
        findings,
        "bucket public-access block",
        s3_client.get_public_access_block,
        **common,
    )
    if public_access is not None:
        config = public_access.get("PublicAccessBlockConfiguration")
        if not isinstance(config, Mapping) or any(
            config.get(key) is not True for key in PUBLIC_ACCESS_KEYS
        ):
            findings.append("audit reveal bucket does not block all public access")

    policy_status = _read_response(
        findings,
        "bucket policy status",
        s3_client.get_bucket_policy_status,
        **common,
    )
    if policy_status is not None:
        status = policy_status.get("PolicyStatus")
        if not isinstance(status, Mapping) or status.get("IsPublic") is not False:
            findings.append("audit reveal bucket policy is public or indeterminate")

    ownership = _read_response(
        findings,
        "bucket ownership controls",
        s3_client.get_bucket_ownership_controls,
        **common,
    )
    if ownership is not None:
        rules = ownership.get("OwnershipControls", {}).get("Rules", [])
        if rules != [{"ObjectOwnership": "BucketOwnerEnforced"}]:
            findings.append("audit reveal bucket does not enforce bucket ownership")

    encryption = _read_response(
        findings,
        "bucket encryption",
        s3_client.get_bucket_encryption,
        **common,
    )
    if encryption is not None:
        rules = encryption.get("ServerSideEncryptionConfiguration", {}).get("Rules", [])
        matching = []
        for rule in rules if isinstance(rules, list) else []:
            default = (
                rule.get("ApplyServerSideEncryptionByDefault", {})
                if isinstance(rule, Mapping)
                else {}
            )
            if (
                default.get("SSEAlgorithm") == "aws:kms"
                and default.get("KMSMasterKeyID") == kms_key_id
                and rule.get("BucketKeyEnabled") is False
            ):
                matching.append(rule)
        if len(matching) != 1:
            findings.append(
                "audit reveal bucket default encryption must pin the configured "
                "KMS key and disable Bucket Keys so worker-prefix KMS context "
                "conditions remain enforceable"
            )

    object_lock = _read_response(
        findings,
        "bucket Object Lock",
        s3_client.get_object_lock_configuration,
        **common,
    )
    if object_lock is not None:
        configuration = object_lock.get("ObjectLockConfiguration")
        retention = (
            configuration.get("Rule", {}).get("DefaultRetention", {})
            if isinstance(configuration, Mapping)
            else {}
        )
        if (
            not isinstance(configuration, Mapping)
            or configuration.get("ObjectLockEnabled") != "Enabled"
        ):
            findings.append("audit reveal bucket Object Lock is not Enabled")
        if not isinstance(retention, Mapping) or retention.get("Mode") != "COMPLIANCE":
            findings.append("audit reveal bucket retention is not COMPLIANCE mode")
        days = retention.get("Days") if isinstance(retention, Mapping) else None
        if type(days) is not int or days < min_retention_days:
            findings.append(
                "audit reveal bucket default retention is shorter than configured"
            )

    policy = _read_response(
        findings,
        "bucket policy",
        s3_client.get_bucket_policy,
        **common,
    )
    if policy is not None:
        raw_document = policy.get("Policy")
        try:
            document = json.loads(raw_document)
        except (TypeError, ValueError, json.JSONDecodeError):
            findings.append("audit reveal bucket policy is not valid JSON")
        else:
            if not isinstance(document, Mapping):
                findings.append("audit reveal bucket policy root must be an object")
            else:
                findings.extend(
                    bucket_policy_findings(
                        document,
                        bucket=bucket,
                        prefix=prefix,
                        kms_key_id=kms_key_id,
                        partition=(
                            KMS_KEY_ARN_RE.fullmatch(kms_key_id).group("partition")
                            if KMS_KEY_ARN_RE.fullmatch(kms_key_id)
                            else "aws"
                        ),
                    )
                )

    key = _read_response(
        findings,
        "KMS key metadata",
        kms_client.describe_key,
        KeyId=kms_key_id,
    )
    if key is not None:
        metadata = key.get("KeyMetadata")
        if not isinstance(metadata, Mapping):
            findings.append("audit reveal KMS key metadata is malformed")
        else:
            expected = {
                "Arn": kms_key_id,
                "Enabled": True,
                "KeyManager": "CUSTOMER",
                "KeyState": "Enabled",
                "KeyUsage": "ENCRYPT_DECRYPT",
                "KeySpec": "SYMMETRIC_DEFAULT",
            }
            for key_name, expected_value in expected.items():
                if metadata.get(key_name) != expected_value:
                    findings.append(
                        f"audit reveal KMS key {key_name} differs from required value"
                    )

    rotation = _read_response(
        findings,
        "KMS key rotation",
        kms_client.get_key_rotation_status,
        KeyId=kms_key_id,
    )
    if rotation is not None and rotation.get("KeyRotationEnabled") is not True:
        findings.append("audit reveal KMS key rotation is not enabled")

    return findings


def _load_template(path: Path) -> Mapping[str, Any]:
    if path.stat().st_size > 2 * 1024 * 1024:
        raise ValueError("CloudFormation template exceeds 2 MiB")
    payload = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(payload, Mapping):
        raise TypeError("CloudFormation template root must be an object")
    return payload


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Read-only FLChain V5 audit-reveal S3/KMS preflight"
    )
    parser.add_argument(
        "--template",
        dest="base_template",
        type=Path,
        default=DEFAULT_BASE_TEMPLATE,
        help="Shared bucket/KMS base template",
    )
    parser.add_argument(
        "--writer-template",
        type=Path,
        default=DEFAULT_WRITER_TEMPLATE,
        help="Same-account per-worker IAM template",
    )
    parser.add_argument("--offline-template-only", action="store_true")
    parser.add_argument("--bucket")
    parser.add_argument("--expected-bucket-owner")
    parser.add_argument("--kms-key-id")
    parser.add_argument("--region")
    parser.add_argument("--prefix", default="audit-reveals")
    parser.add_argument("--min-retention-days", type=int, default=30)
    parser.add_argument("--endpoint-url")
    parser.add_argument("--ca-bundle", type=Path)
    args = parser.parse_args()

    findings: list[str] = []
    for label, path, validator in (
        ("base", args.base_template, cloudformation_template_findings),
        (
            "writer",
            args.writer_template,
            writer_cloudformation_template_findings,
        ),
    ):
        try:
            template = _load_template(path)
        except (OSError, TypeError, ValueError, json.JSONDecodeError) as exc:
            findings.append(
                f"{label} CloudFormation template could not be validated: {exc}"
            )
        else:
            findings.extend(validator(template))

    if not args.offline_template_only:
        required = {
            "--bucket": args.bucket,
            "--expected-bucket-owner": args.expected_bucket_owner,
            "--kms-key-id": args.kms_key_id,
            "--region": args.region,
        }
        for flag, value in required.items():
            if not value:
                findings.append(f"live preflight requires {flag}")
        if args.bucket and not BUCKET_RE.fullmatch(args.bucket):
            findings.append("bucket must be a lowercase DNS-compatible S3 name")
        if args.expected_bucket_owner and not ACCOUNT_ID_RE.fullmatch(
            args.expected_bucket_owner
        ):
            findings.append("expected bucket owner must be a 12-digit account ID")
        if args.region and not REGION_RE.fullmatch(args.region):
            findings.append("region must be an explicit AWS region")
        normalized_prefix = args.prefix.strip().strip("/")
        if (
            not normalized_prefix
            or not PREFIX_RE.fullmatch(normalized_prefix)
            or "//" in normalized_prefix
            or any(part in {"", ".", ".."} for part in normalized_prefix.split("/"))
        ):
            findings.append("prefix is unsafe")
        kms_match = (
            KMS_KEY_ARN_RE.fullmatch(args.kms_key_id) if args.kms_key_id else None
        )
        if args.kms_key_id and kms_match is None:
            findings.append("KMS key ID must be a customer-managed key ARN")
        elif kms_match is not None:
            if kms_match.group("account") != args.expected_bucket_owner:
                findings.append("KMS key account differs from expected bucket owner")
            if kms_match.group("region") != args.region:
                findings.append("KMS key region differs from configured region")
        if not 1 <= args.min_retention_days <= 3650:
            findings.append("minimum retention days must be in 1..3650")
        verify: bool | str = True
        if args.ca_bundle is not None:
            if not args.ca_bundle.is_absolute() or not args.ca_bundle.is_file():
                findings.append("CA bundle must be an existing absolute file")
            else:
                verify = str(args.ca_bundle)
        if args.endpoint_url:
            parsed = urlsplit(args.endpoint_url)
            if (
                parsed.scheme.lower() != "https"
                or not parsed.hostname
                or parsed.path not in {"", "/"}
                or any(
                    (
                        parsed.username,
                        parsed.password,
                        parsed.query,
                        parsed.fragment,
                    )
                )
            ):
                findings.append(
                    "custom S3 endpoint must be a credential-free HTTPS origin"
                )
            if args.ca_bundle is None:
                findings.append("custom S3 endpoint requires an explicit CA bundle")
            findings.append(
                "custom S3-compatible endpoints require independent conditional-"
                "write, current-version and policy-key acceptance; this read-only "
                "preflight and fake/MinIO tests cannot certify AWS S3 equivalence"
            )

        if not findings:
            try:
                import boto3  # type: ignore[import-untyped]
                from botocore.config import Config  # type: ignore[import-untyped]
            except ImportError:
                findings.append("live preflight requires boto3; install flchain-fl[s3]")
            else:
                config = Config(
                    signature_version="s3v4",
                    ignore_configured_endpoint_urls=True,
                )
                s3_client = boto3.client(
                    "s3",
                    endpoint_url=args.endpoint_url,
                    region_name=args.region,
                    verify=verify,
                    config=config,
                )
                kms_client = boto3.client(
                    "kms",
                    region_name=args.region,
                    verify=verify,
                    config=Config(ignore_configured_endpoint_urls=True),
                )
                findings.extend(
                    audit_reveal_bucket_findings(
                        s3_client,
                        kms_client,
                        bucket=args.bucket,
                        expected_bucket_owner=args.expected_bucket_owner,
                        kms_key_id=args.kms_key_id,
                        region=args.region,
                        prefix=normalized_prefix,
                        min_retention_days=args.min_retention_days,
                    )
                )

    if findings:
        print("Audit-reveal S3 preflight failed:", file=sys.stderr)
        for finding in findings:
            print(f"  - {finding}", file=sys.stderr)
        return 1

    scope = "offline base and per-worker policy templates"
    if not args.offline_template_only:
        scope += " and live read-only bucket/KMS controls"
    print(f"Audit-reveal S3 preflight passed for {scope}.")
    print("This is not multi-host, soak, IAM-denial, or fleet-acceptance evidence.")
    print(
        "Cross-stack reader/janitor/writer role separation still requires a "
        "read-only audit of actual managed-policy attachments."
    )
    print(
        "COMPLIANCE retention defers janitor version deletion: 403 is expected "
        "until expiry, then cleanup must retry."
    )
    print(
        "Custom S3-compatible endpoints need separate semantic acceptance; "
        "HTTPS/CA and fake or MinIO tests are not AWS S3 equivalence evidence."
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
