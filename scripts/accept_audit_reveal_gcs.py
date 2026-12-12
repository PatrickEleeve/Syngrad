#!/usr/bin/env python3
"""Mutating, single-operator GCS A5 acceptance. Test objects survive retention.

Use dedicated acceptance identities/prefixes and a reserved task ID, never a
live task. This does not certify multi-host soak or inherited IAM permissions.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import subprocess
import sys
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable
from urllib.parse import quote

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "fl"))

from flchain_fl.audit_object_store import (  # noqa: E402
    AuditRevealConflictError,
    AuditRevealIntegrityError,
    audit_reveal_worker_prefix,
)
from flchain_fl.audit_object_store_gcs import GCSAuditRevealStore  # noqa: E402
from scripts.check_audit_reveal_gcs import (  # noqa: E402
    PERMISSIONS,
    _read,
    audit_reveal_bucket_findings,
)

TOOL_VERSION = "1"
DEFAULT_TASK_ID = (1 << 64) - 1
CAVEAT = (
    "Test objects persist until retention expiry. Single-operator evidence only; "
    "not multi-host, soak, or fleet acceptance. Inherited IAM and impersonation "
    "require independent review. The unsigned synthetic payload is not a protocol audit."
)


class AcceptanceFailure(AssertionError):
    pass


class AcceptanceIncomplete(RuntimeError):
    pass


def _utc() -> str:
    return datetime.now(timezone.utc).isoformat()


def _status(exc: Exception) -> int | None:
    code = getattr(exc, "code", None)
    if callable(code):
        code = code()
    return int(code) if isinstance(code, int) else None


def _require(condition: bool, message: str) -> None:
    if not condition:
        raise AcceptanceFailure(message)


def _denied(operation: Callable[[], Any], *, retention: bool = False) -> dict[str, Any]:
    try:
        operation()
    except Exception as exc:
        if _status(exc) != 403:
            raise
        if retention and not any(
            error.get("reason") == "retentionPolicyNotMet"
            for error in (getattr(exc, "errors", None) or [])
        ):
            raise AcceptanceIncomplete(
                "403 did not prove retentionPolicyNotMet"
            ) from exc
        return {
            "http_status": 403,
            "error_class": type(exc).__name__,
            "outcome": "PASS-retention-held" if retention else "denied",
        }
    raise AcceptanceFailure("operation unexpectedly allowed")


def _commit() -> str:
    return subprocess.check_output(
        ["git", "rev-parse", "HEAD"],
        cwd=ROOT,
        text=True,
    ).strip()


def _anonymous_session() -> Any:
    import requests

    session = requests.Session()
    session.trust_env = False
    return session


def run_acceptance(
    pins: dict[str, Any],
    *,
    worker_a: str,
    worker_b: str,
    preflight_session: Any,
    anonymous_session: Any,
    clients: dict[str, Any] | None = None,
    client_factory: Callable[[], dict[str, Any]] | None = None,
    acceptance_task_id: int = DEFAULT_TASK_ID,
    preflight: Callable[..., list[str]] = audit_reveal_bucket_findings,
) -> dict[str, Any]:
    """Exercise real adapter and raw API calls; injectable clients never imply live evidence."""
    evidence: dict[str, Any] = {
        "tool": "accept_audit_reveal_gcs",
        "tool_version": TOOL_VERSION,
        "started_at": _utc(),
        "git_commit": None,
        "pins": dict(pins),
        "preflight_findings": [],
        "steps": [],
        "caveat": CAVEAT,
        "run_id": uuid.uuid4().hex,
        "acceptance_task_id": acceptance_task_id,
        "workers": {"a": worker_a, "b": worker_b},
        "attempted_uploads": [],
    }

    def step(name: str, operation: Callable[[], Any]) -> Any:
        record = {
            "name": name,
            "started_at": _utc(),
            "result": "INCONCLUSIVE",
            "error_class": None,
        }
        evidence["steps"].append(record)
        try:
            detail = operation()
            if isinstance(detail, dict):
                record.update(detail)
            record["result"] = "PASS"
            return detail
        except Exception as exc:
            record["result"] = (
                "FAIL"
                if isinstance(exc, (AcceptanceFailure, AuditRevealIntegrityError))
                else "INCONCLUSIVE"
            )
            record["error_class"] = type(exc).__name__
            if _status(exc) is not None:
                record["http_status"] = _status(exc)
            return None
        finally:
            record["finished_at"] = _utc()

    def finish() -> dict[str, Any]:
        results = [s["result"] for s in evidence["steps"]]
        evidence["result"] = (
            "FAIL"
            if "FAIL" in results
            else (
                "PASS"
                if results and all(r == "PASS" for r in results)
                else "INCONCLUSIVE"
            )
        )
        evidence["finished_at"] = _utc()
        return evidence

    def check_preflight() -> dict[str, Any]:
        evidence["git_commit"] = _commit()
        _require(
            worker_a != worker_b
            and audit_reveal_worker_prefix(worker_a)
            != audit_reveal_worker_prefix(worker_b),
            "workers must differ",
        )
        _require(0 <= acceptance_task_id < (1 << 64), "task ID out of range")
        findings = preflight(preflight_session, **pins)
        evidence["preflight_findings"] = findings
        if findings:
            raise AcceptanceIncomplete("preflight blocked mutating acceptance")
        return {"findings": []}

    step("live_preflight", check_preflight)
    if evidence["steps"][-1]["result"] != "PASS":
        evidence["mutations_blocked"] = True
        return finish()

    stores: dict[str, Any] = {}
    epoch = int(evidence["run_id"][:16], 16)
    evidence["epoch"] = epoch

    def setup() -> dict[str, Any]:
        nonlocal clients
        if clients is None:
            if client_factory is None:
                raise AcceptanceIncomplete("credential clients unavailable")
            clients = client_factory()
        identities = {}
        for label, client in clients.items():
            email = getattr(
                getattr(client, "_credentials", None), "service_account_email", None
            )
            if not email:
                raise AcceptanceIncomplete(
                    "each client must identify its service account"
                )
            identities[label] = "serviceAccount:" + email
        _require(
            len(set(identities.values())) == len(identities),
            "credential identities must be distinct",
        )
        policy = _read(
            preflight_session,
            "https://storage.googleapis.com/storage/v1/b/"
            + quote(pins["bucket"], safe="")
            + "/iam",
            params={"optionsRequestedPolicyVersion": 3},
        )
        for label in ("writer", "reader", "janitor", "other_writer"):
            if label not in clients:
                if label == "other_writer":
                    continue
                raise AcceptanceIncomplete("required credential client missing")
            kind = "writer" if label == "other_writer" else label
            matches = []
            for binding in policy["bindings"]:
                if identities[label] not in binding["members"]:
                    continue
                role = _read(
                    preflight_session,
                    "https://iam.googleapis.com/v1/" + quote(binding["role"], safe="/"),
                )
                if set(role["includedPermissions"]) == PERMISSIONS[kind]:
                    matches.append(binding)
            _require(
                len(matches) == 1, "credential identity must have the expected role"
            )
            if kind == "writer":
                worker = worker_b if label == "other_writer" else worker_a
                scope = f"projects/_/buckets/{pins['bucket']}/objects/{pins['prefix']}/{pins['genesis_hash']}/workers/{audit_reveal_worker_prefix(worker)}/"
                _require(
                    matches[0]["condition"]["expression"]
                    == f'resource.name.startsWith("{scope}")',
                    "writer credential does not match worker prefix",
                )
            stores[label] = GCSAuditRevealStore(
                pins["bucket"],
                genesis_hash=pins["genesis_hash"],
                expected_project_number=pins["project_number"],
                kms_key_name=pins["kms_key_name"],
                prefix=pins["prefix"],
                role=kind,
                client=clients[label],
                require_auth=False,
            )
        return {"principals": identities}

    step("credential_role_binding", setup)
    if evidence["steps"][-1]["result"] != "PASS":
        evidence["mutations_blocked"] = True
        return finish()
    writer, reader = stores["writer"], stores["reader"]
    key = (worker_a, acceptance_task_id, epoch, 0)
    name = writer.object_key(*key)
    raw = json.dumps(
        {
            "format": "gcs-a5-acceptance-v1",
            "run_id": evidence["run_id"],
            "unsigned": True,
        },
        sort_keys=True,
        separators=(",", ":"),
    ).encode()
    different = raw.replace(b"true", b"false")
    evidence["test_object"] = {
        "object_key": name,
        "sha256": hashlib.sha256(raw).hexdigest(),
    }

    def publish() -> dict[str, Any]:
        reference = writer.publish_encoded(*key, raw)
        _require(
            not reference.reused and bool(reference.version_id),
            "fresh publication must have generation",
        )
        evidence["test_object"]["generation"] = reference.version_id
        return {"generation": reference.version_id, "reused": reference.reused}

    def retry() -> dict[str, Any]:
        reference = writer.publish_encoded(*key, raw)
        _require(
            reference.reused
            and reference.version_id == evidence["test_object"].get("generation"),
            "exact retry must reuse generation",
        )
        return {"generation": reference.version_id, "reused": reference.reused}

    def conflict() -> dict[str, Any]:
        try:
            writer.publish_encoded(*key, different)
        except AuditRevealConflictError as exc:
            return {"error_class": type(exc).__name__}
        raise AcceptanceFailure("different bytes did not conflict")

    def raw_upload(
        label: str,
        worker: str,
        shard: int,
        *,
        overwrite: bool = False,
        csek: bool = False,
    ) -> Any:
        object_name = writer.object_key(worker, acceptance_task_id, epoch, shard)
        evidence["attempted_uploads"].append(
            {
                "principal": label,
                "object_key": object_name,
                "encryption": "CSEK" if csek else "pinned-CMEK",
            }
        )
        blob = (
            clients[label]
            .bucket(pins["bucket"])
            .blob(
                object_name,
                **(
                    {"encryption_key": os.urandom(32)}
                    if csek
                    else {"kms_key_name": pins["kms_key_name"]}
                ),
            )
        )
        blob.metadata = {
            "flchain-sha256": hashlib.sha256(different).hexdigest(),
            "flchain-format": "canonical-json",
        }
        blob.upload_from_string(
            different,
            content_type="application/json",
            checksum="md5",
            **({} if overwrite else {"if_generation_match": 0}),
        )
        return blob

    def raw_delete(label: str, *, retention: bool = False) -> dict[str, Any]:
        generation = evidence["test_object"].get("generation")
        if generation is None:
            raise AcceptanceIncomplete("published generation unavailable")
        return _denied(
            lambda: (
                clients[label]
                .bucket(pins["bucket"])
                .delete_blob(
                    name,
                    generation=int(generation),
                    if_generation_match=int(generation),
                )
            ),
            retention=retention,
        )

    def readable() -> dict[str, Any]:
        _require(reader.peek_encoded(*key) == raw, "reader bytes differ or are missing")
        return {"sha256": hashlib.sha256(raw).hexdigest()}

    step("writer_publish", publish)
    if evidence["steps"][-1]["result"] != "PASS":
        return finish()
    step("exact_retry", retry)
    step("different_bytes_conflict", conflict)
    step(
        "writer_raw_overwrite_denied",
        lambda: _denied(lambda: raw_upload("writer", worker_a, 0, overwrite=True)),
    )
    step(
        "writer_cross_prefix_denied",
        lambda: _denied(lambda: raw_upload("writer", worker_b, 1)),
    )
    step("writer_delete_denied", lambda: raw_delete("writer"))

    encryption: dict[str, Any] = {}

    def encryption_upload() -> dict[str, Any]:
        try:
            blob = raw_upload("writer", worker_a, 3, csek=True)
        except Exception as exc:
            if _status(exc) != 403:
                raise
            encryption["denied"] = True
            return {
                "outcome": "server-denied-CSEK",
                "http_status": 403,
                "error_class": type(exc).__name__,
            }
        encryption["accepted"] = True
        return {"outcome": "server-accepted-CSEK", "generation": str(blob.generation)}

    def reject_encryption() -> dict[str, Any]:
        if encryption.get("denied"):
            return {
                "outcome": "server prevented non-pinned object; no reader probe possible"
            }
        if not encryption.get("accepted"):
            raise AcceptanceIncomplete("CSEK upload outcome unavailable")
        try:
            reader.peek_encoded(worker_a, acceptance_task_id, epoch, 3)
        except AuditRevealIntegrityError as exc:
            return {
                "outcome": "reader-rejected-non-pinned-encryption",
                "error_class": type(exc).__name__,
            }
        raise AcceptanceFailure("reader did not reject non-pinned encryption")

    step("non_pinned_encryption_upload", encryption_upload)
    step("non_pinned_encryption_rejected", reject_encryption)
    step("reader_exact_bytes", readable)
    step(
        "reader_write_denied",
        lambda: _denied(lambda: raw_upload("reader", worker_a, 2)),
    )
    step("reader_delete_denied", lambda: raw_delete("reader"))

    def anonymous() -> dict[str, Any]:
        response = anonymous_session.get(
            "https://storage.googleapis.com/storage/v1/b/"
            + quote(pins["bucket"], safe="")
            + "/o/"
            + quote(name, safe=""),
            params={
                "alt": "media",
                "generation": evidence["test_object"]["generation"],
            },
            timeout=30,
        )
        _require(
            response.status_code in {401, 403},
            "anonymous GET was not explicitly denied",
        )
        return {"http_status": response.status_code}

    step("anonymous_get_denied", anonymous)
    step("janitor_retention_held", lambda: raw_delete("janitor", retention=True))
    step("still_readable_after_janitor", readable)

    def other_publish() -> dict[str, Any]:
        if "other_writer" not in stores:
            raise AcceptanceIncomplete("worker B credentials required for full PASS")
        reference = stores["other_writer"].publish_encoded(
            worker_b, acceptance_task_id, epoch, 0, raw
        )
        _require(
            bool(reference.version_id) and not reference.reused,
            "worker B publication needs a fresh generation",
        )
        return {"object_key": reference.object_key, "generation": reference.version_id}

    def other_cross() -> dict[str, Any]:
        if "other_writer" not in stores:
            raise AcceptanceIncomplete("worker B credentials required for full PASS")
        return _denied(lambda: raw_upload("other_writer", worker_a, 4))

    step("other_writer_own_prefix", other_publish)
    step("other_writer_cross_prefix_denied", other_cross)
    return finish()


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    for name in (
        "bucket",
        "project-number",
        "kms-key-name",
        "location",
        "genesis-hash",
        "worker-a",
        "worker-b",
    ):
        parser.add_argument("--" + name, required=True)
    parser.add_argument("--prefix", default="audit-reveals")
    parser.add_argument("--min-retention-days", type=int, default=30)
    parser.add_argument("--acceptance-task-id", type=int, default=DEFAULT_TASK_ID)
    for name in ("writer", "reader", "janitor", "other-writer"):
        parser.add_argument(
            "--" + name + "-credentials", type=Path, required=name != "other-writer"
        )
    parser.add_argument(
        "--credentials",
        type=Path,
        help="Preflight inspector credentials; defaults to ADC",
    )
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args(argv)
    if not args.output.parent.is_dir() or args.output.exists():
        parser.error("output parent must exist and output must be a new file")
    pins = {
        name: getattr(args, name)
        for name in (
            "bucket",
            "project_number",
            "kms_key_name",
            "location",
            "prefix",
            "genesis_hash",
            "min_retention_days",
        )
    }
    try:
        import google.auth
        from google.auth.transport.requests import AuthorizedSession
        from google.cloud import storage

        scopes = ["https://www.googleapis.com/auth/cloud-platform"]
        credentials, _ = (
            google.auth.load_credentials_from_file(str(args.credentials), scopes=scopes)
            if args.credentials
            else google.auth.default(scopes=scopes)
        )

        def build_clients() -> dict[str, Any]:
            result = {}
            for label in ("writer", "reader", "janitor", "other_writer"):
                path = getattr(args, label + "_credentials")
                if path:
                    credential, project = google.auth.load_credentials_from_file(
                        str(path), scopes=scopes
                    )
                    result[label] = storage.Client(
                        project=project, credentials=credential
                    )
            return result

        evidence = run_acceptance(
            pins,
            worker_a=args.worker_a,
            worker_b=args.worker_b,
            acceptance_task_id=args.acceptance_task_id,
            preflight_session=AuthorizedSession(credentials),
            anonymous_session=_anonymous_session(),
            client_factory=build_clients,
        )
    except Exception as exc:
        try:
            commit = _commit()
        except Exception:
            commit = None
        timestamp = _utc()
        evidence = {
            "tool": "accept_audit_reveal_gcs",
            "tool_version": TOOL_VERSION,
            "started_at": timestamp,
            "finished_at": _utc(),
            "git_commit": commit,
            "pins": pins,
            "preflight_findings": [],
            "result": "INCONCLUSIVE",
            "steps": [
                {
                    "name": "credentials_setup",
                    "result": "INCONCLUSIVE",
                    "error_class": type(exc).__name__,
                    "started_at": timestamp,
                    "finished_at": _utc(),
                }
            ],
            "caveat": CAVEAT,
        }
    with args.output.open("x") as handle:
        json.dump(evidence, handle, indent=2, sort_keys=True)
        handle.write("\n")
    print(f"GCS A5 acceptance: {evidence['result']}; evidence: {args.output}")
    return 0 if evidence["result"] == "PASS" else 1


if __name__ == "__main__":
    raise SystemExit(main())
