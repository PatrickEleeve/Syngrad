"""Acceptance fakes exercise the real adapter; these are not live GCP evidence."""

import base64
import builtins
import hashlib
import json
from types import SimpleNamespace

import pytest

from test_check_audit_reveal_gcs import (
    AGENT,
    BUCKET,
    BUCKET_URL,
    GENESIS,
    JANITOR,
    KMS,
    PROJECT,
    READER,
    ROLES,
    FakeSession,
)
from scripts import accept_audit_reveal_gcs as acceptance

WORKER_A, WORKER_B = "acceptance-worker-a", "acceptance-worker-b"
WRITER_A = "serviceAccount:worker-one@flchain-project.iam.gserviceaccount.com"
WRITER_B = "serviceAccount:worker-two@flchain-project.iam.gserviceaccount.com"
PINS = dict(
    bucket=BUCKET,
    project_number=PROJECT,
    kms_key_name=KMS,
    location="us-central1",
    prefix="audit-reveals",
    genesis_hash=GENESIS,
    min_retention_days=30,
)


class Forbidden(Exception):
    def __init__(self, code=403, reason="forbidden"):
        self.code = code
        self.errors = [{"reason": reason}]


class Blob:
    def __init__(
        self, bucket, name, kms_key_name=None, encryption_key=None, generation=None
    ):
        self.bucket, self.name = bucket, name
        self.kms_key_name = kms_key_name
        self.csek = encryption_key is not None
        self.requested_generation = generation
        self.metadata = None
        self._properties = {}

    def reload(self, **kwargs):
        assert set(kwargs) <= {"timeout", "retry"}
        if self.name not in self.bucket.state.objects:
            raise Forbidden(404)
        stored = self.bucket.state.objects[self.name]
        if (
            self.requested_generation is not None
            and stored.get("generation") != self.requested_generation
        ):
            raise Forbidden(404)
        self.__dict__.update(stored)

    def upload_from_string(self, raw, **kwargs):
        state, label = self.bucket.state, self.bucket.label
        if state.timeout:
            raise TimeoutError()
        worker = WORKER_B if label == "other_writer" else WORKER_A
        prefix = acceptance.audit_reveal_worker_prefix(worker)
        if (
            label not in {"writer", "other_writer"}
            or f"/workers/{prefix}/" not in self.name
        ):
            raise Forbidden()
        if self.csek and state.deny_csek:
            raise Forbidden()
        if self.name in state.objects:
            if kwargs.get("if_generation_match") == 0:
                raise Forbidden(412)
            if not state.overwrite_allowed:
                raise Forbidden()
        self.raw = raw
        self.size = len(raw)
        self.generation = len(state.objects) + 123
        self.kms_key_name = None if self.csek else KMS + "/cryptoKeyVersions/1"
        self._properties = (
            {"customerEncryption": {"encryptionAlgorithm": "AES256"}}
            if self.csek
            else {}
        )
        self.md5_hash = base64.b64encode(hashlib.md5(raw).digest()).decode()
        state.objects[self.name] = {
            k: v for k, v in self.__dict__.items() if k != "bucket"
        }

    def download_as_bytes(self, **kwargs):
        assert kwargs["if_generation_match"] == self.generation
        return self.raw


class Bucket:
    def __init__(self, state, label):
        self.state, self.label = state, label
        self.project_number = PROJECT
        self.iam_configuration = SimpleNamespace(
            uniform_bucket_level_access_enabled=True
        )

    def reload(self, **kwargs):
        assert set(kwargs) <= {"timeout", "retry"}

    def blob(self, name, **kwargs):
        return Blob(self, name, **kwargs)

    def delete_blob(self, name, **kwargs):
        generation = self.state.objects[name]["generation"]
        assert kwargs["generation"] == generation
        assert kwargs["if_generation_match"] == generation
        assert set(kwargs) <= {"generation", "if_generation_match", "timeout", "retry"}
        self.state.deletes.append((self.label, name, kwargs))
        raise Forbidden(
            reason="retentionPolicyNotMet"
            if self.label == "janitor" and self.state.retention_reason
            else "forbidden"
        )


class Client:
    def __init__(self, state, label, principal):
        self.state, self.label = state, label
        self._credentials = SimpleNamespace(
            service_account_email=principal.split(":", 1)[1]
        )

    def bucket(self, name):
        assert name == BUCKET
        return Bucket(self.state, self.label)


class Anonymous:
    def __init__(self):
        self.status = 403
        self.calls = []

    def get(self, url, **kwargs):
        self.calls.append((url, kwargs))
        assert kwargs["params"]["alt"] == "media"
        assert kwargs["params"]["generation"]
        return SimpleNamespace(status_code=self.status)


@pytest.fixture
def setup(monkeypatch):
    monkeypatch.setattr(acceptance, "_commit", lambda: "a" * 40)
    state = SimpleNamespace(
        objects={},
        deletes=[],
        timeout=False,
        deny_csek=False,
        overwrite_allowed=False,
        retention_reason=True,
    )
    session = FakeSession()
    bindings = session.responses[BUCKET_URL + "/iam"]["bindings"]
    for binding in bindings:
        if binding["role"] == ROLES["writer"]:
            binding["condition"]["expression"] = (
                f'resource.name.startsWith("projects/_/buckets/{BUCKET}/objects/audit-reveals/{GENESIS}/workers/{acceptance.audit_reveal_worker_prefix(WORKER_A)}/")'
            )
    bindings.extend(
        [
            {
                "role": ROLES["writer"],
                "members": [WRITER_B],
                "condition": {
                    "expression": f'resource.name.startsWith("projects/_/buckets/{BUCKET}/objects/audit-reveals/{GENESIS}/workers/{acceptance.audit_reveal_worker_prefix(WORKER_B)}/")'
                },
            },
            {"role": ROLES["bucket_metadata"], "members": [WRITER_B]},
        ]
    )
    clients = {
        label: Client(state, label, principal)
        for label, principal in {
            "writer": WRITER_A,
            "other_writer": WRITER_B,
            "reader": READER,
            "janitor": JANITOR,
        }.items()
    }
    return state, dict(
        pins=PINS,
        worker_a=WORKER_A,
        worker_b=WORKER_B,
        clients=clients,
        preflight_session=session,
        anonymous_session=Anonymous(),
    )


def test_full_pass_records_generations_denials_and_caveat(setup):
    state, kwargs = setup
    evidence = acceptance.run_acceptance(**kwargs)
    assert evidence["result"] == "PASS", evidence["steps"]
    assert len(evidence["steps"]) == 18
    assert all(s["result"] == "PASS" for s in evidence["steps"])
    assert evidence["git_commit"] == "a" * 40
    assert evidence["started_at"] <= evidence["finished_at"]
    assert evidence["preflight_findings"] == []
    assert evidence["test_object"]["generation"]
    assert "persist until retention expiry" in evidence["caveat"]
    assert len(state.objects) == 3  # A, B and the deliberately non-CMEK probe
    assert any(s.get("outcome") == "PASS-retention-held" for s in evidence["steps"])
    assert state.deletes[-1][0] == "janitor"
    assert kwargs["anonymous_session"].calls
    assert AGENT not in json.dumps(evidence)  # no need to duplicate key policy


def test_allowed_overwrite_is_failure(setup):
    state, kwargs = setup
    state.overwrite_allowed = True
    evidence = acceptance.run_acceptance(**kwargs)
    assert evidence["result"] == "FAIL"
    record = next(
        s for s in evidence["steps"] if s["name"] == "writer_raw_overwrite_denied"
    )
    assert record["result"] == "FAIL"
    assert record["error_class"] == "AcceptanceFailure"


def test_exception_is_never_pass(setup):
    state, kwargs = setup
    state.timeout = True
    evidence = acceptance.run_acceptance(**kwargs)
    assert evidence["result"] == "INCONCLUSIVE"
    assert evidence["steps"][-1]["name"] == "writer_publish"
    assert evidence["steps"][-1]["error_class"]


def test_preflight_findings_block_all_writes(setup):
    state, kwargs = setup
    kwargs["preflight"] = lambda *a, **kw: ["bucket retention is not locked"]
    evidence = acceptance.run_acceptance(**kwargs)
    assert evidence["result"] == "INCONCLUSIVE"
    assert evidence["preflight_findings"] == ["bucket retention is not locked"]
    assert evidence["mutations_blocked"]
    assert not state.objects


def test_preflight_exception_blocks_all_writes(setup):
    state, kwargs = setup

    def unavailable(*args, **kwargs):
        raise TimeoutError()

    kwargs["preflight"] = unavailable
    evidence = acceptance.run_acceptance(**kwargs)
    assert evidence["result"] == "INCONCLUSIVE"
    assert evidence["steps"][0]["error_class"] == "TimeoutError"
    assert not state.objects


def test_missing_other_writer_is_inconclusive(setup):
    _, kwargs = setup
    del kwargs["clients"]["other_writer"]
    evidence = acceptance.run_acceptance(**kwargs)
    assert evidence["result"] == "INCONCLUSIVE"
    assert evidence["steps"][-1]["error_class"] == "AcceptanceIncomplete"


def test_server_denied_csek_is_recorded_without_claiming_reader_probe(setup):
    state, kwargs = setup
    state.deny_csek = True
    evidence = acceptance.run_acceptance(**kwargs)
    assert evidence["result"] == "PASS"
    assert any(
        "no reader probe possible" in s.get("outcome", "") for s in evidence["steps"]
    )


def test_generic_janitor_403_does_not_prove_retention(setup):
    state, kwargs = setup
    state.retention_reason = False
    evidence = acceptance.run_acceptance(**kwargs)
    assert evidence["result"] == "INCONCLUSIVE"
    assert any(
        s["name"] == "janitor_retention_held" and s["result"] == "INCONCLUSIVE"
        for s in evidence["steps"]
    )


def test_wrong_service_account_or_prefix_blocks_mutations(setup):
    state, kwargs = setup
    kwargs["clients"][
        "reader"
    ]._credentials.service_account_email = (
        "stranger@flchain-project.iam.gserviceaccount.com"
    )
    evidence = acceptance.run_acceptance(**kwargs)
    assert evidence["result"] == "FAIL"
    assert not state.objects


def test_anonymous_success_is_failure(setup):
    _, kwargs = setup
    kwargs["anonymous_session"].status = 200
    evidence = acceptance.run_acceptance(**kwargs)
    assert evidence["result"] == "FAIL"


def test_anonymous_session_does_not_load_netrc_or_environment_credentials():
    with acceptance._anonymous_session() as session:
        assert session.trust_env is False
        assert session.auth is None
        assert "Authorization" not in session.headers


def test_cli_dependency_failure_writes_inconclusive_evidence(tmp_path, monkeypatch):
    original_import = builtins.__import__

    def missing(name, *args, **kwargs):
        if name == "google.auth":
            raise ImportError("SDK absent")
        return original_import(name, *args, **kwargs)

    monkeypatch.setattr(builtins, "__import__", missing)
    monkeypatch.setattr(acceptance, "_commit", lambda: "a" * 40)
    output = tmp_path / "acceptance.json"
    args = []
    for key, value in PINS.items():
        args.extend(["--" + key.replace("_", "-"), str(value)])
    args.extend(
        ["--worker-a", WORKER_A, "--worker-b", WORKER_B, "--output", str(output)]
    )
    for label in ("writer", "reader", "janitor"):
        args.extend([f"--{label}-credentials", str(tmp_path / (label + ".json"))])
    assert acceptance.main(args) == 1
    evidence = json.loads(output.read_text())
    assert evidence["result"] == "INCONCLUSIVE"
    assert evidence["steps"][0]["error_class"] == "ImportError"
    with pytest.raises(SystemExit):
        acceptance.main(args)  # cannot replace earlier evidence
