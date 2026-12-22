"""GCS transport contract without Google SDK dependencies."""

import base64
import hashlib
from types import SimpleNamespace

import pytest

from flchain_fl.audit_object_store import (
    AuditRevealConflictError,
    AuditRevealIntegrityError,
    AuditRevealRoleError,
    AuditRevealRemoteUnavailableError,
    build_audit_reveal_store,
)
from flchain_fl.audit_object_store_gcs import (
    AuditRevealGCSUnavailableError,
    GCSAuditRevealStore,
)
from flchain_fl.audit_transport import MAX_AUDIT_REVEAL_BYTES, AuditRevealStoreError
from flchain_fl.settlement import AuditReveal

KMS = "projects/test/locations/us/keyRings/audit/cryptoKeys/reveals"
KEY = ("alice", 7, 3, 2)
RAW = b'{"signed":"envelope"}'


class FakeError(Exception):
    def __init__(self, code):
        self.code = code


class FakeBlob:
    def __init__(self, bucket, name, kms_key_name=None, generation=None):
        self.bucket, self.name = bucket, name
        self.kms_key_name = kms_key_name
        self.requested_generation = generation
        self.metadata = None
        self._properties = {}

    def reload(self, **kwargs):
        assert "timeout" in kwargs and "retry" in kwargs
        if self.bucket.read_error:
            raise self.bucket.read_error
        if self.name not in self.bucket.objects:
            raise FakeError(404)
        self.__dict__.update(self.bucket.objects[self.name])

    def upload_from_string(self, raw, **kwargs):
        assert kwargs["content_type"] == "application/json"
        assert kwargs["if_generation_match"] == 0
        assert kwargs["checksum"] == "md5"
        assert "timeout" in kwargs and "retry" in kwargs
        assert set(kwargs) == {
            "content_type",
            "if_generation_match",
            "checksum",
            "timeout",
            "retry",
        }
        assert self.kms_key_name == KMS
        self.bucket.uploads += 1
        if self.bucket.upload_error:
            raise self.bucket.upload_error
        if self.name in self.bucket.objects:
            raise FakeError(412)
        self.size = len(raw)
        self.generation = 123
        self.kms_key_name += "/cryptoKeyVersions/1"
        self.md5_hash = base64.b64encode(hashlib.md5(raw).digest()).decode()
        self.raw = raw
        self.bucket.objects[self.name] = dict(self.__dict__)
        if self.bucket.upload_kms_override:
            self.kms_key_name = self.bucket.upload_kms_override
        if self.bucket.lost_response:
            self.bucket.lost_response = False
            raise TimeoutError("lost response")

    def download_as_bytes(self, **kwargs):
        assert kwargs["start"] == 0
        assert kwargs["end"] == self.bucket.limit
        assert kwargs["raw_download"] is True
        assert kwargs["if_generation_match"] == 123
        assert kwargs["checksum"] is None
        assert "timeout" in kwargs and "retry" in kwargs
        assert set(kwargs) == {
            "start",
            "end",
            "raw_download",
            "if_generation_match",
            "checksum",
            "timeout",
            "retry",
        }
        self.bucket.downloads += 1
        if self.bucket.download_error:
            raise self.bucket.download_error
        return self.raw[: self.bucket.limit + 1]


class FakeGCSClient:
    def __init__(self):
        self.project_number = "123456"
        self.iam_configuration = SimpleNamespace(
            uniform_bucket_level_access_enabled=True
        )
        self.objects = {}
        self.uploads = 0
        self.downloads = 0
        self.reloads = 0
        self.blob_calls = []
        self.lost_response = False
        self.upload_kms_override = None
        self.read_error = self.upload_error = self.download_error = None
        self.bucket_error = self.delete_error = None
        self.deletes = []
        self.limit = MAX_AUDIT_REVEAL_BYTES

    def bucket(self, name):
        assert name == "audit-bucket"
        return self

    def reload(self, **kwargs):
        assert "timeout" in kwargs and "retry" in kwargs
        self.reloads += 1
        if self.bucket_error:
            raise self.bucket_error

    def blob(self, name, **kwargs):
        self.blob_calls.append((name, dict(kwargs)))
        return FakeBlob(self, name, **kwargs)

    def delete_blob(self, name, **kwargs):
        assert kwargs["generation"] == 123
        assert kwargs["if_generation_match"] == 123
        assert "timeout" in kwargs and "retry" in kwargs
        assert set(kwargs) == {"generation", "if_generation_match", "timeout", "retry"}
        self.deletes.append(
            {
                "generation": kwargs["generation"],
                "if_generation_match": kwargs["if_generation_match"],
            }
        )
        if self.delete_error:
            raise self.delete_error
        del self.objects[name]


def store(client, role="writer", **kwargs):
    return GCSAuditRevealStore(
        "audit-bucket",
        genesis_hash="11" * 32,
        expected_project_number="123456",
        kms_key_name=KMS,
        role=role,
        client=client,
        require_auth=False,
        **kwargs,
    )


def published():
    client = FakeGCSClient()
    writer = store(client)
    ref = writer.publish_encoded(*KEY, RAW)
    return client, writer, ref


def test_write_once_retry_and_conflict():
    client, writer, ref = published()
    assert ref.version_id == "123" and not ref.reused
    assert writer.publish_encoded(*KEY, RAW).reused
    assert ref.object_key.startswith("audit-reveals/" + "11" * 32 + "/workers/")
    with pytest.raises(AuditRevealConflictError):
        writer.publish_encoded(*KEY, b'{"different":true}')
    assert store(client, "reader").peek_encoded(*KEY) == RAW


@pytest.mark.parametrize("error", [TimeoutError(), FakeError(503)])
def test_ambiguous_upload_reconciliation(error):
    client = FakeGCSClient()
    client.lost_response = True
    assert store(client).publish_encoded(*KEY, RAW).reused
    client.upload_error = error
    assert store(client).publish_encoded(*KEY, RAW).reused


def test_upload_requires_kms_confirmation():
    client = FakeGCSClient()
    client.upload_kms_override = KMS + "-wrong/cryptoKeyVersions/1"
    with pytest.raises(AuditRevealIntegrityError):
        store(client).publish_encoded(*KEY, RAW)


def test_download_disappeared_generation_is_missing():
    client, _, _ = published()
    client.download_error = FakeError(404)
    assert store(client, "reader").peek_encoded(*KEY) is None


@pytest.mark.parametrize(
    "field,value",
    [
        ("kms_key_name", None),
        ("kms_key_name", KMS),
        ("kms_key_name", KMS + "-other/cryptoKeyVersions/1"),
        ("md5_hash", "wrong"),
        ("md5_hash", None),
        ("size", 1),
        ("size", 10**12),
        ("raw", RAW[:-1]),
        ("generation", None),
        ("_properties", {"customerEncryption": {}}),
        ("metadata", {}),
        ("metadata", {"flchain-format": "other", "flchain-sha256": "0" * 64}),
        ("metadata", {"flchain-format": "canonical-json", "flchain-sha256": "0" * 64}),
    ],
)
def test_read_metadata_and_body_integrity(field, value):
    client, _, ref = published()
    client.objects[ref.object_key][field] = value
    with pytest.raises(AuditRevealIntegrityError):
        store(client, "reader").peek_encoded(*KEY)


@pytest.mark.parametrize("mutation", ["owner", "iam"])
def test_bucket_pins_before_side_effect(mutation):
    client = FakeGCSClient()
    if mutation == "owner":
        client.project_number = "999"
    else:
        client.iam_configuration.uniform_bucket_level_access_enabled = False
    with pytest.raises(AuditRevealIntegrityError):
        store(client).publish_encoded(*KEY, RAW)
    assert not client.uploads


@pytest.mark.parametrize(
    "role,operation",
    [
        ("reader", "publish_encoded"),
        ("janitor", "publish_encoded"),
        ("writer", "peek_encoded"),
        ("janitor", "peek_encoded"),
        ("writer", "delete"),
        ("reader", "delete"),
    ],
)
def test_roles(role, operation):
    client = FakeGCSClient()
    args = (*KEY, RAW) if operation == "publish_encoded" else KEY
    with pytest.raises(AuditRevealRoleError):
        getattr(store(client, role), operation)(*args)
    assert client.reloads == 0


def test_size_and_json_checked_before_network():
    client = FakeGCSClient()
    writer = store(client, max_reveal_bytes=2)
    with pytest.raises(AuditRevealStoreError):
        writer.publish_encoded(*KEY, RAW)
    with pytest.raises(AuditRevealStoreError):
        writer.publish_encoded(*KEY, b"x")
    with pytest.raises(AuditRevealStoreError):
        writer.publish_encoded(*KEY, b"")
    assert not client.reloads


def test_publish_and_peek_signed_codec():
    client = FakeGCSClient()
    sign = lambda message: hashlib.sha512(message).digest()
    verify = lambda worker, message, signature: signature == sign(message)
    reveal = AuditReveal(
        dp_noise_seed=b"d" * 32,
        dp_sigma=0.3,
        local_entropy=b"l" * 32,
        chain_beacon=b"b" * 32,
        beacon_block=10,
        dp_vrf_pre_output=b"p" * 32,
        dp_vrf_proof=b"v" * 64,
        transcript={"steps": []},
    )
    writer = store(client, signer=sign)
    writer._require_auth = True
    writer.publish(*KEY, reveal)
    reader = store(client, "reader", verifier=verify)
    reader._require_auth = True
    assert reader.peek(*KEY) == reveal
    reader._verifier = lambda *_: False
    with pytest.raises(AuditRevealStoreError):
        reader.peek(*KEY)


def test_janitor_generation_and_missing():
    client, _, _ = published()
    janitor = store(client, "janitor")
    assert janitor.delete(*KEY)
    assert client.deletes == [{"generation": 123, "if_generation_match": 123}]
    assert not janitor.delete(*KEY)
    assert store(client, "reader").peek_encoded(*KEY) is None


def test_janitor_refuses_no_generation_and_retention_denial():
    client, _, ref = published()
    client.objects[ref.object_key]["generation"] = None
    with pytest.raises(AuditRevealIntegrityError):
        store(client, "janitor").delete(*KEY)
    assert not client.deletes
    client.objects[ref.object_key]["generation"] = 123
    client.delete_error = FakeError(403)
    with pytest.raises(AuditRevealGCSUnavailableError):
        store(client, "janitor").delete(*KEY)
    assert ref.object_key in client.objects


@pytest.mark.parametrize(
    "where,code",
    [
        ("bucket_error", 404),
        ("bucket_error", 403),
        ("read_error", 403),
        ("download_error", 503),
        ("upload_error", 403),
        ("upload_error", None),
    ],
)
def test_unavailable_is_oserror(where, code):
    client, _, _ = published()
    setattr(client, where, TimeoutError() if code is None else FakeError(code))
    with pytest.raises(AuditRevealRemoteUnavailableError) as exc:
        if where == "upload_error":
            store(client).publish_encoded("bob", 1, 1, 1, RAW)
        else:
            store(client, "reader").peek_encoded(*KEY)
    assert isinstance(exc.value, OSError)


def test_factory_without_google_sdk():
    env = {
        "FLCHAIN_AUDIT_REVEAL_STORE": "gcs",
        "FLCHAIN_AUDIT_REVEAL_GCS_BUCKET": "audit-bucket",
        "FLCHAIN_AUDIT_REVEAL_GCS_PROJECT_NUMBER": "123456",
        "FLCHAIN_AUDIT_REVEAL_GCS_KMS_KEY_NAME": KMS,
    }
    client = FakeGCSClient()
    result = build_audit_reveal_store(
        env=env, role="reader", genesis_hash="11" * 32, client=client
    )
    assert result.backend_name == "gcs-audit-reveal"
    assert result.prefix == "audit-reveals"
    assert result._require_auth is True
    for field in (
        "FLCHAIN_AUDIT_REVEAL_GCS_BUCKET",
        "FLCHAIN_AUDIT_REVEAL_GCS_PROJECT_NUMBER",
        "FLCHAIN_AUDIT_REVEAL_GCS_KMS_KEY_NAME",
    ):
        with pytest.raises(ValueError, match=field):
            build_audit_reveal_store(
                env={k: v for k, v in env.items() if k != field},
                role="reader",
                genesis_hash="11" * 32,
                client=client,
            )
    with pytest.raises(ValueError, match="explicit role"):
        build_audit_reveal_store(env=env, genesis_hash="11" * 32, client=client)
    with pytest.raises(ValueError, match="caller-pinned"):
        build_audit_reveal_store(env=env, role="reader", client=client)
    env["FLCHAIN_AUDIT_REVEAL_GENESIS_HASH"] = "22" * 32
    with pytest.raises(ValueError, match="differs"):
        build_audit_reveal_store(
            env=env, role="reader", genesis_hash="11" * 32, client=client
        )


@pytest.mark.parametrize(
    "bucket", ["ab", "UPPER", "1.2.3.4", "google-bucket", "a/b", "a" * 64]
)
def test_bad_bucket_names(bucket):
    with pytest.raises(ValueError):
        GCSAuditRevealStore(
            bucket,
            genesis_hash="11" * 32,
            expected_project_number="123456",
            kms_key_name=KMS,
            role="reader",
            client=FakeGCSClient(),
        )


@pytest.mark.parametrize(
    "project,kms",
    [("abc", KMS), ("123", KMS + "/cryptoKeyVersions/1"), ("123", "short")],
)
def test_constructor_pins(project, kms):
    with pytest.raises(ValueError):
        GCSAuditRevealStore(
            "audit-bucket",
            genesis_hash="11" * 32,
            expected_project_number=project,
            kms_key_name=kms,
            role="reader",
            client=FakeGCSClient(),
        )


def test_gcs_refuses_storage_emulator_host(monkeypatch):
    monkeypatch.setenv("STORAGE_EMULATOR_HOST", "http://127.0.0.1:4443")
    with pytest.raises(ValueError, match="STORAGE_EMULATOR_HOST"):
        GCSAuditRevealStore(
            "audit-bucket",
            genesis_hash="11" * 32,
            expected_project_number="123456",
            kms_key_name=KMS,
            role="reader",
            client=None,
        )


def test_gcs_publish_pins_generation_on_readback():
    client, _, ref = published()
    assert any(
        name == ref.object_key and kwargs.get("generation") == 123
        for name, kwargs in client.blob_calls
    )


def test_gcs_zero_byte_blob_skips_ranged_download():
    client, _, ref = published()
    client.downloads = 0
    client.objects[ref.object_key]["size"] = 0
    client.objects[ref.object_key]["raw"] = b""
    client.objects[ref.object_key]["md5_hash"] = base64.b64encode(
        hashlib.md5(b"").digest()
    ).decode()
    client.objects[ref.object_key]["metadata"] = {
        "flchain-format": "canonical-json",
        "flchain-sha256": hashlib.sha256(b"").hexdigest(),
    }
    reader = store(client, "reader")
    # 0-byte blob skips ranged GET (avoiding HTTP 416) and fails JSON parsing cleanly.
    with pytest.raises(AuditRevealStoreError, match="not valid JSON"):
        reader.peek_encoded(*KEY)
    assert client.downloads == 0
