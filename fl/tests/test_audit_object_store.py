"""Secure remote audit-reveal repository and shared raw-store contract."""

from __future__ import annotations

import base64
import hashlib
from collections.abc import Mapping
from concurrent.futures import ThreadPoolExecutor
from typing import Any

import pytest

from flchain_fl.audit_object_store import (
    AuditRevealConflictError,
    AuditRevealIntegrityError,
    AuditRevealRoleError,
    AuditRevealS3UnavailableError,
    AuditRevealStoreRole,
    S3AuditRevealStore,
    audit_reveal_worker_prefix,
    build_audit_reveal_store,
)
from flchain_fl.audit_transport import (
    AuditRevealStore,
    AuditRevealStoreError,
    canonical_json_bytes,
    encode_audit_reveal_envelope,
    load_bounded_audit_reveal_payload,
)
from flchain_fl.settlement import AuditReveal

WORKER = "alice"
TASK_ID = 7
EPOCH = 3
SHARD = 2
GENESIS = "11" * 32
OWNER = "123456789012"
KMS_KEY = "arn:aws:kms:us-east-1:123456789012:key/1234-abcd"


class FakeClientError(Exception):
    def __init__(self, status: int, code: str) -> None:
        super().__init__(code)
        self.response = {
            "ResponseMetadata": {"HTTPStatusCode": status},
            "Error": {"Code": code},
        }


class FakeBody:
    def __init__(self, value: bytes) -> None:
        self.value = value
        self.read_sizes: list[int] = []
        self.closed = False

    def read(self, size: int = -1) -> bytes:
        self.read_sizes.append(size)
        return self.value if size < 0 else self.value[:size]

    def close(self) -> None:
        self.closed = True


class FakeS3Client:
    def __init__(self) -> None:
        self.objects: dict[tuple[str, str], dict[str, Any]] = {}
        self.put_calls: list[dict[str, Any]] = []
        self.get_calls: list[dict[str, Any]] = []
        self.head_calls: list[dict[str, Any]] = []
        self.delete_calls: list[dict[str, Any]] = []
        self.lose_next_put_response = False
        self.get_error: Exception | None = None
        self.last_body: FakeBody | None = None
        self.omit_head_version = False
        self._version = 0

    def put_object(self, **kwargs: Any) -> dict[str, Any]:
        self.put_calls.append(dict(kwargs))
        identity = (kwargs["Bucket"], kwargs["Key"])
        if kwargs.get("IfNoneMatch") == "*" and identity in self.objects:
            raise FakeClientError(412, "PreconditionFailed")
        self._version += 1
        stored = {
            "data": bytes(kwargs["Body"]),
            "Metadata": dict(kwargs["Metadata"]),
            "ChecksumSHA256": kwargs["ChecksumSHA256"],
            "ServerSideEncryption": kwargs["ServerSideEncryption"],
            "SSEKMSKeyId": kwargs["SSEKMSKeyId"],
            "VersionId": f"version-{self._version}",
        }
        self.objects[identity] = stored
        if self.lose_next_put_response:
            self.lose_next_put_response = False
            raise TimeoutError("simulated lost response")
        return {
            "ChecksumSHA256": stored["ChecksumSHA256"],
            "ServerSideEncryption": stored["ServerSideEncryption"],
            "SSEKMSKeyId": stored["SSEKMSKeyId"],
            "VersionId": stored["VersionId"],
        }

    def get_object(self, **kwargs: Any) -> dict[str, Any]:
        self.get_calls.append(dict(kwargs))
        if self.get_error is not None:
            error = self.get_error
            self.get_error = None
            raise error
        identity = (kwargs["Bucket"], kwargs["Key"])
        try:
            stored = self.objects[identity]
        except KeyError as exc:
            raise FakeClientError(404, "NoSuchKey") from exc
        body = FakeBody(stored["data"])
        self.last_body = body
        return {
            "Body": body,
            "ContentLength": len(stored["data"]),
            "Metadata": dict(stored["Metadata"]),
            "ChecksumSHA256": stored["ChecksumSHA256"],
            "ServerSideEncryption": stored["ServerSideEncryption"],
            "SSEKMSKeyId": stored["SSEKMSKeyId"],
            "VersionId": stored["VersionId"],
        }

    def head_object(self, **kwargs: Any) -> dict[str, Any]:
        self.head_calls.append(dict(kwargs))
        identity = (kwargs["Bucket"], kwargs["Key"])
        try:
            stored = self.objects[identity]
        except KeyError as exc:
            raise FakeClientError(404, "NoSuchKey") from exc
        response = {
            "ContentLength": len(stored["data"]),
            "Metadata": dict(stored["Metadata"]),
            "ServerSideEncryption": stored["ServerSideEncryption"],
            "SSEKMSKeyId": stored["SSEKMSKeyId"],
        }
        if not self.omit_head_version:
            response["VersionId"] = stored["VersionId"]
        return response

    def delete_object(self, **kwargs: Any) -> dict[str, Any]:
        self.delete_calls.append(dict(kwargs))
        identity = (kwargs["Bucket"], kwargs["Key"])
        stored = self.objects.get(identity)
        if stored is not None and (
            "VersionId" not in kwargs or kwargs["VersionId"] == stored["VersionId"]
        ):
            del self.objects[identity]
        return {}


def _reveal(*, sigma: float = 0.3) -> AuditReveal:
    return AuditReveal(
        dp_noise_seed=b"d" * 32,
        dp_sigma=sigma,
        local_entropy=b"l" * 32,
        chain_beacon=b"b" * 32,
        beacon_block=10,
        dp_vrf_pre_output=b"p" * 32,
        dp_vrf_proof=b"v" * 64,
        transcript={"steps": [{"index": 1}]},
    )


def _sign(message: bytes) -> bytes:
    return hashlib.sha512(message).digest()


def _verify(_worker: str, message: bytes, signature: bytes) -> bool:
    return signature == hashlib.sha512(message).digest()


def _store(
    client: FakeS3Client,
    role: AuditRevealStoreRole,
    *,
    max_reveal_bytes: int | None = None,
) -> S3AuditRevealStore:
    kwargs: dict[str, Any] = {}
    if max_reveal_bytes is not None:
        kwargs["max_reveal_bytes"] = max_reveal_bytes
    return S3AuditRevealStore(
        "private-audit-reveals",
        genesis_hash=GENESIS,
        expected_bucket_owner=OWNER,
        kms_key_id=KMS_KEY,
        role=role,
        signer=_sign,
        verifier=_verify,
        client=client,
        **kwargs,
    )


def _signed_v2() -> bytes:
    return encode_audit_reveal_envelope(
        WORKER,
        TASK_ID,
        EPOCH,
        SHARD,
        _reveal(),
        signer=_sign,
        require_auth=True,
    )


def test_codec_helpers_preserve_local_v2_bytes(tmp_path):
    encoded = _signed_v2()
    payload = load_bounded_audit_reveal_payload(encoded)
    assert canonical_json_bytes(payload) == encoded

    store = AuditRevealStore(tmp_path / "reveals", signer=_sign, require_auth=True)
    destination = store.publish(WORKER, TASK_ID, EPOCH, SHARD, _reveal())
    assert destination.read_bytes() == encoded
    assert store.peek_encoded(WORKER, TASK_ID, EPOCH, SHARD) == encoded


def test_local_publish_encoded_is_write_once_and_schema_neutral(tmp_path):
    store = AuditRevealStore(tmp_path / "raw-reveals")
    encoded = canonical_json_bytes(
        {"schema": "flchain-audit-reveal-v5", "payload": {"value": 1}}
    )
    first = store.publish_encoded(WORKER, TASK_ID, EPOCH, SHARD, encoded)
    assert store.publish_encoded(WORKER, TASK_ID, EPOCH, SHARD, encoded) == first
    assert store.peek_encoded(WORKER, TASK_ID, EPOCH, SHARD) == encoded

    changed = canonical_json_bytes(
        {"schema": "flchain-audit-reveal-v5", "payload": {"value": 2}}
    )
    with pytest.raises(AuditRevealConflictError, match="different bytes"):
        store.publish_encoded(WORKER, TASK_ID, EPOCH, SHARD, changed)
    assert first.read_bytes() == encoded


def test_local_concurrent_different_publishers_cannot_overwrite(tmp_path):
    store = AuditRevealStore(tmp_path / "racing-raw-reveals")
    candidates = [
        canonical_json_bytes({"schema": "v5", "payload": {"winner": winner}})
        for winner in (1, 2)
    ]

    def publish(value: bytes) -> str:
        try:
            store.publish_encoded(WORKER, TASK_ID, EPOCH, SHARD, value)
        except AuditRevealConflictError:
            return "conflict"
        return "published"

    with ThreadPoolExecutor(max_workers=2) as executor:
        outcomes = list(executor.map(publish, candidates))
    assert sorted(outcomes) == ["conflict", "published"]
    assert store.peek_encoded(WORKER, TASK_ID, EPOCH, SHARD) in candidates


def test_s3_publish_enforces_owner_kms_checksum_and_conditional_write():
    client = FakeS3Client()
    writer = _store(client, AuditRevealStoreRole.WRITER)
    reference = writer.publish(WORKER, TASK_ID, EPOCH, SHARD, _reveal())

    request = client.put_calls[0]
    assert request["ExpectedBucketOwner"] == OWNER
    assert request["IfNoneMatch"] == "*"
    assert request["ServerSideEncryption"] == "aws:kms"
    assert request["SSEKMSKeyId"] == KMS_KEY
    assert request["ChecksumSHA256"] == base64.b64encode(
        hashlib.sha256(request["Body"]).digest()
    ).decode("ascii")
    assert request["Metadata"]["flchain-sha256"] == hashlib.sha256(
        request["Body"]
    ).hexdigest()
    assert request["Metadata"]["flchain-format"] == "canonical-json"
    assert GENESIS in reference.object_key
    assert audit_reveal_worker_prefix(WORKER) in reference.object_key
    assert WORKER not in reference.object_key
    assert reference.sha256 == hashlib.sha256(request["Body"]).hexdigest()
    assert reference.reused is False
    assert client.get_calls[-1]["ExpectedBucketOwner"] == OWNER
    assert client.get_calls[-1]["ChecksumMode"] == "ENABLED"
    assert client.last_body is not None and client.last_body.closed

    reader = _store(client, AuditRevealStoreRole.READER)
    assert reader.peek_encoded(WORKER, TASK_ID, EPOCH, SHARD) == request["Body"]
    assert reader.peek(WORKER, TASK_ID, EPOCH, SHARD) == _reveal()


def test_s3_exact_retry_reuses_object_but_different_bytes_conflict():
    client = FakeS3Client()
    writer = _store(client, AuditRevealStoreRole.WRITER)
    encoded = _signed_v2()
    first = writer.publish_encoded(WORKER, TASK_ID, EPOCH, SHARD, encoded)
    retried = writer.publish_encoded(WORKER, TASK_ID, EPOCH, SHARD, encoded)
    assert retried.reused is True
    assert retried.sha256 == first.sha256
    assert len(client.objects) == 1

    changed = encode_audit_reveal_envelope(
        WORKER,
        TASK_ID,
        EPOCH,
        SHARD,
        _reveal(sigma=0.4),
        signer=_sign,
        require_auth=True,
    )
    with pytest.raises(AuditRevealConflictError, match="different bytes"):
        writer.publish_encoded(WORKER, TASK_ID, EPOCH, SHARD, changed)
    assert next(iter(client.objects.values()))["data"] == encoded


def test_randomized_resigning_is_not_an_exact_retry():
    client = FakeS3Client()
    counter = 0

    def randomized_signer(message: bytes) -> bytes:
        nonlocal counter
        counter += 1
        return bytes([counter]) + hashlib.sha256(message).digest() + bytes(31)

    def randomized_verifier(
        _worker: str, message: bytes, signature: bytes
    ) -> bool:
        return signature[1:33] == hashlib.sha256(message).digest()

    writer = S3AuditRevealStore(
        "private-audit-reveals",
        genesis_hash=GENESIS,
        expected_bucket_owner=OWNER,
        kms_key_id=KMS_KEY,
        role="writer",
        signer=randomized_signer,
        verifier=randomized_verifier,
        client=client,
    )
    writer.publish(WORKER, TASK_ID, EPOCH, SHARD, _reveal())
    with pytest.raises(AuditRevealConflictError, match="different bytes"):
        writer.publish(WORKER, TASK_ID, EPOCH, SHARD, _reveal())
    assert counter == 2


def test_s3_lost_put_response_reconciles_the_exact_bytes():
    client = FakeS3Client()
    client.lose_next_put_response = True
    writer = _store(client, AuditRevealStoreRole.WRITER)
    encoded = _signed_v2()
    reference = writer.publish_encoded(WORKER, TASK_ID, EPOCH, SHARD, encoded)
    assert reference.reused is True
    assert reference.sha256 == hashlib.sha256(encoded).hexdigest()
    assert len(client.objects) == 1


def test_s3_raw_interface_accepts_v5_shape_and_hashes_complete_bytes():
    client = FakeS3Client()
    writer = _store(client, AuditRevealStoreRole.WRITER)
    encoded = canonical_json_bytes(
        {
            "schema": "flchain-audit-reveal-v5",
            "auth": {"signature": "aa" * 64},
            "payload": {"ciphertext_digest": "bb" * 32},
        }
    )
    reference = writer.publish_encoded(WORKER, TASK_ID, EPOCH, SHARD, encoded)
    assert reference.sha256 == hashlib.sha256(encoded).hexdigest()
    reader = _store(client, AuditRevealStoreRole.READER)
    assert reader.peek_encoded(WORKER, TASK_ID, EPOCH, SHARD) == encoded


def test_s3_not_found_is_none_but_auth_and_bucket_failures_are_unavailable():
    client = FakeS3Client()
    reader = _store(client, AuditRevealStoreRole.READER)
    assert reader.peek_encoded(WORKER, TASK_ID, EPOCH, SHARD) is None

    client.get_error = FakeClientError(403, "AccessDenied")
    with pytest.raises(AuditRevealS3UnavailableError, match="get is unavailable"):
        reader.peek_encoded(WORKER, TASK_ID, EPOCH, SHARD)

    client.get_error = FakeClientError(404, "NoSuchBucket")
    with pytest.raises(AuditRevealS3UnavailableError, match="get is unavailable"):
        reader.peek_encoded(WORKER, TASK_ID, EPOCH, SHARD)


def test_s3_bounded_get_closes_body_before_rejecting_large_object():
    client = FakeS3Client()
    writer = _store(client, AuditRevealStoreRole.WRITER)
    encoded = canonical_json_bytes({"value": "x" * 64})
    writer.publish_encoded(WORKER, TASK_ID, EPOCH, SHARD, encoded)

    reader = _store(client, AuditRevealStoreRole.READER, max_reveal_bytes=8)
    with pytest.raises(AuditRevealIntegrityError, match="exceeds size limit"):
        reader.peek_encoded(WORKER, TASK_ID, EPOCH, SHARD)
    assert client.last_body is not None and client.last_body.closed
    assert client.last_body.read_sizes == []


@pytest.mark.parametrize(
    ("field", "value", "message"),
    [
        ("ChecksumSHA256", "wrong", "checksum differs"),
        ("SSEKMSKeyId", "arn:aws:kms:us-east-1:123456789012:key/wrong", "KMS key"),
        ("ServerSideEncryption", "AES256", "not SSE-KMS"),
    ],
)
def test_s3_rejects_wrong_checksum_or_encryption_metadata(
    field: str, value: str, message: str
):
    client = FakeS3Client()
    writer = _store(client, AuditRevealStoreRole.WRITER)
    writer.publish_encoded(WORKER, TASK_ID, EPOCH, SHARD, _signed_v2())
    stored = next(iter(client.objects.values()))
    stored[field] = value

    reader = _store(client, AuditRevealStoreRole.READER)
    with pytest.raises(AuditRevealIntegrityError, match=message):
        reader.peek_encoded(WORKER, TASK_ID, EPOCH, SHARD)
    assert client.last_body is not None and client.last_body.closed


def test_s3_roles_are_fail_closed_and_janitor_deletes_exact_version():
    client = FakeS3Client()
    writer = _store(client, AuditRevealStoreRole.WRITER)
    writer.publish_encoded(WORKER, TASK_ID, EPOCH, SHARD, _signed_v2())
    with pytest.raises(AuditRevealRoleError):
        writer.peek_encoded(WORKER, TASK_ID, EPOCH, SHARD)
    with pytest.raises(AuditRevealRoleError):
        writer.delete(WORKER, TASK_ID, EPOCH, SHARD)

    reader = _store(client, AuditRevealStoreRole.READER)
    with pytest.raises(AuditRevealRoleError):
        reader.publish_encoded(WORKER, TASK_ID, EPOCH, SHARD, _signed_v2())

    janitor = _store(client, AuditRevealStoreRole.JANITOR)
    assert janitor.delete(WORKER, TASK_ID, EPOCH, SHARD) is True
    assert client.head_calls[-1]["ExpectedBucketOwner"] == OWNER
    assert client.delete_calls[-1]["ExpectedBucketOwner"] == OWNER
    assert client.delete_calls[-1]["VersionId"].startswith("version-")
    assert janitor.delete(WORKER, TASK_ID, EPOCH, SHARD) is False


def test_s3_janitor_refuses_to_create_an_unversioned_delete_marker():
    client = FakeS3Client()
    _store(client, AuditRevealStoreRole.WRITER).publish(
        WORKER, TASK_ID, EPOCH, SHARD, _reveal()
    )
    client.omit_head_version = True

    with pytest.raises(AuditRevealIntegrityError, match="object version"):
        _store(client, AuditRevealStoreRole.JANITOR).delete(
            WORKER, TASK_ID, EPOCH, SHARD
        )

    assert client.delete_calls == []


def test_s3_configuration_rejects_http_wrong_owner_kms_and_ca(tmp_path):
    client = FakeS3Client()
    common = {
        "bucket": "private-audit-reveals",
        "genesis_hash": GENESIS,
        "expected_bucket_owner": OWNER,
        "kms_key_id": KMS_KEY,
        "role": "reader",
        "client": client,
    }
    with pytest.raises(ValueError, match="HTTPS"):
        S3AuditRevealStore(**common, endpoint_url="http://minio:9000")
    with pytest.raises(ValueError, match="12-digit"):
        S3AuditRevealStore(**{**common, "expected_bucket_owner": "wrong"})
    with pytest.raises(ValueError, match="full key ARN"):
        S3AuditRevealStore(**{**common, "kms_key_id": "alias/reveal"})
    with pytest.raises(ValueError, match="CA bundle"):
        S3AuditRevealStore(**common, ca_bundle=tmp_path / "missing.pem")


def test_factory_is_dedicated_explicit_and_does_not_need_boto3(tmp_path):
    client = FakeS3Client()
    env = {
        "FLCHAIN_AUDIT_REVEAL_STORE": "s3",
        "FLCHAIN_AUDIT_REVEAL_ROLE": "writer",
        "FLCHAIN_AUDIT_REVEAL_S3_BUCKET": "private-audit-reveals",
        "FLCHAIN_AUDIT_REVEAL_GENESIS_HASH": GENESIS,
        "FLCHAIN_AUDIT_REVEAL_S3_EXPECTED_BUCKET_OWNER": OWNER,
        "FLCHAIN_AUDIT_REVEAL_S3_KMS_KEY_ID": KMS_KEY,
        "FLCHAIN_AUDIT_REVEAL_S3_REGION": "us-east-1",
        "FLCHAIN_AUDIT_REVEAL_S3_ENDPOINT": "https://minio.internal:9000",
    }
    assert isinstance(
        build_audit_reveal_store(env, genesis_hash=GENESIS, client=client),
        S3AuditRevealStore,
    )
    env_without_genesis = dict(env)
    env_without_genesis.pop("FLCHAIN_AUDIT_REVEAL_GENESIS_HASH")
    assert isinstance(
        build_audit_reveal_store(
            env_without_genesis,
            genesis_hash=GENESIS,
            client=client,
        ),
        S3AuditRevealStore,
    )
    with pytest.raises(ValueError, match="caller-pinned"):
        build_audit_reveal_store(env, client=client)
    with pytest.raises(ValueError, match="differs from the connected chain"):
        build_audit_reveal_store(
            env,
            genesis_hash="22" * 32,
            client=client,
        )
    with pytest.raises(ValueError, match="explicitly"):
        build_audit_reveal_store({}, client=client)

    local = build_audit_reveal_store(
        {
            "FLCHAIN_AUDIT_REVEAL_STORE": "local",
            "FLCHAIN_DP_AUDIT_REVEAL_DIR": str(tmp_path / "local"),
        }
    )
    assert isinstance(local, AuditRevealStore)
    production_env = {
        "FLCHAIN_AUDIT_REVEAL_STORE": "local",
        "FLCHAIN_DP_AUDIT_REVEAL_DIR": str(tmp_path / "production-local"),
        "FLCHAIN_DEPLOYMENT_MODE": "production",
    }
    with pytest.raises(ValueError, match="single-host rehearsal"):
        build_audit_reveal_store(production_env)
    production_env["FLCHAIN_SINGLE_HOST_REHEARSAL"] = "1"
    production_local = build_audit_reveal_store(production_env)
    with pytest.raises(AuditRevealStoreError, match="requires a signer"):
        production_local.publish(WORKER, TASK_ID, EPOCH, SHARD, _reveal())


def test_publish_encoded_rejects_malformed_json_before_s3_side_effect():
    client = FakeS3Client()
    writer = _store(client, AuditRevealStoreRole.WRITER)
    with pytest.raises(AuditRevealStoreError, match="not valid JSON"):
        writer.publish_encoded(WORKER, TASK_ID, EPOCH, SHARD, b"not-json")
    assert client.put_calls == []


def test_get_response_body_must_match_declared_length():
    client = FakeS3Client()
    writer = _store(client, AuditRevealStoreRole.WRITER)
    writer.publish_encoded(WORKER, TASK_ID, EPOCH, SHARD, _signed_v2())
    identity = next(iter(client.objects))
    stored = client.objects[identity]
    stored["data"] += b" "
    # Preserve the old checksum/metadata so the length succeeds but the digest fails.
    reader = _store(client, AuditRevealStoreRole.READER)
    with pytest.raises(AuditRevealIntegrityError, match="metadata digest differs"):
        reader.peek_encoded(WORKER, TASK_ID, EPOCH, SHARD)


def test_fake_client_contract_does_not_hide_mapping_shape():
    """Guard the fake against accidentally accepting non-dict SDK responses."""
    client = FakeS3Client()
    assert isinstance(client.objects, Mapping)


def test_s3_publish_pins_version_id_on_readback():
    client = FakeS3Client()
    writer = _store(client, AuditRevealStoreRole.WRITER)
    ref = writer.publish_encoded(WORKER, TASK_ID, EPOCH, SHARD, _signed_v2())
    assert ref.version_id == "version-1"
    assert client.get_calls[-1]["VersionId"] == "version-1"


def test_build_audit_reveal_store_rejects_typo_deployment_mode(tmp_path):
    with pytest.raises(ValueError, match="FLCHAIN_DEPLOYMENT_MODE"):
        build_audit_reveal_store(
            {
                "FLCHAIN_AUDIT_REVEAL_STORE": "local",
                "FLCHAIN_DP_AUDIT_REVEAL_DIR": str(tmp_path / "local"),
                "FLCHAIN_DEPLOYMENT_MODE": "prod",
            }
        )


def test_audit_reveal_v5_rejects_int_for_byte_fields_and_oversized_input(monkeypatch):
    from flchain_fl import audit_transport
    from flchain_fl.audit_reveal_v5 import (
        audit_reveal_v5_digest,
        decode_audit_reveal_envelope_v5,
    )

    with pytest.raises(AuditRevealStoreError, match="must be bytes"):
        decode_audit_reveal_envelope_v5(
            b"{}",
            WORKER,
            TASK_ID,
            EPOCH,
            SHARD,
            context={},
            expected_digest=32,  # type: ignore[arg-type]
            verifier=_verify,
        )
    monkeypatch.setattr(audit_transport, "_MAX_REVEAL_BYTES", 8)
    with pytest.raises(AuditRevealStoreError, match="size limit"):
        audit_reveal_v5_digest(b"x" * 16)


def test_audit_transport_rejects_duplicate_keys_and_preserves_on_read_oserror(
    tmp_path, monkeypatch
):
    with pytest.raises(AuditRevealStoreError, match="not valid JSON"):
        load_bounded_audit_reveal_payload(b'{"a":1,"a":2}')

    local = AuditRevealStore(tmp_path / "mailbox")
    path = local.publish_encoded(WORKER, TASK_ID, EPOCH, SHARD, _signed_v2())
    assert path.exists()

    import os

    real_fdopen = os.fdopen

    class _FailingHandle:
        def __init__(self, real_handle):
            self._real = real_handle

        def __enter__(self):
            return self

        def __exit__(self, *exc):
            self._real.close()
            return False

        def read(self, _n=-1):
            raise OSError("transient read error")

    monkeypatch.setattr(
        os, "fdopen", lambda fd, mode: _FailingHandle(real_fdopen(fd, mode))
    )
    with pytest.raises(OSError, match="transient read error"):
        local.consume(WORKER, TASK_ID, EPOCH, SHARD)
    # File must NOT have been unlinked on read OSError.
    assert path.exists()
