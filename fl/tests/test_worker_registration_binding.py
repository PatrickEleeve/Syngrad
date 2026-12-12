"""Register binds worker_id to a proven chain identity.

The shared aggregator bearer token does not identify a worker, so a token
holder must not be able to claim another worker's worker_id or chain_pubkey.
"""

from __future__ import annotations

import pytest

pytest.importorskip("grpc")
substrate = pytest.importorskip("flchain_fl._substrate")

import grpc  # noqa: E402

from flchain_fl._encoding import worker_registration_digest  # noqa: E402
from flchain_fl.aggregator import (  # noqa: E402
    AggregatorGrpcServer,
    AggregatorWorkerService,
)
from flchain_fl.proto import flchain_pb2, worker_pb2  # noqa: E402
from flchain_fl.worker import AggregatorClient  # noqa: E402

ALICE = substrate.Keypair.create_from_uri("//RegistrationAlice")
MALLORY = substrate.Keypair.create_from_uri("//RegistrationMallory")


class RpcAbort(RuntimeError):
    def __init__(self, code, details):
        super().__init__(details)
        self.code = code
        self.details = details


class FakeContext:
    def abort(self, code, details):
        raise RpcAbort(code, details)

    def invocation_metadata(self):
        return []


def _request(worker_id, epoch, chain_pubkey=b"", *, shard=None):
    request = worker_pb2.WorkerRegisterRequest(
        worker_id=worker_id,
        epoch=epoch,
        chain_pubkey=bytes(chain_pubkey),
        capability=flchain_pb2.WorkerCapability(
            worker_id=worker_id,
            max_concurrent_shards=1,
            active=True,
        ),
    )
    if shard is not None:
        request.chain_shard_index = shard
    return request


def _signed(worker_id, epoch, keypair, *, shard=None):
    request = _request(worker_id, epoch, keypair.public_key, shard=shard)
    request.registration_signature = bytes(
        keypair.sign(worker_registration_digest(request))
    )
    return request


class _ReceiptSigner:
    public_key = b"\xC7" * 32

    def sign(self, digest: bytes) -> bytes:
        return bytes(64)


def _service(**kwargs):
    return AggregatorWorkerService(min_steps=1, secure_agg_protocol="dh", **kwargs)


def _register(service, request):
    return service.Register(request, FakeContext())


def test_account_key_registration_requires_owner_signature():
    service = _service()
    unsigned = _request("worker-7", 1, ALICE.public_key)
    with pytest.raises(RpcAbort) as missing:
        _register(service, unsigned)
    assert missing.value.code == grpc.StatusCode.PERMISSION_DENIED

    forged = _request("worker-7", 1, ALICE.public_key)
    forged.registration_signature = bytes(
        MALLORY.sign(worker_registration_digest(forged))
    )
    with pytest.raises(RpcAbort) as wrong_key:
        _register(service, forged)
    assert wrong_key.value.code == grpc.StatusCode.PERMISSION_DENIED
    assert service._workers_by_epoch.get(1, {}) == {}

    assert _register(service, _signed("worker-7", 1, ALICE)).accepted


def test_second_client_cannot_claim_registered_worker_id_in_any_retained_epoch():
    service = _service()
    assert _register(service, _signed("worker-7", 1, ALICE)).accepted

    with pytest.raises(RpcAbort) as same_epoch:
        _register(service, _signed("worker-7", 1, MALLORY))
    assert same_epoch.value.code == grpc.StatusCode.PERMISSION_DENIED

    with pytest.raises(RpcAbort) as next_epoch:
        _register(service, _signed("worker-7", 2, MALLORY))
    assert next_epoch.value.code == grpc.StatusCode.PERMISSION_DENIED
    assert "worker-7" not in service._workers_by_epoch.get(2, {})

    with pytest.raises(RpcAbort) as unsigned_claim:
        _register(service, _request("worker-7", 2))
    assert unsigned_claim.value.code == grpc.StatusCode.PERMISSION_DENIED

    # The real owner keeps re-registering (restart) and moving epochs.
    assert _register(service, _signed("worker-7", 1, ALICE)).accepted
    assert _register(service, _signed("worker-7", 2, ALICE)).accepted
    assert service._workers_by_epoch[2]["worker-7"].chain_pubkey == bytes(
        ALICE.public_key
    )


def test_registration_signature_is_bound_to_worker_id_epoch_and_shard():
    service = _service()
    original = _signed("worker-7", 1, ALICE, shard=0)
    for field, value in (("worker_id", "worker-8"), ("epoch", 2)):
        replay = worker_pb2.WorkerRegisterRequest()
        replay.CopyFrom(original)
        setattr(replay, field, value)
        replay.capability.worker_id = replay.worker_id
        with pytest.raises(RpcAbort) as rejected:
            _register(service, replay)
        assert rejected.value.code == grpc.StatusCode.PERMISSION_DENIED

    shard_replay = worker_pb2.WorkerRegisterRequest()
    shard_replay.CopyFrom(original)
    shard_replay.ClearField("chain_shard_index")
    with pytest.raises(RpcAbort):
        _register(service, shard_replay)


def test_legacy_identity_slot_cannot_be_taken_over_by_another_key():
    service = _service()
    assert _register(service, _request("worker-7", 1)).accepted
    with pytest.raises(RpcAbort) as rejected:
        _register(service, _signed("worker-7", 1, MALLORY))
    assert rejected.value.code == grpc.StatusCode.PERMISSION_DENIED
    assert service._workers_by_epoch[1]["worker-7"].chain_pubkey == b""


def test_payload_commitment_mode_rejects_unproven_identities():
    service = _service(
        require_payload_commitment=True, receipt_signer=_ReceiptSigner()
    )
    for request in (_request("worker-7", 1), _request("worker-7", 1, b"worker-7")):
        with pytest.raises(RpcAbort) as rejected:
            _register(service, request)
        assert rejected.value.code == grpc.StatusCode.FAILED_PRECONDITION
    with pytest.raises(RpcAbort) as malformed:
        _register(service, _request("worker-7", 1, b"\x01" * 31))
    assert malformed.value.code == grpc.StatusCode.INVALID_ARGUMENT
    assert _register(service, _signed("worker-7", 1, ALICE)).accepted


class _ChainSigner:
    def __init__(self, keypair):
        self._keypair = keypair

    def sign_audit_reveal(self, message: bytes) -> bytes:
        return bytes(self._keypair.sign(bytes(message)))


def test_aggregator_client_signs_registration_with_its_chain_account():
    server = AggregatorGrpcServer(port=0, min_steps=1, secure_agg_protocol="dh")
    port = server.start()
    alice = AggregatorClient(
        f"127.0.0.1:{port}",
        secure_agg_protocol="dh",
        max_retries=0,
        chain_client=_ChainSigner(ALICE),
    )
    mallory = AggregatorClient(
        f"127.0.0.1:{port}",
        secure_agg_protocol="dh",
        max_retries=0,
        chain_client=_ChainSigner(MALLORY),
    )
    try:
        alice.wait_until_ready(timeout=5)
        response = alice.register_worker(
            "worker-7", 3, chain_pubkey=bytes(ALICE.public_key)
        )
        assert response.accepted
        with pytest.raises(grpc.RpcError) as squat:
            mallory.register_worker(
                "worker-7", 3, chain_pubkey=bytes(MALLORY.public_key)
            )
        assert squat.value.code() == grpc.StatusCode.PERMISSION_DENIED
        with pytest.raises(grpc.RpcError) as impersonation:
            mallory.register_worker(
                "worker-7", 4, chain_pubkey=bytes(ALICE.public_key)
            )
        assert impersonation.value.code() == grpc.StatusCode.PERMISSION_DENIED
    finally:
        alice.close()
        mallory.close()
        server.stop(0)
