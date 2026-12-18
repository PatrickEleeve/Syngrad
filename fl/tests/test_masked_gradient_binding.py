"""Scalar submissions require proof of the registered worker identity."""

from __future__ import annotations

from types import SimpleNamespace

import pytest

grpc = pytest.importorskip("grpc")
substrate = pytest.importorskip("flchain_fl._substrate")

from flchain_fl._encoding import (  # noqa: E402
    masked_gradient_context_bytes,
    masked_gradient_submission_digest,
    worker_registration_digest,
)
from flchain_fl.aggregator import (  # noqa: E402
    AggregatorWorkerService,
    _MaskedGradientAuthentication,
    _decode_masked_gradient_submission_record,
    _encode_masked_gradient_submission_record,
)
from flchain_fl.proto import flchain_pb2, worker_pb2  # noqa: E402
from flchain_fl.worker import AggregatorClient  # noqa: E402

ALICE = substrate.Keypair.create_from_uri("//ScalarAlice")
MALLORY = substrate.Keypair.create_from_uri("//ScalarMallory")
GENESIS = b"g" * 32
TASK_ID = 9
EPOCH = 3
SHARD = 0
ROUND_ID = 7
ATTEMPT = 2
TOKEN = "shared-admission-token"


class RpcAbort(RuntimeError):
    def __init__(self, code, details):
        super().__init__(details)
        self.code = code


class Context:
    def __init__(self, metadata=()):
        self._metadata = tuple(metadata)

    def invocation_metadata(self):
        return self._metadata

    def abort(self, code, details):
        raise RpcAbort(code, details)


class ReceiptSigner:
    public_key = b"r" * 32

    @staticmethod
    def sign(_digest: bytes) -> bytes:
        return b"s" * 64


def _service() -> AggregatorWorkerService:
    service = AggregatorWorkerService(
        num_shards=1,
        min_steps=1,
        secure_agg_protocol="dh",
        auth_token=TOKEN,
        chain_reader=SimpleNamespace(get_genesis_hash=lambda: GENESIS),
        receipt_signer=ReceiptSigner(),
        require_payload_commitment=True,
    )
    # Scalar identity admission is independent of the masking backend; simple
    # mode avoids unrelated DH cohort setup in these focused boundary tests.
    service._secure_agg_protocol = "simple"
    registration = worker_pb2.WorkerRegisterRequest(
        worker_id="victim",
        epoch=EPOCH,
        chain_pubkey=bytes(ALICE.public_key),
        chain_shard_index=SHARD,
        capability=flchain_pb2.WorkerCapability(
            worker_id="victim", max_concurrent_shards=1, active=True
        ),
    )
    registration.registration_signature = bytes(
        ALICE.sign(worker_registration_digest(registration))
    )
    response = service.Register(
        registration, Context((("authorization", f"Bearer {TOKEN}"),))
    )
    assert response.accepted
    service.set_receipt_context(
        TASK_ID,
        ROUND_ID,
        ATTEMPT,
        shard_index=SHARD,
        task_epoch=EPOCH,
    )
    return service


def _request() -> worker_pb2.MaskedGradientRequest:
    return worker_pb2.MaskedGradientRequest(
        worker_id="victim",
        task_id=TASK_ID,
        epoch=EPOCH,
        masked_norm=11,
        num_samples=5,
        commitment=flchain_pb2.GradientCommitment(
            worker_id="victim",
            task_id=TASK_ID,
            shard_index=SHARD,
            epoch=EPOCH,
            gradient_norm_quantized=2,
            num_samples=5,
            num_steps=1,
            dp_noise_commitment=b"d" * 32,
            model_hash="model",
            proof_worker=bytes(ALICE.public_key),
        ),
    )


def _metadata(request, signer=ALICE, *, attempt=ATTEMPT):
    digest = masked_gradient_submission_digest(
        request,
        GENESIS,
        shard_index=SHARD,
        round_id=ROUND_ID,
        attempt=attempt,
    )
    return (
        ("authorization", f"Bearer {TOKEN}"),
        ("flchain-masked-gradient-genesis-bin", GENESIS),
        (
            "flchain-masked-gradient-context-bin",
            masked_gradient_context_bytes(SHARD, ROUND_ID, attempt),
        ),
        ("flchain-masked-gradient-signature-bin", bytes(signer.sign(digest))),
    )


def test_shared_token_holder_cannot_occupy_another_workers_slot():
    service = _service()
    request = _request()

    with pytest.raises(RpcAbort) as rejected:
        service.SubmitMaskedGradient(
            request, Context(_metadata(request, signer=MALLORY))
        )

    assert rejected.value.code == grpc.StatusCode.PERMISSION_DENIED
    assert service._submissions_by_round == {}
    accepted = service.SubmitMaskedGradient(request, Context(_metadata(request)))
    assert accepted.accepted
    assert set(service._submissions_by_round[(TASK_ID, EPOCH)]) == {"victim"}


@pytest.mark.parametrize(
    "tamper",
    ("masked_norm", "num_samples", "commitment", "unmask_commitments"),
)
def test_signature_covers_every_scalar_request_component(tamper):
    service = _service()
    request = _request()
    metadata = _metadata(request)
    if tamper == "masked_norm":
        request.masked_norm += 1
    elif tamper == "num_samples":
        request.num_samples += 1
        request.commitment.num_samples += 1
    elif tamper == "commitment":
        request.commitment.model_hash = "other-model"
    else:
        request.unmask_commitments["peer"] = b"u" * 32

    with pytest.raises(RpcAbort) as rejected:
        service.SubmitMaskedGradient(request, Context(metadata))

    assert rejected.value.code == grpc.StatusCode.PERMISSION_DENIED
    assert service._submissions_by_round == {}


def test_signature_is_bound_to_current_finalized_attempt():
    service = _service()
    request = _request()

    with pytest.raises(RpcAbort) as rejected:
        service.SubmitMaskedGradient(
            request, Context(_metadata(request, attempt=ATTEMPT + 1))
        )

    assert rejected.value.code == grpc.StatusCode.FAILED_PRECONDITION
    assert service._submissions_by_round == {}


def test_owner_retry_remains_idempotent_and_conflicts_still_fail():
    service = _service()
    request = _request()
    first = service.SubmitMaskedGradient(request, Context(_metadata(request)))
    replay = service.SubmitMaskedGradient(request, Context(_metadata(request)))
    assert first.accepted and replay.accepted
    assert replay.total_received == 1

    conflict = _request()
    conflict.masked_norm += 1
    with pytest.raises(RpcAbort) as rejected:
        service.SubmitMaskedGradient(conflict, Context(_metadata(conflict)))
    assert rejected.value.code == grpc.StatusCode.ALREADY_EXISTS


def test_client_emits_owner_signature_for_scalar_request():
    client = object.__new__(AggregatorClient)
    client._rpc_timeout_seconds = 10.0
    client._auth_metadata = (("authorization", f"Bearer {TOKEN}"),)
    client._registration_signers = {"victim": ALICE.sign}
    client._production_mode = True
    client._chain_client = SimpleNamespace(
        get_genesis_hash=lambda: GENESIS,
        get_finalized_receipt_authority=lambda task_id, shard_index: {
            "round_id": ROUND_ID,
            "attempt": ATTEMPT,
            "task_epoch": EPOCH,
            "shard_index": shard_index,
        },
    )
    request = _request()

    kwargs = client._masked_gradient_kwargs(request, SHARD)
    metadata = dict(kwargs["metadata"])
    digest = masked_gradient_submission_digest(
        request,
        metadata["flchain-masked-gradient-genesis-bin"],
        shard_index=SHARD,
        round_id=ROUND_ID,
        attempt=ATTEMPT,
    )

    assert metadata["authorization"] == f"Bearer {TOKEN}"
    assert ALICE.verify(
        digest, metadata["flchain-masked-gradient-signature-bin"]
    )


def test_durable_record_retains_verifiable_request_provenance():
    request = _request()
    signature = bytes(
        ALICE.sign(
            masked_gradient_submission_digest(
                request,
                GENESIS,
                shard_index=SHARD,
                round_id=ROUND_ID,
                attempt=ATTEMPT,
            )
        )
    )
    authentication = _MaskedGradientAuthentication(
        authenticated=True,
        genesis_hash=GENESIS,
        shard_index=SHARD,
        round_id=ROUND_ID,
        attempt=ATTEMPT,
        signature=signature,
    )

    encoded = _encode_masked_gradient_submission_record(request, authentication)
    request_bytes, restored = _decode_masked_gradient_submission_record(encoded)
    decoded = worker_pb2.MaskedGradientRequest.FromString(request_bytes)
    digest = masked_gradient_submission_digest(
        decoded,
        restored.genesis_hash,
        shard_index=restored.shard_index,
        round_id=restored.round_id,
        attempt=restored.attempt,
    )

    assert decoded == request
    assert restored == authentication
    assert ALICE.verify(digest, restored.signature)

