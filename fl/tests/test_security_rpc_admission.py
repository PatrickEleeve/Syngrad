"""Regression cases for authenticated cohort freeze and bounded poll admission."""
from threading import Lock
from types import SimpleNamespace

import pytest

grpc = pytest.importorskip("grpc")
substrate = pytest.importorskip("flchain_fl._substrate")

from flchain_fl._encoding import vector_prepare_digest
from flchain_fl.aggregator import AggregatorWorkerService, _threshold_key_binding_digest
from flchain_fl.payload_manifest import PAYLOAD_PROTOCOL_VERSION
from flchain_fl.proto import worker_pb2
from flchain_fl.aggregator import THRESHOLD_UNMASK_PROTOCOL_VERSION


class Aborted(Exception):
    def __init__(self, code, detail):
        self.code = code
        super().__init__(detail)


class Context:
    def __init__(self, metadata=()):
        self.metadata = metadata

    def invocation_metadata(self):
        return self.metadata

    def abort(self, code, detail):
        raise Aborted(code, detail)


def service_for(account):
    # Isolate admission from unrelated persistence/aggregation machinery.
    service = object.__new__(AggregatorWorkerService)
    service._lock = Lock()
    service._authorize = lambda context: None
    service._ensure_threshold_relay_state_healthy = lambda context: None
    service._ensure_round_not_settled_locked = lambda *args: None
    service._prepare_epoch_locked = lambda *args: None
    service._expected_shard_for = lambda record: 0
    service._max_chunks_per_worker = 1024
    service._secure_agg_protocol = "dh"
    service._require_payload_commitment = True
    service._threshold_unmask_enabled = True
    service._workers_by_epoch = {1: {"w": SimpleNamespace(chain_pubkey=bytes(account.public_key))}}
    service._receipt_context = {}
    service._round_exclusion = {}
    service._round_exclusion_unscored = set()
    service._replay_pending = {}
    service._receipt_context_tasks = set()
    service._receipt_bootstrap_seen = {}
    service._prepared_vector_cohorts = {}
    service._threshold_setup_by_round = {}
    service._threshold_context_by_round = {}
    service._threshold_context_by_contribution = {}
    service._chain_reader = SimpleNamespace(
        get_genesis_hash=lambda: b"g" * 32,
        get_task_shard_workers=lambda *args: [bytes(account.public_key)],
    )
    service._require_current_receipt_context_locked = lambda task, shard, context, **kwargs: context.abort(
        grpc.StatusCode.UNAVAILABLE, "context not fetched yet"
    )
    return service


@pytest.mark.parametrize("tamper", ["unsigned", "vector_length", "total_chunks", "task_id", "epoch", "shard_index", "dh_public_key", "genesis"])
def test_vector_preparation_rejects_impersonation_before_state_changes(tamper):
    account = substrate.Keypair.create_from_uri("//Alice")
    service = service_for(account)
    request = worker_pb2.VectorPrepareRequest(
        worker_id="w", task_id=1, epoch=1, shard_index=0,
        dh_public_key=b"d" * 32, vector_length=32, total_chunks=2,
        protocol_version=PAYLOAD_PROTOCOL_VERSION,
    )
    genesis = b"g" * 32
    signature = account.sign(vector_prepare_digest(request, genesis))
    if tamper == "dh_public_key":
        request.dh_public_key = b"x" * 32
    elif tamper == "genesis":
        genesis = b"x" * 32
    elif tamper != "unsigned":
        setattr(request, tamper, getattr(request, tamper) + 1)
    metadata = [] if tamper == "unsigned" else [
        ("flchain-vector-prepare-genesis-bin", genesis),
        ("flchain-vector-prepare-signature-bin", signature),
    ]
    with pytest.raises(Aborted) as error:
        service.PrepareVectorUpload(request, Context(metadata))
    assert error.value.code == grpc.StatusCode.PERMISSION_DENIED
    assert service._prepared_vector_cohorts == {}
    assert service._receipt_context_tasks == set()


def threshold_request():
    return worker_pb2.PrepareThresholdUnmaskRequest(
        worker_id="w", task_id=1, epoch=1, shard_index=0,
        chain_round_id=1, attempt=0, protocol_version=THRESHOLD_UNMASK_PROTOCOL_VERSION,
        dh_public_key=b"d" * 32, identity_public_key=b"i" * 32,
        relay_public_key=b"r" * 32, self_mask_commitment=b"s" * 32,
        genesis_hash=b"g" * 32,
    )


def test_threshold_invalid_signatures_cannot_amplify_poll_set():
    account = substrate.Keypair.create_from_uri("//Alice")
    service = service_for(account)
    request = threshold_request()
    for task_id in range(100):
        request.task_id = task_id
        with pytest.raises(Aborted) as error:
            service.PrepareThresholdUnmask(request, Context())
        assert error.value.code == grpc.StatusCode.PERMISSION_DENIED
    assert service.receipt_context_tasks() == set()
    assert service._receipt_bootstrap_seen == {}


def test_authorized_threshold_bootstrap_expires_without_live_work(monkeypatch):
    account = substrate.Keypair.create_from_uri("//Alice")
    service = service_for(account)
    request = threshold_request()
    request.key_binding_signature = account.sign(_threshold_key_binding_digest(request))
    monkeypatch.setattr("flchain_fl.aggregator.time.monotonic", lambda: 1.0)
    with pytest.raises(Aborted) as error:
        service.PrepareThresholdUnmask(request, Context())
    assert error.value.code == grpc.StatusCode.UNAVAILABLE
    assert service.receipt_context_tasks() == {1}
    monkeypatch.setattr("flchain_fl.aggregator.time.monotonic", lambda: 302.0)
    assert service.receipt_context_tasks() == set()


def test_valid_vector_signature_reaches_finalized_context_gate():
    account = substrate.Keypair.create_from_uri("//Alice")
    service = service_for(account)
    request = worker_pb2.VectorPrepareRequest(
        worker_id="w", task_id=1, epoch=1, shard_index=0,
        dh_public_key=b"d" * 32, vector_length=32, total_chunks=2,
        protocol_version=PAYLOAD_PROTOCOL_VERSION,
    )
    genesis = b"g" * 32
    context = Context([
        ("flchain-vector-prepare-genesis-bin", genesis),
        ("flchain-vector-prepare-signature-bin", account.sign(vector_prepare_digest(request, genesis))),
    ])
    with pytest.raises(Aborted) as error:
        service.PrepareVectorUpload(request, context)
    assert error.value.code == grpc.StatusCode.UNAVAILABLE
    assert service._prepared_vector_cohorts == {}


def test_threshold_wrong_assignee_cannot_bootstrap_polling():
    account = substrate.Keypair.create_from_uri("//Alice")
    service = service_for(account)
    service._chain_reader.get_task_shard_workers = lambda *args: [b"x" * 32]
    request = threshold_request()
    request.key_binding_signature = account.sign(_threshold_key_binding_digest(request))
    with pytest.raises(Aborted) as error:
        service.PrepareThresholdUnmask(request, Context())
    assert error.value.code == grpc.StatusCode.PERMISSION_DENIED
    assert service.receipt_context_tasks() == set()


def test_unknown_chain_assignment_never_uses_local_cohort():
    account = substrate.Keypair.create_from_uri("//Alice")
    service = service_for(account)
    service._chain_reader.get_task_shard_workers = lambda *args: None
    request = worker_pb2.VectorPrepareRequest(
        worker_id="w", task_id=1, epoch=1, shard_index=0,
        dh_public_key=b"d" * 32, vector_length=32, total_chunks=2,
        protocol_version=PAYLOAD_PROTOCOL_VERSION,
    )
    metadata = [
        ("flchain-vector-prepare-genesis-bin", b"g" * 32),
        ("flchain-vector-prepare-signature-bin", account.sign(vector_prepare_digest(request, b"g" * 32))),
    ]
    service._prepare_epoch_locked = lambda *args: pytest.fail("unknown assignment reached mutation")
    with pytest.raises(Aborted, match="assignment is unknown") as error:
        service.PrepareVectorUpload(request, Context(metadata))
    assert error.value.code == grpc.StatusCode.UNAVAILABLE
    assert service._prepared_vector_cohorts == {}


def test_expired_poll_interest_drops_cache_and_rejects_late_response(monkeypatch):
    service = service_for(substrate.Keypair.create_from_uri("//Alice"))
    service._receipt_context_tasks.add(1)
    service._receipt_bootstrap_seen[1] = 1.0
    service._receipt_context[(1, 0)] = (3, 0, 1)
    service._round_exclusion[(1, 0)] = (True, {"w"})
    service._replay_pending[(1, 1)] = (3, 0, 1)  # authority lost during a hold
    service._round_exclusion[(1, 1)] = (False, set())
    monkeypatch.setattr("flchain_fl.aggregator.time.monotonic", lambda: 302.0)
    assert service.receipt_context_tasks() == set()
    assert service._receipt_context == {}
    assert service._round_exclusion == {}
    assert service._replay_pending == {}
    assert service.set_receipt_context(1, 3, 0, task_epoch=1, require_tracked=True) is False
    assert service._receipt_context == {}
