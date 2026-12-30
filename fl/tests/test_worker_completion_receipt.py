"""Worker handling of the protocol-6 full-payload completion receipt."""

from __future__ import annotations

from types import SimpleNamespace

import pytest

from flchain_fl.proto import flchain_pb2, worker_pb2
from flchain_fl.receipts import (
    COMPLETION_RECEIPT_INDEX,
    COMPLETION_RECEIPT_PROTOCOL_VERSION,
    SCOPE_CHUNK,
    SCOPE_OPENING,
    completion_receipt_digest,
)
from flchain_fl.worker import AggregatorClient

WORKER_ID = "worker-completion"
TASK_ID = 91
EPOCH = 12
SHARD_INDEX = 3
PAYLOAD_ROOT = b"r" * 32
MASKED_PAYLOAD_HASH = b"m" * 32

substrate = pytest.importorskip("flchain_fl._substrate")
LEADER_SIGNER = substrate.Keypair.create_from_uri("//Alice")
OTHER_SIGNER = substrate.Keypair.create_from_uri("//Charlie")
WORKER_SIGNER = substrate.Keypair.create_from_uri("//Bob")


class _CaptureStore:
    def __init__(self, error: Exception | None = None) -> None:
        self.error = error
        self.receipts = []

    def append(self, receipt) -> None:
        if self.error is not None:
            raise self.error
        self.receipts.append(receipt)


class _Stub:
    def __init__(self, response) -> None:
        self.response = response
        self.requests = []

    def SubmitSketchOpening(self, request, **_kwargs):
        self.requests.append(request)
        return self.response


def _completion_response(**overrides):
    fields = {
        "accepted": True,
        "receipt_signer": bytes(LEADER_SIGNER.public_key),
        "receipt_round_id": 17,
        "receipt_attempt": 2,
        "receipt_shard_index": SHARD_INDEX,
        "completion_receipt": True,
        "receipt_protocol_version": COMPLETION_RECEIPT_PROTOCOL_VERSION,
        "payload_root": PAYLOAD_ROOT,
        "masked_payload_hash": MASKED_PAYLOAD_HASH,
    }
    fields.update(overrides)
    if "receipt_signature" not in overrides:
        digest = completion_receipt_digest(
            bytes(WORKER_SIGNER.public_key),
            TASK_ID,
            int(fields["receipt_shard_index"]),
            int(fields["receipt_round_id"]),
            int(fields["receipt_attempt"]),
            bytes(fields["payload_root"]),
            bytes(fields["masked_payload_hash"]),
        )
        fields["receipt_signature"] = bytes(LEADER_SIGNER.sign(digest))
    return worker_pb2.SketchOpeningResponse(**fields)


def _opening(*, epoch: int = EPOCH):
    return flchain_pb2.SketchOpening(
        worker_id=WORKER_ID,
        task_id=TASK_ID,
        epoch=epoch,
        shard_index=SHARD_INDEX,
        update_root=b"u" * 32,
        sketch_seed=b"z" * 32,
        vector_length=1,
    )


class _FinalizedChain:
    def __init__(
        self,
        *,
        round_id: int = 17,
        attempt: int = 2,
        task_epoch: int = EPOCH,
        archived_outcome: dict | None = None,
    ) -> None:
        self.round_id = round_id
        self.attempt = attempt
        self.task_epoch = task_epoch
        self.archived_outcome = archived_outcome

    def get_finalized_round(self, task_id, *, shard_index=0):
        assert task_id == TASK_ID
        assert shard_index == SHARD_INDEX
        return {
            "round_id": self.round_id,
            "attempt": self.attempt,
            "leader": "finalized-leader",
        }

    def get_finalized_task_epoch(self, task_id):
        assert task_id == TASK_ID
        return self.task_epoch

    def get_finalized_round_outcome(self, task_id, round_id, *, shard_index=0):
        assert task_id == TASK_ID
        assert shard_index == SHARD_INDEX
        if self.archived_outcome is None:
            return None
        if int(self.archived_outcome.get("round_id", -1)) != int(round_id):
            return None
        return dict(self.archived_outcome)

    def get_finalized_receipt_authority(self, task_id, *, shard_index=0, round_id=None):
        assert task_id == TASK_ID
        assert shard_index == SHARD_INDEX
        requested = self.round_id if round_id is None else round_id
        if requested == self.round_id:
            return {
                "round_id": self.round_id,
                "attempt": self.attempt,
                "shard_index": SHARD_INDEX,
                "task_epoch": self.task_epoch,
                "leader": "finalized-leader",
                "phase": "SeedFinalized",
            }
        return self.get_finalized_round_outcome(
            task_id, requested, shard_index=shard_index
        )

    def proof_worker_bytes(self, worker_id):
        assert worker_id == WORKER_ID
        return bytes(WORKER_SIGNER.public_key)

    def account_pubkey(self, leader):
        if leader == "finalized-leader":
            return bytes(LEADER_SIGNER.public_key)
        if leader == "other-leader":
            return bytes(OTHER_SIGNER.public_key)
        raise KeyError(leader)


def _client(
    response,
    store,
    *,
    production: bool = False,
    chain=None,
):
    client = AggregatorClient.__new__(AggregatorClient)
    client._stub = _Stub(response)
    client._receipt_store = store
    client._production_mode = production
    client._chain_client = chain or (_FinalizedChain() if production else None)
    client._cleanup_session_state = lambda _epoch: None
    client._rpc_call_kwargs = dict
    client._call_with_retry = lambda _name, operation: operation()
    return client


def _submit(client, *, with_v6_binding: bool = True, epoch: int = EPOCH):
    kwargs = {
        "worker_id": WORKER_ID,
        "task_id": TASK_ID,
        "epoch": epoch,
        "opening": _opening(epoch=epoch),
    }
    if with_v6_binding:
        kwargs.update(
            {
                "payload_root": PAYLOAD_ROOT,
                "masked_payload_hash": MASKED_PAYLOAD_HASH,
            }
        )
    return client.submit_sketch_opening(
        **kwargs,
    )


def test_production_worker_client_requires_private_protocol_state_at_startup(
    monkeypatch, tmp_path
):
    monkeypatch.setenv("FLCHAIN_DEPLOYMENT_MODE", "production")
    monkeypatch.delenv("FLCHAIN_RECEIPT_DIR", raising=False)

    with pytest.raises(RuntimeError, match="FLCHAIN_RECEIPT_DIR"):
        AggregatorClient(
            "127.0.0.1:1",
            threshold_state_dir=str(tmp_path / "threshold"),
        )

    monkeypatch.setenv("FLCHAIN_RECEIPT_DIR", str(tmp_path / "receipts"))
    with pytest.raises(RuntimeError, match="FLCHAIN_THRESHOLD_UNMASK_STATE_DIR"):
        AggregatorClient("127.0.0.1:1")


def test_production_worker_client_rejects_reused_private_state_directory(
    monkeypatch, tmp_path
):
    shared = tmp_path / "shared"
    monkeypatch.setenv("FLCHAIN_DEPLOYMENT_MODE", "production")
    monkeypatch.setenv("FLCHAIN_RECEIPT_DIR", str(shared))

    with pytest.raises(RuntimeError, match="must be distinct"):
        AggregatorClient("127.0.0.1:1", threshold_state_dir=str(shared))


def test_production_worker_client_requires_all_completion_authority_readers(
    monkeypatch, tmp_path
):
    chain = SimpleNamespace(
        get_finalized_threshold_unmask_plan=lambda *_args, **_kwargs: None,
        get_task_shard_workers=lambda *_args, **_kwargs: (),
        get_finalized_round=lambda *_args, **_kwargs: None,
        get_finalized_receipt_authority=lambda *_args, **_kwargs: None,
        proof_worker_bytes=lambda *_args, **_kwargs: b"w" * 32,
        is_task_epoch_settled=lambda *_args, **_kwargs: False,
    )
    monkeypatch.setenv("FLCHAIN_DEPLOYMENT_MODE", "production")
    monkeypatch.setenv("FLCHAIN_RECEIPT_DIR", str(tmp_path / "receipts"))

    with pytest.raises(RuntimeError, match="aggregator account identity reader"):
        AggregatorClient(
            "127.0.0.1:1",
            threshold_state_dir=str(tmp_path / "threshold"),
            chain_client=chain,
        )


def test_production_worker_client_requires_atomic_receipt_authority_reader(
    monkeypatch, tmp_path
):
    chain = SimpleNamespace(
        get_finalized_threshold_unmask_plan=lambda *_args, **_kwargs: None,
        get_task_shard_workers=lambda *_args, **_kwargs: (),
        get_finalized_round=lambda *_args, **_kwargs: None,
        proof_worker_bytes=lambda *_args, **_kwargs: b"w" * 32,
        account_pubkey=lambda *_args, **_kwargs: b"a" * 32,
        is_task_epoch_settled=lambda *_args, **_kwargs: False,
    )
    monkeypatch.setenv("FLCHAIN_DEPLOYMENT_MODE", "production")
    monkeypatch.setenv("FLCHAIN_RECEIPT_DIR", str(tmp_path / "receipts"))

    with pytest.raises(RuntimeError, match="atomic GRANDPA-finalized"):
        AggregatorClient(
            "127.0.0.1:1",
            threshold_state_dir=str(tmp_path / "threshold"),
            chain_client=chain,
        )


def test_production_leader_anchor_explicitly_opts_out_of_worker_state(
    monkeypatch, tmp_path
):
    ca_path = tmp_path / "ca.pem"
    ca_path.write_bytes(b"")
    monkeypatch.setenv("FLCHAIN_DEPLOYMENT_MODE", "production")
    monkeypatch.delenv("FLCHAIN_RECEIPT_DIR", raising=False)
    monkeypatch.delenv("FLCHAIN_THRESHOLD_UNMASK_STATE_DIR", raising=False)

    client = AggregatorClient(
        "aggregator.example:443",
        tls_ca_cert_path=str(ca_path),
        auth_token="leader-secret",
        worker_protocol_state=False,
    )
    try:
        assert client._auth_metadata == (("authorization", "Bearer leader-secret"),)
        assert client.threshold_unmask_enabled is False
        assert client._threshold_state_root is None
        assert client._receipt_store is None
    finally:
        client.close()


def test_explicit_accepted_completion_receipt_is_persisted_with_v6_sentinel():
    store = _CaptureStore()
    client = _client(_completion_response(), store, production=True)

    response = _submit(client)

    assert response.accepted is True
    assert len(client._stub.requests) == 1
    [receipt] = store.receipts
    assert receipt.worker_id == WORKER_ID
    assert receipt.task_id == TASK_ID
    assert receipt.epoch == EPOCH
    assert receipt.round_id == 17
    assert receipt.attempt == 2
    assert receipt.shard_index == SHARD_INDEX
    assert receipt.scope == SCOPE_CHUNK
    assert receipt.index == COMPLETION_RECEIPT_INDEX
    assert receipt.protocol_version == COMPLETION_RECEIPT_PROTOCOL_VERSION
    assert receipt.payload_root == PAYLOAD_ROOT.hex()
    assert receipt.payload_hash == MASKED_PAYLOAD_HASH.hex()
    assert receipt.signature == bytes(response.receipt_signature).hex()
    assert receipt.signer == bytes(LEADER_SIGNER.public_key).hex()


def test_rejected_opening_never_persists_completion_receipt():
    store = _CaptureStore()
    client = _client(_completion_response(accepted=False), store, production=True)

    with pytest.raises(RuntimeError, match="durably accept"):
        _submit(client)

    assert store.receipts == []


@pytest.mark.parametrize(
    "override",
    [
        {"receipt_protocol_version": 5},
        {"payload_root": b"x" * 32},
        {"masked_payload_hash": b"x" * 32},
        {"receipt_shard_index": SHARD_INDEX + 1},
        {"receipt_signature": b"short"},
        {"receipt_signer": b"short"},
    ],
)
def test_mismatched_or_malformed_completion_receipt_is_rejected(override):
    store = _CaptureStore()
    client = _client(_completion_response(**override), store, production=True)

    with pytest.raises(RuntimeError):
        _submit(client)

    assert store.receipts == []


def test_completion_metadata_without_completion_flag_fails_closed():
    store = _CaptureStore()
    client = _client(
        _completion_response(completion_receipt=False), store, production=True
    )

    with pytest.raises(RuntimeError, match="required protocol-6 completion"):
        _submit(client)

    assert store.receipts == []


def test_historical_opening_receipt_keeps_v2_scope_and_defaults():
    store = _CaptureStore()
    response = worker_pb2.SketchOpeningResponse(
        accepted=True,
        receipt_signature=b"s" * 64,
        receipt_signer=b"k" * 32,
        receipt_round_id=4,
        receipt_attempt=1,
        receipt_shard_index=SHARD_INDEX,
    )
    client = _client(response, store)

    _submit(client, with_v6_binding=False)

    [receipt] = store.receipts
    assert receipt.scope == SCOPE_OPENING
    assert receipt.index == 0
    assert receipt.protocol_version == 0
    assert receipt.payload_root == ""


def test_production_without_receipt_store_fails_for_replay():
    client = _client(_completion_response(), None, production=True)

    with pytest.raises(RuntimeError, match="not configured"):
        _submit(client)


def test_completion_receipt_persistence_failure_fails_for_replay():
    store = _CaptureStore(OSError("disk full"))
    client = _client(_completion_response(), store, production=True)

    with pytest.raises(RuntimeError, match="must be replayed") as caught:
        _submit(client)

    assert isinstance(caught.value.__cause__, OSError)
    assert store.receipts == []


def test_local_mode_without_store_accepts_but_does_not_invent_a_receipt():
    client = _client(_completion_response(), None, production=False)

    assert _submit(client).completion_receipt is True


def test_plain_response_object_cannot_bypass_explicit_acceptance():
    store = _CaptureStore()
    response = SimpleNamespace(
        accepted=1,
        completion_receipt=True,
        receipt_protocol_version=COMPLETION_RECEIPT_PROTOCOL_VERSION,
        payload_root=PAYLOAD_ROOT,
        masked_payload_hash=MASKED_PAYLOAD_HASH,
    )
    client = _client(response, store, production=True)

    with pytest.raises(RuntimeError, match="durably accept"):
        _submit(client)

    assert store.receipts == []


def test_v6_binding_rejects_legacy_false_response_even_without_extra_metadata():
    store = _CaptureStore()
    response = worker_pb2.SketchOpeningResponse(
        accepted=True,
        receipt_signature=b"s" * 64,
        receipt_signer=bytes(LEADER_SIGNER.public_key),
        receipt_round_id=17,
        receipt_attempt=2,
        receipt_shard_index=SHARD_INDEX,
    )
    client = _client(response, store, production=True)

    with pytest.raises(RuntimeError, match="required protocol-6 completion"):
        _submit(client)

    assert store.receipts == []


def test_production_rejects_non_leader_completion_signer():
    store = _CaptureStore()
    response = _completion_response(
        receipt_signer=bytes(OTHER_SIGNER.public_key),
        receipt_signature=b"x" * 64,
    )
    client = _client(response, store, production=True)

    with pytest.raises(RuntimeError, match="GRANDPA-finalized authority") as caught:
        _submit(client)

    assert "finalized round leader" in str(caught.value.__cause__)
    assert store.receipts == []


def test_production_rejects_invalid_completion_signature():
    store = _CaptureStore()
    client = _client(
        _completion_response(receipt_signature=b"x" * 64),
        store,
        production=True,
    )

    with pytest.raises(RuntimeError, match="GRANDPA-finalized authority") as caught:
        _submit(client)

    assert "signature is invalid" in str(caught.value.__cause__)
    assert store.receipts == []


def test_production_rejects_stale_completion_attempt():
    store = _CaptureStore()
    client = _client(
        _completion_response(receipt_attempt=1),
        store,
        production=True,
    )

    with pytest.raises(RuntimeError, match="GRANDPA-finalized authority") as caught:
        _submit(client)

    assert "malformed, stale" in str(caught.value.__cause__)
    assert store.receipts == []


def test_production_accepts_receipt_reissued_for_current_attempt_after_rollover():
    store = _CaptureStore()
    client = _client(
        _completion_response(receipt_attempt=3),
        store,
        production=True,
        chain=_FinalizedChain(attempt=3),
    )

    _submit(client)

    assert len(store.receipts) == 1
    assert store.receipts[0].attempt == 3


def test_archived_finalized_outcome_validates_after_current_round_advances():
    store = _CaptureStore()
    archived = {
        "round_id": 17,
        "shard_index": SHARD_INDEX,
        "attempt": 2,
        "leader": "finalized-leader",
        "phase": "Settled",
        "task_epoch": EPOCH,
    }
    chain = _FinalizedChain(
        round_id=18,
        attempt=1,
        task_epoch=EPOCH + 1,
        archived_outcome=archived,
    )
    client = _client(_completion_response(), store, production=True, chain=chain)

    _submit(client)

    assert len(store.receipts) == 1


def test_terminal_outcome_epoch_accepts_old_payload_and_rejects_advanced_epoch():
    chain = _FinalizedChain(task_epoch=EPOCH + 1)
    chain.get_finalized_receipt_authority = lambda *_args, **_kwargs: {
        "round_id": 17,
        "attempt": 2,
        "shard_index": SHARD_INDEX,
        "task_epoch": EPOCH,
        "leader": "finalized-leader",
        "phase": "Finalized",
    }
    accepted_store = _CaptureStore()
    accepted = _client(
        _completion_response(), accepted_store, production=True, chain=chain
    )
    _submit(accepted, epoch=EPOCH)
    assert len(accepted_store.receipts) == 1

    rejected_store = _CaptureStore()
    rejected = _client(
        _completion_response(), rejected_store, production=True, chain=chain
    )
    with pytest.raises(RuntimeError, match="GRANDPA-finalized authority"):
        _submit(rejected, epoch=EPOCH + 1)
    assert rejected_store.receipts == []


def test_completion_receipt_prune_hook_uses_finalized_settlement_reader():
    calls = []

    class _PruningStore:
        def prune_settled_completion_receipts(self, resolver):
            calls.append(resolver(91, 12))
            return 2

    chain = SimpleNamespace(is_task_epoch_settled=lambda task, epoch: (task, epoch))
    client = AggregatorClient.__new__(AggregatorClient)
    client._receipt_store = _PruningStore()
    client._chain_client = chain

    assert client.prune_settled_completion_receipts() == 2
    assert calls == [(91, 12)]


@pytest.mark.parametrize(
    "archived",
    [
        None,
        {
            "round_id": 17,
            "shard_index": SHARD_INDEX,
            "attempt": 1,
            "leader": "finalized-leader",
            "phase": "Settled",
            "task_epoch": EPOCH,
        },
        {
            "round_id": 17,
            "shard_index": SHARD_INDEX,
            "attempt": 2,
            "leader": "other-leader",
            "phase": "Settled",
            "task_epoch": EPOCH,
        },
        {
            "round_id": 17,
            "shard_index": SHARD_INDEX,
            "attempt": 2,
            "leader": "finalized-leader",
            "phase": "Closed",
            "task_epoch": EPOCH,
        },
        {
            "round_id": 17,
            "shard_index": SHARD_INDEX,
            "attempt": 2,
            "leader": "finalized-leader",
            "phase": "Finalized",
            "task_epoch": None,
        },
        {
            "round_id": 17,
            "shard_index": SHARD_INDEX,
            "attempt": 2,
            "leader": "finalized-leader",
            "phase": "Finalized",
            "task_epoch": EPOCH + 1,
        },
        {
            "round_id": "17",
            "shard_index": SHARD_INDEX,
            "attempt": 2,
            "leader": "finalized-leader",
            "phase": "Settled",
            "task_epoch": EPOCH,
        },
    ],
)
def test_archived_completion_authority_fails_closed(archived):
    store = _CaptureStore()
    chain = _FinalizedChain(
        round_id=18,
        attempt=1,
        task_epoch=EPOCH + 1,
        archived_outcome=archived,
    )
    client = _client(_completion_response(), store, production=True, chain=chain)

    with pytest.raises(RuntimeError, match="GRANDPA-finalized authority"):
        _submit(client)

    assert store.receipts == []
