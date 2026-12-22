"""Restart and corruption tests for the aggregator's v6 relay state."""

from __future__ import annotations

import base64
import hashlib
import json
import os
import stat
from collections.abc import Mapping

import pytest
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
from cryptography.hazmat.primitives.serialization import (
    Encoding,
    NoEncryption,
    PrivateFormat,
    PublicFormat,
)

from flchain_fl import threshold_unmask_relay_state as relay_state_module

grpc = pytest.importorskip("grpc")

from flchain_fl.aggregator import (
    AggregatorWorkerService,
    RegisteredWorker,
    _threshold_cohort_hash,
    _threshold_context_id,
    _threshold_exchange_digest,
    _threshold_key_binding_digest,
    _threshold_plan_hash,
)
from flchain_fl.payload_manifest import PAYLOAD_PROTOCOL_VERSION
from flchain_fl.proto import worker_pb2
from flchain_fl.threshold_unmask import (
    RelayKeyPair,
    SecretKind,
    UnmaskRoundContext,
    encrypt_share,
    envelope_hash_bytes,
    minimum_release_survivors,
)
from flchain_fl.threshold_unmask_relay_state import (
    ThresholdUnmaskRelayStateError,
    ThresholdUnmaskRelayStateStore,
)


def _raw_private(key: X25519PrivateKey) -> bytes:
    return key.private_bytes(Encoding.Raw, PrivateFormat.Raw, NoEncryption())


def _public(key: X25519PrivateKey) -> bytes:
    return key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)


class _RpcAbort(RuntimeError):
    def __init__(self, code, details):
        super().__init__(details)
        self.code = code
        self.details = details


class _DirectContext:
    def __init__(self, bearer: str | None = None) -> None:
        self._bearer = bearer

    def abort(self, code, details):
        raise _RpcAbort(code, details)

    def invocation_metadata(self):
        if self._bearer is None:
            return []
        return [("authorization", f"Bearer {self._bearer}")]


class _ReceiptSigner:
    public_key = b"s" * 32

    @staticmethod
    def sign(digest):
        return hashlib.sha256(bytes(digest)).digest() * 2


def _sample_context(
    *,
    chain_bound: bool = False,
    task_id: int = 801,
    epoch: int = 17,
    shard_index: int = 0,
    chain_round_id: int = 22,
    attempt: int = 3,
) -> dict:
    workers = ("worker-a", "worker-b", "worker-c", "worker-d")
    round_key = (task_id, epoch, shard_index, chain_round_id, attempt)
    genesis_hash = hashlib.sha256(b"relay-state-genesis").digest()
    mask_keys = {worker: X25519PrivateKey.generate() for worker in workers}
    self_seeds = {
        worker: hashlib.sha256(f"self:{worker}".encode()).digest() for worker in workers
    }
    relays = {
        worker: RelayKeyPair.generate(mask_private_key=mask_keys[worker])
        for worker in workers
    }
    participants = [
        {
            "worker_id": worker,
            "holder_id": index,
            "dh_public_key": _public(mask_keys[worker]),
            "identity_public_key": hashlib.sha256(
                f"identity:{worker}".encode()
            ).digest(),
            # Local-mode records have no registered chain identity/signature.
            "relay_public_key": relays[worker].public_key,
            "chain_pubkey": (
                hashlib.sha256(f"chain:{worker}".encode()).digest()
                if chain_bound
                else b""
            ),
            "key_binding_signature": (
                hashlib.sha512(f"binding:{worker}".encode()).digest()
                if chain_bound
                else b""
            ),
            "self_mask_commitment": hashlib.sha256(
                b"FLCHAIN-SELF-MASK-COMMITMENT-V1\x00" + self_seeds[worker]
            ).digest(),
        }
        for index, worker in enumerate(workers, start=1)
    ]
    threshold = 2
    cohort_hash = _threshold_cohort_hash(
        round_key=round_key,
        genesis_hash=genesis_hash,
        participants=participants,
        threshold=threshold,
    )
    context_id = _threshold_context_id(cohort_hash)
    state = {
        "round_key": round_key,
        "context_id": context_id,
        "genesis_hash": genesis_hash,
        "participants": participants,
        "participants_by_id": {
            participant["worker_id"]: participant for participant in participants
        },
        "threshold": threshold,
        "cohort_hash": cohort_hash,
        "envelopes": {},
        "persisted": {worker: set() for worker in workers},
        "plan": None,
        "reveals": {},
        "direct_self_seeds": {},
        "recovered_pairwise": {},
        "recovered_self": {},
        "recovery_complete": False,
    }
    transport_context = UnmaskRoundContext(
        protocol_version=8,
        genesis_hash=genesis_hash,
        task_id=round_key[0],
        epoch=round_key[1],
        shard_id=round_key[2],
        chain_round=round_key[3],
        attempt=round_key[4],
        cohort=workers,
    )
    for dealer in workers:
        for holder in workers:
            if dealer == holder:
                continue
            for proto_kind, transport_kind in (
                (1, SecretKind.PAIRWISE_MASK_KEY),
                (2, SecretKind.SELF_MASK_SEED),
            ):
                envelope = encrypt_share(
                    hashlib.sha256(
                        f"share:{dealer}:{holder}:{proto_kind}".encode()
                    ).digest()
                    + bytes([proto_kind]) * 64,
                    context=transport_context,
                    plan_hash=cohort_hash,
                    dealer_id=dealer,
                    holder_id=holder,
                    holder_share_id=state["participants_by_id"][holder]["holder_id"],
                    secret_kind=transport_kind,
                    threshold=threshold,
                    dealer_relay_private_key=relays[dealer].private_key,
                    holder_relay_public_key=relays[holder].public_key,
                )
                digest = envelope_hash_bytes(envelope)
                key = (dealer, holder, proto_kind)
                state["envelopes"][key] = {
                    "dealer_worker_id": dealer,
                    "holder_worker_id": holder,
                    "holder_id": state["participants_by_id"][holder]["holder_id"],
                    "secret_kind": proto_kind,
                    "nonce": envelope.nonce,
                    "ciphertext": envelope.to_bytes(),
                    "envelope_hash": digest,
                }
                state["persisted"][holder].add(digest)

    survivors = {"worker-a", "worker-b", "worker-d"}
    dropped = {"worker-c"}
    finality_reference = hashlib.sha256(b"finalized-relay-plan").digest()
    release_chain_round_id = int(round_key[3])
    release_attempt = int(round_key[4])
    state["plan"] = {
        "survivors": survivors,
        "dropped": dropped,
        "finality_reference": finality_reference,
        "plan_hash": _threshold_plan_hash(
            state,
            survivors,
            dropped,
            finality_reference,
            release_chain_round_id,
            release_attempt,
        ),
        "release_chain_round_id": release_chain_round_id,
        "release_attempt": release_attempt,
    }
    # Two independently held shares authorize reconstruction of worker-c's
    # pairwise key. Signature bytes are opaque here; the online path verified
    # them before the journal transition.
    for holder in ("worker-a", "worker-b"):
        holder_record = state["participants_by_id"][holder]
        envelope = state["envelopes"][("worker-c", holder, 1)]
        state["reveals"][("worker-c", 1, holder_record["holder_id"])] = {
            "holder": {
                "worker_id": holder,
                "account": (
                    holder_record["chain_pubkey"]
                    if holder_record["chain_pubkey"]
                    else hashlib.sha256(b"FLCHAIN-LOCAL-ACCOUNT32\x00").digest()
                ),
                "holder_id": holder_record["holder_id"],
            },
            "share": hashlib.sha256(f"revealed:{holder}".encode()).digest(),
            "signature": hashlib.sha512(f"signature:{holder}".encode()).digest(),
            "envelope_hash": envelope["envelope_hash"],
        }
    survivor_self_seeds = {worker: self_seeds[worker] for worker in survivors}
    state["direct_self_seeds"] = dict(survivor_self_seeds)
    state["recovered_self"] = dict(survivor_self_seeds)
    state["recovered_pairwise"] = {"worker-c": _raw_private(mask_keys["worker-c"])}
    state["recovery_complete"] = True
    return state


def _write_rehashed_document(path, document) -> None:
    payload = {
        key: document[key] for key in ("schema", "version", "generation", "contexts")
    }
    document["state_hash"] = hashlib.sha256(
        relay_state_module._STATE_HASH_DOMAIN
        + json.dumps(
            payload,
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=False,
            allow_nan=False,
        ).encode()
    ).hexdigest()
    path.write_text(
        json.dumps(
            document,
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=False,
            allow_nan=False,
        )
    )
    if os.name == "posix":
        path.chmod(0o600)


def test_relay_state_round_trip_restart_permissions_and_idempotency(tmp_path):
    path = tmp_path / "private-relay" / "state.json"
    state = _sample_context()
    store = ThresholdUnmaskRelayStateStore(path)
    initial = store.load_or_initialize()
    assert initial.generation == 0
    assert initial.contexts == {}
    assert store.save({state["context_id"]: state}) is True
    assert store.save({state["context_id"]: state}) is False

    restarted = ThresholdUnmaskRelayStateStore(path).load_or_initialize()
    assert restarted.generation == 1
    restored = restarted.contexts[state["context_id"]]
    assert restored["round_key"] == state["round_key"]
    assert restored["participants"] == state["participants"]
    assert restored["envelopes"] == state["envelopes"]
    assert restored["persisted"] == state["persisted"]
    assert restored["plan"] == state["plan"]
    assert restored["reveals"] == state["reveals"]
    assert restored["direct_self_seeds"] == state["direct_self_seeds"]
    assert restored["recovered_pairwise"] == state["recovered_pairwise"]
    assert restored["recovered_self"] == state["recovered_self"]
    assert restored["recovery_complete"] is True
    if os.name == "posix":
        assert stat.S_IMODE(path.parent.stat().st_mode) == 0o700
        assert stat.S_IMODE(path.stat().st_mode) == 0o600


def test_relay_state_preserves_chain_key_binding_signatures(tmp_path):
    path = tmp_path / "private-relay" / "state.json"
    state = _sample_context(chain_bound=True)
    store = ThresholdUnmaskRelayStateStore(path)
    store.load_or_initialize()
    store.save({state["context_id"]: state})
    restored = (
        ThresholdUnmaskRelayStateStore(path)
        .load_or_initialize()
        .contexts[state["context_id"]]
    )
    assert [
        participant["key_binding_signature"] for participant in restored["participants"]
    ] == [participant["key_binding_signature"] for participant in state["participants"]]
    assert all(
        len(participant["key_binding_signature"]) == 64
        for participant in restored["participants"]
    )


def test_relay_state_rejects_self_seed_that_breaks_frozen_commitment(tmp_path):
    path = tmp_path / "private-relay" / "state.json"
    state = _sample_context()
    state["direct_self_seeds"]["worker-a"] = b"z" * 32
    state["recovered_self"]["worker-a"] = b"z" * 32
    store = ThresholdUnmaskRelayStateStore(path)
    store.load_or_initialize()
    with pytest.raises(
        ThresholdUnmaskRelayStateError,
        match="recovered self seed does not match",
    ):
        store.save({state["context_id"]: state})


def test_relay_state_semantic_corruption_fails_even_with_recomputed_file_hash(
    tmp_path,
):
    path = tmp_path / "private-relay" / "state.json"
    state = _sample_context()
    store = ThresholdUnmaskRelayStateStore(path)
    store.load_or_initialize()
    store.save({state["context_id"]: state})
    document = json.loads(path.read_text())
    document["contexts"][0]["cohort_hash"] = base64.b64encode(b"x" * 32).decode()
    _write_rehashed_document(path, document)

    with pytest.raises(ThresholdUnmaskRelayStateError, match="cohort hash mismatch"):
        ThresholdUnmaskRelayStateStore(path).load_or_initialize()


def test_relay_state_missing_after_startup_fails_closed(tmp_path):
    path = tmp_path / "private-relay" / "state.json"
    state = _sample_context()
    store = ThresholdUnmaskRelayStateStore(path)
    store.load_or_initialize()
    path.unlink()
    with pytest.raises(ThresholdUnmaskRelayStateError, match="disappeared"):
        store.save({state["context_id"]: state})


def test_relay_state_fsyncs_file_before_replace_and_directory_afterward(
    monkeypatch, tmp_path
):
    path = tmp_path / "private-relay" / "state.json"
    state = _sample_context()
    store = ThresholdUnmaskRelayStateStore(path)
    store.load_or_initialize()
    events = []
    real_fsync = os.fsync
    real_replace = os.replace

    def observed_fsync(descriptor):
        kind = "directory" if stat.S_ISDIR(os.fstat(descriptor).st_mode) else "file"
        events.append(("fsync", kind))
        return real_fsync(descriptor)

    def observed_replace(source, destination):
        events.append(("replace", str(destination)))
        return real_replace(source, destination)

    monkeypatch.setattr(relay_state_module.os, "fsync", observed_fsync)
    monkeypatch.setattr(relay_state_module.os, "replace", observed_replace)
    store.save({state["context_id"]: state})
    assert events[0] == ("fsync", "file")
    assert events[1] == ("replace", str(path))
    if os.name == "posix":
        assert events[2] == ("fsync", "directory")


@pytest.mark.skipif(os.name != "posix", reason="POSIX permissions")
def test_relay_state_rejects_insecure_file_and_directory_modes(tmp_path):
    path = tmp_path / "private-relay" / "state.json"
    store = ThresholdUnmaskRelayStateStore(path)
    store.load_or_initialize()
    path.chmod(0o644)
    with pytest.raises(ThresholdUnmaskRelayStateError, match="0600"):
        ThresholdUnmaskRelayStateStore(path)
    path.chmod(0o600)
    path.parent.chmod(0o755)
    with pytest.raises(ThresholdUnmaskRelayStateError, match="0700"):
        ThresholdUnmaskRelayStateStore(path)


def test_aggregator_restores_complete_threshold_security_state(monkeypatch, tmp_path):
    path = tmp_path / "private-relay" / "state.json"
    state = _sample_context()
    store = ThresholdUnmaskRelayStateStore(path)
    store.load_or_initialize()
    store.save({state["context_id"]: state})
    monkeypatch.setenv("FLCHAIN_DEPLOYMENT_MODE", "local")
    monkeypatch.setenv("FLCHAIN_THRESHOLD_UNMASK", "1")
    monkeypatch.setenv("FLCHAIN_UNMASK_RELAY_STATE_FILE", str(path))

    service = AggregatorWorkerService(min_steps=1, secure_agg_protocol="dh")
    restored = service._threshold_contexts[state["context_id"]]
    assert service._threshold_context_by_round[state["round_key"]] is restored
    assert restored["envelopes"] == state["envelopes"]
    assert restored["persisted"] == state["persisted"]
    assert restored["plan"] == state["plan"]
    assert restored["reveals"] == state["reveals"]
    assert restored["recovered_pairwise"] == state["recovered_pairwise"]
    assert restored["recovered_self"] == state["recovered_self"]
    assert restored["recovery_complete"] is True
    assert service._threshold_context_by_contribution[(801, 17, 0)] is restored
    assert (17, 0) not in service._frozen_mask_cohort


def test_production_aggregator_requires_relay_state_file(monkeypatch):
    monkeypatch.setenv("FLCHAIN_DEPLOYMENT_MODE", "production")
    monkeypatch.delenv("FLCHAIN_UNMASK_RELAY_STATE_FILE", raising=False)
    with pytest.raises(RuntimeError, match="FLCHAIN_UNMASK_RELAY_STATE_FILE"):
        AggregatorWorkerService(min_steps=1, secure_agg_protocol="dh")


def test_production_aggregator_requires_receipt_signer(monkeypatch, tmp_path):
    monkeypatch.setenv("FLCHAIN_DEPLOYMENT_MODE", "production")
    monkeypatch.setenv(
        "FLCHAIN_UNMASK_RELAY_STATE_FILE",
        str(tmp_path / "relay" / "state.json"),
    )
    monkeypatch.setenv(
        "FLCHAIN_AGGREGATOR_ROUND_STATE_FILE",
        str(tmp_path / "rounds" / "rounds.sqlite3"),
    )
    with pytest.raises(RuntimeError, match="receipt signer"):
        AggregatorWorkerService(
            min_steps=1,
            secure_agg_protocol="dh",
            state_file=str(tmp_path / "model" / "global-model.json"),
        )


@pytest.mark.parametrize(
    ("cohort_size", "share_threshold", "rejected", "accepted"),
    [(3, 2, 2, 3), (6, 4, 4, 5)],
)
def test_release_plan_keeps_one_survivor_outage_margin(
    monkeypatch, cohort_size, share_threshold, rejected, accepted
):
    monkeypatch.setenv("FLCHAIN_DEPLOYMENT_MODE", "local")
    monkeypatch.setenv("FLCHAIN_THRESHOLD_UNMASK", "1")
    monkeypatch.delenv("FLCHAIN_UNMASK_RELAY_STATE_FILE", raising=False)
    service = AggregatorWorkerService(min_steps=1, secure_agg_protocol="dh")
    workers = {f"worker-{index}" for index in range(cohort_size)}
    state = {
        "round_key": (900 + cohort_size, 7, 0, 4, 1),
        "participants_by_id": {worker_id: {} for worker_id in workers},
        "threshold": share_threshold,
    }
    context_id = 10_000 + cohort_size
    service._threshold_contexts[context_id] = state
    assert minimum_release_survivors(cohort_size, share_threshold) == accepted

    rejected_survivors = set(sorted(workers)[:rejected])
    with pytest.raises(ValueError, match="post-plan survivor outage"):
        service.set_threshold_unmask_plan(
            context_id,
            survivors=rejected_survivors,
            dropped=workers - rejected_survivors,
            finality_reference=b"f" * 32,
        )

    accepted_survivors = set(sorted(workers)[:accepted])
    service.set_threshold_unmask_plan(
        context_id,
        survivors=accepted_survivors,
        dropped=workers - accepted_survivors,
        finality_reference=b"f" * 32,
    )


def test_new_threshold_plan_projects_cross_shard_survivor_union(
    monkeypatch,
):
    monkeypatch.setenv("FLCHAIN_DEPLOYMENT_MODE", "local")
    monkeypatch.setenv("FLCHAIN_THRESHOLD_UNMASK", "1")
    monkeypatch.delenv("FLCHAIN_UNMASK_RELAY_STATE_FILE", raising=False)
    service = AggregatorWorkerService(min_steps=1, secure_agg_protocol="dh")
    sibling_shard_worker = "worker-from-shard-1"

    def install_unplanned_context(task_id):
        state = _sample_context(task_id=task_id)
        plan = state["plan"]
        assert plan is not None
        state.update(
            plan=None,
            reveals={},
            direct_self_seeds={},
            recovered_pairwise={},
            recovered_self={},
            recovery_complete=False,
        )
        service._threshold_contexts[state["context_id"]] = state
        service._threshold_context_by_round[state["round_key"]] = state
        service._threshold_context_by_contribution[
            tuple(state["round_key"][:3])
        ] = state
        service.set_threshold_unmask_plan(
            state["context_id"],
            survivors=set(plan["survivors"]),
            dropped=set(plan["dropped"]),
            finality_reference=bytes(plan["finality_reference"]),
        )
        request = worker_pb2.GetThresholdUnmaskPlanRequest(
            worker_id="worker-a",
            task_id=task_id,
            epoch=state["round_key"][1],
            shard_index=state["round_key"][2],
            protocol_version=8,
            context_id=state["context_id"],
        )
        return state, plan, request

    accepted_state, accepted_plan, accepted_request = install_unplanned_context(811)
    accepted_key = tuple(accepted_state["round_key"][:2])
    global_survivors = set(accepted_plan["survivors"]) | {
        sibling_shard_worker
    }
    service._v2_survivors_by_round[accepted_key] = global_survivors
    service._submissions_by_round[accepted_key] = {
        worker_id: {"worker_id": worker_id} for worker_id in global_survivors
    }

    response = service.GetThresholdUnmaskPlan(accepted_request, _DirectContext())

    assert response.ready is True
    assert response.immutable is True
    assert set(response.survivor_worker_ids) == set(accepted_plan["survivors"])

    rejected_state, rejected_plan, rejected_request = install_unplanned_context(812)
    rejected_key = tuple(rejected_state["round_key"][:2])
    missing_local_survivor = set(rejected_plan["survivors"]) - {"worker-b"}
    service._v2_survivors_by_round[rejected_key] = missing_local_survivor | {
        sibling_shard_worker
    }
    service._submissions_by_round[rejected_key] = {
        worker_id: {"worker_id": worker_id}
        for worker_id in missing_local_survivor | {sibling_shard_worker}
    }

    with pytest.raises(_RpcAbort) as rejected:
        service.GetThresholdUnmaskPlan(rejected_request, _DirectContext())

    assert rejected.value.code == grpc.StatusCode.FAILED_PRECONDITION
    assert "completed payload cohort" in rejected.value.details


def test_immutable_threshold_plan_replay_projects_cross_shard_survivor_union(
    monkeypatch,
):
    monkeypatch.setenv("FLCHAIN_DEPLOYMENT_MODE", "local")
    monkeypatch.setenv("FLCHAIN_THRESHOLD_UNMASK", "1")
    monkeypatch.delenv("FLCHAIN_UNMASK_RELAY_STATE_FILE", raising=False)
    service = AggregatorWorkerService(min_steps=1, secure_agg_protocol="dh")
    state = _sample_context(task_id=813)
    plan = state["plan"]
    assert plan is not None
    service._threshold_contexts[state["context_id"]] = state
    service._threshold_context_by_round[state["round_key"]] = state
    service._threshold_context_by_contribution[tuple(state["round_key"][:3])] = state
    request = worker_pb2.GetThresholdUnmaskPlanRequest(
        worker_id="worker-a",
        task_id=state["round_key"][0],
        epoch=state["round_key"][1],
        shard_index=state["round_key"][2],
        protocol_version=8,
        context_id=state["context_id"],
    )
    round_key = tuple(state["round_key"][:2])
    sibling_shard_worker = "worker-from-shard-1"
    global_survivors = set(plan["survivors"]) | {sibling_shard_worker}
    service._v2_survivors_by_round[round_key] = global_survivors
    service._submissions_by_round[round_key] = {
        worker_id: {"worker_id": worker_id} for worker_id in global_survivors
    }

    response = service.GetThresholdUnmaskPlan(request, _DirectContext())

    assert response.ready is True
    assert response.immutable is True
    assert set(response.survivor_worker_ids) == set(plan["survivors"])

    service._v2_survivors_by_round[round_key] = set(plan["survivors"]) - {
        "worker-b"
    } | {sibling_shard_worker}
    with pytest.raises(_RpcAbort) as rejected:
        service.GetThresholdUnmaskPlan(request, _DirectContext())

    assert rejected.value.code == grpc.StatusCode.FAILED_PRECONDITION
    assert "immutable plan" in rejected.value.details


@pytest.mark.parametrize(
    ("cohort_size", "share_threshold", "insufficient", "sufficient"),
    [(3, 2, 2, 3), (6, 4, 4, 5)],
)
def test_seed_freeze_uses_post_plan_outage_margin(
    monkeypatch, cohort_size, share_threshold, insufficient, sufficient
):
    monkeypatch.setenv("FLCHAIN_DEPLOYMENT_MODE", "local")
    monkeypatch.setenv("FLCHAIN_THRESHOLD_UNMASK", "1")
    monkeypatch.delenv("FLCHAIN_UNMASK_RELAY_STATE_FILE", raising=False)
    service = AggregatorWorkerService(min_steps=1, secure_agg_protocol="dh")
    task_id, epoch, shard = 1200 + cohort_size, 33, 0
    key = (task_id, epoch)
    workers = {f"worker-{index}" for index in range(cohort_size)}
    service._prepared_vector_cohorts[(task_id, epoch, shard)] = {
        "workers": set(workers)
    }
    state = {
        "round_key": (task_id, epoch, shard, 1, 0),
        "participants_by_id": {worker_id: {} for worker_id in workers},
        "threshold": share_threshold,
    }
    service._threshold_context_by_contribution[(task_id, epoch, shard)] = state

    too_small = set(sorted(workers)[:insufficient])
    eligible, below = service._survivors_with_cohort_quorum_locked(
        key, too_small, set(workers)
    )
    assert eligible == set()
    assert below is True

    enough = set(sorted(workers)[:sufficient])
    eligible, below = service._survivors_with_cohort_quorum_locked(
        key, enough, set(workers)
    )
    assert eligible == enough
    assert below is False


def test_exchange_frozen_account_signature_blocks_shared_bearer_impersonation(
    monkeypatch,
):
    substrate = pytest.importorskip("flchain_fl._substrate")
    monkeypatch.setenv("FLCHAIN_DEPLOYMENT_MODE", "local")
    monkeypatch.setenv("FLCHAIN_THRESHOLD_UNMASK", "1")
    monkeypatch.delenv("FLCHAIN_UNMASK_RELAY_STATE_FILE", raising=False)
    state = _sample_context()
    signers = {
        worker_id: substrate.Keypair.create_from_uri(uri)
            for worker_id, uri in zip(
                ("worker-a", "worker-b", "worker-c", "worker-d"),
                ("//Alice", "//Bob", "//Charlie", "//Dave"),
                strict=True,
            )
    }
    for participant in state["participants"]:
        participant["chain_pubkey"] = bytes(
            signers[participant["worker_id"]].public_key
        )

    service = AggregatorWorkerService(
        min_steps=1,
        secure_agg_protocol="dh",
        auth_token="shared-relay-token",
    )
    service._threshold_contexts[state["context_id"]] = state
    service._threshold_context_by_round[state["round_key"]] = state
    request = worker_pb2.ExchangeThresholdSharesRequest(
        worker_id="worker-b",
        task_id=state["round_key"][0],
        epoch=state["round_key"][1],
        shard_index=state["round_key"][2],
        protocol_version=8,
        context_id=state["context_id"],
        fetch_pending=False,
    )
    request.request_signature = bytes(
        signers["worker-a"].sign(
            _threshold_exchange_digest(request, state["cohort_hash"])
        )
    )

    with pytest.raises(_RpcAbort) as impersonation:
        service.ExchangeThresholdShares(
            request,
            _DirectContext("shared-relay-token"),
        )

    assert impersonation.value.code == grpc.StatusCode.PERMISSION_DENIED
    assert "request signature" in impersonation.value.details

    request.request_signature = bytes(
        signers["worker-b"].sign(
            _threshold_exchange_digest(request, state["cohort_hash"])
        )
    )
    accepted = service.ExchangeThresholdShares(
        request,
        _DirectContext("shared-relay-token"),
    )
    assert accepted.accepted is True


def test_setup_randomized_signatures_are_idempotent_and_restart_keeps_roster(
    monkeypatch, tmp_path
):
    substrate = pytest.importorskip("flchain_fl._substrate")
    path = tmp_path / "private-relay" / "state.json"
    monkeypatch.setenv("FLCHAIN_DEPLOYMENT_MODE", "local")
    monkeypatch.setenv("FLCHAIN_THRESHOLD_UNMASK", "1")
    monkeypatch.setenv("FLCHAIN_UNMASK_RELAY_STATE_FILE", str(path))
    signers = {
        worker_id: substrate.Keypair.create_from_uri(uri)
        for worker_id, uri in zip(
            ("worker-a", "worker-b", "worker-c"),
            ("//Alice", "//Bob", "//Charlie"),
            strict=True,
        )
    }
    genesis_hash = hashlib.sha256(b"signature-idempotency-genesis").digest()

    def install_workers(service):
        service._workers_by_epoch[17] = {
            worker_id: RegisteredWorker(
                worker_id=worker_id,
                epoch=17,
                capability={},
                assignment_index=index,
                chain_pubkey=bytes(signers[worker_id].public_key),
                declared_shard=0,
            )
            for index, worker_id in enumerate(signers)
        }

    def setup_request(worker_id):
        request = worker_pb2.PrepareThresholdUnmaskRequest(
            worker_id=worker_id,
            task_id=801,
            epoch=17,
            shard_index=0,
            protocol_version=8,
            dh_public_key=hashlib.sha256(f"dh:{worker_id}".encode()).digest(),
            identity_public_key=hashlib.sha256(
                f"identity:{worker_id}".encode()
            ).digest(),
            relay_public_key=hashlib.sha256(f"relay:{worker_id}".encode()).digest(),
            self_mask_commitment=hashlib.sha256(
                f"self:{worker_id}".encode()
            ).digest(),
            genesis_hash=genesis_hash,
            chain_round_id=22,
            attempt=3,
        )
        request.key_binding_signature = bytes(
            signers[worker_id].sign(_threshold_key_binding_digest(request))
        )
        return request

    service = AggregatorWorkerService(min_steps=1, secure_agg_protocol="dh")
    install_workers(service)
    first = setup_request("worker-a")
    first_response = service.PrepareThresholdUnmask(first, _DirectContext())
    assert first_response.ready is False
    retry = setup_request("worker-a")
    assert retry.key_binding_signature != first.key_binding_signature
    retry_response = service.PrepareThresholdUnmask(retry, _DirectContext())
    assert retry_response.ready is False

    assert service.PrepareThresholdUnmask(
        setup_request("worker-b"), _DirectContext()
    ).ready is False
    frozen = service.PrepareThresholdUnmask(
        setup_request("worker-c"), _DirectContext()
    )
    assert frozen.ready is True
    persisted_signatures = {
        participant.worker_id: bytes(participant.key_binding_signature)
        for participant in frozen.participants
    }
    assert persisted_signatures["worker-a"] == bytes(first.key_binding_signature)

    restarted = AggregatorWorkerService(min_steps=1, secure_agg_protocol="dh")
    install_workers(restarted)
    restarted_responses = [
        restarted.PrepareThresholdUnmask(
            setup_request(worker_id), _DirectContext()
        )
        for worker_id in signers
    ]
    assert [response.ready for response in restarted_responses] == [True, True, True]
    restored_roster = restarted_responses[-1]
    assert restored_roster.context_id == frozen.context_id
    assert restored_roster.cohort_hash == frozen.cohort_hash
    assert restored_roster.setup_chain_round_id == 22
    assert restored_roster.setup_attempt == 3
    assert {
        participant.worker_id: bytes(participant.key_binding_signature)
        for participant in restored_roster.participants
    } == persisted_signatures


def test_restarted_data_plane_reuses_one_contribution_context_across_attempts(
    monkeypatch, tmp_path
):
    path = tmp_path / "private-relay" / "state.json"
    current = _sample_context(chain_round_id=22, attempt=3)
    store = ThresholdUnmaskRelayStateStore(path)
    store.load_or_initialize()
    store.save({current["context_id"]: current})
    monkeypatch.setenv("FLCHAIN_DEPLOYMENT_MODE", "local")
    monkeypatch.setenv("FLCHAIN_THRESHOLD_UNMASK", "1")
    monkeypatch.setenv("FLCHAIN_UNMASK_RELAY_STATE_FILE", str(path))

    service = AggregatorWorkerService(min_steps=1, secure_agg_protocol="dh")
    assert set(service._threshold_contexts) == {current["context_id"]}
    workers = tuple(current["participants_by_id"])
    service._workers_by_epoch[17] = {
        worker_id: RegisteredWorker(
            worker_id=worker_id,
            epoch=17,
            capability={},
            assignment_index=index,
            declared_shard=0,
        )
        for index, worker_id in enumerate(workers)
    }
    request = worker_pb2.VectorPrepareRequest(
        worker_id="worker-a",
        task_id=801,
        epoch=17,
        shard_index=0,
        dh_public_key=current["participants_by_id"]["worker-a"]["dh_public_key"],
        vector_length=6,
        total_chunks=3,
        protocol_version=PAYLOAD_PROTOCOL_VERSION,
    )

    service.set_receipt_context(801, 22, 3, shard_index=0, task_epoch=17)
    first = service.PrepareVectorUpload(request, _DirectContext())
    assert first.ready is True

    service._receipt_context.clear()
    local_without_authority = service.PrepareVectorUpload(request, _DirectContext())
    assert local_without_authority.ready is True
    assert bytes(local_without_authority.cohort_hash) == bytes(first.cohort_hash)

    service.set_receipt_context(801, 23, 4, shard_index=0, task_epoch=17)
    retried = service.PrepareVectorUpload(request, _DirectContext())
    assert retried.ready is True
    assert bytes(retried.cohort_hash) == bytes(first.cohort_hash)
    assert dict(retried.peer_public_keys) == dict(first.peer_public_keys)


def test_prepare_threshold_unmask_replays_frozen_setup_for_current_attempt(
    monkeypatch,
):
    monkeypatch.setenv("FLCHAIN_DEPLOYMENT_MODE", "local")
    monkeypatch.setenv("FLCHAIN_THRESHOLD_UNMASK", "1")
    monkeypatch.delenv("FLCHAIN_UNMASK_RELAY_STATE_FILE", raising=False)
    service = AggregatorWorkerService(min_steps=1, secure_agg_protocol="dh")
    frozen = _sample_context(chain_round_id=22, attempt=3)
    service._threshold_contexts[frozen["context_id"]] = frozen
    service._threshold_context_by_round[frozen["round_key"]] = frozen
    service._threshold_context_by_contribution[
        tuple(frozen["round_key"][:3])
    ] = frozen
    service._workers_by_epoch[17] = {
        worker_id: RegisteredWorker(
            worker_id=worker_id,
            epoch=17,
            capability={},
            assignment_index=index,
            declared_shard=0,
        )
        for index, worker_id in enumerate(frozen["participants_by_id"])
    }
    own = frozen["participants_by_id"]["worker-a"]

    def setup_request(chain_round_id, attempt):
        return worker_pb2.PrepareThresholdUnmaskRequest(
            worker_id="worker-a",
            task_id=frozen["round_key"][0],
            epoch=frozen["round_key"][1],
            shard_index=frozen["round_key"][2],
            protocol_version=8,
            dh_public_key=own["dh_public_key"],
            identity_public_key=own["identity_public_key"],
            relay_public_key=own["relay_public_key"],
            self_mask_commitment=own["self_mask_commitment"],
            genesis_hash=frozen["genesis_hash"],
            chain_round_id=chain_round_id,
            attempt=attempt,
        )

    service.set_receipt_context(801, 23, 4, shard_index=0, task_epoch=17)
    replay = service.PrepareThresholdUnmask(
        setup_request(23, 4), _DirectContext()
    )

    assert replay.ready is True
    assert replay.context_id == frozen["context_id"]
    assert bytes(replay.cohort_hash) == bytes(frozen["cohort_hash"])
    assert replay.setup_chain_round_id == 22
    assert replay.setup_attempt == 3

    with pytest.raises(_RpcAbort) as stale:
        service.PrepareThresholdUnmask(
            setup_request(22, 3), _DirectContext()
        )

    assert stale.value.code == grpc.StatusCode.FAILED_PRECONDITION
    assert "current chain round attempt" in stale.value.details


def test_prune_threshold_contexts_requires_settlement_and_persists_before_delete(
    monkeypatch, tmp_path
):
    path = tmp_path / "private-relay" / "state.json"
    state = _sample_context()
    store = ThresholdUnmaskRelayStateStore(path)
    store.load_or_initialize()
    store.save({state["context_id"]: state})
    monkeypatch.setenv("FLCHAIN_DEPLOYMENT_MODE", "local")
    monkeypatch.setenv("FLCHAIN_THRESHOLD_UNMASK", "1")
    monkeypatch.setenv("FLCHAIN_UNMASK_RELAY_STATE_FILE", str(path))
    service = AggregatorWorkerService(min_steps=1, secure_agg_protocol="dh")

    class SettlementReader:
        outcome: bool | BaseException = False

        def is_task_epoch_settled(self, task_id, epoch):
            assert (task_id, epoch) == (801, 17)
            if isinstance(self.outcome, BaseException):
                raise self.outcome
            return self.outcome

    reader = SettlementReader()
    assert service.prune_settled_threshold_contexts(reader) == 0
    assert state["context_id"] in service._threshold_contexts
    assert state["context_id"] in (
        ThresholdUnmaskRelayStateStore(path).load_or_initialize().contexts
    )

    reader.outcome = RuntimeError("finalized chain unavailable")
    assert service.prune_settled_threshold_contexts(reader) == 0
    assert state["context_id"] in service._threshold_contexts

    live_store = service._threshold_relay_state_store
    assert live_store is not None
    original_save = live_store.save
    ordering = []

    def observed_save(contexts: Mapping[int, Mapping]):
        ordering.append("persist")
        assert state["context_id"] in service._threshold_contexts
        assert service._threshold_contexts[state["context_id"]][
            "recovered_pairwise"
        ]
        assert state["context_id"] not in contexts
        return original_save(contexts)

    monkeypatch.setattr(live_store, "save", observed_save)
    reader.outcome = True
    assert service.prune_settled_threshold_contexts(reader) == 1
    ordering.append("memory-delete-visible")
    assert ordering == ["persist", "memory-delete-visible"]
    assert state["context_id"] not in service._threshold_contexts

    restarted = AggregatorWorkerService(min_steps=1, secure_agg_protocol="dh")
    assert restarted._threshold_contexts == {}
    encoded_secret = base64.b64encode(
        state["recovered_pairwise"]["worker-c"]
    ).decode()
    assert encoded_secret not in path.read_text()


def test_settlement_prunes_partial_attempts_without_cross_task_epoch_loss(
    monkeypatch,
):
    monkeypatch.setenv("FLCHAIN_DEPLOYMENT_MODE", "local")
    monkeypatch.setenv("FLCHAIN_THRESHOLD_UNMASK", "1")
    monkeypatch.delenv("FLCHAIN_UNMASK_RELAY_STATE_FILE", raising=False)
    service = AggregatorWorkerService(
        min_steps=1, secure_agg_protocol="dh", session_retention_epochs=1
    )
    service._threshold_setup_by_round[(101, 9, 0, 3, 0)] = {"worker-a": {}}
    service._threshold_setup_by_round[(101, 9, 0, 3, 1)] = {"worker-b": {}}
    service._threshold_setup_by_round[(202, 9, 0, 7, 0)] = {"worker-c": {}}
    service._workers_by_epoch[9] = {
        "worker-a": RegisteredWorker("worker-a", 9, {}, 0, declared_shard=0)
    }

    class Reader:
        outcomes = {(101, 9): True, (202, 9): False}

        def is_task_epoch_settled(self, task_id, epoch):
            value = self.outcomes[(task_id, epoch)]
            if isinstance(value, BaseException):
                raise value
            return value

    reader = Reader()
    assert service.prune_settled_threshold_contexts(reader) == 2
    assert set(service._threshold_setup_by_round) == {(202, 9, 0, 7, 0)}
    # Task 202 still references epoch 9, so its shared registration cache is
    # retained even though another task at the same epoch settled.
    assert 9 in service._workers_by_epoch

    reader.outcomes[(202, 9)] = RuntimeError("finality unavailable")
    assert service.prune_settled_threshold_contexts(reader) == 0
    assert (202, 9, 0, 7, 0) in service._threshold_setup_by_round

    reader.outcomes[(202, 9)] = True
    assert service.prune_settled_threshold_contexts(reader) == 1
    assert service._threshold_setup_by_round == {}
    assert 9 not in service._workers_by_epoch


def test_production_threshold_setup_without_receipt_context_is_unavailable(
    monkeypatch, tmp_path
):
    genesis_hash = hashlib.sha256(b"production-genesis").digest()
    from flchain_fl.aggregator import _threshold_key_binding_digest
    substrate = pytest.importorskip("flchain_fl._substrate")
    account = substrate.Keypair.create_from_uri("//Alice")
    accounts = (bytes(account.public_key), b"b" * 32, b"c" * 32)

    class ChainReader:
        def get_task_shard_workers(self, task_id, shard_index):
            assert (task_id, shard_index) == (901, 0)
            return accounts

        def get_genesis_hash(self):
            return genesis_hash

    monkeypatch.setenv("FLCHAIN_DEPLOYMENT_MODE", "production")
    monkeypatch.setenv(
        "FLCHAIN_UNMASK_RELAY_STATE_FILE",
        str(tmp_path / "private-relay" / "state.json"),
    )
    monkeypatch.setenv(
        "FLCHAIN_AGGREGATOR_ROUND_STATE_FILE",
        str(tmp_path / "private-rounds" / "rounds.sqlite3"),
    )
    service = AggregatorWorkerService(
        min_steps=1,
        secure_agg_protocol="dh",
        state_file=str(tmp_path / "model" / "global-model.json"),
        chain_reader=ChainReader(),
        receipt_signer=_ReceiptSigner(),
    )
    service._workers_by_epoch[19] = {
        "worker-a": RegisteredWorker(
            worker_id="worker-a",
            epoch=19,
            capability={},
            assignment_index=0,
            chain_pubkey=accounts[0],
            declared_shard=0,
        )
    }
    request = worker_pb2.PrepareThresholdUnmaskRequest(
        worker_id="worker-a",
        task_id=901,
        epoch=19,
        shard_index=0,
        protocol_version=8,
        dh_public_key=b"d" * 32,
        identity_public_key=b"i" * 32,
        relay_public_key=b"r" * 32,
        self_mask_commitment=b"s" * 32,
        genesis_hash=genesis_hash,
        chain_round_id=7,
        attempt=2,
    )

    request.key_binding_signature = bytes(account.sign(_threshold_key_binding_digest(request)))
    with pytest.raises(_RpcAbort) as unavailable:
        service.PrepareThresholdUnmask(request, _DirectContext())

    assert unavailable.value.code == grpc.StatusCode.UNAVAILABLE
    assert "current finalized chain round attempt" in unavailable.value.details


def test_relay_state_rejects_all_zero_public_keys(tmp_path):
    import copy
    from flchain_fl.threshold_unmask_relay_state import (
        ThresholdUnmaskRelayStateError,
        ThresholdUnmaskRelayStateStore,
    )

    store_dir = tmp_path / "relay"
    store_dir.mkdir(mode=0o700)
    store = ThresholdUnmaskRelayStateStore(store_dir / "state.json")
    store.load_or_initialize()

    base_state = _sample_context()
    for field in ("dh_public_key", "identity_public_key"):
        mutated = copy.deepcopy(base_state)
        mutated["participants"][0][field] = b"\x00" * 32
        mutated["participants_by_id"][mutated["participants"][0]["worker_id"]][
            field
        ] = b"\x00" * 32
        with pytest.raises(ThresholdUnmaskRelayStateError, match="all-zero"):
            store.save({mutated["context_id"]: mutated})


def test_relay_state_save_decodes_document_once(tmp_path, monkeypatch):
    from flchain_fl.threshold_unmask_relay_state import ThresholdUnmaskRelayStateStore

    store_dir = tmp_path / "relay-once"
    store_dir.mkdir(mode=0o700)
    store = ThresholdUnmaskRelayStateStore(store_dir / "state.json")
    store.load_or_initialize()

    calls = 0
    original = store._decode_document

    def counting_decode(doc):
        nonlocal calls
        calls += 1
        return original(doc)

    monkeypatch.setattr(store, "_decode_document", counting_decode)
    state = _sample_context()
    assert store.save({state["context_id"]: state}) is True
    assert calls == 1
