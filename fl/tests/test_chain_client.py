import hashlib
import threading
from dataclasses import FrozenInstanceError
from types import MappingProxyType, SimpleNamespace

import pytest
from flchain_fl import audit_reveal_v5
from flchain_fl.audit_committee import audit_key
from flchain_fl.chain_client import (
    REWARD_POT_ACCOUNT_ID_HEX,
    AuditExecutionPolicy,
    AuditPruneSnapshot,
    AuditRevealContext,
    AuditRevealContextError,
    InMemoryChainClient,
    SubstrateRPCClient,
    _bounded_vec,
    _encode_vrf_output,
    _validate_signer_uri,
    default_task_params_id,
    _verification_profile_value,
)
from flchain_fl.pott import derive_audit_steps


def test_spec33_resolve_audit_never_falls_back_to_plaintext_vote():
    client = object.__new__(SubstrateRPCClient)
    client._audit_key = lambda *args: b"k" * 32
    client.audit_vote_deadline = lambda key: None
    client.audit_vote_commit_deadline = lambda key: None
    client.audit_committee = lambda key: []

    with pytest.raises(RuntimeError, match="audit remains pending"):
        client.resolve_audit(
            task_id=1,
            worker="5Worker",
            epoch=2,
            shard_index=0,
            passed=True,
            audit_score_bps=10_000,
        )


def test_task_sketch_config_is_read_from_one_finalized_task_snapshot():
    client = object.__new__(SubstrateRPCClient)
    finalized_hash = "0x" + "42" * 32
    queries = []
    client._get_finalized_head_hash = lambda: finalized_hash

    def query(module, storage, params, block_hash=None):
        queries.append((module, storage, params, block_hash))
        return {
            "verification_profile": {"V2Sketch": None},
            "sketch_config": {
                "Some": {
                    "quantization_bits": 24,
                    "max_l2_norm_quantized": 10 * (1 << 24),
                    "sketch_dim": 128,
                    "opened_coords_per_round": 256,
                    "params_id": list(b"p" * 32),
                    "min_worker_stake": 1_000,
                }
            },
        }

    client._query_value = query

    assert client.get_task_sketch_config(7) == {
        "quantization_bits": 24,
        "max_l2_norm_quantized": 10 * (1 << 24),
        "sketch_dim": 128,
        "opened_coords_per_round": 256,
        "params_id": b"p" * 32,
        "min_worker_stake": 1_000,
    }
    assert queries == [
        ("TaskRegistry", "Tasks", [7], finalized_hash),
    ]


def test_spec33_resolve_audit_does_not_reveal_during_commit_phase():
    class _Keypair:
        public_key = b"v" * 32
        private_key = b"s" * 64

    client = object.__new__(SubstrateRPCClient)
    client._audit_key = lambda *args: b"k" * 32
    client.audit_vote_deadline = lambda key: 20
    client.audit_vote_commit_deadline = lambda key: 10
    client.audit_committee = lambda key: ["verifier"]
    client.audit_execution_policy = lambda *args: {"policy_id": 0}
    client._committee_keypairs = lambda uris: [_Keypair()]
    client._account_pubkey_bytes = lambda account: b"v" * 32
    client.get_block_number = lambda: 5
    commits = []
    reveals = []
    client.commit_audit_vote = lambda *args, **kwargs: commits.append(args) or "commit"
    client.reveal_audit_vote = lambda *args, **kwargs: reveals.append(args) or "reveal"
    client.close_audit_vote = lambda *args, **kwargs: "close"

    assert (
        client.resolve_audit(
            task_id=1,
            worker="5Worker",
            epoch=2,
            shard_index=0,
            passed=True,
            audit_score_bps=10_000,
        )
        == "commit"
    )
    assert len(commits) == 1
    assert reveals == []

    client.get_block_number = lambda: 10
    assert (
        client.resolve_audit(
            task_id=1,
            worker="5Worker",
            epoch=2,
            shard_index=0,
            passed=True,
            audit_score_bps=10_000,
        )
        == "reveal"
    )
    assert len(commits) == 1
    assert len(reveals) == 1


def test_retry_audit_committee_composes_permissionless_call_18():
    calls = []

    class _Substrate:
        def compose_call(self, **kwargs):
            calls.append(kwargs)
            return "call-18"

    client = object.__new__(SubstrateRPCClient)
    client._substrate = _Substrate()
    client._signer = object()
    client._resolve_account_id = lambda worker: f"resolved:{worker}"
    client._submit_call = lambda call, keypair=None: f"submitted:{call}"

    assert client.retry_audit_committee(7, "5Worker", 9, 2) == "submitted:call-18"
    assert calls == [
        {
            "call_module": "FlPow",
            "call_function": "retry_audit_committee",
            "call_params": {
                "task_id": 7,
                "worker": "resolved:5Worker",
                "epoch": 9,
                "shard_index": 2,
            },
        }
    ]


def test_audit_vote_commit_reads_this_signers_exact_storage_value():
    queries = []
    client = object.__new__(SubstrateRPCClient)
    client._signer = SimpleNamespace(ss58_address="5Verifier")

    def query(module, storage, params):
        queries.append((module, storage, params))
        return "0x" + ("ab" * 32)

    client._query_value = query

    assert client.audit_vote_commit(b"k" * 32) == bytes.fromhex("ab" * 32)
    assert queries == [
        (
            "FlPow",
            "AuditVoteCommits",
            ["0x" + (b"k" * 32).hex(), "5Verifier"],
        )
    ]


def test_task_epoch_settlement_query_uses_task_scoped_marker():
    calls = []
    client = object.__new__(SubstrateRPCClient)
    client._get_finalized_head_hash = lambda: "0x" + ("ab" * 32)
    client._query_value = lambda module, storage, keys, **kwargs: (
        calls.append((module, storage, keys, kwargs)) or True
    )

    assert client.is_task_epoch_settled(7, 9) is True
    assert calls == [
        (
            "Rewards",
            "TaskSettledEpochs",
            [7, 9],
            {"block_hash": "0x" + ("ab" * 32)},
        )
    ]


@pytest.mark.parametrize("protocol_version", [6, 7])
def test_submit_round_challenge_encodes_protocol_6_completion_evidence(
    protocol_version,
):
    # Protocol 7 keeps the protocol-6 completion meaning, so a receipt
    # journaled before the upgrade stays submittable (runtime accepts 6 | 7).
    calls = []

    class _Substrate:
        def compose_call(self, **kwargs):
            calls.append(kwargs)
            return "completion-challenge"

    client = object.__new__(SubstrateRPCClient)
    client._substrate = _Substrate()
    client._signer = object()
    client._resolve_account_id = lambda worker: f"resolved:{worker}"
    client._submit_call = lambda call, keypair=None: f"submitted:{call}"
    payload_root = bytes(range(32))
    masked_payload_hash = b"m" * 32
    signature = b"s" * 64

    result = client.submit_round_challenge(
        7,
        {
            "SelectiveOmissionV3": {
                "worker": "5Worker",
                "protocol_version": protocol_version,
                "payload_root": payload_root,
                "chunk_index": (1 << 32) - 1,
                "chunk_hash": masked_payload_hash,
                "signature": signature,
            }
        },
        shard_index=2,
    )

    assert result == "submitted:completion-challenge"
    assert calls == [
        {
            "call_module": "Aggregation",
            "call_function": "submit_round_challenge_shard",
            "call_params": {
                "task_id": 7,
                "evidence": {
                    "SelectiveOmissionV3": {
                        "worker": "resolved:5Worker",
                        "protocol_version": protocol_version,
                        "payload_root": list(payload_root),
                        "chunk_index": (1 << 32) - 1,
                        "chunk_hash": list(masked_payload_hash),
                        "signature": list(signature),
                    }
                },
                "shard_index": 2,
            },
        }
    ]


def _protocol_6_completion_evidence():
    return {
        "SelectiveOmissionV3": {
            "worker": "5WorkerAddressThatIsLongEnoughForResolution",
            "protocol_version": 8,
            "payload_root": b"p" * 32,
            "chunk_index": (1 << 32) - 1,
            "chunk_hash": b"h" * 32,
            "signature": b"s" * 64,
        }
    }


def _validation_only_challenge_client():
    client = object.__new__(SubstrateRPCClient)
    client._resolve_account_id = lambda worker: worker
    return client


@pytest.mark.parametrize(
    ("field", "invalid"),
    [
        ("protocol_version", True),
        ("protocol_version", 6.0),
        ("protocol_version", "6"),
        ("protocol_version", 5),
        ("protocol_version", 9),
        ("chunk_index", True),
        ("chunk_index", float((1 << 32) - 1)),
        ("chunk_index", str((1 << 32) - 1)),
        ("chunk_index", 0),
    ],
)
def test_protocol_6_completion_evidence_rejects_noncanonical_numbers(field, invalid):
    evidence = _protocol_6_completion_evidence()
    evidence["SelectiveOmissionV3"][field] = invalid

    with pytest.raises((TypeError, ValueError)):
        _validation_only_challenge_client().submit_round_challenge(7, evidence)


@pytest.mark.parametrize(
    ("field", "invalid"),
    [
        ("payload_root", "0x" + "70" * 32),
        ("payload_root", b"p" * 31),
        ("chunk_hash", [0x68] * 32),
        ("chunk_hash", b"h" * 33),
        ("signature", "0x" + "73" * 64),
        ("signature", b"s" * 63),
        ("signature", b"s" * 65),
    ],
)
def test_protocol_6_completion_evidence_rejects_noncanonical_bytes(field, invalid):
    evidence = _protocol_6_completion_evidence()
    evidence["SelectiveOmissionV3"][field] = invalid

    with pytest.raises((TypeError, ValueError)):
        _validation_only_challenge_client().submit_round_challenge(7, evidence)


def test_protocol_6_completion_evidence_requires_exact_payload_fields():
    missing = _protocol_6_completion_evidence()
    del missing["SelectiveOmissionV3"]["signature"]
    with pytest.raises(ValueError, match="missing=.*signature"):
        _validation_only_challenge_client().submit_round_challenge(7, missing)

    extra = _protocol_6_completion_evidence()
    extra["SelectiveOmissionV3"]["scope"] = 0
    with pytest.raises(ValueError, match="extra=.*scope"):
        _validation_only_challenge_client().submit_round_challenge(7, extra)

    extra_variant = _protocol_6_completion_evidence()
    extra_variant["SelectiveOmission"] = {}
    with pytest.raises(ValueError, match="exactly one enum variant"):
        _validation_only_challenge_client().submit_round_challenge(7, extra_variant)


def test_protocol_6_completion_receipt_digest_matches_rust_golden():
    from flchain_fl.receipts import SCOPE_CHUNK, receipt_digest_v3

    assert (
        receipt_digest_v3(
            6,
            bytes(range(32)),
            0x0102030405060708,
            0x090A,
            0x0B0C0D0E,
            0x0F101112,
            SCOPE_CHUNK,
            bytes(range(32, 64)),
            (1 << 32) - 1,
            b"\x5a" * 32,
        ).hex()
        == "fa1744e74ccf1a28734a24536ff1a1e5de6d8a7dabf31b073fecadbdf8577224"
    )


def test_payload_v4_in_memory_lookup_is_exact_and_assignment_none_is_distinct():
    client = InMemoryChainClient()
    client.create_task(7, "0x" + "11" * 32)
    worker = b"w" * 32
    wanted = {
        "worker": worker,
        "epoch": 9,
        "shard_index": 2,
        "update_root": b"u" * 32,
        "vector_meta": {"payload_root": b"p" * 32},
    }
    client.tasks[7].submissions.extend(
        [
            {**wanted, "epoch": 8},
            {**wanted, "shard_index": 1},
            wanted,
        ]
    )

    assert client.get_vector_commitment(7, worker, 9, 2) == wanted
    assert client.get_vector_commitment(7, b"x" * 32, 9, 2) is None
    assert client.get_task_shard_workers(7, 2) is None

    client.task_assignments[7] = []
    assert client.get_task_shard_workers(7, 2) == set()
    client.task_assignments[7] = [
        {"worker_id": worker, "shard_index": 2},
        {"worker_id": b"z" * 32, "shard_index": 1},
    ]
    assert client.get_task_shard_workers(7, 2) == {worker}


def test_payload_v4_substrate_lookup_queries_verified_storage_and_assignments():
    client = object.__new__(SubstrateRPCClient)
    worker = b"w" * 32
    finalized_hash = "0x" + "44" * 32
    queries = []
    snapshots = []

    def finalized_head():
        snapshots.append(finalized_hash)
        return finalized_hash

    def query(module, storage, params, *, block_hash=None):
        queries.append((module, storage, params, block_hash))
        if storage == "VerifiedCommitments":
            return [
                {
                    "worker": "0x" + worker.hex(),
                    "epoch": 9,
                    "shard_index": 2,
                    "update_root": "0x" + "aa" * 32,
                }
            ]
        if storage == "TaskAssignments":
            return [
                {"worker_id": "0x" + worker.hex(), "shard_index": 2},
                {"worker_id": "0x" + "bb" * 32, "shard_index": 1},
            ]
        raise AssertionError(storage)

    client._get_finalized_head_hash = finalized_head
    client._query_value = query
    record = client.get_vector_commitment(7, worker, 9, 2)

    assert record is not None
    assert record["update_root"] == "0x" + "aa" * 32
    assert client.get_task_shard_workers(7, 2) == {worker}
    assert queries == [
        ("FlPow", "VerifiedCommitments", [7], finalized_hash),
        ("TaskRegistry", "TaskAssignments", [7], finalized_hash),
    ]
    assert snapshots == [finalized_hash, finalized_hash]


def test_payload_v4_unfinalized_best_head_commitment_is_not_resolved():
    client = object.__new__(SubstrateRPCClient)
    worker = b"w" * 32
    finalized_hash = "0x" + "55" * 32
    best_only = {
        "worker": "0x" + worker.hex(),
        "epoch": 9,
        "shard_index": 2,
        "update_root": "0x" + "aa" * 32,
    }
    queries = []

    client._get_finalized_head_hash = lambda: finalized_hash

    def query(module, storage, params, *, block_hash=None):
        queries.append((module, storage, params, block_hash))
        # This record exists at best head only. An unpinned query would expose
        # it, while the finalized snapshot correctly returns no authorization.
        return [best_only] if block_hash is None else []

    client._query_value = query

    assert client.get_vector_commitment(7, worker, 9, 2) is None
    assert queries == [
        ("FlPow", "VerifiedCommitments", [7], finalized_hash),
    ]


def test_threshold_unmask_plan_is_read_from_one_finalized_snapshot():
    client = object.__new__(SubstrateRPCClient)
    finalized_hash = "0x" + "66" * 32
    queries = []
    client._get_finalized_head_hash = lambda: finalized_hash

    def query(module, storage, params, *, block_hash=None):
        queries.append((module, storage, params, block_hash))
        if storage == "Rounds":
            return {
                "round_id": 12,
                "attempt": 3,
                "phase": "OpeningsVerified",
            }
        if storage == "RoundParticipants":
            return ["5Bob", "5Alice"]
        raise AssertionError(storage)

    client._query_value = query
    plan = client.get_finalized_threshold_unmask_plan(
        7,
        shard_index=2,
        round_id=12,
        attempt=3,
    )

    assert plan is not None
    assert plan["survivors"] == ["5Alice", "5Bob"]
    assert plan["finality_reference"] == bytes.fromhex("66" * 32)
    assert queries == [
        ("Aggregation", "Rounds", [7, 2], finalized_hash),
        ("Aggregation", "RoundParticipants", [7, 2], finalized_hash),
    ]


def test_threshold_unmask_plan_historical_reference_is_verified_and_pinned():
    client = object.__new__(SubstrateRPCClient)
    current_hash = "0x" + "99" * 32
    historical_hash = "0x" + "66" * 32
    queries = []
    block_number_reads = []
    canonical_reads = []

    class _Substrate:
        def get_block_number(self, block_hash):
            block_number_reads.append(block_hash)
            return {current_hash: 20, historical_hash: 12}[block_hash]

        def get_block_hash(self, block_number):
            canonical_reads.append(block_number)
            assert block_number == 12
            return historical_hash

    client._substrate = _Substrate()
    client._retry_rpc = lambda _label, operation: operation()
    client._get_finalized_head_hash = lambda: current_hash

    def query(module, storage, params, *, block_hash=None):
        queries.append((module, storage, params, block_hash))
        assert block_hash == historical_hash
        if storage == "Rounds":
            return {"round_id": 12, "attempt": 3, "phase": "Finalized"}
        if storage == "RoundParticipants":
            return ["5Bob", "5Alice"]
        raise AssertionError(storage)

    client._query_value = query
    plan = client.get_finalized_threshold_unmask_plan(
        7,
        shard_index=2,
        round_id=12,
        attempt=3,
        finality_reference=bytes.fromhex("66" * 32),
    )

    assert plan == {
        "survivors": ["5Alice", "5Bob"],
        "finality_reference": bytes.fromhex("66" * 32),
    }
    assert block_number_reads == [current_hash, historical_hash]
    assert canonical_reads == [12]
    assert queries == [
        ("Aggregation", "Rounds", [7, 2], historical_hash),
        ("Aggregation", "RoundParticipants", [7, 2], historical_hash),
    ]


def test_threshold_unmask_plan_rejects_noncanonical_historical_reference():
    client = object.__new__(SubstrateRPCClient)
    current_hash = "0x" + "99" * 32

    class _Substrate:
        def get_block_number(self, block_hash):
            return 20 if block_hash == current_hash else 12

        def get_block_hash(self, block_number):
            assert block_number == 12
            return "0x" + "77" * 32

    client._substrate = _Substrate()
    client._retry_rpc = lambda _label, operation: operation()
    client._get_finalized_head_hash = lambda: current_hash
    client._query_value = lambda *_args, **_kwargs: pytest.fail(
        "an unverified historical state must never be queried"
    )

    with pytest.raises(ConnectionError, match="not a canonical ancestor"):
        client.get_finalized_threshold_unmask_plan(
            7,
            shard_index=2,
            round_id=12,
            attempt=3,
            finality_reference=bytes.fromhex("66" * 32),
        )


@pytest.mark.parametrize("historical_number", [None, 21])
def test_threshold_unmask_plan_rejects_unverifiable_or_unfinalized_reference(
    historical_number,
):
    client = object.__new__(SubstrateRPCClient)
    current_hash = "0x" + "99" * 32

    class _Substrate:
        def get_block_number(self, block_hash):
            return 20 if block_hash == current_hash else historical_number

        def get_block_hash(self, _block_number):
            pytest.fail("an unknown or unfinalized reference has no canonical read")

    client._substrate = _Substrate()
    client._retry_rpc = lambda _label, operation: operation()
    client._get_finalized_head_hash = lambda: current_hash

    with pytest.raises(ConnectionError, match="could not be verified"):
        client.get_finalized_threshold_unmask_plan(
            7,
            shard_index=2,
            round_id=12,
            attempt=3,
            finality_reference=bytes.fromhex("66" * 32),
        )


def test_in_memory_threshold_unmask_plan_reference_is_deterministic_and_strict():
    client = InMemoryChainClient()
    client.rounds[(7, 2)] = {
        "round_id": 12,
        "attempt": 3,
        "phase": "OpeningsVerified",
        "participants": ["5Bob", "5Alice"],
    }

    plan = client.get_finalized_threshold_unmask_plan(
        7, shard_index=2, round_id=12, attempt=3
    )
    assert plan is not None
    assert (
        client.get_finalized_threshold_unmask_plan(
            7,
            shard_index=2,
            round_id=12,
            attempt=3,
            finality_reference=plan["finality_reference"],
        )
        == plan
    )

    with pytest.raises(ConnectionError, match="not available"):
        client.get_finalized_threshold_unmask_plan(
            7,
            shard_index=2,
            round_id=12,
            attempt=3,
            finality_reference=b"x" * 32,
        )


def test_finalized_round_is_pinned_to_one_grandpa_head():
    client = object.__new__(SubstrateRPCClient)
    finalized_hash = "0x" + "67" * 32
    client._get_finalized_head_hash = lambda: finalized_hash
    queries = []

    def query(module, storage, params, *, block_hash=None):
        queries.append((module, storage, params, block_hash))
        return {"round_id": 4, "attempt": 2, "phase": "SeedFinalized"}

    client._query_value = query
    state = client.get_finalized_round(7, shard_index=3)

    assert state == {
        "round_id": 4,
        "attempt": 2,
        "phase": "SeedFinalized",
        "finalized_head": finalized_hash,
    }
    assert queries == [
        ("Aggregation", "Rounds", [7, 3], finalized_hash),
    ]


def test_finalized_round_outcome_is_pinned_to_one_grandpa_head():
    client = object.__new__(SubstrateRPCClient)
    finalized_hash = "0x" + "68" * 32
    client._get_finalized_head_hash = lambda: finalized_hash
    queries = []

    def query(module, storage, params, *, block_hash=None):
        queries.append((module, storage, params, block_hash))
        return {
            "round_id": 4,
            "shard_index": 3,
            "attempt": 2,
            "phase": "Settled",
            "leader": "5Alice",
            "task_epoch": 9,
        }

    client._query_value = query
    outcome = client.get_finalized_round_outcome(7, 4, shard_index=3)

    assert outcome == {
        "round_id": 4,
        "shard_index": 3,
        "attempt": 2,
        "phase": "Settled",
        "leader": "5Alice",
        "task_epoch": 9,
        "finalized_head": finalized_hash,
    }
    assert queries == [
        ("Aggregation", "RoundOutcomes", [7, 3, 4], finalized_hash),
    ]


def test_finalized_task_epoch_is_pinned_and_strict():
    client = object.__new__(SubstrateRPCClient)
    finalized_hash = "0x" + "69" * 32
    client._get_finalized_head_hash = lambda: finalized_hash
    queries = []

    def query(module, storage, params, *, block_hash=None):
        queries.append((module, storage, params, block_hash))
        return {"epoch": 9}

    client._query_value = query
    assert client.get_finalized_task_epoch(7) == 9
    assert queries == [
        ("TaskRegistry", "Tasks", [7], finalized_hash),
    ]

    client._query_value = lambda *_args, **_kwargs: {"epoch": "9"}
    with pytest.raises(ConnectionError, match="epoch is malformed"):
        client.get_finalized_task_epoch(7)


def test_receipt_authority_uses_one_head_and_archived_terminal_epoch():
    client = object.__new__(SubstrateRPCClient)
    finalized_hash = "0x" + "70" * 32
    client._get_finalized_head_hash = lambda: finalized_hash
    queries = []

    def query(module, storage, params, *, block_hash=None):
        queries.append((module, storage, params, block_hash))
        if storage == "Rounds":
            return {
                "round_id": 4,
                "attempt": 2,
                "phase": "Finalized",
                "leader": "leader-a",
            }
        if storage == "RoundOutcomes":
            return {
                "round_id": 4,
                "shard_index": 3,
                "attempt": 2,
                "task_epoch": 9,
                "phase": "Finalized",
                "leader": "leader-a",
            }
        raise AssertionError("terminal authority must not read Tasks.epoch")

    client._query_value = query
    authority = client.get_finalized_receipt_authority(7, shard_index=3)
    assert authority["task_epoch"] == 9
    assert authority["finalized_head"] == finalized_hash
    assert all(item[3] == finalized_hash for item in queries)
    assert [item[1] for item in queries] == ["Rounds", "RoundOutcomes"]


@pytest.mark.parametrize(
    "outcome",
    [
        None,
        {
            "round_id": 4,
            "shard_index": 3,
            "attempt": 1,
            "task_epoch": 9,
            "phase": "Settled",
            "leader": "leader-a",
        },
    ],
)
def test_terminal_receipt_authority_without_matching_outcome_fails_closed(outcome):
    client = object.__new__(SubstrateRPCClient)
    client._get_finalized_head_hash = lambda: "0x" + "71" * 32

    def query(_module, storage, _params, *, block_hash=None):
        if storage == "Rounds":
            return {
                "round_id": 4,
                "attempt": 2,
                "phase": "Settled",
                "leader": "leader-a",
            }
        if storage == "RoundOutcomes":
            return outcome
        raise AssertionError("terminal authority must not fall back to Tasks.epoch")

    client._query_value = query
    with pytest.raises(ConnectionError, match="outcome|contradicts"):
        client.get_finalized_receipt_authority(7, shard_index=3)


def test_live_receipt_authority_uses_same_head_task_epoch():
    client = object.__new__(SubstrateRPCClient)
    finalized_hash = "0x" + "72" * 32
    client._get_finalized_head_hash = lambda: finalized_hash
    queries = []

    def query(module, storage, params, *, block_hash=None):
        queries.append((module, storage, params, block_hash))
        if storage == "Rounds":
            return {
                "round_id": 5,
                "attempt": 3,
                "phase": "SeedFinalized",
                "leader": "leader-b",
            }
        if storage == "Tasks":
            return {"epoch": 10}
        raise AssertionError(storage)

    client._query_value = query
    authority = client.get_finalized_receipt_authority(7, shard_index=3)
    assert authority["task_epoch"] == 10
    assert all(item[3] == finalized_hash for item in queries)
    assert [item[1] for item in queries] == ["Rounds", "Tasks"]


def test_archived_receipt_authority_uses_requested_outcome_at_same_head():
    client = object.__new__(SubstrateRPCClient)
    finalized_hash = "0x" + "73" * 32
    client._get_finalized_head_hash = lambda: finalized_hash
    queries = []

    def query(module, storage, params, *, block_hash=None):
        queries.append((module, storage, params, block_hash))
        if storage == "Rounds":
            return {
                "round_id": 6,
                "attempt": 1,
                "phase": "Open",
                "leader": "leader-new",
            }
        if storage == "RoundOutcomes":
            assert params == [7, 3, 5]
            return {
                "round_id": 5,
                "shard_index": 3,
                "attempt": 4,
                "phase": "Settled",
                "leader": "leader-old",
                "task_epoch": 9,
            }
        raise AssertionError(storage)

    client._query_value = query
    authority = client.get_finalized_receipt_authority(7, shard_index=3, round_id=5)
    assert authority["round_id"] == 5
    assert authority["attempt"] == 4
    assert authority["task_epoch"] == 9
    assert authority["authority_source"] == "archived"
    assert all(item[3] == finalized_hash for item in queries)


def test_threshold_unmask_plan_rejects_unfinalized_or_wrong_attempt_state():
    client = object.__new__(SubstrateRPCClient)
    finalized_hash = "0x" + "77" * 32
    client._get_finalized_head_hash = lambda: finalized_hash
    participant_reads = []

    def query(module, storage, params, *, block_hash=None):
        assert block_hash == finalized_hash
        if storage == "Rounds":
            return {"round_id": 12, "attempt": 4, "phase": "SeedFinalized"}
        participant_reads.append((module, storage, params))
        return ["5Alice"]

    client._query_value = query
    assert (
        client.get_finalized_threshold_unmask_plan(
            7,
            shard_index=2,
            round_id=12,
            attempt=3,
        )
        is None
    )
    assert participant_reads == []


def test_payload_v4_substrate_submit_waits_for_finalized_exact_key():
    client = object.__new__(SubstrateRPCClient)
    worker = b"w" * 32
    events = []
    composed = []

    class _Substrate:
        def compose_call(self, **kwargs):
            composed.append(kwargs)
            return "submit-call"

    client._substrate = _Substrate()
    client._signer = SimpleNamespace(public_key=worker)
    client._commitment_payload = lambda task_id, payload: {
        "task_id": task_id,
        "epoch": payload["epoch"],
    }
    client._submit_call = lambda call, keypair=None: (
        events.append(("included", call, keypair)) or "0xextrinsic"
    )

    def wait(task_id, *, worker_identity, epoch, shard_index):
        events.append(
            (
                "finalized",
                task_id,
                worker_identity,
                epoch,
                shard_index,
            )
        )
        return {"worker": worker, "epoch": epoch, "shard_index": shard_index}

    client._wait_for_finalized_vector_commitment = wait

    assert client.submit_commitment(7, {"epoch": 9, "shard_index": 2}) == "0xextrinsic"
    assert composed == [
        {
            "call_module": "FlPow",
            "call_function": "submit_commitment",
            "call_params": {"commitment": {"task_id": 7, "epoch": 9}},
        }
    ]
    assert events == [
        ("included", "submit-call", client._signer),
        ("finalized", 7, worker, 9, 2),
    ]


def test_payload_v4_finalization_timeout_is_temporarily_unverifiable():
    client = object.__new__(SubstrateRPCClient)
    client._sleep = lambda _seconds: None
    client.get_vector_commitment = lambda *args: None

    with pytest.raises(ConnectionError, match="not yet verifiable"):
        client._wait_for_finalized_vector_commitment(
            7,
            worker_identity=b"w" * 32,
            epoch=9,
            shard_index=2,
            timeout=0,
            interval=0,
        )


def test_payload_v4_duplicate_verified_commitment_fails_closed():
    client = InMemoryChainClient()
    client.create_task(7, "0x" + "11" * 32)
    record = {"worker": b"w" * 32, "epoch": 9, "shard_index": 2}
    client.tasks[7].submissions.extend([record, dict(record)])

    with pytest.raises(RuntimeError, match="multiple verified commitments"):
        client.get_vector_commitment(7, b"w" * 32, 9, 2)


def test_reward_maturity_and_claim_calls_use_bounded_public_interfaces():
    composed = []
    submitted = []

    class _Substrate:
        def compose_call(self, **kwargs):
            composed.append(kwargs)
            return kwargs["call_function"]

    client = object.__new__(SubstrateRPCClient)
    client._substrate = _Substrate()
    client._signer = object()
    client._submit_call = lambda call, keypair=None: (
        submitted.append((call, keypair)) or f"submitted:{call}"
    )

    assert client.mature_rewards(max_items=17) == "submitted:mature_rewards"
    assert client.claim_rewards(250) == "submitted:claim_rewards"
    assert composed == [
        {
            "call_module": "Rewards",
            "call_function": "mature_rewards",
            "call_params": {"max_items": 17},
        },
        {
            "call_module": "Rewards",
            "call_function": "claim_rewards",
            "call_params": {"amount": 250},
        },
    ]
    assert submitted == [
        ("mature_rewards", client._signer),
        ("claim_rewards", client._signer),
    ]

    for invalid in (0, -1, 1 << 32):
        with pytest.raises(ValueError, match="max_items"):
            client.mature_rewards(invalid)
    for invalid in (0, -1, 1 << 128):
        with pytest.raises(ValueError, match="amount"):
            client.claim_rewards(invalid)


def test_task_completion_calls_and_request_query_use_spec34_interfaces():
    composed = []
    submitted = []
    queries = []

    class _Substrate:
        def compose_call(self, **kwargs):
            composed.append(kwargs)
            return kwargs["call_function"]

    client = object.__new__(SubstrateRPCClient)
    client._substrate = _Substrate()
    client._signer = object()
    client._submit_call = lambda call, keypair=None: (
        submitted.append((call, keypair)) or f"submitted:{call}"
    )

    def query(module, storage, params=None):
        queries.append((module, storage, params))
        return {"requested_at": 100, "complete_after": 1_500, "drain_epoch": 7}

    client._query_value = query

    assert client.request_task_completion(9) == "submitted:request_task_completion"
    assert client.complete_task(9) == "submitted:complete_task"
    assert client.get_task_completion_request(9) == {
        "requested_at": 100,
        "complete_after": 1_500,
        "drain_epoch": 7,
    }
    assert composed == [
        {
            "call_module": "TaskRegistry",
            "call_function": "request_task_completion",
            "call_params": {"task_id": 9},
        },
        {
            "call_module": "TaskRegistry",
            "call_function": "complete_task",
            "call_params": {"task_id": 9},
        },
    ]
    assert submitted == [
        ("request_task_completion", client._signer),
        ("complete_task", client._signer),
    ]
    assert queries == [("TaskRegistry", "TaskCompletionRequests", [9])]


def test_task_completion_request_query_handles_absent_and_malformed_values():
    client = object.__new__(SubstrateRPCClient)
    client._query_value = lambda *_args, **_kwargs: None
    assert client.get_task_completion_request(1) is None

    client._query_value = lambda *_args, **_kwargs: ["not", "a", "struct"]
    with pytest.raises(ConnectionError, match="unexpected non-object"):
        client.get_task_completion_request(1)

    client._query_value = lambda *_args, **_kwargs: {"requested_at": 1}
    with pytest.raises(ConnectionError, match="malformed data"):
        client.get_task_completion_request(1)


def test_reward_queries_split_claimable_pending_and_keep_compatibility_alias():
    queries = []
    values = {
        "ClaimableRewards": 125,
        "PendingRewardBalances": 75,
        "MaturityCursor": 9,
        "NextRewardId": 12,
        "PendingRewards": {
            "account": "resolved:alice",
            "amount": 25,
            "unlock_at": 101,
            "epoch": 4,
        },
    }
    client = object.__new__(SubstrateRPCClient)
    client._resolve_account_id = lambda account: f"resolved:{account}"

    def query(module, storage, params=None):
        queries.append((module, storage, params))
        return values[storage]

    client._query_value = query

    assert client.get_claimable_reward_balance("alice") == 125
    assert client.get_pending_reward_balance("alice") == 75
    assert client.get_reward_balance("alice") == 125
    assert client.get_reward_maturity_cursor() == 9
    assert client.get_next_reward_id() == 12
    assert client.get_pending_reward(9) == values["PendingRewards"]
    assert queries == [
        ("Rewards", "ClaimableRewards", ["resolved:alice"]),
        ("Rewards", "PendingRewardBalances", ["resolved:alice"]),
        ("Rewards", "ClaimableRewards", ["resolved:alice"]),
        ("Rewards", "MaturityCursor", None),
        ("Rewards", "NextRewardId", None),
        ("Rewards", "PendingRewards", [9]),
    ]


def test_pending_reward_query_rejects_malformed_scale_value():
    client = object.__new__(SubstrateRPCClient)
    client._query_value = lambda *_args, **_kwargs: ["not", "a", "struct"]

    with pytest.raises(ConnectionError, match="unexpected non-object"):
        client.get_pending_reward(0)
    with pytest.raises(ValueError, match="reward_id"):
        client.get_pending_reward(-1)


def test_reward_solvency_queries_use_global_liabilities_and_sovereign_account():
    queries = []
    values = {
        ("Rewards", "TotalEpochPoolLiability"): 40,
        ("Rewards", "TotalRewardLiability"): 60,
        ("Rewards", "TotalRewardsClaimed"): 70,
        ("Rewards", "TotalRewardsBurned"): 30,
        ("System", "Account"): {"data": {"free": 125}},
    }
    client = object.__new__(SubstrateRPCClient)

    def query(module, storage, params=None):
        queries.append((module, storage, params))
        return values[(module, storage)]

    client._query_value = query

    assert client.get_reward_liabilities() == {
        "epoch_pool": 40,
        "pending_and_claimable": 60,
        "total": 100,
    }
    assert client.get_reward_pot_balance() == 125
    assert client.get_reward_accounting_totals() == {"claimed": 70, "burned": 30}
    assert ("System", "Account", [REWARD_POT_ACCOUNT_ID_HEX]) in queries
    assert bytes.fromhex(REWARD_POT_ACCOUNT_ID_HEX.removeprefix("0x")) == (
        b"modl" + b"fl/rewar" + bytes(20)
    )


def test_bounded_vec_helpers_wrap_inner_sequence():
    assert _bounded_vec([1, 2, 3]) == [[1, 2, 3]]


def test_encode_vrf_output_uses_real_vrf_pre_output_shape():
    encoded = _encode_vrf_output(
        {
            "pre_output": "11" * 32,
            "proof": "22" * 64,
            "output": "33" * 32,
        }
    )

    assert encoded["pre_output"] == [0x11] * 32
    assert encoded["proof"] == [0x22] * 64


def test_default_task_params_id_is_deterministic_and_task_scoped():
    model_hash = "11" * 32

    first = default_task_params_id(7, model_hash)
    assert first == default_task_params_id(7, model_hash)
    assert len(first) == 32 and any(first)
    assert first != default_task_params_id(8, model_hash)
    assert first != default_task_params_id(7, "22" * 32)


def test_in_memory_task_preserves_authoritative_ceremony_params_id():
    client = InMemoryChainClient()
    ceremony_bound_id = bytes.fromhex("5a" * 32)
    client.create_task(
        7,
        "model",
        params_id=ceremony_bound_id,
        task_profile="HorizontalAdapterFL",
    )

    assert client.get_task_params_id(7) == ceremony_bound_id


def test_rpc_task_params_id_reads_the_task_sketch_config():
    # Spec 44 (ADR 0055): there is no TaskPublicParams storage any more; the
    # params id is the task's SketchConfig tag, already validated there.
    client = object.__new__(SubstrateRPCClient)
    client.get_task_sketch_config = lambda task_id: {"params_id": bytes([0x33]) * 32}

    assert client.get_task_params_id(9) == bytes([0x33]) * 32

    client.get_task_sketch_config = lambda task_id: None
    assert client.get_task_params_id(9) is None


def test_rpc_task_num_shards_reads_the_finalized_task():
    client = object.__new__(SubstrateRPCClient)
    client._get_finalized_head_hash = lambda: "0xfin"
    seen = {}

    def query(module, storage, keys=None, block_hash=None):
        seen["at"] = (module, storage, keys, block_hash)
        return {"model_hash": "0x11", "model": {"num_shards": 6}}

    client._query_value = query
    assert client.get_task_num_shards(3) == 6
    assert seen["at"] == ("TaskRegistry", "Tasks", [3], "0xfin")

    for bad in ({"num_shards": 6}, {"model": {"num_shards": 0}}):
        client._query_value = lambda *a, _bad=bad, **k: _bad
        with pytest.raises(ConnectionError):
            client.get_task_num_shards(3)


def test_rpc_dp_noise_beacon_uses_registration_delayed_finalized_block():
    client = object.__new__(SubstrateRPCClient)
    client._retry_rpc = lambda label, operation: operation()
    client._signer = type("Signer", (), {"ss58_address": "alice"})()
    client._query_value = lambda module, storage, keys=None: 15
    client.get_finalized_block_number = lambda: 20
    client._substrate = type(
        "Substrate",
        (),
        {
            "get_block_hash": lambda self, block_number: "0x" + "44" * 32,
        },
    )()
    assert client.get_dp_noise_beacon(9) == (15, bytes([0x44]) * 32)

    client._query_value = lambda module, storage, keys=None: None
    with pytest.raises(ConnectionError, match="beacon block"):
        client.get_dp_noise_beacon(9)


def test_verification_profile_normalization_accepts_proto_and_runtime_names():
    assert _verification_profile_value("V2_SKETCH") == "V2Sketch"
    assert _verification_profile_value("VERIFICATION_PROFILE_V1_NORM") == "V1Norm"


def test_validate_signer_uri_rejects_public_dev_keys_unless_explicitly_allowed(
    monkeypatch,
):
    monkeypatch.delenv("CHAIN_ALLOW_DEV_KEYS", raising=False)
    with pytest.raises(RuntimeError, match="public dev-phrase derivation"):
        _validate_signer_uri("CHAIN_SIGNER_URI", "//Alice")

    # Regression: the gate matched six exact strings, but EVERY bare `//x`
    # URI derives from the same public substrate dev phrase — these were
    # waved straight through into production.
    for uri in ("//Alice//stash", "//prod-signer", "//0", "//validator-1"):
        with pytest.raises(RuntimeError, match="public dev-phrase derivation"):
            _validate_signer_uri("CHAIN_SIGNER_URI", uri)

    monkeypatch.setenv("CHAIN_ALLOW_DEV_KEYS", "1")
    _validate_signer_uri("CHAIN_SIGNER_URI", "//Alice")
    _validate_signer_uri("CHAIN_SIGNER_URI", "//Alice//stash")


def test_validate_signer_uri_rejects_empty_values():
    with pytest.raises(RuntimeError, match="required"):
        _validate_signer_uri("CHAIN_SIGNER_URI", "")


def test_substrate_rpc_client_requires_explicit_signer_uri():
    with pytest.raises(RuntimeError, match="CHAIN_SIGNER_URI"):
        SubstrateRPCClient()


class _FakeValue:
    def __init__(self, value):
        self.value = value


class _FakeReceipt:
    def __init__(self, extrinsic_hash: str) -> None:
        self.extrinsic_hash = extrinsic_hash


class _FakeEvent:
    def __init__(self, value):
        self.value = value


def _extrinsic_hash_of(raw_hex: str) -> str:
    """blake2b-256 of the raw encoded extrinsic — the receipt hash."""
    import hashlib

    return (
        "0x"
        + hashlib.blake2b(
            bytes.fromhex(raw_hex.removeprefix("0x")), digest_size=32
        ).hexdigest()
    )


class _FakeKeypair:
    def __init__(self, address: str) -> None:
        self.ss58_address = address


class _FlakySubstrate:
    def __init__(self) -> None:
        self.query_failures = 1
        self.submit_failures = 1
        self.submitted_extrinsics = []

    def query(self, *, module, storage_function, params):
        if self.query_failures > 0:
            self.query_failures -= 1
            raise RuntimeError("temporary query failure")
        assert module == "FlPow"
        assert storage_function == "WorkerRecords"
        return _FakeValue({"avg_norm_quantized": 1})

    def get_chain_head(self):
        return "0xabc"

    def get_account_nonce(self, address):
        assert address == "5Alice"
        return 0

    def create_signed_extrinsic(self, *, call, keypair, nonce, era=None):
        return {
            "call": call,
            "keypair": keypair.ss58_address,
            "nonce": nonce,
            "era": era,
        }

    RAW_EXTRINSIC = "0xdeadbeef"

    def submit_extrinsic(self, extrinsic, wait_for_inclusion=False):
        self.submitted_extrinsics.append(extrinsic)
        if self.submit_failures > 0:
            self.submit_failures -= 1
            # A transport-class failure (stale/half-open socket): the ONLY
            # class _retry_rpc retries on the submit path (MED-* socket
            # hardening). A generic RuntimeError is now surfaced immediately
            # so the retry tests must simulate the wedged socket, not a
            # generic error.
            raise _WedgedSocketError("temporary submit failure")
        return _FakeReceipt(_extrinsic_hash_of(self.RAW_EXTRINSIC))

    def rpc_request(self, method, params):
        if method == "chain_getBlock":
            assert params == ["0xabc"]
            return {"result": {"block": {"extrinsics": [self.RAW_EXTRINSIC]}}}
        assert method == "engine_createBlock"
        assert params == [False, True, None]
        return {"result": {"created": True}}

    def get_events(self, block_hash):
        assert block_hash == "0xabc"
        return [
            _FakeEvent(
                {
                    "phase": "ApplyExtrinsic",
                    "extrinsic_idx": 0,
                    "module_id": "Balances",
                    "event_id": "Transfer",
                    "attributes": {},
                }
            )
        ]


def _make_test_client(substrate):
    client = object.__new__(SubstrateRPCClient)
    client._rpc_url = "ws://127.0.0.1:9944"
    client._auto_seal = True
    client._task_parameter_count = 7_000_000_000
    client._default_worker_stats = {
        "avg_norm_quantized": 0,
        "std_norm_quantized": 1_000_000_000,
    }
    client._max_retries = 1
    client._initial_backoff_seconds = 0.0
    client._backoff_multiplier = 2.0
    client._max_backoff_seconds = 0.0
    client._sleep = lambda _seconds: None
    client._nonce_lock = threading.Lock()
    client._connection_lock = threading.Lock()
    client._cached_nonces = {}
    client._substrate = substrate
    client._signer = _FakeKeypair("5Alice")
    client._sudo_signer = client._signer
    return client


def test_resolve_account_id_none_targets_self():
    client = _make_test_client(_FlakySubstrate())
    assert client._resolve_account_id(None) == client.account_id


def test_resolve_account_id_passes_through_explicit_targets():
    client = _make_test_client(_FlakySubstrate())
    ss58 = "5GrwvaEF5zXb26Fz9rcQpDWS57CtERHpNehXCPcNoHGKutQY"
    hex_id = "0x" + "ab" * 32
    assert client._resolve_account_id(ss58) == ss58
    assert client._resolve_account_id(hex_id) == hex_id


def test_resolve_account_id_rejects_unparseable_label():
    client = _make_test_client(_FlakySubstrate())
    # A short, non-hex label cannot be resolved to an account id and must NOT
    # silently fall back to the caller's own account.
    with pytest.raises(ValueError, match="cannot resolve worker_id"):
        client._resolve_account_id("worker-0")


def test_query_value_retries_transient_failures():
    client = _make_test_client(_FlakySubstrate())
    result = client._query_value("FlPow", "WorkerRecords", ["5Alice"])
    assert result == {"avg_norm_quantized": 1}


def test_audit_snapshot_pins_every_storage_read_to_one_finalized_hash():
    finalized_hash = "0x" + "44" * 32

    class _FinalizedSnapshotSubstrate:
        def __init__(self):
            self.queries = []

        def rpc_request(self, method, params):
            assert (method, params) == ("chain_getFinalizedHead", [])
            return {"result": finalized_hash}

        def query(self, *, module, storage_function, params, block_hash):
            self.queries.append((module, storage_function, params, block_hash))
            if (module, storage_function) == ("TaskRegistry", "Tasks"):
                return _FakeValue({"epoch": 7})
            if (module, storage_function) == ("FlPow", "PendingAudits"):
                return _FakeValue([{"worker": "alice", "epoch": 6, "shard_index": 0}])
            if storage_function == "PendingSelectionsByEpochWorker":
                return _FakeValue(1 if params[0] == 5 else 0)
            raise AssertionError((module, storage_function))

    substrate = _FinalizedSnapshotSubstrate()
    client = _make_test_client(substrate)
    client._resolve_account_id = lambda worker: f"resolved:{worker}"

    snapshot = client.get_audit_prune_snapshot(
        9,
        {(5, "alice"), (6, "bob")},
    )

    assert isinstance(snapshot, AuditPruneSnapshot)
    assert snapshot.task_epoch == 7
    assert snapshot.pending_audits == (
        {"worker": "alice", "epoch": 6, "shard_index": 0},
    )
    assert snapshot.selection_pending == frozenset({(5, "alice")})
    assert snapshot.finalized_block_hash == finalized_hash
    assert len(substrate.queries) == 4
    assert {query[3] for query in substrate.queries} == {finalized_hash}


def test_in_memory_audit_snapshot_is_a_copy_of_one_state():
    client = InMemoryChainClient()
    client.create_task(1, "model")
    client.pending_audits[1] = [{"worker": "alice", "epoch": 1, "shard_index": 0}]
    client.pending_selection_counts[(1, "alice")] = 1

    snapshot = client.get_audit_prune_snapshot(1, {(1, "alice")})
    client.tasks[1].epoch = 2
    client.pending_audits[1][0]["epoch"] = 99
    client.pending_selection_counts[(1, "alice")] = 0

    assert snapshot.task_epoch == 1
    assert snapshot.pending_audits[0]["epoch"] == 1
    assert snapshot.selection_pending == frozenset({(1, "alice")})


def test_in_memory_audit_reveal_context_is_immutable_and_digest_is_write_once():
    client = InMemoryChainClient()
    client.create_task(7, "model")
    worker = "worker-7"
    scope = (7, worker, 9, 2)
    assert client.get_genesis_hash() == client.genesis_hash
    assert len(client.get_genesis_hash()) == 32
    assert client.get_audit_reveal_context(*scope) is None

    beacon = bytearray(b"b" * 32)
    transcript_root = bytearray(b"t" * 32)
    training_commitment = bytearray(b"c" * 32)
    payload_root = bytearray(b"p" * 32)
    commitment = {
        "worker_id": worker,
        "epoch": 9,
        "shard_index": 2,
        "update_root": bytearray(b"u" * 32),
        "masked_payload_hash": bytearray(b"m" * 32),
        "transcript_meta": {
            "training_commitment": training_commitment,
            "transcript_root": transcript_root,
            "num_leaves": 8,
        },
        "vector_meta": {"payload_root": payload_root},
    }
    client.tasks[7].submissions.append(commitment)
    client.audit_beacons[scope] = (beacon, 8)
    client.audit_policy_epsilons[scope] = 0.125
    client.audit_policy_ids[scope] = 11
    client.audit_policy_fingerprints[scope] = b"f" * 32

    context = client.get_audit_reveal_context(*scope)
    assert isinstance(context, AuditRevealContext)
    assert context.protocol_version == audit_reveal_v5.FL_PROTOCOL_VERSION
    assert len(context.genesis_hash) == 32
    assert len(context.worker_account) == 32
    assert context.audit_key == audit_key(7, context.worker_account, 9, 2)
    assert context.beacon == b"b" * 32
    assert context.num_leaves == 8
    assert context.selected_steps == tuple(derive_audit_steps(b"b" * 32, 8, 5))
    assert context.audit_policy_id == 11
    assert isinstance(context.audit_policy, AuditExecutionPolicy)
    assert context.audit_policy.epsilon_quantized == 125_000
    assert context.audit_policy.epsilon_scale == 6
    assert context.audit_policy.epsilon == 0.125
    assert context.update_root == b"u" * 32
    assert context.masked_payload_hash == b"m" * 32
    assert context.transcript_root == b"t" * 32
    assert context.training_commitment == b"c" * 32
    assert context.payload_root == b"p" * 32
    assert context.reveal_digest is None

    with pytest.raises(FrozenInstanceError):
        context.beacon = b"x" * 32
    with pytest.raises(FrozenInstanceError):
        context.audit_policy.epsilon_scale = 0

    # Returned context bytes are detached from all mutable in-memory inputs.
    beacon[0] = 0
    transcript_root[0] = 0
    training_commitment[0] = 0
    payload_root[0] = 0
    assert context.beacon == b"b" * 32
    assert context.transcript_root == b"t" * 32
    assert context.training_commitment == b"c" * 32
    assert context.payload_root == b"p" * 32

    digest = b"d" * 32
    assert client.commit_audit_reveal_digest(*scope, digest) == "in-memory"
    assert client.commit_audit_reveal_digest(*scope, digest) == "in-memory"
    assert client.get_audit_reveal_digest(*scope) == digest
    assert client.get_audit_reveal_context(*scope).reveal_digest == digest
    with pytest.raises(ValueError, match="AuditRevealDigestConflict"):
        client.commit_audit_reveal_digest(*scope, b"e" * 32)
    with pytest.raises(ValueError, match="exactly 32 bytes"):
        client.commit_audit_reveal_digest(*scope, b"short")
    with pytest.raises(ValueError, match="non-zero"):
        client.commit_audit_reveal_digest(*scope, b"\x00" * 32)

    commitment["transcript_meta"]["num_leaves"] = 7
    with pytest.raises(AuditRevealContextError, match="disagree on num_leaves"):
        client.get_audit_reveal_context(*scope)


def test_audit_reveal_context_feeds_the_real_v5_encoder():
    """Regression: the chain client's context must survive the envelope gate.

    Every other v5 test injects ``SimpleNamespace(protocol_version=8)``; only
    this test pipes the real ``AuditRevealContext`` produced by
    ``get_audit_reveal_context`` through ``canonical_audit_reveal_v5_context``.
    A pinned-literal drift (the spec-36 ``protocol_version = 5``) previously
    made every production reveal raise ``AuditRevealStoreError``.
    """
    client = InMemoryChainClient()
    client.create_task(7, "model")
    worker = "worker-7"
    scope = (7, worker, 9, 2)
    client.tasks[7].submissions.append(
        {
            "worker_id": worker,
            "epoch": 9,
            "shard_index": 2,
            "update_root": bytearray(b"u" * 32),
            "masked_payload_hash": bytearray(b"m" * 32),
            "transcript_meta": {
                "training_commitment": bytearray(b"c" * 32),
                "transcript_root": bytearray(b"t" * 32),
                "num_leaves": 8,
            },
            "vector_meta": {"payload_root": bytearray(b"p" * 32)},
        }
    )
    client.audit_beacons[scope] = (b"b" * 32, 8)
    client.audit_policy_epsilons[scope] = 0.125
    client.audit_policy_ids[scope] = 11
    client.audit_policy_fingerprints[scope] = b"f" * 32

    context = client.get_audit_reveal_context(*scope)
    canonical = audit_reveal_v5.canonical_audit_reveal_v5_context(context)
    assert canonical["num_leaves"] == 8
    assert canonical["selected_steps"] == list(derive_audit_steps(b"b" * 32, 8, 5))
    assert canonical["audit_key"] == audit_key(7, context.worker_account, 9, 2).hex()

    from flchain_fl.settlement import AuditReveal

    encoded = audit_reveal_v5.encode_audit_reveal_envelope_v5(
        worker,
        7,
        9,
        2,
        AuditReveal(
            dp_noise_seed=b"n" * 32,
            dp_sigma=0.3,
            local_entropy=b"l" * 32,
            chain_beacon=b"b" * 32,
            beacon_block=42,
            dp_vrf_pre_output=b"p" * 32,
            dp_vrf_proof=b"v" * 64,
            transcript={"steps": [{"index": 2, "batch": [b"record"]}]},
        ),
        context=context,
        signer=lambda payload: b"x" * 64,
    )
    assert audit_reveal_v5.audit_reveal_v5_digest(encoded)


def test_rpc_audit_reveal_context_pins_all_chain_reads_to_one_finalized_hash():
    finalized_hash = "0x" + "44" * 32
    genesis_hash = "0x" + "11" * 32
    worker_account = b"w" * 32
    digest = b"d" * 32
    expected_key = audit_key(7, worker_account, 9, 2)

    class _FinalizedAuditRevealSubstrate:
        def __init__(self):
            self.queries = []
            self.constant_reads = []
            self.block_hash_reads = []

        def rpc_request(self, method, params):
            assert (method, params) == ("chain_getFinalizedHead", [])
            return {"result": finalized_hash}

        def query(self, *, module, storage_function, params, block_hash):
            self.queries.append((module, storage_function, params, block_hash))
            if storage_function == "AuditBeacons":
                assert params == ["0x" + expected_key.hex()]
                return _FakeValue(("0x" + "bb" * 32, 8))
            if storage_function == "AuditPolicySnapshots":
                return _FakeValue(11)
            if storage_function == "AuditPolicies":
                assert params == [11]
                return _FakeValue(
                    {
                        "epsilonQuantized": 125,
                        "epsilonScale": 3,
                        "minReexecutedSteps": 3,
                        "modelRuntimeFingerprint": "0x" + "ff" * 32,
                        "calibrationManifestHash": list(b"k" * 32),
                    }
                )
            if storage_function == "VerifiedCommitments":
                return _FakeValue(
                    [
                        {
                            "worker": "0x" + worker_account.hex(),
                            "epoch": 9,
                            "shard_index": 2,
                            "update_root": "0x" + "aa" * 32,
                            "masked_payload_hash": list(b"m" * 32),
                            "transcript_meta": {
                                "training_commitment": "0x" + "cc" * 32,
                                "transcript_root": list(b"t" * 32),
                                "num_leaves": 8,
                            },
                            "vector_meta": {"payload_root": "0x" + "ee" * 32},
                        }
                    ]
                )
            if storage_function == "AuditRevealDigests":
                return _FakeValue("0x" + digest.hex())
            raise AssertionError((module, storage_function))

        def get_constant(self, pallet, name, block_hash=None):
            self.constant_reads.append((pallet, name, block_hash))
            return _FakeValue(3)

        def get_block_hash(self, number):
            self.block_hash_reads.append(number)
            assert number == 0
            return genesis_hash

    substrate = _FinalizedAuditRevealSubstrate()
    client = _make_test_client(substrate)
    client.account_pubkey = lambda worker: worker_account

    assert client.get_genesis_hash() == bytes.fromhex("11" * 32)
    context = client.get_audit_reveal_context(7, "5Worker", 9, 2)

    assert isinstance(context, AuditRevealContext)
    assert context.finalized_block_hash == finalized_hash
    assert context.genesis_hash == bytes.fromhex("11" * 32)
    assert context.worker_account == worker_account
    assert context.audit_key == expected_key
    assert context.beacon == bytes.fromhex("bb" * 32)
    assert context.selected_steps == tuple(
        derive_audit_steps(bytes.fromhex("bb" * 32), 8, 3)
    )
    assert context.audit_policy_id == 11
    assert context.audit_policy.epsilon_quantized == 125
    assert context.audit_policy.epsilon_scale == 3
    assert context.payload_root == bytes.fromhex("ee" * 32)
    assert context.reveal_digest == digest
    assert len(substrate.queries) == 5
    assert {query[3] for query in substrate.queries} == {finalized_hash}
    assert substrate.constant_reads == [
        ("FlPow", "AuditedStepsPerRound", finalized_hash)
    ]
    assert substrate.block_hash_reads == [0, 0]


def test_rpc_audit_reveal_digest_read_is_finalized_and_commit_shape_is_strict():
    finalized_hash = "0x" + "55" * 32
    worker_account = b"w" * 32
    digest = b"d" * 32
    queries = []
    client = object.__new__(SubstrateRPCClient)
    client._get_finalized_head_hash = lambda: finalized_hash
    client.account_pubkey = lambda worker: worker_account

    def query(module, storage, params, *, block_hash=None):
        queries.append((module, storage, params, block_hash))
        return "0x" + digest.hex()

    client._query_value = query
    assert client.get_audit_reveal_digest(7, "5Worker", 9, 2) == digest
    assert queries == [
        (
            "FlPow",
            "AuditRevealDigests",
            ["0x" + audit_key(7, worker_account, 9, 2).hex()],
            finalized_hash,
        )
    ]

    calls = []

    class _ComposeSubstrate:
        def compose_call(self, **kwargs):
            calls.append(kwargs)
            return "call-19"

    client._substrate = _ComposeSubstrate()
    client._signer = object()
    client._resolve_account_id = lambda worker: f"resolved:{worker}"
    client._submit_call = lambda call, keypair=None: f"submitted:{call}"
    assert (
        client.commit_audit_reveal_digest(7, "5Worker", 9, 2, digest)
        == "submitted:call-19"
    )
    assert calls == [
        {
            "call_module": "FlPow",
            "call_function": "commit_audit_reveal",
            "call_params": {
                "task_id": 7,
                "worker": "resolved:5Worker",
                "epoch": 9,
                "shard_index": 2,
                "reveal_digest": list(digest),
            },
        }
    ]
    with pytest.raises(ValueError, match="non-zero"):
        client.commit_audit_reveal_digest(7, "5Worker", 9, 2, b"\x00" * 32)
    with pytest.raises(ValueError, match="exactly 32 bytes"):
        client.commit_audit_reveal_digest(7, "5Worker", 9, 2, b"short")


def test_chain_client_requires_runtime_spec_54():
    assert SubstrateRPCClient.MIN_SUPPORTED_SPEC_VERSION == 54
    assert SubstrateRPCClient.MAX_SUPPORTED_SPEC_VERSION == 54


@pytest.mark.parametrize("value", [True, None, 0, 1, "false", "true", {}, []])
def test_rewards_halted_fails_closed_unless_storage_is_boolean_false(value):
    client = object.__new__(SubstrateRPCClient)
    queries = []

    def query(module, storage):
        queries.append((module, storage))
        return value

    client._query_value = query
    assert client.rewards_halted() is True
    assert queries == [("ComputeGovernance", "RewardsHalted")]


def test_rewards_halted_allows_only_explicit_false_and_fails_closed_on_rpc_error():
    client = object.__new__(SubstrateRPCClient)
    client._query_value = lambda *_: False
    assert client.rewards_halted() is False

    def unavailable(*_):
        raise ConnectionError("storage unavailable")

    client._query_value = unavailable
    assert client.rewards_halted() is True


@pytest.mark.parametrize("halted", [True, False, None, "unavailable"])
@pytest.mark.parametrize("reward_budget", [0, 10_000])
def test_rpc_task_creation_respects_reward_halt(halted, reward_budget):
    client = object.__new__(SubstrateRPCClient)
    calls = []

    def query(module, storage, params=None):
        if (module, storage) == ("TaskRegistry", "Tasks"):
            return None
        if (module, storage) == ("TaskRegistry", "NextTaskId"):
            return 7
        assert (module, storage) == ("ComputeGovernance", "RewardsHalted")
        if halted == "unavailable":
            raise ConnectionError("storage unavailable")
        return halted

    client._query_value = query
    client._substrate = SimpleNamespace(compose_call=lambda **kwargs: kwargs)
    client._signer = object()
    client._submit_call = lambda call, keypair=None: calls.append(call) or "submitted"
    kwargs = {"parameter_count": 1_000, "reward_budget": reward_budget}
    if reward_budget != 0 and halted is not False:
        with pytest.raises(
            ValueError, match="rewards are halted or unavailable.*reward_budget=0"
        ):
            client.create_task(7, "ab" * 32, **kwargs)
        assert calls == []
    else:
        assert client.create_task(7, "ab" * 32, **kwargs) == "submitted"
        assert calls[0]["call_params"]["reward_budget"] == reward_budget


def test_rpc_existing_task_is_idempotent_even_if_rewards_cannot_be_read():
    client = object.__new__(SubstrateRPCClient)
    client._query_value = lambda *_: {"epoch": 1}
    assert client.create_task(7, "ab" * 32) == "exists"


def test_skip_empty_task_epoch_composes_flpow_call_20():
    calls = []

    class _ComposeSubstrate:
        def compose_call(self, **kwargs):
            calls.append(kwargs)
            return "call-20"

    client = object.__new__(SubstrateRPCClient)
    client._substrate = _ComposeSubstrate()
    client._signer = object()
    client._submit_call = lambda call, keypair=None: f"submitted:{call}"
    assert client.skip_empty_task_epoch(7) == "submitted:call-20"
    assert calls == [
        {
            "call_module": "FlPow",
            "call_function": "skip_empty_task_epoch",
            "call_params": {"task_id": 7},
        }
    ]


def test_in_memory_skip_empty_task_epoch_gates_on_current_epoch_commitments():
    client = InMemoryChainClient()
    client.create_task(7, "ab" * 32)
    task = client.tasks[7]
    task.epoch = 3

    # No verified commitment at epoch 3 -> the rescue advances the task.
    assert client.skip_empty_task_epoch(7) == "skipped"
    assert task.epoch == 4

    # A verified CURRENT-epoch commitment makes the epoch non-empty — the
    # normal advance path owns it, exactly like the chain's EpochNotEmpty.
    task.submissions.append({"epoch": 4, "worker": "w", "shard_index": 0})
    with pytest.raises(ValueError, match="not empty"):
        client.skip_empty_task_epoch(7)
    assert task.epoch == 4

    with pytest.raises(KeyError):
        client.skip_empty_task_epoch(999)


@pytest.mark.parametrize(
    ("spec_version", "error"),
    [
        (53, "older than"),
        (54, None),
        (55, "newer than"),
    ],
)
def test_runtime_capability_enforces_exact_supported_window(
    monkeypatch, spec_version, error
):
    monkeypatch.setenv("FLCHAIN_DEPLOYMENT_MODE", "local")
    monkeypatch.delenv("CHAIN_MIN_SPEC_VERSION", raising=False)
    client = object.__new__(SubstrateRPCClient)
    client._retry_rpc = lambda _name, call: call()
    client._substrate = SimpleNamespace(
        rpc_request=lambda _method, _params: {"result": {"specVersion": spec_version}}
    )

    if error is None:
        client._check_runtime_capability()
    else:
        with pytest.raises(ConnectionError, match=error):
            client._check_runtime_capability()


def test_runtime_capability_override_is_development_only(monkeypatch):
    client = object.__new__(SubstrateRPCClient)
    client._retry_rpc = lambda *_args, **_kwargs: pytest.fail(
        "disabled development check must not query the runtime"
    )
    monkeypatch.setenv("CHAIN_MIN_SPEC_VERSION", "0")
    monkeypatch.setenv("FLCHAIN_DEPLOYMENT_MODE", "local")
    client._check_runtime_capability()

    monkeypatch.setenv("FLCHAIN_DEPLOYMENT_MODE", "production")
    with pytest.raises(ConnectionError, match="forbidden in production"):
        client._check_runtime_capability()


def test_submit_call_retries_same_extrinsic_after_transport_failure():
    substrate = _FlakySubstrate()
    client = _make_test_client(substrate)

    result = client._submit_call({"module": "FlPow"}, keypair=client._signer)

    assert result == _extrinsic_hash_of(_FlakySubstrate.RAW_EXTRINSIC)
    assert len(substrate.submitted_extrinsics) == 2
    assert substrate.submitted_extrinsics[0] is substrate.submitted_extrinsics[1]


class _MultiExtrinsicSubstrate:
    """A block carrying OUR successful extrinsic (idx 0) plus a FOREIGN
    failing one (idx 1) — the concurrent-daemon layout that used to be
    misattributed."""

    RAW_OURS = "0xaaaa"
    RAW_FOREIGN = "0xbbbb"
    OURS = _extrinsic_hash_of(RAW_OURS)
    FOREIGN = _extrinsic_hash_of(RAW_FOREIGN)

    class _Metadata:
        def get_module_error(self, module_index, error_index):
            assert (module_index, error_index) == (15, 35)
            # Current scalecodec metadata variants may be dictionaries rather
            # than objects with a ``.name`` attribute.
            return {"name": "VrfProofInvalid"}

    metadata = _Metadata()

    def rpc_request(self, method, params):
        assert method == "chain_getBlock"
        # substrate-interface post-processes chain_getBlock: raw extrinsics
        # arrive as int-byte lists on current versions (hex on older ones)
        # — serve one of each to pin both shapes.
        return {"result": {"block": {"extrinsics": [[0xAA, 0xAA], self.RAW_FOREIGN]}}}

    def get_events(self, block_hash):
        return [
            _FakeEvent(
                {
                    "phase": "ApplyExtrinsic",
                    "extrinsic_idx": 0,
                    "module_id": "System",
                    "event_id": "ExtrinsicSuccess",
                    "attributes": {},
                }
            ),
            _FakeEvent(
                {
                    "phase": "ApplyExtrinsic",
                    "extrinsic_idx": 1,
                    "module_id": "System",
                    "event_id": "ExtrinsicFailed",
                    "attributes": {
                        "dispatch_error": {
                            "Module": {"index": 15, "error": "0x23000000"}
                        }
                    },
                }
            ),
        ]


def test_assert_block_success_checks_only_our_extrinsic():
    # Regression (found live by the three-daemon smoke): the old code took
    # the NEWEST extrinsic in the block instead of locating ours by hash,
    # so a foreign deterministic rejection (the operator's crank_round)
    # landing later in the same block failed OUR successful submission.
    client = _make_test_client(_MultiExtrinsicSubstrate())
    client._assert_block_success("0xhead", _MultiExtrinsicSubstrate.OURS)  # no raise


def test_assert_block_success_still_fails_our_own_failed_extrinsic():
    from flchain_fl.chain_client import _ExtrinsicDispatchFailure

    client = _make_test_client(_MultiExtrinsicSubstrate())
    with pytest.raises(_ExtrinsicDispatchFailure, match="VrfProofInvalid") as caught:
        client._assert_block_success("0xhead", _MultiExtrinsicSubstrate.FOREIGN)
    assert caught.value.module_index == 15
    assert caught.value.error_index == 35
    assert caught.value.error_name == "VrfProofInvalid"


def test_assert_block_success_absent_extrinsic_keeps_scanning():
    client = _make_test_client(_MultiExtrinsicSubstrate())
    with pytest.raises(LookupError, match="not observed"):
        client._assert_block_success("0xhead", "0x" + "cc" * 32)


def test_submit_call_rebuilds_with_fresh_nonce_after_inclusion_timeout():
    # Shared-signer regression (found live): a same-nonce competitor from
    # another daemon replaces our transaction in the pool; the inclusion
    # wait times out and only a REBUILT extrinsic with a fresh nonce can
    # land. The pool confirms our extrinsic is GONE, which is what makes
    # the rebuild safe.
    from flchain_fl.chain_client import InclusionTimeout

    client = _make_test_client(_FlakySubstrate())
    outcomes = [
        InclusionTimeout(
            "Extrinsic submission failed: Timed out waiting for extrinsic 0xaa inclusion",
            "0xaa",
        ),
        "0x" + "aa" * 32,
    ]
    calls = []

    def fake_once(call, *, keypair, sudo=False):
        calls.append(call)
        outcome = outcomes.pop(0)
        if isinstance(outcome, Exception):
            raise outcome
        return outcome

    client._submit_call_once = fake_once
    client._extrinsic_still_pending = lambda _hash: False  # dropped/replaced
    assert (
        client._submit_call({"module": "X"}, keypair=client._signer) == "0x" + "aa" * 32
    )
    assert len(calls) == 2  # first attempt timed out, second landed


def test_submit_call_does_not_resubmit_while_the_extrinsic_is_still_pending():
    # Regression: an inclusion timeout was treated as "never executed" and
    # always retried. A congested-but-healthy chain keeps our immortal
    # extrinsic in the pool, so the retry executed the SAME non-idempotent
    # call a second time (DuplicateCommitment, a duplicate task, a second
    # bond). The pool is the arbiter: still pending -> never resubmit.
    from flchain_fl.chain_client import InclusionTimeout

    client = _make_test_client(_FlakySubstrate())
    calls = []

    def fake_once(call, *, keypair, sudo=False):
        calls.append(call)
        raise InclusionTimeout(
            "Extrinsic submission failed: Timed out waiting for extrinsic 0xaa inclusion",
            "0xaa",
        )

    client._submit_call_once = fake_once
    client._extrinsic_still_pending = lambda _hash: True  # alive in the pool
    with pytest.raises(ConnectionError, match="Timed out"):
        client._submit_call({"module": "X"}, keypair=client._signer)
    assert len(calls) == 1

    # An UNREADABLE pool is treated as the dangerous case, never retried.
    calls.clear()
    client._extrinsic_still_pending = lambda _hash: None
    with pytest.raises(ConnectionError, match="Timed out"):
        client._submit_call({"module": "X"}, keypair=client._signer)
    assert len(calls) == 1


def test_submit_call_preserves_dispatch_failure_found_after_timeout():
    from flchain_fl.chain_client import (
        InclusionTimeout,
        _ExtrinsicDispatchFailure,
    )

    client = _make_test_client(_FlakySubstrate())
    timed_out = InclusionTimeout("inclusion timed out", "0xaa")
    rejected = _ExtrinsicDispatchFailure(
        "extrinsic failed in block h1: FlPow.VrfProofInvalid",
        module_index=6,
        error_index=35,
        error_name="VrfProofInvalid",
    )
    calls = []

    def fake_once(call, *, keypair, sudo=False):
        calls.append(call)
        raise timed_out

    client._submit_call_once = fake_once
    client._extrinsic_still_pending = lambda _hash: False
    client._retry_rpc = lambda _label, call: call()
    client._substrate.get_chain_head = lambda: "h1"
    client._scan_back_for_extrinsic = lambda **_kwargs: (_ for _ in ()).throw(rejected)

    with pytest.raises(_ExtrinsicDispatchFailure) as caught:
        client._submit_call({"module": "FlPow"}, keypair=client._signer)

    assert caught.value is rejected
    assert calls == [{"module": "FlPow"}]


def test_pending_extrinsics_lookup_matches_by_hash():
    from flchain_fl.chain_client import SubstrateRPCClient

    client = SubstrateRPCClient.__new__(SubstrateRPCClient)
    raw = b"\x04\x05\x06"
    digest = "0x" + hashlib.blake2b(raw, digest_size=32).hexdigest()
    pending = {"result": ["0x" + raw.hex()]}
    client._retry_rpc = lambda _label, call: call()
    client._substrate = type(
        "_S", (), {"rpc_request": staticmethod(lambda _m, _p: pending)}
    )()
    assert client._extrinsic_still_pending(digest) is True
    assert client._extrinsic_still_pending("0x" + "ff" * 32) is False


def test_submit_call_never_retries_executed_dispatch_failures():
    client = _make_test_client(_FlakySubstrate())
    calls = []

    def fake_once(call, *, keypair, sudo=False):
        calls.append(call)
        raise ConnectionError(
            "Extrinsic submission failed: Extrinsic 0xaa failed in block 0xbb: "
            "{'Module': {'index': 15, 'error': '0x01000000'}}"
        )

    client._submit_call_once = fake_once
    with pytest.raises(ConnectionError, match="failed in block"):
        client._submit_call({"module": "X"}, keypair=client._signer)
    assert len(calls) == 1  # executed-and-rejected: retry would re-execute


# === Socket-layer resilience: wedged websocket detection + reconnect ===


class _WedgedSocketError(OSError):
    """A recv timeout / broken pipe on a half-open socket — what a wedged
    websocket raises once SubstrateRPCClient gives it a finite read timeout."""


class _AlwaysWedgedSubstrate:
    """Every query raises a stale-connection error (a permanently dead socket)."""

    def query(self, *, module, storage_function, params):
        raise _WedgedSocketError("timed out")


class _HealthySubstrate:
    """A fresh connection whose query succeeds — what a reconnect yields."""

    def query(self, *, module, storage_function, params):
        return _FakeValue({"avg_norm_quantized": 1})


def test_is_stale_connection_error_detects_websocket_and_socket_errors():
    from flchain_fl.chain_client import _is_stale_connection_error

    # websocket-client's exception is NOT an OSError; it is matched by name so
    # this module need not import websocket-client.
    class WebSocketTimeoutException(Exception):
        pass

    assert _is_stale_connection_error(WebSocketTimeoutException("timed out"))
    assert _is_stale_connection_error(BrokenPipeError())
    assert _is_stale_connection_error(TimeoutError())
    assert _is_stale_connection_error(ConnectionResetError())

    # A stale error wrapped as the cause of another exception is still detected.
    wrapped = RuntimeError("rpc failed")
    wrapped.__cause__ = ConnectionResetError()
    assert _is_stale_connection_error(wrapped)

    # A plain logic error is not a transport failure.
    assert not _is_stale_connection_error(ValueError("bad value"))


def test_retry_rpc_reconnects_and_recovers_from_a_stale_socket():
    healthy = _HealthySubstrate()
    client = _make_test_client(_AlwaysWedgedSubstrate())
    client._max_retries = 2

    reconnects: list[bool] = []

    def factory():
        reconnects.append(True)
        return healthy

    client._connect_substrate = factory

    # The first attempt hits the wedged socket and raises; the client rebuilds
    # the connection and the retry succeeds — recovery WITHOUT a process restart.
    result = client._query_value("FlPow", "WorkerRecords", ["5Alice"])

    assert result == {"avg_norm_quantized": 1}
    assert len(reconnects) == 1
    assert client._substrate is healthy


def test_retry_rpc_is_bounded_when_the_socket_stays_wedged():
    client = _make_test_client(_AlwaysWedgedSubstrate())
    client._max_retries = 3

    reconnects: list[bool] = []

    def factory():
        reconnects.append(True)
        return _AlwaysWedgedSubstrate()  # every reconnect is also wedged

    client._connect_substrate = factory

    # A permanently wedged connection must terminate (bounded by max_retries),
    # never loop forever — the freeze this whole change exists to prevent.
    with pytest.raises(ConnectionError):
        client._query_value("FlPow", "WorkerRecords", ["5Alice"])

    assert len(reconnects) == 3


def test_retry_rpc_does_not_reconnect_on_a_non_connection_error():
    substrate = _FlakySubstrate()  # raises RuntimeError once, then succeeds
    client = _make_test_client(substrate)

    reconnects: list[bool] = []
    client._connect_substrate = lambda: (reconnects.append(True), substrate)[1]

    result = client._query_value("FlPow", "WorkerRecords", ["5Alice"])

    assert result == {"avg_norm_quantized": 1}
    assert reconnects == []  # transient logic error: retried in place, no rebuild


def test_build_ws_options_sets_finite_recv_timeout_and_keepalive(monkeypatch):
    import socket

    monkeypatch.delenv("CHAIN_WS_TIMEOUT_SECONDS", raising=False)
    client = _make_test_client(_FlakySubstrate())

    opts = client._build_ws_options()

    assert opts["timeout"] > 0  # a recv can no longer block forever
    assert (socket.SOL_SOCKET, socket.SO_KEEPALIVE, 1) in opts["sockopt"]


def test_ws_recv_timeout_is_env_overridable(monkeypatch):
    monkeypatch.setenv("CHAIN_WS_TIMEOUT_SECONDS", "12.5")
    client = _make_test_client(_FlakySubstrate())

    assert client._build_ws_options()["timeout"] == 12.5


def test_connect_substrate_falls_back_when_ws_options_unsupported():
    client = _make_test_client(_FlakySubstrate())
    client._rpc_url = "ws://node:9944"
    client._ws_options = {"timeout": 5}

    calls: list[dict] = []

    class _OldSubstrateInterface:
        def __init__(self, url, **kwargs):
            calls.append(kwargs)
            if "ws_options" in kwargs:
                raise TypeError("unexpected keyword argument 'ws_options'")

    client._substrate_interface_cls = _OldSubstrateInterface
    client._connect_substrate()

    # Tried ws_options first, then fell back to a bare connection.
    assert calls == [{"ws_options": {"timeout": 5}}, {}]


# --- M6 (spec 15): task data-plane profile ----------------------------------


def test_in_memory_task_profile_defaults_and_normalization():
    from flchain_fl.chain_client import InMemoryChainClient, _task_profile_value

    client = InMemoryChainClient()
    client.create_task(0, "aa" * 32)
    assert client.get_task_profile(0) == "HorizontalAdapterFL"

    client.create_task(1, "bb" * 32, task_profile="ModelParallelExperimental")
    assert client.get_task_profile(1) == "ModelParallelExperimental"

    # SCALE decode shape and loose spellings normalize.
    assert _task_profile_value({"HorizontalAdapterFL": None}) == "HorizontalAdapterFL"
    assert (
        _task_profile_value("model_parallel_experimental")
        == "ModelParallelExperimental"
    )
    import pytest

    with pytest.raises(ValueError):
        _task_profile_value("bogus")


def test_describe_dispatch_error_decodes_module_error_name():
    from types import SimpleNamespace

    from flchain_fl.chain_client import _describe_dispatch_error

    class _Metadata:
        def get_module_error(self, module_index, error_index):
            assert module_index == 15
            assert error_index == 8
            return SimpleNamespace(name="DeadlineNotReached", docs=[])

    substrate = SimpleNamespace(metadata=_Metadata())
    # Post-V14 shape: 4 LE bytes, first byte = variant index.
    raw = {"Module": {"index": 15, "error": "0x08000000"}}
    message = _describe_dispatch_error(substrate, raw)
    # Both the raw form AND the decoded name survive, so daemon marker
    # matching (e.g. the operator's expected-crank-outcome list) works.
    assert "DeadlineNotReached" in message
    assert "0x08000000" in message

    # Legacy tuple shape decodes too.
    assert "DeadlineNotReached" in _describe_dispatch_error(
        substrate, {"Module": (15, b"\x08\x00\x00\x00")}
    )


def test_describe_dispatch_error_decodes_wrappers_mappings_and_u8_lists():
    from flchain_fl.chain_client import _describe_dispatch_error

    class _ScaleValue:
        def __init__(self, value):
            self.value = value

    class _Metadata:
        def get_module_error(self, module_index, error_index):
            assert (module_index, error_index) == (15, 35)
            return MappingProxyType({"name": "VrfProofInvalid"})

    substrate = SimpleNamespace(metadata=_Metadata())
    raw = _ScaleValue(
        MappingProxyType(
            {
                "Module": _ScaleValue(
                    MappingProxyType(
                        {
                            "index": _ScaleValue(15),
                            "error": _ScaleValue([35, 0, 0, 0]),
                        }
                    )
                )
            }
        )
    )

    message = _describe_dispatch_error(substrate, raw)
    assert message.startswith("Module(index=15, error=35, name=VrfProofInvalid)")

    # Some older wrappers expose the enum itself as a tagged pair.
    tagged = ("Module", (15, memoryview(b"\x23\x00\x00\x00")))
    assert "VrfProofInvalid" in _describe_dispatch_error(substrate, tagged)


@pytest.mark.parametrize(
    "raw",
    [
        {"Module": {"index": 15, "error": "0x"}},
        {"Module": {"index": 15, "error": "0x08zz0000"}},
        {"Module": {"index": 15, "error": [8, 0]}},
        {"Module": {"index": 15, "error": [256, 0, 0, 0]}},
        {"Module": {"index": "0x0f00", "error": "0x08000000"}},
    ],
)
def test_describe_dispatch_error_never_guesses_from_malformed_bytes(raw):
    from flchain_fl.chain_client import _describe_dispatch_error

    calls = []

    class _Metadata:
        def get_module_error(self, module_index, error_index):
            calls.append((module_index, error_index))
            return {"name": "MustNotBeUsed"}

    substrate = SimpleNamespace(metadata=_Metadata())
    assert _describe_dispatch_error(substrate, raw) == str(raw)
    assert calls == []


def test_describe_dispatch_error_retains_indices_when_metadata_is_unavailable():
    from types import SimpleNamespace

    from flchain_fl.chain_client import _describe_dispatch_error

    class _BrokenMetadata:
        def get_module_error(self, module_index, error_index):
            raise KeyError("no such module")

    substrate = SimpleNamespace(metadata=_BrokenMetadata())
    raw = {"Module": {"index": 99, "error": "0x00000000"}}
    message = _describe_dispatch_error(substrate, raw)
    assert message.startswith("Module(index=99, error=0)")
    assert str(raw) in message
    # Non-module errors (BadOrigin etc.) pass through untouched.
    assert _describe_dispatch_error(substrate, "BadOrigin") == "BadOrigin"


def test_describe_dispatch_error_insufficient_commitment_collateral_is_actionable():
    # Issue #200: FlPow.InsufficientCommitmentCollateral (pallet index 6,
    # error index 79) must surface as an actionable message, not a generic
    # ExtrinsicFailed. No live node: metadata is stubbed.
    from types import SimpleNamespace

    from flchain_fl.chain_client import _describe_dispatch_error

    class _Metadata:
        def get_module_error(self, module_index, error_index):
            assert (module_index, error_index) == (6, 79)
            return SimpleNamespace(
                name="InsufficientCommitmentCollateral", docs=[]
            )

    substrate = SimpleNamespace(metadata=_Metadata())
    raw = {"Module": {"index": 6, "error": "0x4f000000"}}
    message = _describe_dispatch_error(substrate, raw)
    assert "InsufficientCommitmentCollateral" in message
    # Missing-collateral condition and how to inspect free vs reserved.
    assert "free balance" in message
    assert "collateral K" in message
    assert "data.free" in message
    assert "data.reserved" in message
    assert "free vs" in message and "reserved" in message
    assert "get_free_balance" in message
    assert "get_reserved_balance" in message

    # Fallback: an already-decoded string naming the error gets the hint too.
    fallback = _describe_dispatch_error(
        SimpleNamespace(metadata=_Metadata()),
        "FlPow.InsufficientCommitmentCollateral",
    )
    assert "data.free" in fallback and "data.reserved" in fallback

    # Other errors are untouched (no collateral hint).
    class _OtherMetadata:
        def get_module_error(self, module_index, error_index):
            return SimpleNamespace(name="DuplicateCommitment", docs=[])

    other = _describe_dispatch_error(
        SimpleNamespace(metadata=_OtherMetadata()),
        {"Module": {"index": 6, "error": "0x27000000"}},
    )
    assert "DuplicateCommitment" in other
    assert "data.free is at least K" not in other


def test_assert_block_success_surfaces_insufficient_commitment_collateral_hint():
    # Full decoded path (ExtrinsicFailed event -> _ExtrinsicDispatchFailure)
    # without a live node.
    from flchain_fl.chain_client import _ExtrinsicDispatchFailure

    class _CollateralSubstrate:
        RAW = "0xcccc"
        HASH = _extrinsic_hash_of(RAW)

        class _Metadata:
            def get_module_error(self, module_index, error_index):
                assert (module_index, error_index) == (6, 79)
                return {"name": "InsufficientCommitmentCollateral"}

        metadata = _Metadata()

        def rpc_request(self, method, params):
            assert method == "chain_getBlock"
            return {"result": {"block": {"extrinsics": [self.RAW]}}}

        def get_events(self, block_hash):
            return [
                _FakeEvent(
                    {
                        "phase": "ApplyExtrinsic",
                        "extrinsic_idx": 0,
                        "module_id": "System",
                        "event_id": "ExtrinsicFailed",
                        "attributes": {
                            "dispatch_error": {
                                "Module": {"index": 6, "error": "0x4f000000"}
                            }
                        },
                    }
                )
            ]

    client = _make_test_client(_CollateralSubstrate())
    with pytest.raises(
        _ExtrinsicDispatchFailure, match="InsufficientCommitmentCollateral"
    ) as caught:
        client._assert_block_success("0xhead", _CollateralSubstrate.HASH)
    assert caught.value.module_index == 6
    assert caught.value.error_index == 79
    assert caught.value.error_name == "InsufficientCommitmentCollateral"
    text = str(caught.value)
    assert "free balance" in text
    assert "data.free" in text and "data.reserved" in text


def test_get_free_and_reserved_balance_read_system_account():
    client = _make_test_client(_FlakySubstrate())
    queries = []

    def query(module, storage_function, params):
        queries.append((module, storage_function, params))
        return {"data": {"free": 123, "reserved": 456}}

    client._query_value = query
    client._resolve_account_id = lambda _worker_id: "5Alice"
    assert client.get_free_balance("5Alice") == 123
    assert client.get_reserved_balance("5Alice") == 456
    assert queries == [
        ("System", "Account", ["5Alice"]),
        ("System", "Account", ["5Alice"]),
    ]

    client._query_value = lambda *_args: None
    assert client.get_free_balance("5Alice") == 0
    assert client.get_reserved_balance("5Alice") == 0


def test_inclusion_timeout_is_not_retryable():
    # Regression: "timed out waiting for extrinsic" was in the retryable
    # set, but an inclusion timeout only means we stopped LOOKING — the
    # signed (immortal-era) extrinsic stays valid in the pool and routinely
    # lands afterwards, so resubmitting with a fresh nonce double-executed
    # non-idempotent calls (submit_commitment, create_task, bond_aggregator).
    from flchain_fl.chain_client import _submission_retryable

    assert not _submission_retryable(
        ConnectionError(
            "Extrinsic submission failed: Timed out waiting for "
            "extrinsic 0xabc inclusion"
        )
    )
    # Pool rejections DID provably never execute — still retried.
    assert _submission_retryable(ConnectionError("Transaction is temporarily banned"))
    assert _submission_retryable(ConnectionError("Priority is too low"))
    assert _submission_retryable(ConnectionError("Transaction is outdated"))
    # A dispatch failure means it executed and was rejected: never retried.
    assert not _submission_retryable(
        ConnectionError("failed in block 0x1 (DuplicateCommitment)")
    )


def test_inclusion_scan_walks_back_over_skipped_blocks():
    # Regression: the waiter only inspected the instantaneous head, so an
    # extrinsic included in a block that was no longer head by the next poll
    # was never observed — the call raised TimeoutError even though it had
    # executed.
    from flchain_fl.chain_client import SubstrateRPCClient

    client = SubstrateRPCClient.__new__(SubstrateRPCClient)
    parents = {"h3": "h2", "h2": "h1", "h1": "h0"}
    checked: list[str] = []

    def _assert_block_success(block_hash, extrinsic_hash):
        checked.append(block_hash)
        if block_hash != "h1":  # the extrinsic landed two blocks back
            raise LookupError("not here")

    def _retry_rpc(_label, call):
        return call()

    client._assert_block_success = _assert_block_success
    client._retry_rpc = _retry_rpc
    client._substrate = type(
        "_S",
        (),
        {
            "rpc_request": staticmethod(
                lambda _method, params: {
                    "result": {"block": {"header": {"parentHash": parents[params[0]]}}}
                }
            )
        },
    )()

    assert client._scan_back_for_extrinsic(
        head="h3", stop_at="h0", extrinsic_hash="0xabc"
    )
    assert checked == ["h3", "h2", "h1"]


def test_inclusion_wait_surfaces_executed_dispatch_failure_immediately():
    from flchain_fl.chain_client import (
        SubstrateRPCClient,
        _ExtrinsicDispatchFailure,
    )

    client = SubstrateRPCClient.__new__(SubstrateRPCClient)
    client._retry_rpc = lambda _label, call: call()
    client._substrate = type("_S", (), {"get_chain_head": staticmethod(lambda: "h1")})()

    def failed_scan(**_kwargs):
        raise _ExtrinsicDispatchFailure("extrinsic failed in block h1")

    client._scan_back_for_extrinsic = failed_scan
    with pytest.raises(ConnectionError, match="failed in block h1"):
        client._wait_for_block_inclusion(
            "0xabc", previous_head="h0", timeout=0.01, interval=0
        )


def test_submit_call_once_preserves_structured_dispatch_failure():
    from flchain_fl.chain_client import _ExtrinsicDispatchFailure

    substrate = _FlakySubstrate()
    substrate.submit_failures = 0
    client = _make_test_client(substrate)
    client._auto_seal = False
    rejected = _ExtrinsicDispatchFailure(
        "extrinsic failed in block h1: VrfProofInvalid",
        module_index=15,
        error_index=35,
        error_name="VrfProofInvalid",
    )

    def reject_inclusion(*_args, **_kwargs):
        raise rejected

    client._wait_for_block_inclusion = reject_inclusion
    with pytest.raises(_ExtrinsicDispatchFailure) as caught:
        client._submit_call_once(
            {"module": "FlPow"}, keypair=client._signer, sudo=False
        )

    assert caught.value is rejected
    assert caught.value.error_name == "VrfProofInvalid"
    assert client._cached_nonces == {}


def test_inclusion_wait_retries_transient_rpc_scan_failure():
    from flchain_fl.chain_client import SubstrateRPCClient

    client = SubstrateRPCClient.__new__(SubstrateRPCClient)
    client._retry_rpc = lambda _label, call: call()
    client._substrate = type("_S", (), {"get_chain_head": staticmethod(lambda: "h1")})()
    attempts = 0

    def flaky_scan(**_kwargs):
        nonlocal attempts
        attempts += 1
        if attempts == 1:
            raise ConnectionError("temporary block lookup failure")
        return True

    client._scan_back_for_extrinsic = flaky_scan
    client._wait_for_block_inclusion(
        "0xabc", previous_head="h0", timeout=0.1, interval=0
    )
    assert attempts == 2


def test_in_memory_bootstrap_demo_state_uses_configured_shard_count():
    client = InMemoryChainClient()
    client.bootstrap_demo_state(
        task_id=1,
        model_hash="0x" + "11" * 32,
        crt_primes=(59, 61, 67, 71),
        worker_id="worker-a",
    )
    assert client.tasks[1].num_shards == 4
    client.aggregator_bonded = True
    client.crank_round(1, shard_index=3)
    with pytest.raises(ValueError, match="unknown shard"):
        client.crank_round(1, shard_index=4)
