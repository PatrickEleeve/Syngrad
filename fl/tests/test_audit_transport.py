"""Selected-only, cross-process DP audit reveal transport."""

from __future__ import annotations

import json
import os
import stat
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from flchain_fl import audit_transport
from flchain_fl.audit_object_store import AuditRevealStoreRole
from flchain_fl.audit_transport import AuditRevealStore, AuditRevealStoreError
from flchain_fl.chain_client import (
    AuditPruneSnapshot,
    InMemoryChainClient,
    SubstrateRPCClient,
)
from flchain_fl.dp import derive_dp_noise_seed
from flchain_fl.settlement import AuditReveal
from flchain_fl.dp import DpPolicy, _dp_noise_commitment, quantize_dp_sigma
from flchain_fl.worker import FLWorker

from scripts import auditor_settle_loop
from scripts.auditor_settle_loop import (
    EmptyEpochCrank,
    RewardMaturityCrank,
    _build_operator_audit_reveal_store,
    close_elapsed_audit_challenges,
    close_elapsed_audit_votes,
    discover_settlement_frontier,
    drain_pending_audits,
    prune_terminal_audit_reveals,
    validate_audit_transport_config,
)

TASK_ID = 7
LOCAL_ENTROPY = b"l" * 32
CHAIN_BEACON = b"b" * 32
POLICY = DpPolicy(
    sample_rate_milli=1_000,
    clip_norm_quantized=1_000_000,
    accountant_id=1,
)


def test_permissionless_operator_treats_empty_sudo_uri_as_unconfigured(monkeypatch):
    captured = {}

    def fake_client(rpc_url, *, signer_uri, sudo_uri, auto_seal):
        captured.update(
            rpc_url=rpc_url,
            signer_uri=signer_uri,
            sudo_uri=sudo_uri,
            auto_seal=auto_seal,
        )
        return object()

    monkeypatch.setattr(auditor_settle_loop, "DEPLOYMENT_MODE", "local")
    monkeypatch.setattr(auditor_settle_loop, "SubstrateRPCClient", fake_client)
    monkeypatch.setenv("OPERATOR_SIGNER_URI", "//Three")
    monkeypatch.setenv("CHAIN_SUDO_URI", "")

    assert auditor_settle_loop.build_chain() is not None
    assert captured == {
        "rpc_url": auditor_settle_loop.RPC_URL,
        "signer_uri": "//Three",
        "sudo_uri": None,
        "auto_seal": False,
    }


def _reveal(*, worker: str = "alice", epoch: int = 3, shard: int = 2) -> AuditReveal:
    del worker
    seed = derive_dp_noise_seed(
        LOCAL_ENTROPY,
        CHAIN_BEACON,
        task_id=TASK_ID,
        epoch=epoch,
        shard_index=shard,
    )
    return AuditReveal(
        dp_noise_seed=seed,
        dp_sigma=0.3,
        local_entropy=LOCAL_ENTROPY,
        chain_beacon=CHAIN_BEACON,
        beacon_block=10,
        dp_vrf_pre_output=b"p" * 32,
        dp_vrf_proof=b"v" * 64,
    )


def test_store_round_trip_is_atomic_private_and_consuming(tmp_path):
    directory = tmp_path / "reveals"
    store = AuditRevealStore(directory)
    destination = store.publish("alice", TASK_ID, 3, 2, _reveal())

    assert destination.exists()
    assert "alice" not in destination.name
    assert not list(directory.glob("*.tmp"))
    if os.name == "posix":
        assert stat.S_IMODE(directory.stat().st_mode) == 0o700
        assert stat.S_IMODE(destination.stat().st_mode) == 0o600

    # A different selected key cannot consume or discover this reveal.
    assert store.consume("alice", TASK_ID, 3, 1) is None
    restored = store.consume("alice", TASK_ID, 3, 2)
    assert restored == _reveal()
    assert not destination.exists()
    assert store.consume("alice", TASK_ID, 3, 2) is None


def test_authenticated_reveal_detects_transport_tampering(tmp_path):
    Keypair = pytest.importorskip("flchain_fl._substrate").Keypair

    worker = Keypair.create_from_uri("//Alice")
    directory = tmp_path / "signed-reveals"
    writer = AuditRevealStore(directory, signer=worker.sign, require_auth=True)
    destination = writer.publish(worker.ss58_address, TASK_ID, 3, 2, _reveal())
    reader = AuditRevealStore(
        directory,
        verifier=lambda account, message, signature: (
            account == worker.ss58_address and worker.verify(message, signature)
        ),
        require_auth=True,
    )
    assert reader.peek(worker.ss58_address, TASK_ID, 3, 2) == _reveal()

    payload = json.loads(destination.read_text(encoding="utf-8"))
    payload["reveal"]["dp_sigma"] = 9.9
    destination.write_text(json.dumps(payload), encoding="utf-8")
    with pytest.raises(AuditRevealStoreError, match="signature is invalid"):
        reader.peek(worker.ss58_address, TASK_ID, 3, 2)


def test_production_reader_rejects_unsigned_legacy_reveal(tmp_path):
    directory = tmp_path / "unsigned-reveals"
    AuditRevealStore(directory).publish("alice", TASK_ID, 3, 2, _reveal())
    reader = AuditRevealStore(
        directory,
        verifier=lambda *_args: True,
        require_auth=True,
    )
    with pytest.raises(AuditRevealStoreError, match="missing worker authentication"):
        reader.peek("alice", TASK_ID, 3, 2)


def test_terminal_delete_does_not_consume_other_keys(tmp_path):
    store = AuditRevealStore(tmp_path / "cleanup-reveals")
    store.publish("alice", TASK_ID, 3, 2, _reveal())
    assert store.delete("alice", TASK_ID, 3, 1) is False
    assert store.delete("alice", TASK_ID, 3, 2) is True
    assert store.delete("alice", TASK_ID, 3, 2) is False


def test_reader_rejects_resource_amplifying_transcript_tree(tmp_path, monkeypatch):
    store = AuditRevealStore(tmp_path / "bounded-reveals")
    path = store.publish(
        "alice",
        TASK_ID,
        3,
        2,
        {**vars(_reveal()), "transcript": {"values": list(range(8))}},
    )
    monkeypatch.setattr(audit_transport, "_MAX_TRANSPORT_NODES", 6)
    with pytest.raises(AuditRevealStoreError, match="not valid JSON"):
        store.peek("alice", TASK_ID, 3, 2)
    assert path.exists(), "committee reads must remain non-destructive"


def test_reader_caps_total_tensor_allocation_before_torch_decode(tmp_path, monkeypatch):
    store = AuditRevealStore(tmp_path / "tensor-cap-reveals")
    path = store.publish("alice", TASK_ID, 3, 2, _reveal())
    payload = json.loads(path.read_text(encoding="utf-8"))
    payload["reveal"]["transcript"] = {
        "tensor": {
            "__flchain_audit_value_v1__": "tensor",
            "dtype": "torch.float32",
            "shape": [4],
            "values": [1.0, 2.0, 3.0, 4.0],
        }
    }
    path.write_text(json.dumps(payload), encoding="utf-8")
    monkeypatch.setattr(audit_transport, "_MAX_TENSOR_ELEMENTS", 3)
    with pytest.raises(AuditRevealStoreError, match="not valid JSON"):
        store.peek("alice", TASK_ID, 3, 2)


def test_signed_reader_rejects_large_string_before_json_loads(tmp_path, monkeypatch):
    """A valid worker signature must not buy an allocation before auth checks."""
    Keypair = pytest.importorskip("flchain_fl._substrate").Keypair

    worker = Keypair.create_from_uri("//Alice")
    directory = tmp_path / "large-signed-string"
    path = AuditRevealStore(directory, signer=worker.sign).publish(
        worker.ss58_address, TASK_ID, 3, 2, _reveal()
    )
    original_loads = audit_transport.json.loads
    payload = original_loads(path.read_text(encoding="utf-8"))
    payload["reveal"]["transcript"] = {"large": "x" * 513}
    payload.pop("auth")
    payload["auth"] = {
        "scheme": "substrate-sr25519",
        "signature": worker.sign(audit_transport._signature_message(payload)).hex(),
    }
    path.write_text(json.dumps(payload), encoding="utf-8")

    loads_called = False

    def tracked_loads(*args, **kwargs):
        nonlocal loads_called
        loads_called = True
        return original_loads(*args, **kwargs)

    monkeypatch.setattr(audit_transport, "_MAX_STRING_UTF8_BYTES", 512)
    monkeypatch.setattr(audit_transport.json, "loads", tracked_loads)
    reader = AuditRevealStore(
        directory,
        verifier=lambda account, message, signature: (
            account == worker.ss58_address and worker.verify(message, signature)
        ),
        require_auth=True,
    )
    with pytest.raises(AuditRevealStoreError, match="not valid JSON"):
        reader.peek(worker.ss58_address, TASK_ID, 3, 2)
    assert loads_called is False


def test_json_prescan_counts_decoded_unicode_utf8_exactly(monkeypatch):
    # key = 1 byte; EURO SIGN = 3; the surrogate pair decodes to 4.
    encoded = b'{"x":"\\u20ac\\ud83d\\ude00"}'
    monkeypatch.setattr(audit_transport, "_MAX_STRING_UTF8_BYTES", 7)
    monkeypatch.setattr(audit_transport, "_MAX_TOTAL_UTF8_BYTES", 8)
    audit_transport._validate_json_resource_shape(encoded)

    monkeypatch.setattr(audit_transport, "_MAX_TOTAL_UTF8_BYTES", 7)
    with pytest.raises(ValueError, match="total UTF-8"):
        audit_transport._validate_json_resource_shape(encoded)


def test_transport_tree_counts_mapping_keys_and_string_values(monkeypatch):
    tree = {"é": "🙂"}  # 2 key bytes + 4 value bytes.
    monkeypatch.setattr(audit_transport, "_MAX_STRING_UTF8_BYTES", 4)
    monkeypatch.setattr(audit_transport, "_MAX_MAPPING_KEY_UTF8_BYTES", 2)
    monkeypatch.setattr(audit_transport, "_MAX_TOTAL_UTF8_BYTES", 6)
    audit_transport._validate_transport_tree(tree)

    monkeypatch.setattr(audit_transport, "_MAX_TOTAL_UTF8_BYTES", 5)
    with pytest.raises(ValueError, match="total UTF-8"):
        audit_transport._validate_transport_tree(tree)
    monkeypatch.setattr(audit_transport, "_MAX_TOTAL_UTF8_BYTES", 6)
    monkeypatch.setattr(audit_transport, "_MAX_MAPPING_KEY_UTF8_BYTES", 1)
    with pytest.raises(ValueError, match="mapping key"):
        audit_transport._validate_transport_tree(tree)


def test_publish_caps_individual_and_cumulative_string_utf8(tmp_path, monkeypatch):
    store = AuditRevealStore(tmp_path / "publish-string-budget")
    monkeypatch.setattr(audit_transport, "_MAX_STRING_UTF8_BYTES", 128)
    with pytest.raises(AuditRevealStoreError, match="finite JSON values"):
        store.publish(
            "alice",
            TASK_ID,
            3,
            2,
            {**vars(_reveal()), "transcript": {"value": "x" * 129}},
        )

    monkeypatch.setattr(audit_transport, "_MAX_STRING_UTF8_BYTES", 100)
    monkeypatch.setattr(audit_transport, "_MAX_TOTAL_UTF8_BYTES", 150)
    with pytest.raises(ValueError, match="total UTF-8"):
        audit_transport._encode_transport_value({"first": "x" * 80, "second": "y" * 80})
    assert not list(store.directory.glob("reveal-*.json"))


def test_publish_caps_mapping_keys_and_decoded_byte_values(tmp_path, monkeypatch):
    store = AuditRevealStore(tmp_path / "publish-byte-budget")
    monkeypatch.setattr(audit_transport, "_MAX_MAPPING_KEY_UTF8_BYTES", 4)
    with pytest.raises(AuditRevealStoreError, match="finite JSON values"):
        store.publish(
            "alice",
            TASK_ID,
            3,
            2,
            {**vars(_reveal()), "transcript": {"large": 1}},
        )

    monkeypatch.setattr(audit_transport, "_MAX_MAPPING_KEY_UTF8_BYTES", 4_096)
    monkeypatch.setattr(audit_transport, "_MAX_DECODED_BYTES_VALUE", 4)
    with pytest.raises(AuditRevealStoreError, match="finite JSON values"):
        store.publish(
            "alice",
            TASK_ID,
            3,
            2,
            {**vars(_reveal()), "transcript": {"blob": b"12345"}},
        )

    monkeypatch.setattr(audit_transport, "_MAX_DECODED_BYTES_VALUE", 4)
    monkeypatch.setattr(audit_transport, "_MAX_TOTAL_DECODED_BYTES", 6)
    with pytest.raises(AuditRevealStoreError, match="finite JSON values"):
        store.publish(
            "alice",
            TASK_ID,
            3,
            2,
            {
                **vars(_reveal()),
                "transcript": {"a": b"1234", "b": b"5678"},
            },
        )
    assert not list(store.directory.glob("reveal-*.json"))


def test_reader_caps_tagged_hex_before_decoding(tmp_path, monkeypatch):
    store = AuditRevealStore(tmp_path / "read-byte-budget")
    path = store.publish("alice", TASK_ID, 3, 2, _reveal())
    payload = json.loads(path.read_text(encoding="utf-8"))
    payload["reveal"]["transcript"] = {
        "blob": {
            "__flchain_audit_value_v1__": "bytes",
            "hex": "00" * 5,
        }
    }
    path.write_text(json.dumps(payload), encoding="utf-8")

    monkeypatch.setattr(audit_transport, "_MAX_DECODED_BYTES_VALUE", 4)

    def must_not_decode(_value):
        raise AssertionError("tagged bytes were decoded before budget validation")

    monkeypatch.setattr(audit_transport, "_decode_transport_value", must_not_decode)
    with pytest.raises(AuditRevealStoreError, match="not valid JSON"):
        store.peek("alice", TASK_ID, 3, 2)

    payload["reveal"]["transcript"] = {
        "first": {"__flchain_audit_value_v1__": "bytes", "hex": "00" * 3},
        "second": {"__flchain_audit_value_v1__": "bytes", "hex": "00" * 3},
    }
    path.write_text(json.dumps(payload), encoding="utf-8")
    monkeypatch.setattr(audit_transport, "_MAX_DECODED_BYTES_VALUE", 3)
    monkeypatch.setattr(audit_transport, "_MAX_TOTAL_DECODED_BYTES", 5)
    with pytest.raises(AuditRevealStoreError, match="not valid JSON"):
        store.peek("alice", TASK_ID, 3, 2)


def test_normalize_transcript_does_not_use_json_round_trip(monkeypatch):
    def forbidden(*_args, **_kwargs):
        raise AssertionError("normalization must not serialize the whole transcript")

    monkeypatch.setattr(audit_transport.json, "dumps", forbidden)
    monkeypatch.setattr(audit_transport.json, "loads", forbidden)
    assert audit_transport._normalize_transcript({"blob": b"ok"}) == {"blob": b"ok"}


class _AuditChain:
    def __init__(self) -> None:
        self.pending = [
            # `requested_at` must be present: the operator loop now treats a
            # MISSING requested_at as already past its reveal deadline (older
            # storage shape) and resolves it as a failure instead of skipping.
            # Both entries carry a recent requested_at so the "awaiting
            # reveal" skip path is exercised rather than the expired path.
            {
                "worker": "alice",
                "task_id": TASK_ID,
                "epoch": 3,
                "shard_index": 2,
                "requested_at": 0,
            },
            {
                "worker": "bob",
                "task_id": TASK_ID,
                "epoch": 3,
                "shard_index": 1,
                "requested_at": 0,
            },
        ]
        self._block = 0
        reveal = _reveal()
        self.commitments = [
            {
                "worker": "alice",
                "epoch": 3,
                "shard_index": 2,
                "submitted_at": 12,
                "dp_sigma_quantized": quantize_dp_sigma(reveal.dp_sigma),
                "dp_noise_commitment": _dp_noise_commitment(
                    reveal.dp_noise_seed, reveal.dp_sigma, POLICY
                ),
                "dp_policy": POLICY.as_dict(),
            }
        ]
        self.resolved: list[dict] = []

    def get_block_number(self) -> int:
        return self._block

    def list_pending_audits(self, task_id):
        return list(self.pending) if int(task_id) == TASK_ID else []

    def list_commitments(self, task_id):
        return list(self.commitments) if int(task_id) == TASK_ID else []

    def validate_dp_noise_beacon(self, worker, block_number, block_hash, submitted_at):
        return (
            worker == "alice"
            and block_number == 10
            and block_hash == CHAIN_BEACON
            and submitted_at == 12
        )

    def verify_dp_vrf(self, worker, **kwargs):
        return (
            worker == "alice"
            and kwargs["pre_output"] == b"p" * 32
            and kwargs["proof"] == b"v" * 64
            and kwargs["expected_output"] == LOCAL_ENTROPY
        )

    def resolve_audit(self, **kwargs):
        self.resolved.append(kwargs)


def test_operator_resolves_available_reveal_and_skips_missing(tmp_path):
    chain = _AuditChain()
    store = AuditRevealStore(tmp_path / "reveals")
    store.publish("alice", TASK_ID, 3, 2, _reveal())

    summary = drain_pending_audits(
        chain,
        task_id=TASK_ID,
        reveal_store=store,
        committee_uris=["//Alice"],
    )

    assert summary == (1, 1, 0)
    assert len(chain.resolved) == 1
    assert chain.resolved[0]["worker"] == "alice"
    assert chain.resolved[0]["passed"] is True


def test_operator_fails_missing_reveal_after_onchain_grace_period():
    chain = _AuditChain()
    chain.pending = [
        {
            "worker": "alice",
            "task_id": TASK_ID,
            "epoch": 3,
            "shard_index": 2,
            "requested_at": 10,
        }
    ]
    chain.get_block_number = lambda: 31

    summary = drain_pending_audits(
        chain,
        task_id=TASK_ID,
        reveal_store=None,
        committee_uris=["//Alice"],
        reveal_grace_blocks=20,
    )

    assert summary == (1, 0, 0)
    assert chain.resolved[0]["passed"] is False


def test_unverified_bypass_is_explicit_and_forbidden_in_production():
    chain = _AuditChain()
    summary = drain_pending_audits(
        chain,
        task_id=TASK_ID,
        reveal_store=None,
        committee_uris=None,
        allow_unverified_audits=True,
    )
    assert summary == (0, 0, 2)
    assert all(entry["passed"] is True for entry in chain.resolved)

    with pytest.raises(RuntimeError, match="forbidden in production"):
        validate_audit_transport_config(
            deployment_mode="production",
            reveal_directory=str(Path("private-reveals")),
            allow_unverified_audits=True,
        )
    # The production operator never reads verdict material, but it does own
    # the terminal janitor. Omitting the mailbox/queue would retain raw
    # batches and optimizer state forever.
    with pytest.raises(RuntimeError, match="requires FLCHAIN_AUDIT_REVEAL_STORE=s3"):
        validate_audit_transport_config(
            deployment_mode="production",
            reveal_directory=None,
            allow_unverified_audits=False,
            resolve_audits=False,
        )
    validate_audit_transport_config(
        deployment_mode="production",
        reveal_directory=None,
        reveal_backend="s3",
        allow_unverified_audits=False,
        resolve_audits=False,
        cleanup_state_path=str(Path("audit-cleanup.json")),
    )
    with pytest.raises(RuntimeError, match="consumes the shared reveal"):
        validate_audit_transport_config(
            deployment_mode="production",
            reveal_directory=str(Path("private-reveals")),
            allow_unverified_audits=False,
            resolve_audits=True,
        )

    with pytest.raises(RuntimeError, match="allowed only"):
        validate_audit_transport_config(
            deployment_mode="production",
            reveal_directory=str(Path("private-reveals")),
            reveal_backend="local",
            allow_unverified_audits=False,
            cleanup_state_path=str(Path("audit-cleanup.json")),
        )
    validate_audit_transport_config(
        deployment_mode="production",
        reveal_directory=str(Path("private-reveals")),
        reveal_backend="local",
        single_host_rehearsal=True,
        allow_unverified_audits=False,
        cleanup_state_path=str(Path("audit-cleanup.json")),
    )


@pytest.mark.parametrize("backend", ["s3", "gcs"])
def test_operator_reveal_store_roles_are_pinned_to_connected_genesis(monkeypatch, backend):
    calls = []

    class _Chain:
        def get_genesis_hash(self):
            return b"o" * 32

    def fake_builder(env, **kwargs):
        calls.append((dict(env), dict(kwargs)))
        return object()

    monkeypatch.setattr(
        "scripts.auditor_settle_loop.build_audit_reveal_store",
        fake_builder,
    )
    base_env = {"FLCHAIN_AUDIT_REVEAL_STORE": backend}
    reader = _build_operator_audit_reveal_store(
        _Chain(),
        role=AuditRevealStoreRole.READER,
        deployment_mode="production",
        environ=base_env,
    )
    janitor = _build_operator_audit_reveal_store(
        _Chain(),
        role=AuditRevealStoreRole.JANITOR,
        deployment_mode="production",
        environ=base_env,
    )

    assert reader is not None and janitor is not None
    assert all(call[0]["FLCHAIN_AUDIT_REVEAL_STORE"] == backend for call in calls)
    assert [call[1]["role"].value for call in calls] == ["reader", "janitor"]
    assert all(call[1]["genesis_hash"] == b"o" * 32 for call in calls)


@pytest.mark.parametrize("backend", ["s3", "gcs"])
def test_production_remote_audit_cleanup_requires_durable_queue(backend):
    config = dict(deployment_mode="production", reveal_directory=None,
                  reveal_backend=backend, allow_unverified_audits=False)
    with pytest.raises(RuntimeError, match="OPERATOR_AUDIT_CLEANUP_STATE"):
        validate_audit_transport_config(**config)
    validate_audit_transport_config(**config, cleanup_state_path="audit-cleanup.json")


def test_production_operator_closes_without_consuming_verifier_reveal(tmp_path):
    class _CommitteeChain:
        def __init__(self) -> None:
            self.closed = []

        def get_block_number(self):
            return 50

        def list_pending_audits(self, task_id):
            assert task_id == TASK_ID
            return [{"worker": "alice", "epoch": 3, "shard_index": 2}]

        def account_pubkey(self, worker):
            assert worker == "alice"
            return b"a" * 32

        def audit_vote_deadline(self, key):
            assert len(key) == 32
            return 40

        def close_audit_vote(self, task_id, worker, epoch, shard_index):
            self.closed.append((task_id, worker, epoch, shard_index))

    store = AuditRevealStore(tmp_path / "committee-reveals")
    store.publish("alice", TASK_ID, 3, 2, _reveal())
    chain = _CommitteeChain()

    assert close_elapsed_audit_votes(chain, task_id=TASK_ID) == (1, 0)
    assert chain.closed == [(TASK_ID, "alice", 3, 2)]
    # Both verifier readers can still peek after the operator pass.
    assert store.peek("alice", TASK_ID, 3, 2) == _reveal()
    assert store.peek("alice", TASK_ID, 3, 2) == _reveal()


def test_operator_retries_missing_committee_without_resolving_worker():
    class _CommitteeUnavailableChain:
        def __init__(self) -> None:
            self.retried = []

        def get_block_number(self):
            return 50

        def list_pending_audits(self, task_id):
            assert task_id == TASK_ID
            return [{"worker": "alice", "epoch": 3, "shard_index": 2}]

        def account_pubkey(self, worker):
            assert worker == "alice"
            return b"a" * 32

        def audit_vote_deadline(self, key):
            assert len(key) == 32
            return None

        def retry_audit_committee(self, task_id, worker, epoch, shard_index):
            self.retried.append((task_id, worker, epoch, shard_index))

        def close_audit_vote(self, *_args):
            raise AssertionError("a missing committee has no vote window to close")

    chain = _CommitteeUnavailableChain()

    assert close_elapsed_audit_votes(chain, task_id=TASK_ID) == (0, 1)
    assert chain.retried == [(TASK_ID, "alice", 3, 2)]


def test_operator_persists_call18_backoff_before_retry(tmp_path):
    class _CommitteeUnavailableChain:
        def __init__(self) -> None:
            self.block = 100
            self.retried = []

        def get_block_number(self):
            return self.block

        def list_pending_audits(self, task_id):
            assert task_id == TASK_ID
            return [{"worker": "alice", "epoch": 3, "shard_index": 2}]

        def account_pubkey(self, worker):
            assert worker == "alice"
            return b"a" * 32

        def audit_vote_deadline(self, key):
            assert len(key) == 32
            return None

        def settled_audit_vote(self, key):
            assert len(key) == 32
            return None

        def retry_audit_committee(self, task_id, worker, epoch, shard_index):
            self.retried.append((task_id, worker, epoch, shard_index))

    chain = _CommitteeUnavailableChain()
    state = tmp_path / "ops" / "audit-cleanup.json"

    assert close_elapsed_audit_votes(
        chain,
        task_id=TASK_ID,
        cleanup_state_path=str(state),
        retry_backoff_blocks=10,
    ) == (0, 1)
    assert len(chain.retried) == 1

    # Same process or a restarted process reads the same durable cooldown.
    assert close_elapsed_audit_votes(
        chain,
        task_id=TASK_ID,
        cleanup_state_path=str(state),
        retry_backoff_blocks=10,
    ) == (0, 1)
    chain.block = 109
    assert close_elapsed_audit_votes(
        chain,
        task_id=TASK_ID,
        cleanup_state_path=str(state),
        retry_backoff_blocks=10,
    ) == (0, 1)
    assert len(chain.retried) == 1

    chain.block = 110
    assert close_elapsed_audit_votes(
        chain,
        task_id=TASK_ID,
        cleanup_state_path=str(state),
        retry_backoff_blocks=10,
    ) == (0, 1)
    assert len(chain.retried) == 2


def test_settlement_frontier_resumes_from_task_markers_without_history_replay():
    class _Chain:
        def __init__(self, settled_through):
            self.settled_through = settled_through
            self.reads = []

        def is_task_epoch_settled(self, task_id, epoch):
            self.reads.append((task_id, epoch))
            return epoch <= self.settled_through

    caught_up = _Chain(settled_through=98)
    assert (
        discover_settlement_frontier(
            caught_up,
            task_id=TASK_ID,
            current_epoch=100,
            settle_lag=1,
        )
        == 98
    )
    assert caught_up.reads == [(TASK_ID, 98)]

    backlog = _Chain(settled_through=95)
    assert (
        discover_settlement_frontier(
            backlog,
            task_id=TASK_ID,
            current_epoch=100,
            settle_lag=1,
        )
        == 95
    )
    assert backlog.reads == [
        (TASK_ID, 98),
        (TASK_ID, 97),
        (TASK_ID, 96),
        (TASK_ID, 95),
    ]
    assert (
        discover_settlement_frontier(
            backlog,
            task_id=TASK_ID,
            current_epoch=100,
            settle_lag=1,
            configured_start=12,
        )
        == 12
    )


class _EmptyEpochChain:
    def __init__(self):
        self.head = "0x" + "ab" * 32
        self.block = 120
        self.task = {"status": "Assigned", "epoch": 3}
        self.started = 20
        self.grace = 100
        self.completion = None
        self.commitments = []
        self.reads = []
        self.calls = []
        self.submit_error = None
        self.advance = True

    def _get_finalized_head_hash(self):
        return self.head

    def _query_value(self, pallet, storage, params=None, *, block_hash=None):
        if storage != "AuditResults":
            assert block_hash == self.head
        assert params == (None if pallet == "System" else [TASK_ID])
        self.reads.append((pallet, storage))
        return {
            ("System", "Number"): self.block,
            ("TaskRegistry", "Tasks"): self.task,
            ("TaskRegistry", "TaskEpochStartedAt"): self.started,
            ("TaskRegistry", "TaskCompletionRequests"): self.completion,
            ("FlPow", "VerifiedCommitments"): self.commitments,
            ("FlPow", "AuditResults"): [],
        }[(pallet, storage)]

    def _constant(self, pallet, name, *, default, required, block_hash):
        if name == "PruneRetentionEpochs":
            assert pallet == "FlPow" and required and block_hash == self.head
            return 2
        assert (pallet, name) == ("FlPow", "EmptyEpochGraceBlocks")
        assert required and block_hash == self.head
        return self.grace

    def skip_empty_task_epoch(self, task_id):
        assert task_id == TASK_ID
        self.calls.append(task_id)
        if self.submit_error:
            raise self.submit_error
        if self.advance:
            self.task["epoch"] += 1
            self.started = self.block
        return "submitted"


def _empty_epoch_crank(chain):
    return EmptyEpochCrank(chain, task_id=TASK_ID, retry_blocks=20)


@pytest.mark.parametrize("status", ["Assigned", {"Assigned": None}])
def test_empty_epoch_crank_rescues_at_exact_grace_with_one_finalized_snapshot(status):
    chain = _EmptyEpochChain()
    chain.task["status"] = status
    chain.commitments = [{"epoch": 2}]  # Historical work does not block rescue.
    assert _empty_epoch_crank(chain).run_once() is True
    assert chain.task["epoch"] == 4
    assert chain.calls == [TASK_ID]
    assert ("FlPow", "VerifiedCommitments") in chain.reads


@pytest.mark.parametrize(
    "field,value",
    [
        ("block", 119),
        ("started", None),
        ("completion", {"drain_epoch": 3}),
        ("completion", {}),
        ("commitments", [{"epoch": 3}]),
        ("task", None),
        ("task", {"status": "Completed", "epoch": 3}),
        ("task", {"status": "Pending", "epoch": 3}),
        ("task", {"status": "unknown", "epoch": 3}),
    ],
)
def test_empty_epoch_crank_does_not_submit_when_ineligible(field, value):
    chain = _EmptyEpochChain()
    setattr(chain, field, value)
    assert _empty_epoch_crank(chain).run_once() is False
    assert chain.calls == []


@pytest.mark.parametrize(
    "field,value",
    [
        ("block", None),
        ("block", True),
        ("started", -1),
        ("started", 121),
        ("grace", 0),
        ("grace", None),
        ("grace", True),
        ("grace", "100"),
        ("task", []),
        ("task", {"status": "Assigned", "epoch": "3"}),
        ("commitments", None),
        ("commitments", {}),
        ("commitments", [None]),
        ("commitments", [{"epoch": None}]),
    ],
)
def test_empty_epoch_crank_fails_closed_on_malformed_snapshot(field, value):
    chain = _EmptyEpochChain()
    setattr(chain, field, value)
    with pytest.raises(ConnectionError):
        _empty_epoch_crank(chain).run_once()
    assert chain.calls == []


@pytest.mark.parametrize(
    "method", ["_get_finalized_head_hash", "_query_value", "_constant"]
)
def test_empty_epoch_crank_fails_closed_on_rpc_error(monkeypatch, method):
    chain = _EmptyEpochChain()

    def unavailable(*args, **kwargs):
        raise ConnectionError("RPC unavailable")

    monkeypatch.setattr(chain, method, unavailable)
    with pytest.raises(ConnectionError, match="RPC unavailable"):
        _empty_epoch_crank(chain).run_once()
    assert chain.calls == []


@pytest.mark.parametrize(
    "error",
    [
        "EpochNotEmpty",
        "EpochGraceNotElapsed",
        "EpochStartUnknown",
        "TaskCompletionPending",
        "TaskNotAssigned",
        "TaskNotFound",
    ],
)
def test_empty_epoch_crank_tolerates_dispatch_races_and_limits_fees(error):
    chain = _EmptyEpochChain()
    chain.submit_error = RuntimeError(error)
    crank = _empty_epoch_crank(chain)
    assert crank.run_once() is False
    chain.block += 19
    assert crank.run_once() is False
    assert chain.calls == [TASK_ID]
    chain.block += 1
    assert crank.run_once() is False
    assert chain.calls == [TASK_ID, TASK_ID]


def test_empty_epoch_crank_limits_ambiguous_submission_retries():
    chain = _EmptyEpochChain()
    chain.submit_error = ConnectionError("inclusion timeout")
    crank = _empty_epoch_crank(chain)
    with pytest.raises(ConnectionError, match="inclusion timeout"):
        crank.run_once()
    assert crank.run_once() is False
    chain.block += 20
    chain.submit_error = None
    assert crank.run_once() is True
    assert chain.calls == [TASK_ID, TASK_ID]


def test_empty_epoch_crank_uses_chain_state_after_competitor_or_restart():
    chain = _EmptyEpochChain()
    first, competitor = _empty_epoch_crank(chain), _empty_epoch_crank(chain)
    assert first.run_once() is True
    assert competitor.run_once() is False
    assert _empty_epoch_crank(chain).run_once() is False  # Restart.
    chain.block += chain.grace
    assert competitor.run_once() is True
    assert chain.calls == [TASK_ID, TASK_ID]


def test_empty_epoch_crank_throttles_unchanged_success_and_reconnect():
    chain = _EmptyEpochChain()
    chain.advance = False
    crank = _empty_epoch_crank(chain)
    assert crank.run_once() is True
    replacement = _EmptyEpochChain()
    crank.chain = replacement
    assert crank.run_once() is False
    assert replacement.calls == []
    replacement.block += 20
    assert crank.run_once() is True


def test_empty_epoch_crank_rejects_zero_retry_window():
    with pytest.raises(ValueError, match="RETRY_BLOCKS must be >= 1"):
        EmptyEpochCrank(_EmptyEpochChain(), task_id=TASK_ID, retry_blocks=0)


@pytest.mark.parametrize("profile", ["V1Norm", "V2Sketch"])
def test_operator_runs_empty_epoch_rescue_once_before_profile_and_shards(
    monkeypatch, profile
):
    chain = _EmptyEpochChain()
    events = []
    submit = chain.skip_empty_task_epoch

    def rescue(task_id):
        events.append("skip")
        return submit(task_id)

    chain.skip_empty_task_epoch = rescue
    chain.get_task_epoch = lambda task_id: chain.task["epoch"]
    chain.get_task_verification_profile = lambda task_id: profile
    chain.list_commitments = lambda task_id: []
    chain.crank_round = lambda task_id, shard_index: events.append(shard_index)
    chain.get_round = lambda task_id, shard_index: None
    chain.get_finalized_round = lambda task_id, shard_index: None

    class StopLoop(BaseException):
        pass

    def stop(*args, **kwargs):
        raise StopLoop

    monkeypatch.setattr(auditor_settle_loop, "TASK_ID", TASK_ID)
    monkeypatch.setattr(auditor_settle_loop, "OPERATOR_SHARDS", [0, 1])
    monkeypatch.setattr(auditor_settle_loop, "RESOLVE_AUDITS", False)
    monkeypatch.setattr(auditor_settle_loop, "REVEAL_BACKEND", "")
    monkeypatch.setattr(auditor_settle_loop, "AUDIT_CLEANUP_STATE", "")
    monkeypatch.setattr(
        auditor_settle_loop, "validate_audit_transport_config", lambda **kw: None
    )
    monkeypatch.setattr(auditor_settle_loop, "_build_chain_with_retry", lambda: chain)
    monkeypatch.setattr(
        auditor_settle_loop, "discover_settlement_frontier", lambda *a, **kw: 0
    )
    monkeypatch.setattr(auditor_settle_loop, "close_elapsed_audit_votes", stop)
    monkeypatch.setattr(auditor_settle_loop.time, "sleep", stop)
    with pytest.raises(StopLoop):
        auditor_settle_loop.main()
    assert events == (["skip", 0, 1] if profile == "V2Sketch" else ["skip"])


class _RewardMaturityChain:
    def __init__(
        self,
        *,
        cursor=0,
        next_reward_id=10,
        block=20,
        unlock_at=10,
        advances=True,
    ):
        self.cursor = cursor
        self.next_reward_id = next_reward_id
        self.block = block
        self.unlock_at = unlock_at
        self.advances = advances
        self.calls = []

    def get_reward_maturity_cursor(self):
        return self.cursor

    def get_next_reward_id(self):
        return self.next_reward_id

    def get_pending_reward(self, reward_id):
        assert reward_id == self.cursor
        return {
            "account": "alice",
            "amount": 25,
            "unlock_at": self.unlock_at,
            "epoch": 3,
        }

    def get_block_number(self):
        return self.block

    def mature_rewards(self, *, max_items):
        self.calls.append(max_items)
        if self.advances:
            self.cursor = min(self.next_reward_id, self.cursor + max_items)
        return "0xreward"


def test_reward_maturity_crank_is_due_aware_and_batch_bounded():
    future = _RewardMaturityChain(block=9, unlock_at=10)
    assert RewardMaturityCrank(future, max_batches=2, max_items=3).run_once() == 0
    assert future.calls == []

    due = _RewardMaturityChain(block=10, unlock_at=10)
    crank = RewardMaturityCrank(due, max_batches=2, max_items=3)
    assert crank.run_once() == 2
    assert due.calls == [3, 3]
    assert due.cursor == 6


def test_reward_maturity_crank_quarantines_unchanged_no_progress_frontier():
    chain = _RewardMaturityChain(advances=False)
    crank = RewardMaturityCrank(chain, max_batches=4, max_items=3)

    # At most one paid no-op reaches the chain. Subsequent loop ticks see the
    # same cursor/next/pending fingerprint and do not spin fees forever.
    assert crank.run_once() == 1
    assert crank.run_once() == 0
    assert chain.calls == [3]

    # A real frontier mutation permits one fresh attempt.
    chain.next_reward_id += 1
    assert crank.run_once() == 1
    assert chain.calls == [3, 3]


def test_reward_maturity_crank_advances_cursor_holes_without_block_probe():
    chain = _RewardMaturityChain(cursor=4, next_reward_id=5)
    chain.get_pending_reward = lambda reward_id: None
    chain.get_block_number = lambda: pytest.fail("holes do not need a due-block read")

    assert RewardMaturityCrank(chain, max_batches=1, max_items=2).run_once() == 1
    assert chain.cursor == 5


def test_operator_retains_reveal_through_challenge_window_then_prunes(tmp_path):
    class _LifecycleChain:
        def __init__(self) -> None:
            self.block = 50
            self.pending = [{"worker": "alice", "epoch": 3, "shard_index": 2}]
            self.settled = None
            self.challenge = False
            self.pruned = []
            self.retried = []

        def get_block_number(self):
            return self.block

        def list_pending_audits(self, task_id):
            assert task_id == TASK_ID
            return list(self.pending)

        def account_pubkey(self, worker):
            assert worker == "alice"
            return b"a" * 32

        def audit_vote_deadline(self, key):
            assert len(key) == 32
            return None if self.settled is not None else 40

        def retry_audit_committee(self, task_id, worker, epoch, shard_index):
            self.retried.append((task_id, worker, epoch, shard_index))

        def close_audit_vote(self, task_id, worker, epoch, shard_index):
            assert (task_id, worker, epoch, shard_index) == (TASK_ID, "alice", 3, 2)
            # A determinate base verdict is provisional: PendingAudits remains
            # until call 15 applies the sole worker-facing result.
            self.settled = {"verdict": True, "challenge_deadline": 70}

        def settled_audit_vote(self, key):
            assert len(key) == 32
            return self.settled

        def audit_challenge_open(self, key):
            assert len(key) == 32
            return self.challenge

        def prune_settled_audit_votes(self, task_id, worker, epoch, shard_index):
            self.pruned.append((task_id, worker, epoch, shard_index))
            self.settled = None
            self.pending = []

    chain = _LifecycleChain()
    store = AuditRevealStore(tmp_path / "lifecycle-reveals")
    store.publish("alice", TASK_ID, 3, 2, _reveal())
    state = tmp_path / "ops" / "audit-cleanup.json"

    assert close_elapsed_audit_votes(
        chain, task_id=TASK_ID, cleanup_state_path=str(state)
    ) == (1, 0)
    assert chain.pending, "a provisional base verdict must remain pending"
    # Base close removes the live deadline, but the provisional verdict is
    # still in its challenge window and must never be mistaken for a failed
    # initial committee draw.
    assert close_elapsed_audit_votes(chain, task_id=TASK_ID) == (0, 1)
    assert chain.retried == []
    assert prune_terminal_audit_reveals(
        chain, reveal_store=store, cleanup_state_path=str(state)
    ) == (0, 1)
    assert store.peek("alice", TASK_ID, 3, 2) == _reveal()

    chain.block = 70
    chain.challenge = True
    assert prune_terminal_audit_reveals(
        chain, reveal_store=store, cleanup_state_path=str(state)
    ) == (0, 1)
    chain.challenge = False

    class _MissingVersionStore:
        def delete(self, *_identity):
            raise AuditRevealStoreError("S3 object version is unavailable")

    assert prune_terminal_audit_reveals(
        chain,
        reveal_store=_MissingVersionStore(),
        cleanup_state_path=str(state),
    ) == (0, 1)
    assert prune_terminal_audit_reveals(
        chain, reveal_store=store, cleanup_state_path=str(state)
    ) == (1, 0)
    assert chain.pruned == [(TASK_ID, "alice", 3, 2)]
    assert store.peek("alice", TASK_ID, 3, 2) is None


def test_operator_registers_cleanup_before_permissionless_external_close(tmp_path):
    class _ExternalCloseChain:
        def __init__(self) -> None:
            self.block = 30
            self.pending = [{"worker": "alice", "epoch": 3, "shard_index": 2}]
            self.settled = None

        def get_block_number(self):
            return self.block

        def list_pending_audits(self, task_id):
            assert task_id == TASK_ID
            return list(self.pending)

        def account_pubkey(self, worker):
            assert worker == "alice"
            return b"a" * 32

        def audit_vote_deadline(self, key):
            assert len(key) == 32
            return 40

        def close_audit_vote(self, *args):
            raise AssertionError("the local operator must not close before deadline")

        def settled_audit_vote(self, key):
            assert len(key) == 32
            return self.settled

        def audit_challenge_open(self, key):
            assert len(key) == 32
            return False

        def prune_settled_audit_votes(self, task_id, worker, epoch, shard_index):
            assert (task_id, worker, epoch, shard_index) == (
                TASK_ID,
                "alice",
                3,
                2,
            )
            self.settled = None
            self.pending = []

    chain = _ExternalCloseChain()
    store = AuditRevealStore(tmp_path / "external-close-reveals")
    store.publish("alice", TASK_ID, 3, 2, _reveal())
    state = tmp_path / "ops" / "audit-cleanup.json"

    # Merely observing an open pending audit durably registers its reveal.
    assert close_elapsed_audit_votes(
        chain, task_id=TASK_ID, cleanup_state_path=str(state)
    ) == (0, 1)

    # Any account may now close it while this operator is between polls. The
    # provisional audit remains pending, but the persisted tuple still lets
    # the janitor prioritize settled state, drive call 15 at the deadline and
    # delete afterwards.
    chain.settled = {"verdict": True, "challenge_deadline": 50}
    chain.block = 41
    assert prune_terminal_audit_reveals(
        chain, reveal_store=store, cleanup_state_path=str(state)
    ) == (0, 1)
    chain.block = 50
    assert prune_terminal_audit_reveals(
        chain, reveal_store=store, cleanup_state_path=str(state)
    ) == (1, 0)
    assert store.peek("alice", TASK_ID, 3, 2) is None


def test_operator_retains_one_cycle_on_call15_not_found_with_stale_pending(tmp_path):
    class _RacingChain:
        def __init__(self) -> None:
            self.block = 30
            self.pending = [{"worker": "alice", "epoch": 3, "shard_index": 2}]
            self.settled = None

        def get_block_number(self):
            return self.block

        def list_pending_audits(self, task_id):
            assert task_id == TASK_ID
            return list(self.pending)

        def account_pubkey(self, worker):
            assert worker == "alice"
            return b"a" * 32

        def audit_vote_deadline(self, key):
            assert len(key) == 32
            return 40

        def close_audit_vote(self, *_args):
            raise AssertionError("base vote is still open")

        def settled_audit_vote(self, key):
            assert len(key) == 32
            return self.settled

        def audit_challenge_open(self, key):
            assert len(key) == 32
            return False

        def prune_settled_audit_votes(self, *_args):
            raise RuntimeError("AuditNotFound")

    chain = _RacingChain()
    store = AuditRevealStore(tmp_path / "racing-reveals")
    store.publish("alice", TASK_ID, 3, 2, _reveal())
    state = tmp_path / "ops" / "audit-cleanup.json"
    assert close_elapsed_audit_votes(
        chain, task_id=TASK_ID, cleanup_state_path=str(state)
    ) == (0, 1)

    chain.block = 70
    chain.settled = {"verdict": True, "challenge_deadline": 70}
    assert prune_terminal_audit_reveals(
        chain, reveal_store=store, cleanup_state_path=str(state)
    ) == (0, 1)
    assert store.peek("alice", TASK_ID, 3, 2) == _reveal()

    # A fresh observation confirms the racing finalizer removed both maps;
    # only then may the janitor delete the reveal.
    chain.pending = []
    chain.settled = None
    assert prune_terminal_audit_reveals(
        chain, reveal_store=store, cleanup_state_path=str(state)
    ) == (1, 0)
    assert store.peek("alice", TASK_ID, 3, 2) is None


def test_operator_closes_elapsed_challenge_work():
    class _ChallengeChain:
        def __init__(self):
            self.block = 50
            self.closed = []

        def get_block_number(self):
            return self.block

        def list_open_audit_challenges(self, task_id):
            assert task_id == TASK_ID
            return [{"worker": "alice", "epoch": 3, "shard_index": 2}]

        def account_pubkey(self, worker):
            assert worker == "alice"
            return b"a" * 32

        def audit_vote_deadline(self, key):
            assert len(key) == 32
            return 40

        def close_audit_challenge(self, task_id, worker, epoch, shard_index):
            self.closed.append((task_id, worker, epoch, shard_index))

    chain = _ChallengeChain()
    assert close_elapsed_audit_challenges(chain, task_id=TASK_ID) == (1, 0)
    assert chain.closed == [(TASK_ID, "alice", 3, 2)]


class _WorkerAuditChain:
    def __init__(self) -> None:
        self.pending = [
            {"worker": "5Signer", "epoch": 4, "shard_index": 1},
            {"worker": "5Other", "epoch": 4, "shard_index": 0},
        ]

    def audit_worker_identity(self, worker_id=None):
        del worker_id
        return "5Signer"

    def list_pending_audits(self, task_id):
        assert int(task_id) == TASK_ID
        return list(self.pending)

    def get_audit_prune_snapshot(self, task_id, epoch_workers):
        assert int(task_id) == TASK_ID
        del epoch_workers
        return AuditPruneSnapshot(
            task_epoch=4,
            pending_audits=tuple(dict(entry) for entry in self.pending),
            selection_pending=frozenset(),
            finalized_block_hash="test-finalized",
        )


def test_worker_publishes_only_its_chain_selected_reveal(tmp_path):
    worker = object.__new__(FLWorker)
    worker.config = SimpleNamespace(
        chain=SimpleNamespace(task_id=TASK_ID),
        worker=SimpleNamespace(worker_id="friendly-name"),
    )
    worker.chain_client = _WorkerAuditChain()
    selected = _reveal(epoch=4, shard=1)
    unselected = _reveal(epoch=4, shard=2)
    worker.audit_reveals = {
        ("5Signer", TASK_ID, 4, 1): vars(selected),
        ("5Signer", TASK_ID, 4, 2): vars(unselected),
    }

    store = AuditRevealStore(tmp_path / "reveals")
    assert worker.publish_selected_audit_reveals(store) == 1
    assert worker.audit_reveals[("5Signer", TASK_ID, 4, 1)]["opening_published"] is True
    assert ("5Signer", TASK_ID, 4, 2) in worker.audit_reveals
    assert worker.publish_selected_audit_reveals(store) == 0
    assert store.consume("5Signer", TASK_ID, 4, 1) == selected
    assert store.consume("5Signer", TASK_ID, 4, 2) is None


def test_audit_worker_identity_matches_backend_storage_identity():
    assert InMemoryChainClient().audit_worker_identity("worker-7") == "worker-7"

    client = object.__new__(SubstrateRPCClient)
    pytest.importorskip("scalecodec")
    from flchain_fl._substrate import Keypair

    client._signer = Keypair.create_from_uri("//Charlie", ss58_format=42)
    expected = Keypair.create_from_uri("//Charlie", ss58_format=0).ss58_address
    client._substrate = SimpleNamespace(get_constant=lambda pallet, name: None)
    with pytest.raises(ConnectionError, match="System.SS58Prefix"):
        client.audit_worker_identity("friendly-name")
    client._substrate = SimpleNamespace(
        get_constant=lambda pallet, name: {("System", "SS58Prefix"): 0}[pallet, name]
    )
    assert client.audit_worker_identity("friendly-name") == expected
    assert client.account_id != expected
    assert client.account_pubkey(expected) == client.proof_worker_bytes()
    assert client.audit_worker_identity("//Bob") == expected


# --------------------------------------------------------------------------
# T1 disclosure accounting on publish (S7)
# --------------------------------------------------------------------------


class _DisclosureWorkerChain(_WorkerAuditChain):
    def __init__(self) -> None:
        super().__init__()
        self.pending = [{"worker": "5Signer", "epoch": 4, "shard_index": 1}]


def _disclosure_worker(tmp_path, *, transcript):
    from flchain_fl.dp import RDPAccountant

    worker = object.__new__(FLWorker)
    worker.config = SimpleNamespace(
        chain=SimpleNamespace(task_id=TASK_ID),
        worker=SimpleNamespace(worker_id="friendly-name"),
    )
    worker.chain_client = _DisclosureWorkerChain()
    worker.audit_reveals = {("5Signer", TASK_ID, 4, 1): vars(_reveal(epoch=4, shard=1))}
    worker.dp_accountant = RDPAccountant()
    worker._dp_state_file = None
    worker.pott_session = None
    # Stand in for _pott_audit_reveal, whose real path needs a live session.
    worker._pott_audit_reveal = lambda epoch, shard: transcript
    return worker


def test_publishing_a_reveal_charges_the_disclosure_ledger(tmp_path):
    """The exact payload count is journaled before publication and reconciled
    to its keyed target after success, rather than using the nominal
    AuditedStepsPerRound x batch_size."""
    transcript = {
        "steps": [
            {"index": 0, "batch": [{"index": i} for i in range(64)]},
            {"index": 7, "batch": [{"index": i} for i in range(64)]},
        ]
    }
    worker = _disclosure_worker(tmp_path, transcript=transcript)

    assert worker.publish_selected_audit_reveals(AuditRevealStore(tmp_path / "r")) == 1

    ledger = worker.dp_accountant.audit_disclosure
    assert ledger.disclosed_records == 128
    assert ledger.audits == 1


def test_a_reveal_without_a_transcript_discloses_no_records(tmp_path):
    """A DP-only reveal carries policy evidence, not training records."""
    worker = _disclosure_worker(tmp_path, transcript=None)

    assert worker.publish_selected_audit_reveals(AuditRevealStore(tmp_path / "r")) == 1
    assert worker.dp_accountant.audit_disclosure.disclosed_records == 0


def test_a_failed_publish_is_not_charged(tmp_path):
    """Charging before the publish would bill a worker for records that
    never left, and the retry would then bill it a second time."""
    worker = _disclosure_worker(
        tmp_path, transcript={"steps": [{"batch": [{"index": 0}] * 64}]}
    )

    class _BrokenStore:
        def publish(self, *args, **kwargs):
            raise OSError("disk full")

    with pytest.raises(OSError):
        worker.publish_selected_audit_reveals(_BrokenStore())

    assert worker.dp_accountant.audit_disclosure.disclosed_records == 0
    # Evidence retained for the retry.
    assert ("5Signer", TASK_ID, 4, 1) in worker.audit_reveals


def test_history_pruning_retries_pinned_pages_independently_of_reward_settlement():
    chain = _EmptyEpochChain()
    chain.task["epoch"] = 3
    chain.block = 100
    original = chain._query_value

    def query(pallet, storage, params=None, *, block_hash=None):
        assert block_hash == chain.head
        if storage == "ArchivedCommitmentEpochs":
            return [2, 1]
        if storage == "AuditResults":
            return [{"epoch": 1}]
        return original(pallet, storage, params, block_hash=block_hash)

    chain._query_value = query
    calls = []
    chain.prune_verified_commitments = lambda t, before_epoch: calls.append(("page", t, before_epoch))
    chain.prune_audit_results = lambda t, before_epoch: calls.append(("audit", t, before_epoch))
    pruner = auditor_settle_loop.HistoryPruner(TASK_ID)
    pruner.run_once(chain)
    assert not calls
    chain.task["epoch"] = 4
    pruner.run_once(chain)
    pruner.run_once(chain)
    assert calls == [("page", TASK_ID, 2), ("audit", TASK_ID, 2)]
    chain.block += 20
    pruner.run_once(chain)
    assert len(calls) == 4
    chain.task["epoch"] = 5
    pruner.run_once(chain)
    assert calls[-2:] == [("page", TASK_ID, 3), ("audit", TASK_ID, 3)]


def test_aligned_smoke_fixture_is_local_only_and_uses_distinct_records(monkeypatch):
    pytest.importorskip("torch")
    from scripts.strict_pott_smoke import aligned_trainer, register_aligned_fixture

    monkeypatch.setenv("CHAIN_RPC_URL", "ws://127.0.0.1:9944")
    monkeypatch.setenv("FLCHAIN_STRICT_DEV_GENESIS", "1")
    monkeypatch.setenv("FLCHAIN_DEPLOYMENT_MODE", "production")
    with pytest.raises(RuntimeError, match="local development genesis"):
        register_aligned_fixture()
    monkeypatch.setenv("FLCHAIN_DEPLOYMENT_MODE", "local")
    trainer = aligned_trainer(batch_size=2, max_grad_norm=0.0008)
    assert len({r["target"].item() for r in trainer.data_loader.records}) == 128
    assert trainer.train_steps(50).num_steps == 50


class _ReplayRound:
    phase = "SeedFinalized"
    block = 123
    retry = None
    pending = True
    participants = ("a", "b")
    verdicts = ()

    def get_finalized_round(self, task_id, *, shard_index):
        assert (task_id, shard_index) == (3, 2)
        if self.phase is None:
            return None
        return dict(phase=self.phase, phase_deadline=500, finalized_head="final")

    def get_round_audit_pending(self, task_id, *, shard_index, block_hash):
        assert (task_id, shard_index, block_hash) == (3, 2, "final")
        return self.pending

    def _query_value(self, pallet, item, params, *, block_hash):
        assert block_hash == "final"
        return {
            ("System", "Number"): self.block,
            ("Aggregation", "AnomalyRequestRetries"): self.retry,
            ("Aggregation", "RoundParticipants"): self.participants,
            ("TaskRegistry", "Tasks"): {"epoch": 7},
            ("FlPow", "AuditResults"): self.verdicts,
        }[pallet, item]


def test_operator_waits_for_all_final_passes_or_one_final_failure():
    chain = _ReplayRound()
    due = auditor_settle_loop.round_crank_due
    assert not due(chain, 3, 2)
    first = dict(task_id=3, epoch=7, shard_index=2, worker="a", passed=True)
    second = dict(first, worker="b")
    chain.verdicts = (
        first,
        first,
        dict(second, epoch=6),
        dict(second, shard_index=1, passed=False),
        dict(second, task_id=4),
        dict(second, worker="other", passed=False),
        dict(second, passed=None),
    )
    assert not due(chain, 3, 2)
    chain.verdicts = [dict(second, passed=False)]
    assert due(chain, 3, 2)
    chain.verdicts = [first, second]
    assert due(chain, 3, 2)


def test_operator_keeps_retry_deadline_and_round_entry_paths_live():
    chain = _ReplayRound()
    due = auditor_settle_loop.round_crank_due
    chain.retry = ["a"]
    assert due(chain, 3, 2)
    chain.pending = False
    assert not due(chain, 3, 2)
    chain.retry = None
    chain.pending = True
    chain.participants = None
    with pytest.raises(ConnectionError, match="participant"):
        due(chain, 3, 2)
    chain.block = 500
    assert due(chain, 3, 2)
    chain.phase = "Open"
    assert due(chain, 3, 2)
    chain.block = 499
    assert not due(chain, 3, 2)
    for chain.phase in (None, "Settled", "Closed"):
        assert due(chain, 3, 2)
