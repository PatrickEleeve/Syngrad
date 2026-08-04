"""Selected-only, cross-process DP audit reveal transport."""

from __future__ import annotations

import os
from pathlib import Path
import stat
import sys
from types import SimpleNamespace

import pytest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from flchain_fl.audit_transport import AuditRevealStore
from flchain_fl.chain_client import InMemoryChainClient, SubstrateRPCClient
from flchain_fl.dp import derive_dp_noise_seed
from flchain_fl.settlement import AuditReveal
from flchain_fl.vss_prover import DpPolicy, _dp_noise_commitment, quantize_dp_sigma
from flchain_fl.worker import FLWorker
from scripts.auditor_settle_loop import (
    drain_pending_audits,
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

    def validate_dp_noise_beacon(
        self, worker, block_number, block_hash, submitted_at
    ):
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
    with pytest.raises(RuntimeError, match="required in production"):
        validate_audit_transport_config(
            deployment_mode="production",
            reveal_directory=None,
            allow_unverified_audits=False,
        )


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
    assert ("5Signer", TASK_ID, 4, 1) not in worker.audit_reveals
    assert ("5Signer", TASK_ID, 4, 2) in worker.audit_reveals
    assert store.consume("5Signer", TASK_ID, 4, 1) == selected
    assert store.consume("5Signer", TASK_ID, 4, 2) is None


def test_audit_worker_identity_matches_backend_storage_identity():
    assert InMemoryChainClient().audit_worker_identity("worker-7") == "worker-7"

    client = object.__new__(SubstrateRPCClient)
    client._signer = SimpleNamespace(ss58_address="5Signer")
    assert client.audit_worker_identity("friendly-name") == "5Signer"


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
    """The count must reflect what ACTUALLY left the silo, so it is charged
    after a successful publish and derived from the payload rather than the
    nominal AuditedStepsPerRound x batch_size."""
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
