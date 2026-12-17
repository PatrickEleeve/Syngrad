"""Restart and fail-closed tests for pre-selection worker audit material."""

from __future__ import annotations

import hashlib
import json
import os
import stat
from types import SimpleNamespace

import pytest
from flchain_fl import FLConfig, FLWorker, InMemoryChainClient
from flchain_fl.audit_reveal_state import (
    DISCLOSURE_BASE_AUDITS_FIELD,
    DISCLOSURE_BASE_RECORDS_FIELD,
    DISCLOSURE_CHARGED_FIELD,
    DISCLOSURE_RECORDS_FIELD,
    OPENING_PUBLISHED_FIELD,
    PREPARED_ENVELOPE_DIGEST_FIELD,
    STATE_SCHEMA,
    SUBMISSION_CONFIRMED,
    SUBMISSION_PREPARED,
    SUBMISSION_STATE_FIELD,
    SUBMISSION_SUBMITTING,
    PendingAuditRevealState,
    PendingAuditRevealStateError,
    PreparedAuditRevealEnvelopeStore,
)
from flchain_fl.audit_reveal_v5 import decode_audit_reveal_envelope_v5
from flchain_fl.audit_transport import AuditRevealStore
from flchain_fl.chain_client import AuditPruneSnapshot
from flchain_fl.dp import RDPAccountant
from flchain_fl.worker import PendingCommitmentRecoveryError


def _worker_with_state(monkeypatch, tmp_path, chain, config=None):
    state = tmp_path / "private" / "pending.json"
    monkeypatch.setenv("FLCHAIN_AUDIT_REVEAL_STATE_FILE", str(state))
    monkeypatch.setenv("FLCHAIN_VRF_SEED_FILE", str(tmp_path / "vrf-seed.bin"))
    return FLWorker(config or FLConfig(), chain), state


class _LocalMailboxChain(InMemoryChainClient):
    """Local mailbox without a chain-bound context API.

    A V5 reader returning None models an unfinished audit, not this protocol.
    """

    get_audit_reveal_context = None


class _IncludedThenResponseLost(_LocalMailboxChain):
    def __init__(self):
        super().__init__()
        self.submit_calls = 0

    def submit_commitment(self, task_id, payload):
        self.submit_calls += 1
        result = super().submit_commitment(task_id, payload)
        if self.submit_calls == 1:
            raise ConnectionError("commitment response lost after inclusion")
        return result


class _ResponseLostBeforeInclusion(InMemoryChainClient):
    def __init__(self):
        super().__init__()
        self.query_error = False

    def submit_commitment(self, task_id, payload):
        del task_id, payload
        raise ConnectionError("commitment response lost before inclusion status")

    def is_commitment_verified(self, worker_id, task_id, epoch, shard_index=0):
        if self.query_error:
            raise ConnectionError("authoritative commitment storage unavailable")
        return super().is_commitment_verified(worker_id, task_id, epoch, shard_index)


class _NeverTrain:
    def __init__(self):
        self.calls = 0

    def train_steps(self, _steps):
        self.calls += 1
        raise AssertionError("recovery guard must run before training")


class _BrokenQuantizer:
    def quantize_norm(self, _value):
        raise RuntimeError("commitment encoding unavailable")


def _material_only(reveal):
    return {
        field: value
        for field, value in reveal.items()
        if field not in {SUBMISSION_STATE_FIELD, OPENING_PUBLISHED_FIELD}
    }


def _pending_reveal_material():
    return {
        "dp_noise_seed": b"n" * 32,
        "dp_sigma": 1.25,
        "local_entropy": b"e" * 32,
        "chain_beacon": b"b" * 32,
        "beacon_block": 19,
        "dp_vrf_pre_output": b"v" * 32,
        "dp_vrf_proof": b"p" * 64,
        "claimed_privatized_norm": 1.5,
        "reexecuted_clipped_norm": 1.0,
        "max_gradient_norm": 2.0,
        SUBMISSION_STATE_FIELD: SUBMISSION_PREPARED,
        OPENING_PUBLISHED_FIELD: False,
    }


def _selected_disclosure_worker(monkeypatch, tmp_path):
    monkeypatch.setenv("FLCHAIN_DP_STATE_FILE", str(tmp_path / "dp" / "state.json"))
    chain = _LocalMailboxChain()
    config = FLConfig()
    config.privacy.dp_target_epsilon = 1_000.0
    worker, _state = _worker_with_state(monkeypatch, tmp_path, chain, config)
    worker.process_round(
        gradient_norm=1.2,
        shard_index=0,
        num_samples=32,
        epoch=1,
    )
    key = ("worker-1", 1, 1, 0)
    chain.pending_audits[1] = [{"worker": "worker-1", "epoch": 1, "shard_index": 0}]
    transcript = {
        "steps": [{"index": 0, "batch": [{"index": index} for index in range(4)]}]
    }
    worker._pott_audit_reveal = lambda _epoch, _shard: transcript
    return worker, chain, config, key, transcript


class _V5RevealChain(InMemoryChainClient):
    def __init__(self, *, finalize_commit_immediately: bool):
        super().__init__()
        self.finalize_commit_immediately = finalize_commit_immediately
        self.committed_digest = None
        self.finalized_digest = None
        self.sign_calls = 0

    def _context(self):
        return SimpleNamespace(
            protocol_version=8,
            finalized_block_hash="0x" + "44" * 32,
            genesis_hash=self.get_genesis_hash(),
            worker_account=b"w" * 32,
            audit_key=b"a" * 32,
            beacon=b"b" * 32,
            num_leaves=50,
            selected_steps=(1, 7, 21),
            audit_policy_id=0,
            audit_policy={
                "policy_id": 0,
                "epsilon": 8.0,
                "epsilon_quantized": 8_000_000,
                "epsilon_scale": 6,
                "min_reexecuted_steps": 3,
                "model_runtime_fingerprint": b"m" * 32,
                "calibration_manifest_hash": b"c" * 32,
            },
            update_root=b"u" * 32,
            masked_payload_hash=b"h" * 32,
            transcript_root=b"t" * 32,
            training_commitment=b"r" * 32,
            payload_root=b"p" * 32,
            reveal_digest=self.finalized_digest,
        )

    def get_audit_reveal_context(self, task_id, worker, epoch, shard_index):
        assert (task_id, worker, epoch, shard_index) == (1, "worker-1", 1, 0)
        return self._context()

    def commit_audit_reveal_digest(
        self, task_id, worker, epoch, shard_index, reveal_digest
    ):
        assert (task_id, worker, epoch, shard_index) == (1, "worker-1", 1, 0)
        digest = bytes(reveal_digest)
        if self.committed_digest not in {None, digest}:
            raise ValueError("AuditRevealDigestConflict")
        self.committed_digest = digest
        if self.finalize_commit_immediately:
            self.finalized_digest = digest
        return "0xcommit"

    def sign_audit_reveal(self, message):
        self.sign_calls += 1
        salt = self.sign_calls.to_bytes(8, "big")
        return salt + hashlib.sha512(salt + bytes(message)).digest()[:56]

    @staticmethod
    def verify_audit_reveal_signature(_worker, message, signature):
        raw = bytes(signature)
        if len(raw) != 64:
            return False
        salt = raw[:8]
        return raw[8:] == hashlib.sha512(salt + bytes(message)).digest()[:56]


def _selected_v5_worker(monkeypatch, tmp_path, *, finalize_commit_immediately):
    chain = _V5RevealChain(finalize_commit_immediately=finalize_commit_immediately)
    worker, state = _worker_with_state(monkeypatch, tmp_path, chain)
    # The fixture context pins selected_steps, so the audit is PoTT-bound:
    # a transcript-less reveal would be withheld since spec 46. Stub the
    # transcript opening at the class level so restarted FLWorker objects
    # inside a test answer the same way.
    monkeypatch.setattr(
        FLWorker,
        "_pott_audit_reveal",
        lambda self, epoch, shard: {
            "steps": [{"index": 0, "batch": [{"index": 0}]}]
        },
    )
    worker.process_round(
        gradient_norm=1.2,
        shard_index=0,
        num_samples=32,
        epoch=1,
    )
    chain.pending_audits[1] = [{"worker": "worker-1", "epoch": 1, "shard_index": 0}]
    return worker, chain, state


def test_v5_deferred_beacon_never_marks_a_legacy_opening(monkeypatch, tmp_path):
    worker, chain, _state = _selected_v5_worker(
        monkeypatch, tmp_path, finalize_commit_immediately=True
    )
    key = ("worker-1", 1, 1, 0)
    mailbox = AuditRevealStore(tmp_path / "v5-delayed-beacon")
    with monkeypatch.context() as pending:
        pending.setattr(chain, "get_audit_reveal_context", lambda *_: None)
        pending.setattr(
            worker,
            "_pott_audit_reveal",
            lambda *_: pytest.fail("must wait for a finalized context to open steps"),
        )
        assert worker.publish_selected_audit_reveals(mailbox) == 0
    assert chain.sign_calls == 0
    assert chain.committed_digest is None
    assert mailbox.peek_encoded(*key) is None
    journal = worker.audit_reveals[key]
    assert not journal.get(OPENING_PUBLISHED_FIELD)
    assert not journal.get(DISCLOSURE_CHARGED_FIELD)
    assert PREPARED_ENVELOPE_DIGEST_FIELD not in journal

    resumed = FLWorker(worker.config, chain)
    assert resumed.publish_selected_audit_reveals(mailbox) == 1
    assert resumed.publish_selected_audit_reveals(mailbox) == 0
    assert hashlib.sha256(mailbox.peek_encoded(*key)).digest() == chain.finalized_digest
    assert chain.sign_calls == 1


@pytest.mark.parametrize("missing", ["spool", "encoded_store"])
def test_v5_missing_durable_transport_cannot_publish_legacy_opening(
    monkeypatch, tmp_path, missing
):
    worker, chain, _state = _selected_v5_worker(
        monkeypatch, tmp_path, finalize_commit_immediately=True
    )
    mailbox = AuditRevealStore(tmp_path / "v5-missing-transport")
    if missing == "spool":
        monkeypatch.setattr(worker, "_prepared_audit_reveal_store", None)
    else:
        monkeypatch.setattr(mailbox, "publish_encoded", None)
    with pytest.raises(RuntimeError, match="durable spool"):
        worker.publish_selected_audit_reveals(mailbox)
    assert chain.sign_calls == 0
    assert chain.committed_digest is None
    assert mailbox.peek_encoded("worker-1", 1, 1, 0) is None


def test_v5_worker_persists_commits_and_publishes_one_exact_envelope(
    monkeypatch, tmp_path
):
    worker, chain, _state = _selected_v5_worker(
        monkeypatch, tmp_path, finalize_commit_immediately=True
    )
    key = ("worker-1", 1, 1, 0)
    mailbox = AuditRevealStore(tmp_path / "v5-mailbox")

    assert worker.publish_selected_audit_reveals(mailbox) == 1
    digest = worker.audit_reveals[key][PREPARED_ENVELOPE_DIGEST_FIELD]
    assert chain.committed_digest == digest == chain.finalized_digest
    assert chain.sign_calls == 1
    encoded = mailbox.peek_encoded(*key)
    assert encoded is not None and hashlib.sha256(encoded).digest() == digest
    assert (
        decode_audit_reveal_envelope_v5(
            encoded,
            *key,
            context=chain._context(),
            expected_digest=digest,
            verifier=chain.verify_audit_reveal_signature,
        ).dp_noise_seed
        == worker.audit_reveals[key]["dp_noise_seed"]
    )


def test_v5_worker_restarts_after_commit_before_finality_without_resigning(
    monkeypatch, tmp_path
):
    worker, chain, _state = _selected_v5_worker(
        monkeypatch, tmp_path, finalize_commit_immediately=False
    )
    key = ("worker-1", 1, 1, 0)
    mailbox = AuditRevealStore(tmp_path / "v5-lag-mailbox")

    assert worker.publish_selected_audit_reveals(mailbox) == 0
    digest = worker.audit_reveals[key][PREPARED_ENVELOPE_DIGEST_FIELD]
    assert chain.committed_digest == digest
    assert chain.finalized_digest is None
    assert mailbox.peek_encoded(*key) is None
    assert chain.sign_calls == 1

    restarted = FLWorker(worker.config, chain)
    chain.finalized_digest = digest
    assert restarted.publish_selected_audit_reveals(mailbox) == 1
    assert chain.sign_calls == 1, "restart must load exact bytes, never re-sign"
    assert hashlib.sha256(mailbox.peek_encoded(*key)).digest() == digest


def test_v5_worker_refuses_conflicting_finalized_digest(monkeypatch, tmp_path):
    worker, chain, _state = _selected_v5_worker(
        monkeypatch, tmp_path, finalize_commit_immediately=False
    )
    key = ("worker-1", 1, 1, 0)
    mailbox = AuditRevealStore(tmp_path / "v5-conflict-mailbox")
    assert worker.publish_selected_audit_reveals(mailbox) == 0
    assert PREPARED_ENVELOPE_DIGEST_FIELD in worker.audit_reveals[key]

    chain.finalized_digest = b"x" * 32
    with pytest.raises(RuntimeError, match="conflicts with private prepared"):
        worker.publish_selected_audit_reveals(mailbox)
    assert mailbox.peek_encoded(*key) is None


def test_v5_worker_withholds_reveal_when_bound_audit_lacks_transcript(
    monkeypatch, tmp_path
):
    """A PoTT-bound audit answered without its transcript is MALFORMED
    evidence — the verifier votes FAIL and slashes. Withholding the whole
    reveal keeps the audit INCONCLUSIVE instead."""
    worker, chain, _state = _selected_v5_worker(
        monkeypatch, tmp_path, finalize_commit_immediately=True
    )
    key = ("worker-1", 1, 1, 0)
    mailbox = AuditRevealStore(tmp_path / "v5-withheld-mailbox")
    # The transcript opening cannot be built (e.g. states were not retained).
    monkeypatch.setattr(
        FLWorker, "_pott_audit_reveal", lambda self, epoch, shard: None
    )

    assert worker.publish_selected_audit_reveals(mailbox) == 0

    # Nothing commits a digest, signs, prepares an envelope, journals a
    # disclosure charge, or touches the store: the reveal simply never
    # happened, and the committee abstains on an absent reveal.
    assert chain.committed_digest is None
    assert chain.finalized_digest is None
    assert chain.sign_calls == 0
    reveal = worker.audit_reveals[key]
    assert PREPARED_ENVELOPE_DIGEST_FIELD not in reveal
    assert DISCLOSURE_CHARGED_FIELD not in reveal
    assert reveal[OPENING_PUBLISHED_FIELD] is False
    assert mailbox.peek_encoded(*key) is None


def test_local_worker_withholds_reveal_when_commitment_claims_transcript(
    monkeypatch, tmp_path
):
    """The legacy mailbox path makes the same choice: a commitment that
    advertised ``transcript_meta`` gets no DP-only fallback envelope."""
    chain = _LocalMailboxChain()
    worker, _state = _worker_with_state(monkeypatch, tmp_path, chain)
    worker.process_round(
        gradient_norm=1.2,
        shard_index=0,
        num_samples=32,
        epoch=1,
        transcript_meta={
            "training_commitment": b"t" * 32,
            "transcript_root": b"r" * 32,
            "num_leaves": 50,
            "scale_log2": 16,
        },
    )
    key = ("worker-1", 1, 1, 0)
    chain.pending_audits[1] = [{"worker": "worker-1", "epoch": 1, "shard_index": 0}]
    mailbox = AuditRevealStore(tmp_path / "local-withheld-mailbox")
    worker._pott_audit_reveal = lambda _epoch, _shard: None

    assert worker.publish_selected_audit_reveals(mailbox) == 0
    reveal = worker.audit_reveals[key]
    assert DISCLOSURE_CHARGED_FIELD not in reveal
    assert reveal[OPENING_PUBLISHED_FIELD] is False
    assert mailbox.peek(*key) is None


def test_local_worker_still_publishes_dp_only_reveal_when_unbound(
    monkeypatch, tmp_path
):
    """A commitment that claimed no transcript is not PoTT-bound: the
    DP-only reveal remains publishable (positive control)."""
    chain = _LocalMailboxChain()
    worker, _state = _worker_with_state(monkeypatch, tmp_path, chain)
    worker.process_round(
        gradient_norm=1.2,
        shard_index=0,
        num_samples=32,
        epoch=1,
    )
    key = ("worker-1", 1, 1, 0)
    chain.pending_audits[1] = [{"worker": "worker-1", "epoch": 1, "shard_index": 0}]
    mailbox = AuditRevealStore(tmp_path / "local-dp-only-mailbox")
    worker._pott_audit_reveal = lambda _epoch, _shard: None

    assert worker.publish_selected_audit_reveals(mailbox) == 1
    assert mailbox.peek(*key) is not None


def test_recovery_query_uses_backend_audit_identity_not_friendly_worker_id():
    class _IdentityProbe:
        def __init__(self):
            self.call = None

        def audit_worker_identity(self, worker_id):
            assert worker_id == "worker-friendly-name"
            return "5SignerSs58Identity"

        def is_commitment_verified(self, worker_id, task_id, epoch, shard_index=0):
            self.call = (worker_id, task_id, epoch, shard_index)
            return True

    chain = _IdentityProbe()
    worker = object.__new__(FLWorker)
    worker.chain_client = chain
    worker.config = SimpleNamespace(
        worker=SimpleNamespace(worker_id="worker-friendly-name"),
        chain=SimpleNamespace(task_id=7),
    )
    worker.audit_reveals = {
        ("5SignerSs58Identity", 7, 9, 2): {SUBMISSION_STATE_FIELD: SUBMISSION_CONFIRMED}
    }

    with pytest.raises(PendingCommitmentRecoveryError) as caught:
        worker.require_round_submission_safe(9, 2)

    assert caught.value.status == "confirmed"
    assert chain.call == ("5SignerSs58Identity", 7, 9, 2)


def test_included_response_loss_restart_preserves_opening_and_dp_spend(
    monkeypatch, tmp_path
):
    monkeypatch.setenv("FLCHAIN_DP_STATE_FILE", str(tmp_path / "dp" / "state.json"))
    chain = _IncludedThenResponseLost()
    config = FLConfig()
    config.privacy.dp_target_epsilon = 1_000.0
    worker, _state = _worker_with_state(monkeypatch, tmp_path, chain, config)

    with pytest.raises(ConnectionError, match="response lost after inclusion"):
        worker.process_round(
            gradient_norm=1.2,
            shard_index=0,
            num_samples=32,
            epoch=1,
        )

    key = ("worker-1", 1, 1, 0)
    original_material = _material_only(worker.audit_reveals[key])
    spent = worker.dp_accountant.steps
    assert worker.audit_reveals[key][SUBMISSION_STATE_FIELD] == SUBMISSION_SUBMITTING
    assert chain.submit_calls == 1

    restarted = FLWorker(config, chain)
    trainer = _NeverTrain()
    with pytest.raises(PendingCommitmentRecoveryError) as caught:
        restarted.process_training_round(trainer, shard_index=0, epoch=1)

    assert caught.value.status == "confirmed"
    assert trainer.calls == 0
    assert restarted.dp_accountant.steps == spent
    assert _material_only(restarted.audit_reveals[key]) == original_material
    assert restarted.audit_reveals[key][SUBMISSION_STATE_FIELD] == SUBMISSION_CONFIRMED
    assert chain.submit_calls == 1

    # Simulate two further daemon iterations after selected publication. The
    # private opening is no longer republished, but its durable tombstone must
    # keep reconciling/parking the still-current epoch every time.
    chain.pending_audits[1] = [{"worker": "worker-1", "epoch": 1, "shard_index": 0}]
    mailbox = AuditRevealStore(tmp_path / "mailbox")
    assert restarted.publish_selected_audit_reveals(mailbox) == 1
    assert restarted.audit_reveals[key][OPENING_PUBLISHED_FIELD] is True
    chain.pending_audits[1] = []
    for _ in range(2):
        assert restarted.publish_selected_audit_reveals(mailbox) == 0
        with pytest.raises(PendingCommitmentRecoveryError) as parked:
            restarted.process_training_round(trainer, shard_index=0, epoch=1)
        assert parked.value.status == "confirmed"
        assert trainer.calls == 0
        assert key in restarted.audit_reveals
        assert restarted.dp_accountant.steps == spent
        assert chain.submit_calls == 1


@pytest.mark.parametrize(
    ("query_error", "expected_status"),
    [(False, "ambiguous"), (True, "unknown")],
)
def test_attempted_submission_false_or_unknown_never_retrains_or_overwrites(
    monkeypatch, tmp_path, query_error, expected_status
):
    monkeypatch.setenv("FLCHAIN_DP_STATE_FILE", str(tmp_path / "dp" / "state.json"))
    chain = _ResponseLostBeforeInclusion()
    config = FLConfig()
    config.privacy.dp_target_epsilon = 1_000.0
    worker, _state = _worker_with_state(monkeypatch, tmp_path, chain, config)

    with pytest.raises(ConnectionError, match="response lost before inclusion"):
        worker.process_round(
            gradient_norm=1.2,
            shard_index=0,
            num_samples=32,
            epoch=1,
        )

    key = ("worker-1", 1, 1, 0)
    original = dict(worker.audit_reveals[key])
    spent = worker.dp_accountant.steps
    chain.query_error = query_error
    restarted = FLWorker(config, chain)
    trainer = _NeverTrain()

    with pytest.raises(PendingCommitmentRecoveryError) as caught:
        restarted.process_training_round(trainer, shard_index=0, epoch=1)

    assert caught.value.status == expected_status
    assert trainer.calls == 0
    assert restarted.dp_accountant.steps == spent
    assert restarted.audit_reveals[key] == original


def test_preparation_failure_before_durable_round_guard_spends_no_dp_budget(
    monkeypatch, tmp_path
):
    monkeypatch.setenv("FLCHAIN_DP_STATE_FILE", str(tmp_path / "dp" / "state.json"))
    chain = InMemoryChainClient()
    config = FLConfig()
    config.privacy.dp_target_epsilon = 1_000.0
    worker, _state = _worker_with_state(monkeypatch, tmp_path, chain, config)

    def unavailable_beacon():
        raise ConnectionError("finalized beacon unavailable")

    worker._current_chain_beacon = unavailable_beacon
    with pytest.raises(ConnectionError, match="finalized beacon unavailable"):
        worker.process_round(
            gradient_norm=1.2,
            shard_index=0,
            num_samples=32,
            epoch=1,
        )

    assert worker.dp_accountant.steps == 0
    assert worker.audit_reveals == {}

    restarted = FLWorker(config, chain)
    restarted._current_chain_beacon = unavailable_beacon
    with pytest.raises(ConnectionError, match="finalized beacon unavailable"):
        restarted.process_round(
            gradient_norm=1.2,
            shard_index=0,
            num_samples=32,
            epoch=1,
        )
    assert restarted.dp_accountant.steps == 0
    assert restarted.audit_reveals == {}


def test_exhausted_budget_fails_before_prepared_round_guard(monkeypatch, tmp_path):
    monkeypatch.setenv("FLCHAIN_DP_STATE_FILE", str(tmp_path / "dp" / "state.json"))
    chain = InMemoryChainClient()
    config = FLConfig()
    config.privacy.dp_target_epsilon = 1e-12
    worker, _state = _worker_with_state(monkeypatch, tmp_path, chain, config)

    def preparation_must_not_start():
        raise AssertionError("budget preflight must run before round preparation")

    worker._current_chain_beacon = preparation_must_not_start
    with pytest.raises(RuntimeError, match="privacy budget exhausted"):
        worker.process_round(
            gradient_norm=1.2,
            shard_index=0,
            num_samples=32,
            epoch=1,
        )

    assert worker.dp_accountant.steps == 0
    assert worker.audit_reveals == {}


def test_commitment_build_failure_does_not_prepare_or_charge_round(monkeypatch, tmp_path):
    monkeypatch.setenv("FLCHAIN_DP_STATE_FILE", str(tmp_path / "dp" / "state.json"))
    chain = InMemoryChainClient()
    config = FLConfig()
    config.privacy.dp_target_epsilon = 1_000.0
    worker, _state = _worker_with_state(monkeypatch, tmp_path, chain, config)
    worker.quantizer = _BrokenQuantizer()

    with pytest.raises(RuntimeError, match="commitment encoding unavailable"):
        worker.process_round(
            gradient_norm=1.2,
            shard_index=0,
            num_samples=32,
            epoch=1,
        )

    assert worker.dp_accountant.steps == 0
    assert worker.audit_reveals == {}
    assert chain.list_commitments(1) == []


def test_preselection_reveal_survives_restart_and_prunes_after_epoch_advance(
    monkeypatch, tmp_path
):
    chain = _LocalMailboxChain()
    worker, state = _worker_with_state(monkeypatch, tmp_path, chain)
    worker.process_round(
        gradient_norm=1.2,
        shard_index=0,
        num_samples=32,
        epoch=1,
    )
    key = ("worker-1", 1, 1, 0)
    original = worker.audit_reveals[key]

    resumed = FLWorker(worker.config, chain)
    assert resumed.audit_reveals[key] == original
    if os.name == "posix":
        assert stat.S_IMODE(state.parent.stat().st_mode) == 0o700
        assert stat.S_IMODE(state.stat().st_mode) == 0o600

    chain.pending_audits[1] = [{"worker": "worker-1", "epoch": 1, "shard_index": 0}]
    mailbox = AuditRevealStore(tmp_path / "mailbox")
    assert resumed.publish_selected_audit_reveals(mailbox) == 1
    assert resumed.audit_reveals[key][OPENING_PUBLISHED_FIELD] is True

    restarted_again = FLWorker(worker.config, chain)
    assert key in restarted_again.audit_reveals
    assert mailbox.peek(*key) is not None
    assert restarted_again.publish_selected_audit_reveals(mailbox) == 0

    chain.pending_audits[1] = []
    chain.advance_task_epoch(1)
    assert restarted_again.publish_selected_audit_reveals(mailbox) == 0
    assert key not in restarted_again.audit_reveals

    after_prune = FLWorker(worker.config, chain)
    assert key not in after_prune.audit_reveals
    assert not list(state.parent.glob("*.tmp"))


def test_best_head_audit_is_not_published_or_pruned_before_finality(
    monkeypatch, tmp_path
):
    class _FinalityLag(_LocalMailboxChain):
        def __init__(self):
            super().__init__()
            self.finalized_epoch = 1
            self.finalized_pending = []
            self.finalized_selection = set()

        def get_audit_prune_snapshot(self, task_id, epoch_workers):
            assert int(task_id) == 1
            del epoch_workers
            return AuditPruneSnapshot(
                task_epoch=self.finalized_epoch,
                pending_audits=tuple(dict(entry) for entry in self.finalized_pending),
                selection_pending=frozenset(self.finalized_selection),
                finalized_block_hash="0x" + "44" * 32,
            )

    chain = _FinalityLag()
    worker, _state = _worker_with_state(monkeypatch, tmp_path, chain)
    worker.process_round(
        gradient_norm=1.2,
        shard_index=0,
        num_samples=32,
        epoch=1,
    )
    key = ("worker-1", 1, 1, 0)
    # Best head is on an unfinalized fork: it advances the epoch and selects
    # this opening, while the finalized snapshot remains at epoch 1 with no
    # PendingAudit. Neither raw data publication nor pruning may follow it.
    chain.advance_task_epoch(1)
    chain.pending_audits[1] = [{"worker": "worker-1", "epoch": 1, "shard_index": 0}]
    mailbox = AuditRevealStore(tmp_path / "mailbox")

    assert worker.publish_selected_audit_reveals(mailbox) == 0
    assert key in worker.audit_reveals
    assert mailbox.peek(*key) is None

    # Once the same audit is visible at a finalized block it is safe to reveal.
    chain.finalized_epoch = 2
    chain.finalized_pending = list(chain.pending_audits[1])
    assert worker.publish_selected_audit_reveals(mailbox) == 1
    assert mailbox.peek(*key) is not None


def test_prune_uses_atomic_finalized_selection_to_pending_handoff(
    monkeypatch, tmp_path
):
    class _SnapshotSequence(InMemoryChainClient):
        def __init__(self):
            super().__init__()
            self.snapshots = []

        def get_audit_prune_snapshot(self, task_id, epoch_workers):
            assert int(task_id) == 1
            assert epoch_workers == {(1, "worker-1")}
            return self.snapshots.pop(0)

    chain = _SnapshotSequence()
    worker, _state = _worker_with_state(monkeypatch, tmp_path, chain)
    worker.process_round(
        gradient_norm=1.2,
        shard_index=0,
        num_samples=32,
        epoch=1,
    )
    key = ("worker-1", 1, 1, 0)
    selected = {"worker": "worker-1", "epoch": 1, "shard_index": 0}
    chain.snapshots = [
        AuditPruneSnapshot(2, (), frozenset({(1, "worker-1")}), "finalized-a"),
        AuditPruneSnapshot(2, (selected,), frozenset(), "finalized-b"),
        AuditPruneSnapshot(2, (), frozenset(), "finalized-c"),
    ]

    assert worker._prune_finished_audit_reveals() == 0
    assert key in worker.audit_reveals
    assert worker._prune_finished_audit_reveals() == 0
    assert key in worker.audit_reveals
    assert worker._prune_finished_audit_reveals() == 1
    assert key not in worker.audit_reveals


def test_finalized_snapshot_failure_neither_publishes_nor_prunes(monkeypatch, tmp_path):
    class _FinalityUnavailable(InMemoryChainClient):
        def get_audit_prune_snapshot(self, task_id, epoch_workers):
            del task_id, epoch_workers
            raise ConnectionError("GRANDPA finality unavailable")

    chain = _FinalityUnavailable()
    worker, _state = _worker_with_state(monkeypatch, tmp_path, chain)
    worker.process_round(
        gradient_norm=1.2,
        shard_index=0,
        num_samples=32,
        epoch=1,
    )
    key = ("worker-1", 1, 1, 0)
    chain.advance_task_epoch(1)
    chain.pending_audits[1] = [{"worker": "worker-1", "epoch": 1, "shard_index": 0}]
    mailbox = AuditRevealStore(tmp_path / "mailbox")

    assert worker.publish_selected_audit_reveals(mailbox) == 0
    assert worker._prune_finished_audit_reveals() == 0
    assert key in worker.audit_reveals
    assert mailbox.peek(*key) is None


def test_failed_selected_publish_remains_durable_for_restart(monkeypatch, tmp_path):
    chain = _LocalMailboxChain()
    worker, _state = _worker_with_state(monkeypatch, tmp_path, chain)
    worker.process_round(
        gradient_norm=1.2,
        shard_index=0,
        num_samples=32,
        epoch=1,
    )
    key = ("worker-1", 1, 1, 0)
    chain.pending_audits[1] = [{"worker": "worker-1", "epoch": 1, "shard_index": 0}]

    class _BrokenStore:
        def publish(self, *args, **kwargs):
            raise OSError("mailbox unavailable")

    with pytest.raises(OSError, match="mailbox unavailable"):
        worker.publish_selected_audit_reveals(_BrokenStore())

    resumed = FLWorker(worker.config, chain)
    assert key in resumed.audit_reveals


def test_published_tombstone_reconciles_disclosure_after_restart(monkeypatch, tmp_path):
    worker, chain, config, key, _transcript = _selected_disclosure_worker(
        monkeypatch, tmp_path
    )
    mailbox = AuditRevealStore(tmp_path / "mailbox")
    mark_published = worker._set_audit_opening_published

    def mark_then_crash(reveal_key):
        mark_published(reveal_key)
        raise SystemExit("crash after durable publication tombstone")

    worker._set_audit_opening_published = mark_then_crash
    with pytest.raises(SystemExit, match="publication tombstone"):
        worker.publish_selected_audit_reveals(mailbox)

    journal = worker.audit_reveals[key]
    assert mailbox.peek(*key) is not None
    assert journal[OPENING_PUBLISHED_FIELD] is True
    assert journal[DISCLOSURE_RECORDS_FIELD] == 4
    assert journal[DISCLOSURE_BASE_RECORDS_FIELD] == 0
    assert journal[DISCLOSURE_BASE_AUDITS_FIELD] == 0
    assert journal[DISCLOSURE_CHARGED_FIELD] is False
    assert worker.dp_accountant.audit_disclosure.audits == 0

    restarted = FLWorker(config, chain)
    assert restarted.dp_accountant.audit_disclosure.audits == 0
    # Reconciliation runs before the opening-published skip and does not need
    # to publish the already durable mailbox entry a second time.
    assert restarted.publish_selected_audit_reveals(mailbox) == 0
    assert restarted.dp_accountant.audit_disclosure.disclosed_records == 4
    assert restarted.dp_accountant.audit_disclosure.audits == 1
    assert restarted.audit_reveals[key][DISCLOSURE_CHARGED_FIELD] is True


def test_mailbox_publish_before_tombstone_is_charged_after_pending_disappears(
    monkeypatch, tmp_path
):
    worker, chain, config, key, _transcript = _selected_disclosure_worker(
        monkeypatch, tmp_path
    )
    mailbox = AuditRevealStore(tmp_path / "mailbox")

    class _PublishThenCrash:
        def publish(self, *args):
            mailbox.publish(*args)
            raise SystemExit("crash after durable mailbox publish")

    with pytest.raises(SystemExit, match="durable mailbox publish"):
        worker.publish_selected_audit_reveals(_PublishThenCrash())

    journal = worker.audit_reveals[key]
    assert mailbox.peek(*key) is not None
    assert journal[OPENING_PUBLISHED_FIELD] is False
    assert journal[DISCLOSURE_CHARGED_FIELD] is False
    assert worker.dp_accountant.audit_disclosure.audits == 0

    # The chain can settle and remove PendingAudit before the worker returns.
    # The durable journal must remain sufficient to charge the disclosure even
    # though the later publication tombstone never ran.
    chain.pending_audits[1] = []
    chain.advance_task_epoch(1)
    restarted = FLWorker(config, chain)
    assert restarted.publish_selected_audit_reveals(mailbox) == 0
    assert restarted.dp_accountant.audit_disclosure.disclosed_records == 4
    assert restarted.dp_accountant.audit_disclosure.audits == 1


def test_disclosure_accountant_save_failure_is_repaired_after_restart(
    monkeypatch, tmp_path
):
    worker, chain, config, key, _transcript = _selected_disclosure_worker(
        monkeypatch, tmp_path
    )
    mailbox = AuditRevealStore(tmp_path / "mailbox")

    def fail_save(_path):
        raise OSError("accountant volume unavailable")

    monkeypatch.setattr(worker.dp_accountant, "save_state", fail_save)
    with pytest.raises(OSError, match="accountant volume unavailable"):
        worker.publish_selected_audit_reveals(mailbox)

    # Memory saw the charge, but the durable accountant did not. The journal
    # remains incomplete, so a fresh process safely reapplies it once.
    assert worker.dp_accountant.audit_disclosure.audits == 1
    assert worker.audit_reveals[key][OPENING_PUBLISHED_FIELD] is True
    assert worker.audit_reveals[key][DISCLOSURE_CHARGED_FIELD] is False

    restarted = FLWorker(config, chain)
    assert restarted.dp_accountant.audit_disclosure.audits == 0
    assert restarted.publish_selected_audit_reveals(mailbox) == 0
    assert restarted.dp_accountant.audit_disclosure.disclosed_records == 4
    assert restarted.dp_accountant.audit_disclosure.audits == 1
    assert restarted.audit_reveals[key][DISCLOSURE_CHARGED_FIELD] is True


def test_disclosure_directory_fsync_failure_never_advances_charged_marker(
    monkeypatch, tmp_path
):
    worker, chain, config, key, _transcript = _selected_disclosure_worker(
        monkeypatch, tmp_path
    )
    mailbox = AuditRevealStore(tmp_path / "mailbox")
    fsync_directory = RDPAccountant._fsync_state_directory
    calls = 0

    def fail_once(directory):
        nonlocal calls
        calls += 1
        if calls == 1:
            raise OSError("accountant directory fsync failed")
        return fsync_directory(directory)

    monkeypatch.setattr(
        RDPAccountant,
        "_fsync_state_directory",
        staticmethod(fail_once),
    )
    with pytest.raises(OSError, match="accountant directory fsync failed"):
        worker.publish_selected_audit_reveals(mailbox)

    assert mailbox.peek(*key) is not None
    assert worker.audit_reveals[key][OPENING_PUBLISHED_FIELD] is True
    assert worker.audit_reveals[key][DISCLOSURE_CHARGED_FIELD] is False

    # The replacement happened before the failed directory fsync, so a restart
    # may see either the base or target state after a real power loss. Here it
    # sees the target and must mark the journal complete without charging twice.
    restarted = FLWorker(config, chain)
    assert restarted.publish_selected_audit_reveals(mailbox) == 0
    assert restarted.dp_accountant.audit_disclosure.disclosed_records == 4
    assert restarted.dp_accountant.audit_disclosure.audits == 1
    assert restarted.audit_reveals[key][DISCLOSURE_CHARGED_FIELD] is True


def test_disclosure_journal_rejects_partial_or_malformed_state(monkeypatch, tmp_path):
    worker, _chain, _config, key, transcript = _selected_disclosure_worker(
        monkeypatch, tmp_path
    )
    worker._prepare_audit_disclosure(key, transcript)
    valid = dict(worker.audit_reveals[key])

    partial = dict(valid)
    partial.pop(DISCLOSURE_BASE_AUDITS_FIELD)
    boolean_count = {**valid, DISCLOSURE_RECORDS_FIELD: True}
    fractional_count = {**valid, DISCLOSURE_RECORDS_FIELD: 4.0}
    negative_base = {**valid, DISCLOSURE_BASE_RECORDS_FIELD: -1}
    non_boolean_marker = {**valid, DISCLOSURE_CHARGED_FIELD: 1}

    for malformed in (
        partial,
        boolean_count,
        fractional_count,
        negative_base,
        non_boolean_marker,
    ):
        with pytest.raises(PendingAuditRevealStateError, match="disclosure journal"):
            worker._audit_reveal_state.save({key: malformed})


def test_disclosure_save_before_marker_crash_does_not_double_charge(
    monkeypatch, tmp_path
):
    worker, chain, config, key, _transcript = _selected_disclosure_worker(
        monkeypatch, tmp_path
    )
    mailbox = AuditRevealStore(tmp_path / "mailbox")
    store_reveal = worker._store_audit_reveal

    def crash_before_completion_marker(reveal_key, reveal):
        if reveal.get(DISCLOSURE_CHARGED_FIELD) is True:
            raise SystemExit("crash before disclosure completion marker")
        store_reveal(reveal_key, reveal)

    worker._store_audit_reveal = crash_before_completion_marker
    with pytest.raises(SystemExit, match="completion marker"):
        worker.publish_selected_audit_reveals(mailbox)

    assert worker.dp_accountant.audit_disclosure.audits == 1
    assert worker.audit_reveals[key][DISCLOSURE_CHARGED_FIELD] is False

    # The accountant file already contains the target totals. A fresh process
    # recognizes that exact target, persists the missing marker, and does not
    # call record_disclosure a second time.
    restarted = FLWorker(config, chain)
    assert restarted.dp_accountant.audit_disclosure.audits == 1
    assert restarted.publish_selected_audit_reveals(mailbox) == 0
    assert restarted.dp_accountant.audit_disclosure.disclosed_records == 4
    assert restarted.dp_accountant.audit_disclosure.audits == 1
    assert restarted.audit_reveals[key][DISCLOSURE_CHARGED_FIELD] is True


def test_pending_reveal_bound_refuses_new_commitment_without_eviction(
    monkeypatch, tmp_path
):
    chain = InMemoryChainClient()
    config = FLConfig()
    config.privacy.dp_target_epsilon = 1_000.0
    worker, _state = _worker_with_state(monkeypatch, tmp_path, chain, config)
    worker._max_audit_reveals = 1
    worker.process_round(
        gradient_norm=1.2,
        shard_index=0,
        num_samples=32,
        epoch=1,
    )
    first_key = next(iter(worker.audit_reveals))
    spent = worker.dp_accountant.steps

    with pytest.raises(RuntimeError, match="pending audit reveal state is full"):
        worker.process_round(
            gradient_norm=1.2,
            shard_index=0,
            num_samples=32,
            epoch=2,
        )

    assert list(worker.audit_reveals) == [first_key]
    assert worker.dp_accountant.steps == spent


def test_pending_reveal_state_rejects_corruption_and_unsafe_permissions(tmp_path):
    directory = tmp_path / "private"
    state_path = directory / "pending.json"
    state = PendingAuditRevealState(state_path)
    state.load()
    state_path.write_text(json.dumps({"schema": "wrong", "entries": []}))
    if os.name == "posix":
        state_path.chmod(0o600)
    with pytest.raises(PendingAuditRevealStateError, match="unsupported schema"):
        PendingAuditRevealState(state_path).load()

    if os.name == "posix":
        state_path.unlink()
        directory.chmod(0o755)
        with pytest.raises(PendingAuditRevealStateError, match="owner-only"):
            PendingAuditRevealState(state_path)


def test_pending_reveal_state_roundtrips_prepared_envelope_digest(tmp_path):
    state_path = tmp_path / "private" / "pending.json"
    state = PendingAuditRevealState(state_path)
    key = ("worker/with unsafe path text", 7, 9, 2)
    digest = hashlib.sha256(b"exact signed envelope").digest()
    reveal = {
        **_pending_reveal_material(),
        PREPARED_ENVELOPE_DIGEST_FIELD: digest,
    }

    state.save({key: reveal})

    assert state.load()[key][PREPARED_ENVELOPE_DIGEST_FIELD] == digest
    encoded = json.loads(state_path.read_text(encoding="utf-8"))
    assert encoded["schema"] == STATE_SCHEMA
    assert (
        encoded["entries"][0]["reveal"][PREPARED_ENVELOPE_DIGEST_FIELD] == digest.hex()
    )


def test_pending_reveal_state_loads_v1_without_prepared_envelope_digest(tmp_path):
    state_path = tmp_path / "private" / "pending.json"
    state = PendingAuditRevealState(state_path)
    key = ("worker-1", 1, 3, 0)
    state.save({key: _pending_reveal_material()})
    encoded = json.loads(state_path.read_text(encoding="utf-8"))
    encoded["schema"] = "flchain-pending-audit-reveals-v1"
    encoded["entries"][0]["reveal"].pop(
        PREPARED_ENVELOPE_DIGEST_FIELD,
        None,
    )
    state_path.write_text(json.dumps(encoded), encoding="utf-8")
    if os.name == "posix":
        state_path.chmod(0o600)

    restored = PendingAuditRevealState(state_path).load()[key]

    assert PREPARED_ENVELOPE_DIGEST_FIELD not in restored
    assert restored[SUBMISSION_STATE_FIELD] == SUBMISSION_PREPARED


@pytest.mark.parametrize(
    "malformed_digest",
    [
        b"d" * 31,
        b"d" * 33,
        "00" * 32,
        [0] * 32,
        32,
        None,
    ],
)
def test_pending_reveal_state_rejects_malformed_prepared_envelope_digest(
    tmp_path,
    malformed_digest,
):
    state = PendingAuditRevealState(tmp_path / "private" / "pending.json")
    reveal = {
        **_pending_reveal_material(),
        PREPARED_ENVELOPE_DIGEST_FIELD: malformed_digest,
    }

    with pytest.raises(
        PendingAuditRevealStateError,
        match="prepared_reveal_digest",
    ):
        state.save({("worker-1", 1, 3, 0): reveal})


def test_prepared_envelope_store_roundtrip_exact_retry_and_delete(tmp_path):
    directory = tmp_path / "prepared-reveals"
    store = PreparedAuditRevealEnvelopeStore(directory)
    key = ("worker/../../not-a-path", 11, 13, 2)
    encoded = b'{"exact":"signed-envelope-bytes"}'

    digest = store.save(key, encoded)
    entries = list(directory.glob("prepared-reveal-*.bin"))
    assert digest == hashlib.sha256(encoded).digest()
    assert len(entries) == 1
    assert "worker" not in entries[0].name
    assert digest.hex() in entries[0].name
    assert store.load(key, digest) == encoded
    if os.name == "posix":
        assert stat.S_IMODE(directory.stat().st_mode) == 0o700
        assert stat.S_IMODE(entries[0].stat().st_mode) == 0o600

    inode = entries[0].stat().st_ino
    assert store.save(key, encoded) == digest
    assert entries[0].stat().st_ino == inode
    assert list(directory.glob("prepared-reveal-*.bin")) == entries

    assert store.delete(key, digest) is True
    assert store.delete(key, digest) is False


def test_prepared_envelope_store_rejects_tamper_and_digest_mismatch(tmp_path):
    directory = tmp_path / "prepared-reveals"
    store = PreparedAuditRevealEnvelopeStore(directory)
    key = ("worker-1", 1, 1, 0)
    encoded = b"signed-envelope"
    digest = store.save(key, encoded)
    path = next(directory.glob(f"prepared-reveal-*-{digest.hex()}.bin"))

    path.write_bytes(b"tampered-envelope")
    if os.name == "posix":
        path.chmod(0o600)
    with pytest.raises(PendingAuditRevealStateError, match="SHA-256"):
        store.load(key, digest)
    with pytest.raises(PendingAuditRevealStateError, match="SHA-256"):
        store.save(key, encoded)
    with pytest.raises(PendingAuditRevealStateError, match="SHA-256"):
        store.delete(key, digest)

    other_key = ("worker-2", 1, 1, 0)
    other_encoded = b"other-envelope"
    other_digest = store.save(other_key, other_encoded)
    other_path = next(directory.glob(f"prepared-reveal-*-{other_digest.hex()}.bin"))
    other_path.write_bytes(b"wrong bytes for the named digest")
    if os.name == "posix":
        other_path.chmod(0o600)
    with pytest.raises(PendingAuditRevealStateError, match="SHA-256"):
        store.load(other_key, other_digest)


@pytest.mark.skipif(os.name != "posix", reason="POSIX permission contract")
def test_prepared_envelope_store_rejects_unsafe_permissions_and_symlinks(tmp_path):
    insecure = tmp_path / "insecure"
    insecure.mkdir(mode=0o755)
    insecure.chmod(0o755)
    with pytest.raises(PendingAuditRevealStateError, match="0700"):
        PreparedAuditRevealEnvelopeStore(insecure)

    directory = tmp_path / "prepared-reveals"
    store = PreparedAuditRevealEnvelopeStore(directory)
    key = ("worker-1", 1, 1, 0)
    encoded = b"signed-envelope"
    digest = store.save(key, encoded)
    path = next(directory.glob(f"prepared-reveal-*-{digest.hex()}.bin"))
    path.chmod(0o644)
    with pytest.raises(PendingAuditRevealStateError, match="0600"):
        store.load(key, digest)
    with pytest.raises(PendingAuditRevealStateError, match="0600"):
        store.save(key, encoded)

    path.unlink()
    outside = tmp_path / "outside-envelope"
    outside.write_bytes(encoded)
    outside.chmod(0o600)
    path.symlink_to(outside)
    with pytest.raises(PendingAuditRevealStateError, match="symlink"):
        store.load(key, digest)
    with pytest.raises(PendingAuditRevealStateError, match="symlink"):
        store.delete(key, digest)

    real_directory = tmp_path / "real-directory"
    real_directory.mkdir(mode=0o700)
    real_directory.chmod(0o700)
    directory_alias = tmp_path / "directory-alias"
    directory_alias.symlink_to(real_directory, target_is_directory=True)
    with pytest.raises(PendingAuditRevealStateError, match="symlink"):
        PreparedAuditRevealEnvelopeStore(directory_alias)


def test_prepared_envelope_store_enforces_configured_byte_limit(
    monkeypatch,
    tmp_path,
):
    monkeypatch.setenv("FLCHAIN_AUDIT_REVEAL_MAX_BYTES", "4")
    store = PreparedAuditRevealEnvelopeStore(tmp_path / "prepared-reveals")

    assert (
        store.load(("worker-1", 1, 1, 0), store.save(("worker-1", 1, 1, 0), b"1234"))
        == b"1234"
    )
    with pytest.raises(PendingAuditRevealStateError, match="byte limit"):
        store.save(("worker-1", 1, 2, 0), b"12345")
