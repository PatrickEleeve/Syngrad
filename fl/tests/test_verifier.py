"""M4 verifier sidecar logic (import-light: no torch/grpc/substrate)."""

import json

import pytest


@pytest.fixture(autouse=True)
def explicit_local_verifier_mode(monkeypatch):
    monkeypatch.setenv("FLCHAIN_DEPLOYMENT_MODE", "local")

from flchain_fl.chain_client import InMemoryChainClient
from flchain_fl.ops_report import OpsReportWriter
from flchain_fl.sketch import aggregate_sketch_hash, wrap_i128
from flchain_fl.verifier import (
    RoundVerifier,
    VerifierVerdict,
    participant_root_from_accounts,
)


def _drive_to_openings_verified(client: InMemoryChainClient, task_id: int = 0):
    client.create_task(task_id, "aa" * 32)
    client.bond_aggregator()
    client.crank_round(task_id)
    client.submit_commitment(
        task_id, {"epoch": client.get_task_epoch(task_id), "worker_id": "w1"}
    )
    client.close_commits(task_id)
    client.finalize_seed(task_id)
    client.submit_openings(task_id, [{"value": 3}, {"value": -2}], worker_id="w1")
    client.close_openings(task_id)
    return aggregate_sketch_hash([wrap_i128(3), wrap_i128(-2)])


def _propose(client: InMemoryChainClient, task_id: int, sketch_hash: bytes):
    client.propose_aggregate(
        task_id,
        participant_root=participant_root_from_accounts(["w1"]),
        transcript_root=b"\x02" * 32,
        aggregate_sketch_hash=sketch_hash,
        checkpoint_cid=b"bafy-checkpoint",
        da_manifest_hash=b"\x04" * 32,
    )


def test_verifier_skips_non_attesting_rounds():
    client = InMemoryChainClient()
    client.create_task(0, "aa" * 32)
    verifier = RoundVerifier(client, 0)
    assert verifier.check_round() is None
    client.bond_aggregator()
    client.crank_round(0)
    assert verifier.run_once() is None  # Open, nothing to attest


def test_verifier_approves_consistent_round_and_finalizes_via_quorum():
    client = InMemoryChainClient()
    sketch_hash = _drive_to_openings_verified(client)
    _propose(client, 0, sketch_hash)

    verifier = RoundVerifier(client, 0)
    verdict = verifier.run_once()
    assert isinstance(verdict, VerifierVerdict)
    assert verdict.approve is True
    assert verdict.dimensions["sketch"] == "ok"
    assert verdict.dimensions["participant_root"] == "ok"
    assert verdict.dimensions["transcript_root"] == "unverified"
    # committee_size = 1 -> the single approval reached quorum.
    assert client.get_round(0)["phase"] == "Finalized"
    assert client.get_canonical_checkpoint(0)["checkpoint_cid"] == b"bafy-checkpoint"


def test_verifier_rejects_sketch_mismatch():
    client = InMemoryChainClient()
    _drive_to_openings_verified(client)
    _propose(client, 0, b"\x09" * 32)  # wrong aggregate sketch hash

    verifier = RoundVerifier(client, 0)
    verdict = verifier.run_once()
    assert verdict.approve is False
    assert verdict.dimensions["sketch"] == "mismatch"
    # The single rejection reached quorum: the round is challenged.
    assert client.get_round(0)["phase"] == "Challenged"


def test_verifier_writes_mismatch_and_challenge_metrics(tmp_path):
    client = InMemoryChainClient()
    _drive_to_openings_verified(client)
    _propose(client, 0, b"\x09" * 32)
    report_path = tmp_path / "ops.json"

    verdict = RoundVerifier(
        client,
        0,
        ops_report=OpsReportWriter(report_path, "verifier"),
    ).run_once()

    assert verdict.approve is False
    summary = json.loads(report_path.read_text(encoding="utf-8"))["summary"]
    assert summary["sketch_mismatches"] == 1
    assert summary["round_challenges"] == 1


def test_verifier_abstains_when_nothing_is_checkable():
    # Legacy V2.0-style round: proposal straight from SeedFinalized, no
    # on-chain openings or frozen participants.
    client = InMemoryChainClient()
    client.create_task(0, "aa" * 32)
    client.bond_aggregator()
    client.crank_round(0)
    client.submit_commitment(0, {"epoch": client.get_task_epoch(0), "worker_id": "w1"})
    client.close_commits(0)
    client.finalize_seed(0)
    _propose(client, 0, b"\x03" * 32)

    verifier = RoundVerifier(client, 0)
    verdict = verifier.run_once()
    assert verdict is not None
    assert verdict.approve is None  # abstain
    assert verdict.dimensions["sketch"] == "unverified"
    # No vote was cast: the round is still Attesting.
    assert client.get_round(0)["phase"] == "Attesting"
    assert client.attestation_votes.get(0, {}) == {}


def test_verifier_advisory_participant_root_never_rejects_alone():
    client = InMemoryChainClient()
    sketch_hash = _drive_to_openings_verified(client)
    client.propose_aggregate(
        0,
        participant_root=b"\x77" * 32,  # legacy worker-id derivation
        transcript_root=b"\x02" * 32,
        aggregate_sketch_hash=sketch_hash,
        checkpoint_cid=b"cid",
        da_manifest_hash=b"\x04" * 32,
    )
    verifier = RoundVerifier(client, 0)
    verdict = verifier.check_round()
    assert verdict.dimensions["sketch"] == "ok"
    # LOW-16: with a frozen participant set, a mismatched participant_root is
    # recorded as "mismatch" (distinct from "unverified") — but it stays
    # ADVISORY: it must never reject the round by itself.
    assert verdict.dimensions["participant_root"] == "mismatch"
    assert verdict.approve is True


def test_verifier_votes_once_per_round_attempt():
    client = InMemoryChainClient()
    client.committee_size = 5  # quorum = 4: a single vote resolves nothing
    sketch_hash = _drive_to_openings_verified(client)
    _propose(client, 0, sketch_hash)

    calls: list[tuple[int, bytes, bool]] = []
    original = client.attest_round

    def recording_attest(task_id, proposal_hash, approve, **kwargs):
        calls.append((task_id, bytes(proposal_hash), approve))
        return original(task_id, proposal_hash, approve, **kwargs)

    client.attest_round = recording_attest
    verifier = RoundVerifier(client, 0)
    assert verifier.run_once().approve is True
    assert verifier.run_once().approve is True  # idempotent second pass
    assert len(calls) == 1
    assert client.get_round(0)["phase"] == "Attesting"  # below quorum


def test_verifier_loss_delta_stub_returns_none_and_reports_when_overridden():
    # Spec 14: the default evaluation hook is a stub (Phase 6 data plane
    # pending) — no report_round_loss is submitted.
    client = InMemoryChainClient()
    client.committee_size = 5  # keep the round Attesting after one vote
    sketch_hash = _drive_to_openings_verified(client)
    _propose(client, 0, sketch_hash)

    verifier = RoundVerifier(client, 0)
    assert verifier.evaluate_loss_delta() is None
    assert verifier.run_once().approve is True
    assert client.round_loss_reports == {}

    # A Phase-6 verifier overriding the hook reports alongside its vote.
    client2 = InMemoryChainClient()
    client2.committee_size = 5
    sketch_hash = _drive_to_openings_verified(client2)
    _propose(client2, 0, sketch_hash)

    class EvaluatingVerifier(RoundVerifier):
        def evaluate_loss_delta(self, expect=None):
            return (750, b"\x77" * 32)

    verifier2 = EvaluatingVerifier(client2, 0)
    assert verifier2.run_once().approve is True
    round_id = client2.get_round(0)["round_id"]
    assert client2.round_loss_reports[(0, 0, round_id)] == {"in-memory-verifier": 750}
    assert client2.round_loss_validation[(0, 0, round_id)] == b"\x77" * 32


def test_verifier_vote_binds_to_proposal_hash():
    client = InMemoryChainClient()
    sketch_hash = _drive_to_openings_verified(client)
    _propose(client, 0, sketch_hash)
    expected = client.get_proposal_binding_hash(0)

    verifier = RoundVerifier(client, 0)
    verdict = verifier.check_round()
    assert verdict.proposal_hash == expected
    # A stale/foreign hash is rejected by the (mirrored) chain.
    try:
        client.attest_round(0, b"\x00" * 32, True)
    except ValueError as exc:
        assert "hash mismatch" in str(exc)
    else:  # pragma: no cover
        raise AssertionError("stale proposal hash must be rejected")


# --- M6: DA dimension (dual-layer data availability) -----------------------


def _publish_da(tmp_path, task_id: int, round_id: int, attempt: int):
    from flchain_fl.da_manifest import build_round_manifest

    manifest, objects = build_round_manifest(
        task_id=task_id,
        round_id=round_id,
        attempt=attempt,
        epoch=1,
        transcript_bytes=b'{"transcript":1}',
        checkpoint_bytes=b'{"checkpoint":2}',
        checkpoint_cid="bafy-checkpoint",
        replicas=["s3://replica-b", "ipfs"],
    )
    for key, payload in objects.items():
        path = tmp_path / key
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(payload)
    return manifest


def test_verifier_da_ok_approves(tmp_path):
    from flchain_fl.verifier import DAFetcher

    client = InMemoryChainClient()
    sketch_hash = _drive_to_openings_verified(client)
    state = client.get_round(0)
    manifest = _publish_da(tmp_path, 0, int(state["round_id"]), int(state["attempt"]))
    client.propose_aggregate(
        0,
        participant_root=participant_root_from_accounts(["w1"]),
        transcript_root=b"\x02" * 32,
        aggregate_sketch_hash=sketch_hash,
        checkpoint_cid=b"bafy-checkpoint",
        da_manifest_hash=manifest.manifest_hash(),
    )
    verifier = RoundVerifier(client, 0, da_fetcher=DAFetcher(base_dir=str(tmp_path)))
    verdict = verifier.check_round()
    assert verdict.dimensions["da"] == "ok"
    assert verdict.approve is True


def test_verifier_rejects_manifest_bound_to_another_round(tmp_path):
    # Regression: _check_da verified only that blake2b(manifest bytes) ==
    # da_manifest_hash and that each listed object hashed correctly. A
    # leader could therefore republish a PREVIOUS round's manifest bytes
    # (and objects) under the current round's keys and bind that hash —
    # every content check passed while the DA layer described an aggregate
    # this round never produced.
    from flchain_fl.da_manifest import build_round_manifest
    from flchain_fl.verifier import DAFetcher

    client = InMemoryChainClient()
    sketch_hash = _drive_to_openings_verified(client)
    state = client.get_round(0)
    round_id = int(state["round_id"])
    attempt = int(state["attempt"])

    # A manifest that DECLARES a different round, stored under THIS round's
    # object keys (what a replaying leader would publish).
    stale, objects = build_round_manifest(
        task_id=0,
        round_id=round_id + 1,
        attempt=attempt,
        epoch=1,
        transcript_bytes=b'{"transcript":1}',
        checkpoint_bytes=b'{"checkpoint":2}',
        checkpoint_cid="bafy-checkpoint",
        replicas=["local"],
    )
    for key, payload in objects.items():
        key = key.replace(f"round-{round_id + 1}", f"round-{round_id}")
        path = tmp_path / key
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(payload)

    client.propose_aggregate(
        0,
        participant_root=participant_root_from_accounts(["w1"]),
        transcript_root=b"\x02" * 32,
        aggregate_sketch_hash=sketch_hash,
        checkpoint_cid=b"bafy-checkpoint",
        da_manifest_hash=stale.manifest_hash(),
    )
    verifier = RoundVerifier(client, 0, da_fetcher=DAFetcher(base_dir=str(tmp_path)))
    verdict = verifier.check_round()
    assert verdict.dimensions["da"] == "mismatch"
    assert verdict.approve is False


def test_verifier_rejects_manifest_without_transcript_entry(tmp_path):
    # Regression: a manifest listing NO entries satisfied every per-entry
    # check vacuously and scored the da dimension "ok" with nothing
    # published at all.
    from flchain_fl.da_manifest import DataAvailabilityManifest, manifest_key
    from flchain_fl.verifier import DAFetcher

    client = InMemoryChainClient()
    sketch_hash = _drive_to_openings_verified(client)
    state = client.get_round(0)
    round_id = int(state["round_id"])
    attempt = int(state["attempt"])

    empty = DataAvailabilityManifest(
        task_id=0, round_id=round_id, attempt=attempt, epoch=1, entries=[]
    )
    path = tmp_path / manifest_key(0, round_id, attempt)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(empty.to_canonical_json())

    client.propose_aggregate(
        0,
        participant_root=participant_root_from_accounts(["w1"]),
        transcript_root=b"\x02" * 32,
        aggregate_sketch_hash=sketch_hash,
        checkpoint_cid=b"bafy-checkpoint",
        da_manifest_hash=empty.manifest_hash(),
    )
    verifier = RoundVerifier(client, 0, da_fetcher=DAFetcher(base_dir=str(tmp_path)))
    verdict = verifier.check_round()
    assert verdict.dimensions["da"] == "mismatch"


def test_verifier_da_hash_mismatch_rejects(tmp_path):
    from flchain_fl.verifier import DAFetcher

    client = InMemoryChainClient()
    sketch_hash = _drive_to_openings_verified(client)
    state = client.get_round(0)
    _publish_da(tmp_path, 0, int(state["round_id"]), int(state["attempt"]))
    client.propose_aggregate(
        0,
        participant_root=participant_root_from_accounts(["w1"]),
        transcript_root=b"\x02" * 32,
        aggregate_sketch_hash=sketch_hash,
        checkpoint_cid=b"bafy-checkpoint",
        da_manifest_hash=b"\x09" * 32,  # commits to a DIFFERENT manifest
    )
    verifier = RoundVerifier(client, 0, da_fetcher=DAFetcher(base_dir=str(tmp_path)))
    verdict = verifier.check_round()
    assert verdict.dimensions["da"] == "mismatch"
    assert verdict.approve is False


def test_verifier_da_payload_corruption_rejects(tmp_path):
    from flchain_fl.da_manifest import entry_key
    from flchain_fl.verifier import DAFetcher

    client = InMemoryChainClient()
    sketch_hash = _drive_to_openings_verified(client)
    state = client.get_round(0)
    round_id, attempt = int(state["round_id"]), int(state["attempt"])
    manifest = _publish_da(tmp_path, 0, round_id, attempt)
    # Corrupt the stored transcript AFTER the manifest was built.
    transcript_path = tmp_path / entry_key(
        0, round_id, attempt, "transcript", "transcript.json"
    )
    transcript_path.write_bytes(b'{"transcript":"tampered"}')
    client.propose_aggregate(
        0,
        participant_root=participant_root_from_accounts(["w1"]),
        transcript_root=b"\x02" * 32,
        aggregate_sketch_hash=sketch_hash,
        checkpoint_cid=b"bafy-checkpoint",
        da_manifest_hash=manifest.manifest_hash(),
    )
    verifier = RoundVerifier(client, 0, da_fetcher=DAFetcher(base_dir=str(tmp_path)))
    verdict = verifier.check_round()
    assert verdict.dimensions["da"] == "mismatch"
    assert verdict.approve is False


def test_verifier_unfetchable_da_abstains(tmp_path):
    from flchain_fl.verifier import DAFetcher

    client = InMemoryChainClient()
    sketch_hash = _drive_to_openings_verified(client)
    # Proposal commits to a manifest, but the independent store has nothing.
    _propose(client, 0, sketch_hash)  # da_manifest_hash = \x04 * 32 (nonzero)
    verifier = RoundVerifier(client, 0, da_fetcher=DAFetcher(base_dir=str(tmp_path)))
    verdict = verifier.run_once()
    assert verdict.dimensions["da"] == "unverified"
    assert verdict.approve is None  # abstain: cannot attest to unfetchable DA
    assert client.attestation_votes.get(0, {}) == {}


def test_verifier_without_da_store_keeps_legacy_behaviour():
    client = InMemoryChainClient()
    sketch_hash = _drive_to_openings_verified(client)
    _propose(client, 0, sketch_hash)
    verifier = RoundVerifier(client, 0, da_fetcher=None)
    # Explicit None still auto-probes the env; ensure no env leaks in tests.
    verdict = verifier.check_round()
    assert verdict.dimensions["da"] == "unverified"
    assert verdict.approve is True


# --- transcript_root byte-binding (flchain-transcript-root-v1) --------------


def _bound_transcript_bytes():
    from flchain_fl.da_publisher import TRANSCRIPT_BINDING, canonical_json_bytes

    return canonical_json_bytes(
        {"binding": TRANSCRIPT_BINDING, "task_id": 0, "round_id": 1, "attempt": 1}
    )


def test_verifier_verifies_bound_transcript_root(tmp_path):
    import hashlib

    from flchain_fl.da_manifest import build_round_manifest
    from flchain_fl.verifier import DAFetcher

    client = InMemoryChainClient()
    sketch_hash = _drive_to_openings_verified(client)
    state = client.get_round(0)
    transcript_bytes = _bound_transcript_bytes()
    manifest, objects = build_round_manifest(
        task_id=0,
        round_id=int(state["round_id"]),
        attempt=int(state["attempt"]),
        epoch=1,
        transcript_bytes=transcript_bytes,
        checkpoint_bytes=b'{"checkpoint":2}',
        checkpoint_cid="bafy-checkpoint",
        replicas=["ipfs"],
    )
    for key, payload in objects.items():
        path = tmp_path / key
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(payload)
    client.propose_aggregate(
        0,
        participant_root=participant_root_from_accounts(["w1"]),
        transcript_root=hashlib.blake2b(transcript_bytes, digest_size=32).digest(),
        aggregate_sketch_hash=sketch_hash,
        checkpoint_cid=b"bafy-checkpoint",
        da_manifest_hash=manifest.manifest_hash(),
    )
    verifier = RoundVerifier(client, 0, da_fetcher=DAFetcher(base_dir=str(tmp_path)))
    verdict = verifier.check_round()
    assert verdict.dimensions["transcript_root"] == "ok"
    assert verdict.approve is True


def test_verifier_rejects_mismatched_bound_transcript_root(tmp_path):
    from flchain_fl.da_manifest import build_round_manifest
    from flchain_fl.verifier import DAFetcher

    client = InMemoryChainClient()
    sketch_hash = _drive_to_openings_verified(client)
    state = client.get_round(0)
    transcript_bytes = _bound_transcript_bytes()
    manifest, objects = build_round_manifest(
        task_id=0,
        round_id=int(state["round_id"]),
        attempt=int(state["attempt"]),
        epoch=1,
        transcript_bytes=transcript_bytes,
        checkpoint_bytes=b'{"checkpoint":2}',
        checkpoint_cid="bafy-checkpoint",
        replicas=["ipfs"],
    )
    for key, payload in objects.items():
        path = tmp_path / key
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(payload)
    # The transcript DECLARES the binding but the proposal carries a
    # different root — a binding-declaring leader must match, so reject.
    client.propose_aggregate(
        0,
        participant_root=participant_root_from_accounts(["w1"]),
        transcript_root=b"\x66" * 32,
        aggregate_sketch_hash=sketch_hash,
        checkpoint_cid=b"bafy-checkpoint",
        da_manifest_hash=manifest.manifest_hash(),
    )
    verifier = RoundVerifier(client, 0, da_fetcher=DAFetcher(base_dir=str(tmp_path)))
    verdict = verifier.run_once()
    assert verdict.dimensions["transcript_root"] == "mismatch"
    assert verdict.approve is False
    assert client.get_round(0)["phase"] == "Challenged"


def test_verifier_legacy_transcript_stays_unverified(tmp_path):
    # _publish_da writes a transcript WITHOUT the binding field: the root
    # (aggregator anchor hash) is not byte-checkable — never a mismatch.
    from flchain_fl.verifier import DAFetcher

    client = InMemoryChainClient()
    sketch_hash = _drive_to_openings_verified(client)
    state = client.get_round(0)
    manifest = _publish_da(tmp_path, 0, int(state["round_id"]), int(state["attempt"]))
    client.propose_aggregate(
        0,
        participant_root=participant_root_from_accounts(["w1"]),
        transcript_root=b"\x02" * 32,
        aggregate_sketch_hash=sketch_hash,
        checkpoint_cid=b"bafy-checkpoint",
        da_manifest_hash=manifest.manifest_hash(),
    )
    verifier = RoundVerifier(client, 0, da_fetcher=DAFetcher(base_dir=str(tmp_path)))
    verdict = verifier.check_round()
    assert verdict.dimensions["transcript_root"] == "unverified"
    assert verdict.approve is True


# --- Spec 14 data plane: DA-backed checkpoint loss evaluation ---------------


class _RecordingEvaluator:
    """Import-light stand-in for ``loss_eval.CheckpointLossEvaluator``:
    same contract (None on metadata-only checkpoints), fixed result."""

    def __init__(self, result=(321, b"\x55" * 32)):
        self.result = result
        self.seen = []

    def evaluate(self, checkpoint):
        self.seen.append(checkpoint)
        if checkpoint.accumulated_delta is None or checkpoint.round_delta is None:
            return None
        return self.result


def _publish_da_with_checkpoint(tmp_path, task_id, round_id, attempt, checkpoint_bytes):
    from flchain_fl.da_manifest import build_round_manifest

    manifest, objects = build_round_manifest(
        task_id=task_id,
        round_id=round_id,
        attempt=attempt,
        epoch=1,
        transcript_bytes=b'{"transcript":1}',
        checkpoint_bytes=checkpoint_bytes,
        checkpoint_cid="bafy-checkpoint",
        replicas=["ipfs"],
    )
    for key, payload in objects.items():
        path = tmp_path / key
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(payload)
    return manifest


def _v2_checkpoint_bytes(accumulated, round_delta):
    from flchain_fl.da_checkpoint import RoundCheckpoint

    return RoundCheckpoint(
        task_id=0,
        epoch=1,
        checkpoint_cid="bafy-checkpoint",
        rounds_aggregated=1,
        vector_length=len(accumulated),
        model="demo",
        accumulated_delta=accumulated,
        round_delta=round_delta,
    ).to_canonical_json()


def test_verifier_reports_loss_from_v2_da_checkpoint(tmp_path):
    from flchain_fl.verifier import DAFetcher

    client = InMemoryChainClient()
    sketch_hash = _drive_to_openings_verified(client)
    state = client.get_round(0)
    manifest = _publish_da_with_checkpoint(
        tmp_path,
        0,
        int(state["round_id"]),
        int(state["attempt"]),
        _v2_checkpoint_bytes([0.5, -0.25], [0.5, -0.25]),
    )
    client.propose_aggregate(
        0,
        participant_root=participant_root_from_accounts(["w1"]),
        transcript_root=b"\x02" * 32,
        aggregate_sketch_hash=sketch_hash,
        checkpoint_cid=b"bafy-checkpoint",
        da_manifest_hash=manifest.manifest_hash(),
    )
    evaluator = _RecordingEvaluator()
    verifier = RoundVerifier(
        client,
        0,
        da_fetcher=DAFetcher(base_dir=str(tmp_path)),
        loss_evaluator=evaluator,
    )
    verdict = verifier.run_once()
    assert verdict.approve is True
    # The report lands BEFORE the vote (live Attesting window); the vote
    # (committee_size=1) then finalizes the round and folds the median into
    # the outcome.
    round_id = int(verdict.round_id)
    assert client.round_loss_reports[(0, 0, round_id)] == {"in-memory-verifier": 321}
    assert client.round_loss_validation[(0, 0, round_id)] == b"\x55" * 32
    assert client.round_outcomes[(0, 0, round_id)]["loss_report"] == (321, b"\x55" * 32)
    # The evaluator received the hash-verified, parsed checkpoint.
    (seen,) = evaluator.seen
    assert seen.accumulated_delta == [0.5, -0.25]
    assert seen.round_delta == [0.5, -0.25]
    assert seen.model == "demo"


def test_verifier_loss_report_survives_settlement_racing_the_vote(tmp_path):
    """Regression (nightly shard-ranges smoke, 2026-09-22): the vote that
    completes quorum finalizes the round, and the permissionless operator
    settles it on its next pass. When settlement won the race against the
    post-vote DA fetch + evaluation, the report was refused
    (LossReportWindowClosed), swallowed, and never retried — the round
    settled with no committee loss and the smoke timed out."""
    from flchain_fl.verifier import DAFetcher

    client = InMemoryChainClient()
    sketch_hash = _drive_to_openings_verified(client)
    state = client.get_round(0)
    round_id = int(state["round_id"])
    manifest = _publish_da_with_checkpoint(
        tmp_path,
        0,
        round_id,
        int(state["attempt"]),
        _v2_checkpoint_bytes([0.5, -0.25], [0.5, -0.25]),
    )
    client.propose_aggregate(
        0,
        participant_root=participant_root_from_accounts(["w1"]),
        transcript_root=b"\x02" * 32,
        aggregate_sketch_hash=sketch_hash,
        checkpoint_cid=b"bafy-checkpoint",
        da_manifest_hash=manifest.manifest_hash(),
    )
    vote = client.attest_round

    def vote_then_operator_settles(*args, **kwargs):
        result = vote(*args, **kwargs)
        # The operator's settle lands before the verifier's next statement.
        assert client.get_round(0)["phase"] == "Finalized"
        client.settle_round(0, round_id)
        return result

    client.attest_round = vote_then_operator_settles
    verifier = RoundVerifier(
        client,
        0,
        da_fetcher=DAFetcher(base_dir=str(tmp_path)),
        loss_evaluator=_RecordingEvaluator(),
    )
    verdict = verifier.run_once()
    assert verdict.approve is True
    assert client.round_outcomes[(0, 0, round_id)]["phase"] == "Settled"
    assert client.round_loss_reports[(0, 0, round_id)] == {"in-memory-verifier": 321}
    assert client.round_outcomes[(0, 0, round_id)]["loss_report"] == (
        321,
        b"\x55" * 32,
    )
    # Exactly one report: the post-vote fallback does not resubmit.
    assert verifier.run_once() is None


def _proposed_v2_round(tmp_path):
    client = InMemoryChainClient()
    sketch_hash = _drive_to_openings_verified(client)
    state = client.get_round(0)
    manifest = _publish_da_with_checkpoint(
        tmp_path,
        0,
        int(state["round_id"]),
        int(state["attempt"]),
        _v2_checkpoint_bytes([0.5, -0.25], [0.5, -0.25]),
    )
    client.propose_aggregate(
        0,
        participant_root=participant_root_from_accounts(["w1"]),
        transcript_root=b"\x02" * 32,
        aggregate_sketch_hash=sketch_hash,
        checkpoint_cid=b"bafy-checkpoint",
        da_manifest_hash=manifest.manifest_hash(),
    )
    return client, int(state["round_id"])


def _record_order(client, events):
    vote, report = client.attest_round, client.report_round_loss

    def attest(*args, **kwargs):
        events.append("vote")
        return vote(*args, **kwargs)

    def loss(*args, **kwargs):
        events.append("report")
        return report(*args, **kwargs)

    client.attest_round, client.report_round_loss = attest, loss


def test_fast_loss_evaluation_reports_before_the_vote(tmp_path):
    from flchain_fl.verifier import DAFetcher

    client, round_id = _proposed_v2_round(tmp_path)
    events: list[str] = []
    _record_order(client, events)
    verifier = RoundVerifier(
        client,
        0,
        da_fetcher=DAFetcher(base_dir=str(tmp_path)),
        loss_evaluator=_RecordingEvaluator(),
    )
    assert verifier.run_once().approve is True
    assert events == ["report", "vote"]
    assert client.round_outcomes[(0, 0, round_id)]["loss_report"][0] == 321


def test_slow_loss_evaluation_never_holds_the_vote_past_its_budget(tmp_path):
    """Codex P1 on #88: a slow DA fetch / model evaluation must not delay
    the vote until the Attesting deadline (a cranked expiry would archive
    the attempt as Challenged). The vote goes out at the budget; the report
    follows when the evaluation finishes."""
    import threading
    import time

    from flchain_fl.verifier import DAFetcher

    release = threading.Event()

    class _SlowEvaluator(_RecordingEvaluator):
        def evaluate(self, checkpoint):
            release.wait(10)
            return super().evaluate(checkpoint)

    client, round_id = _proposed_v2_round(tmp_path)
    events: list[str] = []
    _record_order(client, events)
    vote = client.attest_round

    def attest_then_release(*args, **kwargs):
        result = vote(*args, **kwargs)
        release.set()  # the evaluation only finishes AFTER the vote
        return result

    client.attest_round = attest_then_release
    verifier = RoundVerifier(
        client,
        0,
        da_fetcher=DAFetcher(base_dir=str(tmp_path)),
        loss_evaluator=_SlowEvaluator(),
        prevote_report_budget_seconds=0.2,
    )
    started = time.monotonic()
    assert verifier.run_once().approve is True
    assert time.monotonic() - started < 5  # did not wait out the evaluator
    assert events == ["vote", "report"]
    # Finalized (not yet settled): the post-vote report is still accepted.
    assert client.round_loss_reports[(0, 0, round_id)] == {"in-memory-verifier": 321}


def test_prevote_budget_is_clipped_by_the_attesting_deadline():
    class _Chain:
        def __init__(self, height):
            self.height = height

        def get_block_number(self):
            return self.height

    def budget(height, deadline, **kwargs):
        verifier = RoundVerifier(
            _Chain(height),
            0,
            da_fetcher=None,
            loss_evaluator=_RecordingEvaluator(),
            **kwargs,
        )
        return verifier._prevote_budget_seconds(deadline)

    # Plenty of phase left: the configured cap applies.
    assert budget(100, 140, prevote_report_budget_seconds=15.0) == 15.0
    # 10 blocks left, 4 reserved for the report + vote inclusions: 6 * 3s.
    assert budget(130, 140, prevote_report_budget_seconds=60.0) == 18.0
    # Inside the safety margin: vote immediately, report afterwards.
    assert budget(138, 140) == 0.0
    # No deadline information: the cap alone.
    assert budget(138, None, prevote_report_budget_seconds=7.0) == 7.0


def test_verifier_eval_skips_v1_metadata_checkpoint(tmp_path):
    import json as _json

    from flchain_fl.verifier import DAFetcher

    client = InMemoryChainClient()
    sketch_hash = _drive_to_openings_verified(client)
    state = client.get_round(0)
    legacy_bytes = _json.dumps(
        {
            "task_id": 0,
            "epoch": 1,
            "checkpoint_cid": "bafy-checkpoint",
            "rounds_aggregated": 1,
            "vector_length": 9,
        },
        sort_keys=True,
        separators=(",", ":"),
    ).encode()
    manifest = _publish_da_with_checkpoint(
        tmp_path, 0, int(state["round_id"]), int(state["attempt"]), legacy_bytes
    )
    client.propose_aggregate(
        0,
        participant_root=participant_root_from_accounts(["w1"]),
        transcript_root=b"\x02" * 32,
        aggregate_sketch_hash=sketch_hash,
        checkpoint_cid=b"bafy-checkpoint",
        da_manifest_hash=manifest.manifest_hash(),
    )
    evaluator = _RecordingEvaluator()
    verifier = RoundVerifier(
        client,
        0,
        da_fetcher=DAFetcher(base_dir=str(tmp_path)),
        loss_evaluator=evaluator,
    )
    verdict = verifier.run_once()
    assert verdict.approve is True  # the vote is unaffected
    assert client.round_loss_reports == {}  # metadata-only: nothing to report
    (seen,) = evaluator.seen
    assert seen.accumulated_delta is None


def test_verifier_loss_report_writes_ops_metric(tmp_path):
    from flchain_fl.verifier import DAFetcher

    client = InMemoryChainClient()
    sketch_hash = _drive_to_openings_verified(client)
    state = client.get_round(0)
    manifest = _publish_da_with_checkpoint(
        tmp_path,
        0,
        int(state["round_id"]),
        int(state["attempt"]),
        _v2_checkpoint_bytes([1.0], [1.0]),
    )
    client.propose_aggregate(
        0,
        participant_root=participant_root_from_accounts(["w1"]),
        transcript_root=b"\x02" * 32,
        aggregate_sketch_hash=sketch_hash,
        checkpoint_cid=b"bafy-checkpoint",
        da_manifest_hash=manifest.manifest_hash(),
    )
    report_path = tmp_path / "ops.json"
    verifier = RoundVerifier(
        client,
        0,
        da_fetcher=DAFetcher(base_dir=str(tmp_path)),
        ops_report=OpsReportWriter(report_path, "verifier"),
        loss_evaluator=_RecordingEvaluator(),
    )
    assert verifier.run_once().approve is True
    summary = json.loads(report_path.read_text(encoding="utf-8"))["summary"]
    assert summary["loss_reports_submitted"] == 1


def test_verifier_eval_without_da_store_returns_none():
    client = InMemoryChainClient()
    sketch_hash = _drive_to_openings_verified(client)
    _propose(client, 0, sketch_hash)
    verifier = RoundVerifier(
        client, 0, da_fetcher=None, loss_evaluator=_RecordingEvaluator()
    )
    assert verifier.evaluate_loss_delta() is None


def test_verifier_eval_failure_never_blocks_the_vote(tmp_path):
    from flchain_fl.verifier import DAFetcher

    class _ExplodingEvaluator:
        def evaluate(self, checkpoint):
            raise RuntimeError("boom")

    client = InMemoryChainClient()
    sketch_hash = _drive_to_openings_verified(client)
    state = client.get_round(0)
    manifest = _publish_da_with_checkpoint(
        tmp_path,
        0,
        int(state["round_id"]),
        int(state["attempt"]),
        _v2_checkpoint_bytes([1.0], [1.0]),
    )
    client.propose_aggregate(
        0,
        participant_root=participant_root_from_accounts(["w1"]),
        transcript_root=b"\x02" * 32,
        aggregate_sketch_hash=sketch_hash,
        checkpoint_cid=b"bafy-checkpoint",
        da_manifest_hash=manifest.manifest_hash(),
    )
    verifier = RoundVerifier(
        client,
        0,
        da_fetcher=DAFetcher(base_dir=str(tmp_path)),
        loss_evaluator=_ExplodingEvaluator(),
    )
    verdict = verifier.run_once()
    assert verdict.approve is True
    assert client.get_round(0)["phase"] == "Finalized"
    assert client.round_loss_reports == {}


def test_security_production_without_da_abstains(monkeypatch):
    monkeypatch.setenv("FLCHAIN_DEPLOYMENT_MODE", "production")
    client = InMemoryChainClient()
    sketch = _drive_to_openings_verified(client)
    _propose(client, 0, sketch)
    verifier = RoundVerifier(client, 0)
    verifier._da_fetcher = None
    assert verifier.run_once().approve is None
    assert client.get_round(0)["phase"] == "Attesting"


def test_security_zero_da_hash_with_configured_store_abstains(tmp_path):
    from flchain_fl.verifier import DAFetcher
    client = InMemoryChainClient()
    sketch = _drive_to_openings_verified(client)
    client.propose_aggregate(
        0, participant_root=participant_root_from_accounts(["w1"]),
        transcript_root=bytes(32), aggregate_sketch_hash=sketch,
        checkpoint_cid=b"unpublished", da_manifest_hash=bytes(32),
    )
    verifier = RoundVerifier(client, 0, da_fetcher=DAFetcher(base_dir=str(tmp_path)))
    assert verifier.run_once().approve is None
    assert client.get_round(0)["phase"] == "Attesting"


def test_security_da_checkpoint_must_match_proposal_cid(tmp_path):
    from flchain_fl.verifier import DAFetcher
    client = InMemoryChainClient()
    sketch = _drive_to_openings_verified(client)
    state = client.get_round(0)
    manifest = _publish_da(tmp_path, 0, state["round_id"], state["attempt"])
    client.propose_aggregate(
        0, participant_root=participant_root_from_accounts(["w1"]),
        transcript_root=bytes(32), aggregate_sketch_hash=sketch,
        checkpoint_cid=b"different-cid", da_manifest_hash=manifest.manifest_hash(),
    )
    verdict = RoundVerifier(client, 0, da_fetcher=DAFetcher(base_dir=str(tmp_path))).check_round()
    assert verdict.dimensions["da"] == "mismatch"
    assert verdict.approve is False


def test_security_verifier_defaults_to_required_da(monkeypatch):
    monkeypatch.delenv("FLCHAIN_DEPLOYMENT_MODE", raising=False)
    client = InMemoryChainClient()
    sketch = _drive_to_openings_verified(client)
    _propose(client, 0, sketch)
    verifier = RoundVerifier(client, 0)
    verifier._da_fetcher = None
    assert verifier.run_once().approve is None


def test_security_manifest_without_checkpoint_is_not_available(tmp_path):
    from flchain_fl.da_manifest import build_round_manifest
    from flchain_fl.verifier import DAFetcher
    client = InMemoryChainClient()
    sketch = _drive_to_openings_verified(client)
    state = client.get_round(0)
    manifest, objects = build_round_manifest(
        task_id=0, round_id=state["round_id"], attempt=state["attempt"], epoch=1,
        transcript_bytes=b"{}", checkpoint_bytes=None, checkpoint_cid=None, replicas=[],
    )
    for key, payload in objects.items():
        path = tmp_path / key
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(payload)
    client.propose_aggregate(
        0, participant_root=participant_root_from_accounts(["w1"]),
        transcript_root=bytes(32), aggregate_sketch_hash=sketch,
        checkpoint_cid=b"missing", da_manifest_hash=manifest.manifest_hash(),
    )
    verdict = RoundVerifier(client, 0, da_fetcher=DAFetcher(base_dir=str(tmp_path))).check_round()
    assert verdict.dimensions["da"] == "mismatch"
    assert verdict.approve is False


def test_da_fetcher_blocks_path_traversal_symlink_and_ssrf_schemes(tmp_path):
    from flchain_fl.verifier import DAFetcher

    da_dir = tmp_path / "da"
    da_dir.mkdir()
    outside = tmp_path / "secret.txt"
    outside.write_text("top-secret", encoding="utf-8")
    escape_link = da_dir / "escape.json"
    escape_link.symlink_to(outside)

    fetcher = DAFetcher(base_dir=str(da_dir))
    for bad_key in ("../secret.txt", "/etc/passwd", "escape.json", "a/../../secret.txt", "bad\\key"):
        with pytest.raises(ValueError):
            fetcher.fetch(bad_key)

    for bad_url in (
        "file:///etc/passwd",
        "ftp://example.com/da",
        "http://169.254.169.254/latest/meta-data",
        "http://metadata.google.internal/computeMetadata/v1",
        "http://[::ffff:169.254.169.254]/latest",
        "http://[fe80::1]/da",
    ):
        with pytest.raises(ValueError):
            DAFetcher(base_url=bad_url)


def test_fetch_verified_checkpoint_rejects_mismatched_identity_fields(tmp_path):
    from flchain_fl.da_checkpoint import RoundCheckpoint
    from flchain_fl.da_manifest import build_round_manifest
    from flchain_fl.verifier import DAFetcher, fetch_verified_checkpoint

    def _store_manifest(task_id, round_id, attempt, epoch, cp_task_id, cp_epoch, key_round=1):
        cp_bytes = RoundCheckpoint(
            task_id=cp_task_id,
            epoch=cp_epoch,
            checkpoint_cid="cid",
            rounds_aggregated=1,
            vector_length=2,
            model="demo",
            accumulated_delta=[0.1, 0.2],
            round_delta=[0.1, 0.2],
        ).to_canonical_json()
        manifest, objects = build_round_manifest(
            task_id=task_id,
            round_id=round_id,
            attempt=attempt,
            epoch=epoch,
            transcript_bytes=b"{}",
            checkpoint_bytes=cp_bytes,
            checkpoint_cid="cid",
            replicas=["local"],
        )
        for key, payload in objects.items():
            # Place under the queried round/task/attempt key to model replay.
            rewritten = (
                key.replace(f"task-{task_id}", "task-0")
                .replace(f"round-{round_id}", f"round-{key_round}")
                .replace(f"attempt-{attempt}", "attempt-1")
            )
            path = tmp_path / rewritten
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(payload)
        return manifest.manifest_hash()

    fetcher = DAFetcher(base_dir=str(tmp_path))
    # Valid baseline succeeds.
    valid_hash = _store_manifest(0, 1, 1, 1, 0, 1)
    assert (
        fetch_verified_checkpoint(
            fetcher,
            task_id=0,
            round_id=1,
            attempt=1,
            shard_index=0,
            manifest_hash=valid_hash,
            epoch=1,
        )
        is not None
    )

    # Mismatched manifest task_id, round_id, attempt, epoch, or checkpoint task_id -> None.
    for args in (
        (9, 1, 1, 1, 0, 1),  # manifest.task_id mismatch
        (0, 2, 1, 1, 0, 1),  # manifest.round_id mismatch
        (0, 1, 2, 1, 0, 1),  # manifest.attempt mismatch
        (0, 1, 1, 9, 0, 9),  # manifest.epoch mismatch vs expected epoch=1
        (0, 1, 1, 1, 9, 1),  # checkpoint.task_id mismatch
    ):
        bad_hash = _store_manifest(*args)
        assert (
            fetch_verified_checkpoint(
                fetcher,
                task_id=0,
                round_id=1,
                attempt=1,
                shard_index=0,
                manifest_hash=bad_hash,
                epoch=1,
            )
            is None
        )


def test_verifier_handles_empty_sketch_cleanly():
    client = InMemoryChainClient()
    client.create_task(0, "aa" * 32)
    client.bond_aggregator()
    client.crank_round(0)
    epoch = client.get_task_epoch(0)
    client.submit_commitment(0, {"epoch": epoch, "worker_id": "w1"})
    client.submit_commitment(0, {"epoch": epoch, "worker_id": "w2"})
    client.close_commits(0)
    client.finalize_seed(0)
    client.submit_openings(0, [{"value": 3}, {"value": -2}], worker_id="w1")
    client.submit_openings(0, [{"value": 5}, {"value": 1}], worker_id="w2")
    client.close_openings(0)
    sketch_hash = aggregate_sketch_hash([wrap_i128(5), wrap_i128(1)])
    _propose(client, 0, sketch_hash)

    # Inject an empty sketch for w1: must NOT be silently skipped by `if not total:`.
    original_openings = client.get_round_openings

    def openings_with_empty(task_id, **kwargs):
        data = original_openings(task_id, **kwargs)
        data["w1"] = dict(data["w1"], sketch=[])
        return data

    client.get_round_openings = openings_with_empty
    verdict = RoundVerifier(client, 0).check_round()
    assert verdict.dimensions["sketch"] == "unverified"
    assert verdict.approve is None


def test_deferred_loss_evaluation_is_bounded_by_postvote_timeout(tmp_path):
    import threading
    import time
    from flchain_fl.verifier import DAFetcher

    release = threading.Event()

    class _WedgedEvaluator(_RecordingEvaluator):
        def evaluate(self, checkpoint):
            release.wait(10.0)
            return super().evaluate(checkpoint)

    client, round_id = _proposed_v2_round(tmp_path)
    verifier = RoundVerifier(
        client,
        0,
        da_fetcher=DAFetcher(base_dir=str(tmp_path)),
        loss_evaluator=_WedgedEvaluator(),
        prevote_report_budget_seconds=0.05,
        postvote_report_timeout_seconds=0.05,
    )
    started = time.monotonic()
    try:
        verdict = verifier.run_once()
        elapsed = time.monotonic() - started
        assert verdict.approve is True
        assert elapsed < 2.0  # bounded — did not hang waiting for wedged evaluator
        assert client.get_round(0)["phase"] == "Finalized"
        assert verifier._inflight_eval is not None
    finally:
        release.set()
