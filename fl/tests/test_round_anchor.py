"""M2 round anchoring: the in-memory chain client mirrors the Aggregation
pallet's round state machine (bond/leader gate, forward-only phases,
checkpoint written only on Finalized, finalize drives the training epoch)."""

from __future__ import annotations

import pytest

from flchain_fl.chain_client import InMemoryChainClient

TASK = 7


def _client(*, bonded: bool = True) -> InMemoryChainClient:
    client = InMemoryChainClient()
    client.create_task(TASK, "ab" * 32)
    client.submit_commitment(
        TASK, {"epoch": 1, "shard_index": 0, "worker_id": "worker"}
    )
    if bonded:
        client.bond_aggregator()
    return client


def _propose(client, **overrides):
    kwargs = {
        "participant_root": b"\x01" * 32,
        "transcript_root": b"\x02" * 32,
        "aggregate_sketch_hash": b"\x03" * 32,
        "checkpoint_cid": "bafy-demo",
        "da_manifest_hash": b"\x04" * 32,
    }
    kwargs.update(overrides)
    return client.propose_aggregate(TASK, **kwargs)


def test_crank_requires_bonded_aggregator():
    client = _client(bonded=False)
    with pytest.raises(PermissionError, match="bonded"):
        client.crank_round(TASK)


def test_bond_is_once():
    client = _client()
    with pytest.raises(ValueError, match="already bonded"):
        client.bond_aggregator()


def test_leader_transitions_require_bond():
    client = _client(bonded=False)
    with pytest.raises(PermissionError, match="not bonded"):
        client.close_commits(TASK)


def test_unknown_task_is_rejected():
    client = _client()
    with pytest.raises(KeyError):
        client.crank_round(99)
    with pytest.raises(KeyError):
        client.settle_round(99, 1)


def test_happy_path_finalizes_checkpoint_and_advances_epoch():
    client = _client()
    epoch_before = client.get_task_epoch(TASK)

    assert client.crank_round(TASK) == "opened"
    state = client.get_round(TASK)
    assert state["round_id"] == 1
    assert state["attempt"] == 1
    assert state["phase"] == "Open"

    assert client.close_commits(TASK) == "commits_closed"
    assert client.finalize_seed(TASK) == "seed_finalized"
    state = client.get_round(TASK)
    assert state["phase"] == "SeedFinalized"
    assert state["seed"] is not None

    assert _propose(client) == "proposed"
    state = client.get_round(TASK)
    assert state["phase"] == "Attesting"
    # No canonical checkpoint before Finalized.
    assert client.get_canonical_checkpoint(TASK) is None

    assert client.finalize_unattested(TASK) == "finalized"
    assert client.get_round(TASK)["phase"] == "Finalized"

    checkpoint = client.get_canonical_checkpoint(TASK)
    assert checkpoint == {"round_id": 1, "checkpoint_cid": b"bafy-demo"}
    # A Finalized round drives the training epoch forward (V2 path).
    assert client.get_task_epoch(TASK) == epoch_before + 1

    # The archived outcome records which epoch the round aggregated.
    outcome = client.round_outcomes[(TASK, 0, 1)]
    assert outcome["task_epoch"] == epoch_before
    assert outcome["proposal"]["participant_root"] == b"\x01" * 32
    assert outcome["proposal"]["transcript_root"] == b"\x02" * 32
    assert outcome["proposal"]["aggregate_sketch_hash"] == b"\x03" * 32

    assert client.settle_round(TASK, 1) == "settled"
    assert client.get_round(TASK)["phase"] == "Settled"

    # Cadence continues: the next crank opens round 2 from Open.
    assert client.crank_round(TASK) == "opened"
    state = client.get_round(TASK)
    assert state["round_id"] == 2
    assert state["phase"] == "Open"


def test_phases_only_move_forward():
    client = _client()
    client.crank_round(TASK)

    # Skipping forward is rejected.
    with pytest.raises(ValueError, match="phase mismatch"):
        client.finalize_seed(TASK)
    with pytest.raises(ValueError, match="phase mismatch"):
        _propose(client)
    with pytest.raises(ValueError, match="phase mismatch"):
        client.finalize_unattested(TASK)

    # Duplicate (replayed) transitions are rejected.
    client.close_commits(TASK)
    with pytest.raises(ValueError, match="phase mismatch"):
        client.close_commits(TASK)
    client.finalize_seed(TASK)
    with pytest.raises(ValueError, match="phase mismatch"):
        client.finalize_seed(TASK)
    _propose(client)
    with pytest.raises(ValueError, match="phase mismatch"):
        _propose(client, participant_root=b"\x09" * 32)
    client.finalize_unattested(TASK)
    with pytest.raises(ValueError, match="phase mismatch"):
        client.finalize_unattested(TASK)
    # Backward transitions are impossible after Finalized too.
    with pytest.raises(ValueError, match="phase mismatch"):
        client.close_commits(TASK)


def test_commitment_window_closes_before_seed_publication():
    client = _client()
    client.crank_round(TASK)
    client.submit_commitment(
        TASK, {"epoch": 1, "shard_index": 0, "worker_id": "before-close"}
    )
    client.close_commits(TASK)
    with pytest.raises(ValueError, match="CommitmentWindowClosed"):
        client.submit_commitment(
            TASK, {"epoch": 1, "shard_index": 0, "worker_id": "after-close"}
        )
    client.finalize_seed(TASK)

    with pytest.raises(ValueError, match="CommitmentWindowClosed"):
        client.submit_commitment(
            TASK, {"epoch": 1, "shard_index": 0, "worker_id": "after-seed"}
        )
    with pytest.raises(ValueError, match="NotRoundParticipant"):
        client.submit_openings(TASK, [{"value": 1}], worker_id="after-seed")


def test_crank_does_not_preempt_a_live_round():
    client = _client()
    client.crank_round(TASK)
    with pytest.raises(ValueError, match="still live"):
        client.crank_round(TASK)


def test_settle_requires_finalized_outcome_and_is_not_repeatable():
    client = _client()
    client.crank_round(TASK)
    with pytest.raises(KeyError):
        client.settle_round(TASK, 1)

    client.close_commits(TASK)
    client.finalize_seed(TASK)
    _propose(client)
    client.finalize_unattested(TASK)
    client.settle_round(TASK, 1)
    with pytest.raises(ValueError, match="not Finalized"):
        client.settle_round(TASK, 1)


def test_report_round_loss_median_window_and_dedup():
    # Spec 14 mirror: reports accepted while Attesting or Finalized, one per
    # reporter, first report pins the validation set, median wins.
    client = _client()

    # Window closed before a proposal exists.
    client.crank_round(TASK)
    with pytest.raises(ValueError, match="window closed"):
        client.report_round_loss(TASK, 1, 100, b"\x77" * 32)

    client.close_commits(TASK)
    client.finalize_seed(TASK)
    _propose(client)

    assert (
        client.report_round_loss(TASK, 1, 500, b"\x77" * 32, reporter="v1")
        == "reported"
    )
    with pytest.raises(ValueError, match="duplicate"):
        client.report_round_loss(TASK, 1, 100, b"\x77" * 32, reporter="v1")
    with pytest.raises(ValueError, match="validation set"):
        client.report_round_loss(TASK, 1, 100, b"\x11" * 32, reporter="v2")
    assert (
        client.report_round_loss(TASK, 1, 300, b"\x77" * 32, reporter="v2")
        == "reported"
    )

    # Finalize folds the median (lower median of [300, 500] = 300).
    client.finalize_unattested(TASK)
    assert client.round_outcomes[(TASK, 0, 1)]["loss_report"] == (300, b"\x77" * 32)

    # Post-finalize report recomputes the median: [300, 500, 900] -> 500.
    assert (
        client.report_round_loss(TASK, 1, 900, b"\x77" * 32, reporter="v3")
        == "reported"
    )
    assert client.round_outcomes[(TASK, 0, 1)]["loss_report"] == (500, b"\x77" * 32)

    # Settled closes the window (settlement consumed the value).
    client.settle_round(TASK, 1)
    with pytest.raises(ValueError, match="window closed"):
        client.report_round_loss(TASK, 1, 100, b"\x77" * 32, reporter="v4")


# === Per-shard rounds phase 3: keyed rounds + epoch barrier ===============


def _drive_shard_to_attesting(client, task, shard):
    from flchain_fl.verifier import participant_root_from_accounts
    from flchain_fl.sketch import aggregate_sketch_hash, wrap_i128

    client.crank_round(task, shard_index=shard)
    client.submit_commitment(
        task,
        {
            "epoch": client.get_task_epoch(task),
            "shard_index": shard,
            "worker_id": f"w{shard}",
        },
    )
    client.close_commits(task, shard_index=shard)
    client.finalize_seed(task, shard_index=shard)
    client.submit_openings(
        task, [{"value": 5 + shard}], worker_id=f"w{shard}", shard_index=shard
    )
    client.close_openings(task, shard_index=shard)
    client.propose_aggregate(
        task,
        participant_root=participant_root_from_accounts([f"w{shard}"]),
        transcript_root=bytes([shard]) * 32,
        aggregate_sketch_hash=aggregate_sketch_hash([wrap_i128(5 + shard)]),
        checkpoint_cid=f"cid-shard-{shard}".encode(),
        da_manifest_hash=b"\x00" * 32,
        shard_index=shard,
    )


def test_parallel_shard_rounds_advance_epoch_only_at_the_barrier():
    from flchain_fl.chain_client import InMemoryChainClient

    client = InMemoryChainClient()
    client.create_task(3, "ab" * 32, num_shards=2)
    client.bond_aggregator()
    epoch_before = client.get_task_epoch(3)

    # Freeze unopened siblings before even the fastest shard finalizes.
    _drive_shard_to_attesting(client, 3, 0)
    assert client.get_round(3, shard_index=0)["phase"] == "Attesting"
    assert client.get_round(3, shard_index=1) is None

    # Shard 0 finalizes first: NO epoch advance (shard 1 still open) —
    # the all-shards barrier of docs/PER_SHARD_ROUNDS.md.
    client.finalize_unattested(3, shard_index=0)
    assert client.get_round(3, shard_index=0)["phase"] == "Finalized"
    assert client.get_task_epoch(3) == epoch_before
    # Per-shard canonical checkpoints are independent.
    assert client.get_canonical_checkpoint(3, shard_index=0)["checkpoint_cid"] == (
        b"cid-shard-0"
    )
    assert client.get_canonical_checkpoint(3, shard_index=1) is None

    # Shard 1 finalizes: the barrier clears and the epoch advances ONCE.
    _drive_shard_to_attesting(client, 3, 1)
    client.finalize_unattested(3, shard_index=1)
    assert client.get_task_epoch(3) == epoch_before + 1
    assert client.round_outcomes[(3, 0, 1)]["phase"] == "Finalized"
    assert client.round_outcomes[(3, 1, 1)]["phase"] == "Finalized"

    # Per-shard settle and per-shard loss reports stay isolated.
    client.settle_round(3, 1, shard_index=0)
    assert client.round_outcomes[(3, 0, 1)]["phase"] == "Settled"
    assert client.round_outcomes[(3, 1, 1)]["phase"] == "Finalized"


def test_single_shard_flow_advances_epoch_immediately():
    # Legacy behaviour: only shard 0 active -> finalize advances at once.
    from flchain_fl.chain_client import InMemoryChainClient

    client = InMemoryChainClient()
    client.create_task(4, "cd" * 32)
    client.bond_aggregator()
    before = client.get_task_epoch(4)
    _drive_shard_to_attesting(client, 4, 0)
    client.finalize_unattested(4)
    assert client.get_task_epoch(4) == before + 1


def test_shard_rounds_have_independent_attestation_and_context():
    from flchain_fl.chain_client import InMemoryChainClient

    client = InMemoryChainClient()
    client.create_task(5, "ef" * 32, num_shards=3)
    client.bond_aggregator()
    _drive_shard_to_attesting(client, 5, 0)
    _drive_shard_to_attesting(client, 5, 2)

    # Distinct round contexts and proposal binding hashes per shard.
    assert client.get_round_context_hash(5, 0) != client.get_round_context_hash(5, 2)
    h0 = client.get_proposal_binding_hash(5, shard_id=0)
    h2 = client.get_proposal_binding_hash(5, shard_id=2)
    assert h0 != h2

    # A vote for shard 0 does not touch shard 2's round.
    assert client.attest_round(5, h0, True, shard_index=0) == "finalized"
    assert client.get_round(5, shard_index=0)["phase"] == "Finalized"
    assert client.get_round(5, shard_index=2)["phase"] == "Attesting"
