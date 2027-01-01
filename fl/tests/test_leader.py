"""Round-leader daemon logic (import-light: no torch/grpc)."""

from flchain_fl.chain_client import InMemoryChainClient
from flchain_fl.chain_openings import ChainOpeningsSubmitter
from flchain_fl.da_checkpoint import RoundCheckpoint
from flchain_fl.leader import RoundLeader
from flchain_fl.object_store import LocalDirObjectStore
from flchain_fl.sketch import aggregate_sketch_hash
from flchain_fl.verifier import (
    DAFetcher,
    RoundVerifier,
    participant_root_from_accounts,
)

SKETCH_DIM = 4
WORKER = "in-memory-worker"  # in-memory submit_openings default identity

_CtxChain = InMemoryChainClient  # carries the spec-12 surface natively now


class _Anchor:
    """Stub of the aggregator's anchor/snapshot surface."""

    def __init__(self) -> None:
        self.ready = False
        self.transcript_hash = b"\x07" * 32
        self.rounds_aggregated = 1
        self.accumulated_delta = [0.5, -0.25]
        # Phase 5: the anchor advertises the per-shard slice length and
        # whether the fold was shard-partitioned (proto fields 6/7).
        self.vector_length = 0
        self.shard_ranges = False

    def get_round_anchor(self, task_id: int, epoch: int):
        return {
            "ready": self.ready,
            "transcript_hash": self.transcript_hash,
            "vector_length": self.vector_length,
            "shard_ranges": self.shard_ranges,
        }

    def get_global_model(self, task_id: int):
        return self.rounds_aggregated, list(self.accumulated_delta)


def _v2_update(length: int = 8) -> dict:
    return {
        "quantized_values": [(-1) ** i * (i + 1) for i in range(length)],
        "salts": [bytes([i]) * 16 for i in range(length)],
    }


def _commit(
    client: InMemoryChainClient, worker_id: str, epoch: int, shard_index: int = 0
) -> None:
    client.submit_commitment(
        0,
        {
            "worker_id": worker_id,
            "epoch": epoch,
            "shard_index": shard_index,
            "vector_meta": {"vector_len": 8, "chunk_count": 1},
        },
    )


def _setup(tmp_path, *, num_shards=1):
    client = _CtxChain()
    client.create_task(0, "aa" * 32, num_shards=num_shards)
    client.bond_aggregator()
    anchor = _Anchor()
    store = LocalDirObjectStore(tmp_path)
    leader = RoundLeader(
        client,
        0,
        anchor=anchor,
        store=store,
        checkpoint_model="demo",
        commit_grace_seconds=0.0,
    )
    return client, anchor, store, leader


def test_leader_closes_the_full_round_without_the_experiment_driver(tmp_path):
    """The crown-jewel loop: worker daemon commits + opens (chain_openings),
    the leader daemon drives every leader-only transition + DA publish, the
    verifier sidecar approves the result — no run_experiment involved."""
    client, anchor, store, leader = _setup(tmp_path)
    epoch = client.get_task_epoch(0)
    _commit(client, WORKER, epoch)
    client.crank_round(0)

    # S6b ordering: commits close on the COMMITTER SET going quiescent, NOT
    # on the aggregator's fold. The chain therefore reaches OpeningsVerified
    # — where close_openings computes the S6a exclusion — while the data
    # plane is still running, which is the whole point: an exclusion the
    # aggregator learns after it folded is useless.
    assert anchor.ready is False
    assert leader.run_once()["event"] == "leader_commits_closed"
    assert leader.run_once()["event"] == "leader_seed_finalized"
    assert leader.run_once() is None  # nobody opened: never close empty

    submitter = ChainOpeningsSubmitter(client, 0, sketch_dim=SKETCH_DIM)
    submitter.retain(epoch, _v2_update())
    assert submitter.poll() is not None

    closed = leader.run_once()
    assert closed["event"] == "leader_openings_closed"
    assert closed["dropped"] == []  # everyone expected has opened: no grace

    # The anchor gate did not vanish — it moved to _propose, where the
    # proposal actually binds the aggregator's transcript hash.
    assert leader.run_once() is None  # aggregation not finished yet
    anchor.ready = True

    proposed = leader.run_once()
    assert proposed["event"] == "leader_proposed"
    state = client.get_round(0)
    assert state["phase"] == "Attesting"
    proposal = state["proposal"]
    # Canonical, chain-verifiable roots and the chain-recomputed sketch.
    assert proposal["participant_root"] == participant_root_from_accounts([WORKER])
    openings = client.get_round_openings(0)
    assert proposal["aggregate_sketch_hash"] == aggregate_sketch_hash(
        openings[WORKER]["sketch"]
    )
    # The transcript root is byte-bound to the PUBLISHED transcript (the
    # aggregator's anchor hash is committed as a field inside it).
    import hashlib
    import json as _json

    round_id, attempt = int(state["round_id"]), int(state["attempt"])
    transcript_bytes = store.get(
        f"da/task-0/round-{round_id}/attempt-{attempt}/transcript.json"
    )
    assert (
        proposal["transcript_root"]
        == hashlib.blake2b(transcript_bytes, digest_size=32).digest()
    )
    transcript_obj = _json.loads(transcript_bytes)
    assert transcript_obj["binding"] == "flchain-transcript-root-v1"
    assert transcript_obj["aggregator_transcript_hash"] == ("07" * 32)
    assert proposal["da_manifest_hash"] != b"\x00" * 32

    # First round: the published checkpoint's round_delta IS the accumulated.
    checkpoint = RoundCheckpoint.from_json(
        store.get(f"da/task-0/round-{round_id}/attempt-{attempt}/checkpoint.json")
    )
    assert checkpoint.accumulated_delta == [0.5, -0.25]
    assert checkpoint.round_delta == [0.5, -0.25]
    assert checkpoint.model == "demo"

    # The verifier fetches the leader's DA objects and approves.
    class _Evaluator:
        def evaluate(self, cp):
            assert cp.accumulated_delta == [0.5, -0.25]
            return (42, b"\x33" * 32)

    verifier = RoundVerifier(
        client,
        0,
        da_fetcher=DAFetcher(base_dir=str(tmp_path)),
        loss_evaluator=_Evaluator(),
    )
    verdict = verifier.run_once()
    assert verdict.approve is True
    # ALL FOUR dimensions verify: the transcript root is now byte-bound.
    assert verdict.dimensions == {
        "sketch": "ok",
        "participant_root": "ok",
        "transcript_root": "ok",
        "da": "ok",
    }
    assert client.get_round(0)["phase"] == "Finalized"
    assert client.round_loss_reports[(0, 0, round_id)] == {"in-memory-verifier": 42}

    # The leader has nothing left to do for this round.
    assert leader.run_once() is None


def test_leader_drops_laggards_only_after_the_grace_window(tmp_path):
    client, anchor, store, _ = _setup(tmp_path)
    now = [1000.0]
    leader = RoundLeader(
        client,
        0,
        anchor=anchor,
        store=store,
        openings_grace_seconds=60.0,
        commit_grace_seconds=0.0,
        clock=lambda: now[0],
    )
    epoch = client.get_task_epoch(0)
    _commit(client, WORKER, epoch)
    _commit(client, "w-laggard", epoch)
    client.crank_round(0)
    anchor.ready = True
    leader.run_once()  # close commits
    leader.run_once()  # finalize seed

    submitter = ChainOpeningsSubmitter(client, 0, sketch_dim=SKETCH_DIM)
    submitter.retain(epoch, _v2_update())
    submitter.poll()  # only WORKER opens; w-laggard never does

    assert leader.run_once() is None  # grace armed, still waiting
    now[0] += 59.0
    assert leader.run_once() is None  # inside the window
    now[0] += 2.0
    closed = leader.run_once()
    assert closed["event"] == "leader_openings_closed"
    assert closed["dropped"] == ["w-laggard"]
    assert client.get_round_participants(0) == [WORKER]


def test_same_account_matches_across_ss58_prefixes():
    import pytest

    ss58 = pytest.importorskip("flchain_fl._substrate.utils.ss58")
    from flchain_fl.leader import _same_account

    pubkey = "d43593c715fdd31c61141abd04a99fd6822c8558854ccde39a5684e7a56da27d"
    generic = ss58.ss58_encode("0x" + pubkey, 42)  # //Alice, substrate prefix
    polkadot = ss58.ss58_encode("0x" + pubkey, 0)  # same key, runtime prefix
    assert generic != polkadot  # different strings...
    assert _same_account(generic, polkadot)  # ...same account
    other = ss58.ss58_encode("0x" + "11" * 32, 42)
    assert not _same_account(generic, other)


def test_leader_skips_rounds_led_by_another_aggregator(tmp_path):
    client, anchor, store, leader = _setup(tmp_path)
    _commit(client, WORKER, client.get_task_epoch(0))
    client.crank_round(0)
    anchor.ready = True
    client.account_id = "another-aggregator"  # not the round's leader
    assert leader.run_once() is None
    assert client.get_round(0)["phase"] == "Open"
    client.account_id = InMemoryChainClient.IN_MEMORY_LEADER
    assert leader.run_once()["event"] == "leader_commits_closed"


def test_promote_pending_delta_on_round_advance_when_prior_finalized(tmp_path):
    # Codex P2: if the daemon misses the Finalized window and a crank opens
    # the next round, the accepted pending delta must still become the
    # baseline. An attempt rotation or a Closed prior round must not.
    client, _anchor, _store, leader = _setup(tmp_path)
    accepted = [0.5, -0.25]
    leader._pending_delta = ((1, 1), list(accepted))
    leader._previous_delta = None
    client.round_outcomes[(0, 0, 1)] = {"phase": "Finalized"}
    leader._promote_pending_delta({"round_id": 2, "attempt": 1, "phase": "Open"})
    assert leader._previous_delta == accepted
    assert leader._pending_delta is None

    leader._pending_delta = ((2, 1), [9.0, 9.0])
    leader._previous_delta = list(accepted)
    leader._promote_pending_delta({"round_id": 2, "attempt": 2, "phase": "Open"})
    assert leader._previous_delta == accepted
    assert leader._pending_delta is None

    leader._pending_delta = ((2, 1), [9.0, 9.0])
    client.round_outcomes[(0, 0, 2)] = {"phase": "Closed"}
    leader._promote_pending_delta({"round_id": 3, "attempt": 1, "phase": "Open"})
    assert leader._previous_delta == accepted
    assert leader._pending_delta is None


def test_promote_pending_delta_reads_this_shards_outcome(tmp_path):
    # Codex P1: a shard-N leader must not adopt a shard-0 Finalized
    # outcome with the same round id.
    client, anchor, store, _ = _setup(tmp_path)
    leader = RoundLeader(
        client,
        0,
        anchor=anchor,
        store=store,
        commit_grace_seconds=0.0,
        shard_index=1,
    )
    accepted = [0.5, -0.25]
    leader._pending_delta = ((1, 1), list(accepted))
    leader._previous_delta = None
    client.round_outcomes[(0, 0, 1)] = {"phase": "Finalized"}
    client.round_outcomes[(0, 1, 1)] = {"phase": "Closed"}
    leader._promote_pending_delta({"round_id": 2, "attempt": 1, "phase": "Open"})
    assert leader._previous_delta is None
    assert leader._pending_delta is None


def test_restarted_leader_recovers_previous_delta_from_its_store(tmp_path):
    client, anchor, store, leader = _setup(tmp_path)

    def drive_round(leader, epoch):
        client.crank_round(0)
        leader.run_once()  # close commits
        leader.run_once()  # finalize seed
        submitter = ChainOpeningsSubmitter(client, 0, sketch_dim=SKETCH_DIM)
        submitter.retain(epoch, _v2_update())
        submitter.poll()
        leader.run_once()  # close openings
        assert leader.run_once()["event"] == "leader_proposed"
        client.finalize_unattested(0)

    anchor.ready = True
    epoch = client.get_task_epoch(0)
    _commit(client, WORKER, epoch)
    drive_round(leader, epoch)

    # Restart: a FRESH leader with the same store must derive round 2's
    # delta as post − round-1 accumulated, not post − zero.
    anchor.rounds_aggregated = 2
    anchor.accumulated_delta = [0.75, -0.25]
    restarted = RoundLeader(
        client,
        0,
        anchor=anchor,
        store=store,
        checkpoint_model="demo",
        commit_grace_seconds=0.0,
    )
    epoch = client.get_task_epoch(0)
    _commit(client, WORKER, epoch)
    drive_round(restarted, epoch)

    state = client.get_round(0)
    checkpoint = RoundCheckpoint.from_json(
        store.get(
            f"da/task-0/round-{state['round_id']}/attempt-{state['attempt']}/checkpoint.json"
        )
    )
    assert checkpoint.accumulated_delta == [0.75, -0.25]
    assert checkpoint.round_delta == [0.25, 0.0]


def test_leader_writes_ops_metrics(tmp_path):
    import json

    from flchain_fl.ops_report import OpsReportWriter

    client, anchor, store, _ = _setup(tmp_path)
    now = [0.0]
    report_path = tmp_path / "ops.json"
    leader = RoundLeader(
        client,
        0,
        anchor=anchor,
        store=store,
        openings_grace_seconds=30.0,
        commit_grace_seconds=0.0,
        clock=lambda: now[0],
        ops_report=OpsReportWriter(report_path, "leader"),
    )
    epoch = client.get_task_epoch(0)
    _commit(client, WORKER, epoch)
    _commit(client, "w-laggard", epoch)
    client.crank_round(0)
    anchor.ready = True
    leader.run_once()  # close commits
    leader.run_once()  # finalize seed
    submitter = ChainOpeningsSubmitter(client, 0, sketch_dim=SKETCH_DIM)
    submitter.retain(epoch, _v2_update())
    submitter.poll()
    leader.run_once()  # grace armed
    now[0] += 31.0
    assert leader.run_once()["dropped"] == ["w-laggard"]
    assert leader.run_once()["event"] == "leader_proposed"

    summary = json.loads(report_path.read_text(encoding="utf-8"))["summary"]
    assert summary["leader_rounds_proposed"] == 1
    assert summary["leader_dropped_openers"] == 1


def test_leader_without_store_proposes_with_zero_manifest(tmp_path):
    client = _CtxChain()
    client.create_task(0, "aa" * 32)
    client.bond_aggregator()
    anchor = _Anchor()
    anchor.ready = True
    leader = RoundLeader(client, 0, anchor=anchor, store=None, commit_grace_seconds=0.0)
    epoch = client.get_task_epoch(0)
    _commit(client, WORKER, epoch)
    client.crank_round(0)
    leader.run_once()
    leader.run_once()
    submitter = ChainOpeningsSubmitter(client, 0, sketch_dim=SKETCH_DIM)
    submitter.retain(epoch, _v2_update())
    submitter.poll()
    leader.run_once()
    assert leader.run_once()["event"] == "leader_proposed"
    assert client.get_round(0)["proposal"]["da_manifest_hash"] == b"\x00" * 32


def test_leader_and_verifier_close_a_round_on_a_nonzero_shard(tmp_path):
    # Per-shard rounds phases 3+5: the SAME daemon classes drive shard 1's
    # round via ShardScopedChain, leaving shard 0 untouched, and the round's
    # DA objects live under the shard-keyed layout
    # (da/task-{t}/shard-{s}/round-{r}/...) with a shard-declaring manifest
    # and checkpoint the shard verifier fetches and loss-evaluates.
    from flchain_fl.chain_client import ShardScopedChain

    client, anchor, store, _leader = _setup(tmp_path, num_shards=2)
    # The anchor advertises a shard-partitioned data plane with a 2-wide
    # slice: shard 1's window in the 4-long global vector is (2, 2).
    anchor.accumulated_delta = [0.5, -0.25, 0.75, 0.125]
    anchor.vector_length = 2
    anchor.shard_ranges = True
    leader = RoundLeader(
        client,
        0,
        anchor=anchor,
        store=store,
        checkpoint_model="demo",
        openings_grace_seconds=0.0,
        commit_grace_seconds=0.0,
        shard_index=1,
    )
    epoch = client.get_task_epoch(0)
    # The commitment must live on SHARD 1 — spec 21 scopes a shard round's
    # participants by shard_index, and the commit gate now checks that set.
    _commit(client, WORKER, epoch, shard_index=1)
    client.crank_round(0, shard_index=1)
    anchor.ready = True

    assert leader.run_once()["event"] == "leader_commits_closed"
    assert leader.run_once()["event"] == "leader_seed_finalized"
    submitter = ChainOpeningsSubmitter(
        ShardScopedChain(client, 1), 0, sketch_dim=SKETCH_DIM
    )
    submitter.retain(epoch, _v2_update())
    assert submitter.poll() is not None
    assert leader.run_once()["event"] == "leader_openings_closed"
    assert leader.run_once()["event"] == "leader_proposed"

    # Shard 1 is Attesting; shard 0 has no round at all.
    state = client.get_round(0, shard_index=1)
    assert state["phase"] == "Attesting"
    assert client.get_round(0) is None

    # Phase 5 DA layout: every object sits under the shard segment; the
    # legacy shard-0 prefix holds nothing.
    round_id, attempt = int(state["round_id"]), int(state["attempt"])
    prefix = f"da/task-0/shard-1/round-{round_id}/attempt-{attempt}"
    assert store.get(f"{prefix}/manifest.json")
    assert not store.list_keys(f"da/task-0/round-{round_id}/")
    checkpoint = RoundCheckpoint.from_json(store.get(f"{prefix}/checkpoint.json"))
    assert checkpoint.shard_index == 1
    assert (checkpoint.window_offset, checkpoint.window_length) == (2, 2)
    # The full accumulated vector is published, but the round delta is
    # confined to shard 1's window.
    assert checkpoint.accumulated_delta == [0.5, -0.25, 0.75, 0.125]
    assert checkpoint.round_delta == [0.0, 0.0, 0.75, 0.125]

    class _Evaluator:
        def evaluate(self, cp):
            assert cp.shard_index == 1
            return (17, b"\x44" * 32)

    verifier = RoundVerifier(
        client,
        0,
        shard_index=1,
        da_fetcher=DAFetcher(base_dir=str(tmp_path)),
        loss_evaluator=_Evaluator(),
    )
    verdict = verifier.run_once()
    assert verdict.approve is True
    assert verdict.dimensions["da"] == "ok"
    assert verdict.dimensions["transcript_root"] == "ok"
    assert client.get_round(0, shard_index=1)["phase"] == "Finalized"
    assert client.round_outcomes[(0, 1, round_id)]["phase"] == "Finalized"
    assert (0, 0, round_id) not in client.round_outcomes
    # The shard verifier's loss report lands under the shard round's key.
    assert client.round_loss_reports[(0, 1, round_id)] == {"in-memory-verifier": 17}


# --------------------------------------------------------------------------
# S6b-1: the Open-phase commit-quiescence gate
# --------------------------------------------------------------------------


def _clock_leader(client, anchor, store, clock, **kwargs):
    return RoundLeader(
        client,
        0,
        anchor=anchor,
        store=store,
        checkpoint_model="demo",
        clock=clock,
        **kwargs,
    )


def test_commit_window_stays_open_while_committers_keep_arriving(tmp_path):
    """Quiescence, not a fixed timer: each new committer restarts the window.

    The old gate waited on the aggregator's fold, which incidentally gave
    stragglers time. Replacing it with a plain deadline would have closed the
    window on slow workers; the gate must track the committer COUNT."""
    client, anchor, store, _ = _setup(tmp_path)
    now = [1000.0]
    leader = _clock_leader(
        client,
        anchor,
        store,
        lambda: now[0],
        commit_grace_seconds=10.0,
        commit_deadline_seconds=1_000.0,
    )
    epoch = client.get_task_epoch(0)
    _commit(client, WORKER, epoch)
    client.crank_round(0)

    assert leader.run_once() is None  # window just opened
    now[0] += 9.0
    assert leader.run_once() is None  # 9s < 10s grace

    # A second worker commits at t+9: the window must RESTART, not fire at
    # t+10 on a set that is still growing.
    _commit(client, "worker-2", epoch)
    assert leader.run_once() is None
    now[0] += 9.0
    assert leader.run_once() is None  # only 9s since the restart

    now[0] += 2.0
    event = leader.run_once()
    assert event["event"] == "leader_commits_closed"
    assert event["committers"] == 2
    assert event["reason"] == "quiescent"


def test_commit_window_closes_at_the_hard_deadline(tmp_path):
    """One worker that commits and then never stops the count from being
    'new' must not stall the round forever — the cap fires and is metered."""
    client, anchor, store, _ = _setup(tmp_path)
    now = [500.0]
    leader = _clock_leader(
        client,
        anchor,
        store,
        lambda: now[0],
        commit_grace_seconds=1_000.0,  # never quiesces inside the cap
        commit_deadline_seconds=30.0,
    )
    epoch = client.get_task_epoch(0)
    _commit(client, WORKER, epoch)
    client.crank_round(0)

    assert leader.run_once() is None
    now[0] += 31.0
    event = leader.run_once()
    assert event["event"] == "leader_commits_closed"
    assert event["reason"] == "deadline"


def test_commit_window_never_closes_on_an_empty_committer_set(tmp_path):
    """Closing an empty round walks the phase machine into a close_openings
    that can never fire (never close a round nobody opened)."""
    client, anchor, store, _ = _setup(tmp_path)
    now = [0.0]
    leader = _clock_leader(
        client,
        anchor,
        store,
        lambda: now[0],
        commit_grace_seconds=0.0,
        commit_deadline_seconds=0.0,
    )
    client.crank_round(0)  # round open, nobody committed

    now[0] += 10_000.0
    assert leader.run_once() is None
    assert client.get_round(0)["phase"] == "Open"


def test_leader_defers_close_openings_on_list_commitments_rpc_error(tmp_path):
    client, anchor, store, leader = _setup(tmp_path)
    epoch = client.get_task_epoch(0)
    _commit(client, WORKER, epoch)
    _commit(client, "honest-worker-2", epoch)
    client.crank_round(0)
    anchor.ready = True
    assert leader.run_once()["event"] == "leader_commits_closed"
    assert leader.run_once()["event"] == "leader_seed_finalized"

    submitter = ChainOpeningsSubmitter(client, 0, sketch_dim=SKETCH_DIM)
    submitter.retain(epoch, _v2_update())
    assert submitter.poll() is not None

    original_list = client.list_commitments
    client.list_commitments = lambda _tid: (_ for _ in ()).throw(
        ConnectionError("rpc hiccup")
    )
    # Must defer instead of treating commitments as empty and dropping honest-worker-2.
    assert leader.run_once() is None
    assert client.get_round(0)["phase"] == "SeedFinalized"

    client.list_commitments = original_list
    assert leader._expected_openers(epoch) == {WORKER, "honest-worker-2"}


def test_promote_pending_delta_preserves_baseline_on_transient_rpc_error(tmp_path):
    client, _anchor, _store, leader = _setup(tmp_path)
    accepted = [0.5, -0.25]
    leader._pending_delta = ((1, 1), list(accepted))
    leader._previous_delta = None
    client.round_outcomes[(0, 0, 1)] = {"phase": "Finalized"}

    original_outcome = client.get_round_outcome
    client.get_round_outcome = lambda *args, **kwargs: (_ for _ in ()).throw(
        ConnectionError("transient rpc error")
    )
    leader._promote_pending_delta({"round_id": 2, "attempt": 1, "phase": "Open"})
    # Must preserve _pending_delta rather than dropping it on transient error.
    assert leader._pending_delta == ((1, 1), accepted)
    assert leader._previous_delta is None

    # Once RPC recovers, the preserved pending delta promotes cleanly.
    client.get_round_outcome = original_outcome
    leader._promote_pending_delta({"round_id": 2, "attempt": 1, "phase": "Open"})
    assert leader._previous_delta == accepted
    assert leader._pending_delta is None


def test_leader_forwards_shard_round_attempt_to_get_round_anchor(tmp_path):
    from flchain_fl.chain_client import ShardScopedChain

    client, _anchor, store, _ = _setup(tmp_path, num_shards=2)
    seen_calls: list[dict] = []

    class _ShardAwareAnchor(_Anchor):
        def get_round_anchor(
            self,
            task_id: int,
            epoch: int,
            *,
            shard_index: int = 0,
            round_id: int | None = None,
            attempt: int | None = None,
        ):
            seen_calls.append(
                {
                    "task_id": task_id,
                    "epoch": epoch,
                    "shard_index": shard_index,
                    "round_id": round_id,
                    "attempt": attempt,
                }
            )
            return super().get_round_anchor(task_id, epoch)

    anchor = _ShardAwareAnchor()
    anchor.ready = True
    leader = RoundLeader(
        client,
        0,
        anchor=anchor,
        store=store,
        commit_grace_seconds=0.0,
        openings_grace_seconds=0.0,
        shard_index=1,
    )
    epoch = client.get_task_epoch(0)
    _commit(client, WORKER, epoch, shard_index=1)
    client.crank_round(0, shard_index=1)
    assert leader.run_once()["event"] == "leader_commits_closed"
    assert leader.run_once()["event"] == "leader_seed_finalized"
    submitter = ChainOpeningsSubmitter(
        ShardScopedChain(client, 1), 0, sketch_dim=SKETCH_DIM
    )
    submitter.retain(epoch, _v2_update())
    assert submitter.poll() is not None
    assert leader.run_once()["event"] == "leader_openings_closed"
    assert leader.run_once()["event"] == "leader_proposed"
    assert len(seen_calls) == 1
    assert seen_calls[0]["shard_index"] == 1
    assert seen_calls[0]["round_id"] == 1
    assert seen_calls[0]["attempt"] == 1
