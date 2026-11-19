"""Worker-side spec-12 chain openings submitter (import-light: no torch/grpc)."""

import hashlib

from flchain_fl.chain_client import InMemoryChainClient
from flchain_fl.chain_openings import ChainOpeningsSubmitter
from flchain_fl.sketch import derive_opening_seed, derive_signed_coordinates

SKETCH_DIM = 4

_CtxChain = InMemoryChainClient  # carries the spec-12 surface natively now


def _v2_update(length: int = 12) -> dict:
    return {
        "quantized_values": [(-1) ** i * (i + 1) for i in range(length)],
        "salts": [bytes([i]) * 16 for i in range(length)],
    }


def _drive_to_seed_finalized(client: InMemoryChainClient, task_id: int = 0):
    client.create_task(task_id, "aa" * 32)
    client.bond_aggregator()
    client.crank_round(task_id)
    client.submit_commitment(
        task_id, {"epoch": client.get_task_epoch(task_id), "shard_index": 0}
    )
    client.close_commits(task_id)
    client.finalize_seed(task_id)
    return client.get_round(task_id)


def test_for_chain_requires_the_spec12_surface():
    class _PreSpec12Chain:
        """A chain client without the opening surface (e.g. old node)."""

        def get_round(self, task_id):
            return None

        def submit_openings(self, task_id, openings):
            raise NotImplementedError

    assert (
        ChainOpeningsSubmitter.for_chain(_PreSpec12Chain(), 0, sketch_dim=SKETCH_DIM)
        is None
    )
    assert (
        ChainOpeningsSubmitter.for_chain(
            InMemoryChainClient(), 0, sketch_dim=SKETCH_DIM
        )
        is not None
    )


def test_poll_submits_derived_openings_once_seed_is_finalized():
    client = _CtxChain()
    client.create_task(0, "aa" * 32)
    client.bond_aggregator()
    submitter = ChainOpeningsSubmitter(client, 0, sketch_dim=SKETCH_DIM)
    update = _v2_update()
    submitter.retain(client.get_task_epoch(0), update)

    assert submitter.poll() is None  # no round yet
    client.crank_round(0)
    assert submitter.poll() is None  # Open: commits still accepted
    client.submit_commitment(0, {"epoch": client.get_task_epoch(0), "shard_index": 0})
    client.close_commits(0)
    assert submitter.poll() is None  # CommitClosed: no seed yet
    client.finalize_seed(0)

    event = submitter.poll()
    assert event is not None
    assert event["event"] == "chain_openings_submitted"
    assert event["opened_coordinates"] == SKETCH_DIM

    # The recorded openings are exactly the chain-derived coordinates, in
    # derivation order (entry k opens derived coordinate k).
    state = client.get_round(0)
    seed = bytes(state["seed"])
    opening_seed = derive_opening_seed(seed, client.get_round_context_hash(0, 0))
    values = update["quantized_values"]
    coords = derive_signed_coordinates(opening_seed, len(values), SKETCH_DIM)
    recorded = state["openings"]["in-memory-worker"]
    assert [entry["value"] for entry in recorded] == [
        values[coord.index] for coord in coords
    ]
    assert all(entry["siblings"] for entry in recorded)  # Merkle paths attached


def test_poll_is_idempotent_per_round_attempt():
    client = _CtxChain()
    state = _drive_to_seed_finalized(client)
    submitter = ChainOpeningsSubmitter(client, 0, sketch_dim=SKETCH_DIM)
    submitter.retain(client.get_task_epoch(0), _v2_update())
    assert submitter.poll() is not None
    assert submitter.poll() is None  # same (round, attempt): nothing to do

    # A timed-out attempt re-finalizes a NEW seed — the openings must be
    # resubmitted for the new attempt.
    state = client.rounds[(0, 0)]
    state["attempt"] += 1
    state["openings"] = {}
    state["seed"] = hashlib.sha256(b"attempt-2-seed").digest()
    state["phase"] = "SeedFinalized"
    event = submitter.poll()
    assert event is not None and event["attempt"] == 2


def test_poll_without_retained_epoch_is_a_noop():
    client = _CtxChain()
    _drive_to_seed_finalized(client)
    submitter = ChainOpeningsSubmitter(client, 0, sketch_dim=SKETCH_DIM)
    assert submitter.poll() is None
    submitter.retain(client.get_task_epoch(0) + 5, _v2_update())  # wrong epoch
    assert submitter.poll() is None


def test_duplicate_opening_rejection_marks_the_attempt_done():
    client = _CtxChain()
    _drive_to_seed_finalized(client)
    # Another process (e.g. pre-restart) already submitted for this worker.
    client.submit_openings(0, [{"value": 1}])
    submitter = ChainOpeningsSubmitter(client, 0, sketch_dim=SKETCH_DIM)
    submitter.retain(client.get_task_epoch(0), _v2_update())

    calls = []
    original = client.submit_openings

    def recording(task_id, openings, **kwargs):
        calls.append(len(openings))
        return original(task_id, openings, **kwargs)

    client.submit_openings = recording
    assert submitter.poll() is None  # DuplicateOpening → treated as done
    assert submitter.poll() is None  # marked submitted: no second attempt
    assert len(calls) == 1


def test_retain_prunes_old_epochs_and_ignores_malformed_updates():
    client = _CtxChain()
    submitter = ChainOpeningsSubmitter(
        client, 0, sketch_dim=SKETCH_DIM, retain_epochs=2
    )
    for epoch in range(1, 6):
        submitter.retain(epoch, _v2_update())
    assert sorted(submitter._retained) == [4, 5]
    submitter.retain(6, {"quantized_values": [], "salts": []})  # empty: ignored
    submitter.retain(7, {"quantized_values": [1, 2], "salts": [b"x" * 16]})  # mismatch
    assert sorted(submitter._retained) == [4, 5]


def test_short_vector_opens_every_coordinate():
    client = _CtxChain()
    _drive_to_seed_finalized(client)
    submitter = ChainOpeningsSubmitter(client, 0, sketch_dim=SKETCH_DIM)
    submitter.retain(client.get_task_epoch(0), _v2_update(length=2))
    event = submitter.poll()
    assert event is not None
    assert event["opened_coordinates"] == 2
