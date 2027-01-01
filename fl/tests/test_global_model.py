"""Chain-canonical global model reconstruction (ADR 0046)."""

from __future__ import annotations

import pytest

from flchain_fl.chain_client import InMemoryChainClient
from flchain_fl.da_checkpoint import RoundCheckpoint
from flchain_fl.da_manifest import build_round_manifest
from flchain_fl.global_model import (
    GlobalModelUnavailable,
    canonical_global_delta,
    global_start_state,
)
from flchain_fl.verifier import DAFetcher

TASK = 5


def _publish(tmp_path, *, round_id, shard_index=0, epoch=1, accumulated, window=None):
    checkpoint = RoundCheckpoint(
        task_id=TASK,
        epoch=epoch,
        checkpoint_cid=f"cid-{round_id}",
        rounds_aggregated=1,
        vector_length=len(accumulated),
        accumulated_delta=list(accumulated),
        round_delta=[
            v if window is None or window[0] <= i < window[0] + window[1] else 0.0
            for i, v in enumerate(accumulated)
        ],
        shard_index=shard_index,
        window_offset=window[0] if window else 0,
        window_length=window[1] if window else None,
    )
    manifest, objects = build_round_manifest(
        task_id=TASK,
        round_id=round_id,
        attempt=2,
        epoch=epoch,
        transcript_bytes=b'{"transcript":1}',
        checkpoint_bytes=checkpoint.to_canonical_json(),
        checkpoint_cid=f"cid-{round_id}",
        replicas=["test"],
        shard_index=shard_index,
    )
    for key, payload in objects.items():
        path = tmp_path / key
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(payload)
    return manifest.manifest_hash()


def _chain(entries, *, epoch=1):
    chain = InMemoryChainClient()
    chain.finalized_epoch_rounds[(TASK, epoch)] = [(s, r) for s, r, _h in entries]
    for shard, round_id, manifest_hash in entries:
        chain.round_outcomes[(TASK, shard, round_id)] = {
            "round_id": round_id,
            "shard_index": shard,
            "attempt": 2,
            "phase": "Finalized",
            "proposal": {"da_manifest_hash": manifest_hash},
            "task_epoch": epoch,
        }
    return chain


def test_the_first_epoch_starts_from_init(tmp_path):
    chain = InMemoryChainClient()
    delta = canonical_global_delta(
        chain, DAFetcher(base_dir=str(tmp_path)), task_id=TASK, epoch=1, length=4
    )
    assert delta == [0.0] * 4


def test_a_single_shard_epoch_uses_its_verified_checkpoint(tmp_path):
    digest = _publish(tmp_path, round_id=7, accumulated=[0.5, -0.25, 1.0, 0.0])
    chain = _chain([(0, 7, digest)])
    delta = canonical_global_delta(
        chain, DAFetcher(base_dir=str(tmp_path)), task_id=TASK, epoch=2, length=4
    )
    assert delta == [0.5, -0.25, 1.0, 0.0]


def test_a_multi_shard_epoch_assembles_each_shards_window(tmp_path):
    # Each shard's checkpoint is authoritative only inside its own window.
    first = _publish(
        tmp_path, round_id=3, shard_index=0, accumulated=[1.0, 2.0, 9.0, 9.0], window=(0, 2)
    )
    second = _publish(
        tmp_path, round_id=4, shard_index=1, accumulated=[9.0, 9.0, 3.0, 4.0], window=(2, 2)
    )
    chain = _chain([(0, 3, first), (1, 4, second)])
    delta = canonical_global_delta(
        chain, DAFetcher(base_dir=str(tmp_path)), task_id=TASK, epoch=2, length=4
    )
    assert delta == [1.0, 2.0, 3.0, 4.0]


def _unavailable(chain, tmp_path, **kwargs):
    with pytest.raises(GlobalModelUnavailable):
        canonical_global_delta(
            chain,
            DAFetcher(base_dir=str(tmp_path)),
            task_id=TASK,
            epoch=kwargs.get("epoch", 2),
            length=kwargs.get("length", 4),
        )


def test_a_checkpoint_that_does_not_match_the_chain_is_rejected(tmp_path):
    _publish(tmp_path, round_id=7, accumulated=[0.5, -0.25, 1.0, 0.0])
    _unavailable(_chain([(0, 7, b"\x11" * 32)]), tmp_path)


def test_tampered_checkpoint_bytes_are_rejected(tmp_path):
    digest = _publish(tmp_path, round_id=7, accumulated=[0.5, -0.25, 1.0, 0.0])
    for path in tmp_path.rglob("checkpoint.json"):
        path.write_bytes(path.read_bytes().replace(b"0.5", b"0.6"))
    _unavailable(_chain([(0, 7, digest)]), tmp_path)


def test_missing_da_objects_are_unavailable(tmp_path):
    digest = _publish(tmp_path, round_id=7, accumulated=[0.5, -0.25, 1.0, 0.0])
    for path in tmp_path.rglob("*"):
        if path.is_file():
            path.unlink()
    _unavailable(_chain([(0, 7, digest)]), tmp_path)


def test_pruned_epoch_rounds_are_unavailable_not_init(tmp_path):
    chain = InMemoryChainClient()
    chain.finalized_epoch_rounds[(TASK, 1)] = []
    _unavailable(chain, tmp_path)


def test_a_checkpoint_from_another_epoch_is_rejected(tmp_path):
    digest = _publish(tmp_path, round_id=7, epoch=0, accumulated=[0.5, 0.0, 0.0, 0.0])
    _unavailable(_chain([(0, 7, digest)]), tmp_path)


def test_an_unfinalized_round_is_rejected(tmp_path):
    digest = _publish(tmp_path, round_id=7, accumulated=[0.5, 0.0, 0.0, 0.0])
    chain = _chain([(0, 7, digest)])
    chain.round_outcomes[(TASK, 0, 7)]["phase"] = "Closed"
    _unavailable(chain, tmp_path)


def test_windows_that_leave_a_gap_are_rejected(tmp_path):
    only = _publish(
        tmp_path, round_id=3, shard_index=0, accumulated=[1.0, 2.0, 0.0, 0.0], window=(0, 2)
    )
    other = _publish(
        tmp_path, round_id=4, shard_index=1, accumulated=[0.0, 0.0, 3.0, 0.0], window=(2, 1)
    )
    _unavailable(_chain([(0, 3, only), (1, 4, other)]), tmp_path)


def test_the_start_state_is_what_torch_loads():
    torch = pytest.importorskip("torch")
    init = [0.1, -0.3, 1e-8, 123.456789]
    delta = [0.2, 0.0000001, 3.3, -0.000123]
    loaded = torch.tensor([a + b for a, b in zip(init, delta)]).tolist()
    assert global_start_state(init, delta) == loaded


def test_empty_epoch_skip_walks_back_to_most_recent_finalized_epoch(tmp_path):
    digest = _publish(tmp_path, round_id=7, epoch=1, accumulated=[0.5, -0.25, 1.0, 0.0])
    chain = _chain([(0, 7, digest)], epoch=1)
    # Epoch 2 was empty-skipped (ADR-0057): FinalizedEpochRounds[(TASK, 2)] is absent.
    # Epoch 3 must recover epoch 1's delta rather than resetting weights to zeros!
    delta = canonical_global_delta(
        chain, DAFetcher(base_dir=str(tmp_path)), task_id=TASK, epoch=3, length=4
    )
    assert delta == [0.5, -0.25, 1.0, 0.0]


def test_empty_epoch_skip_still_fails_when_prior_finalized_epoch_was_pruned(tmp_path):
    chain = InMemoryChainClient()
    chain.finalized_epoch_rounds[(TASK, 1)] = []
    # Epoch 2 skipped, epoch 1 pruned -> must raise GlobalModelUnavailable.
    _unavailable(chain, tmp_path, epoch=3)


def test_overlapping_shard_windows_are_rejected(tmp_path):
    first = _publish(
        tmp_path, round_id=3, shard_index=0, accumulated=[1.0, 2.0, 3.0, 0.0], window=(0, 3)
    )
    second = _publish(
        tmp_path, round_id=4, shard_index=1, accumulated=[0.0, 9.0, 9.0, 4.0], window=(1, 3)
    )
    _unavailable(_chain([(0, 3, first), (1, 4, second)]), tmp_path)


def test_duplicate_shard_and_negative_or_missing_shard0_windows_are_rejected(
    tmp_path, monkeypatch
):
    import flchain_fl.global_model as gm

    first = _publish(
        tmp_path, round_id=3, shard_index=0, accumulated=[1.0, 2.0, 0.0, 0.0], window=(0, 2)
    )
    second = _publish(
        tmp_path, round_id=4, shard_index=0, accumulated=[0.0, 0.0, 3.0, 4.0], window=(2, 2)
    )
    # Duplicate shard index 0
    _unavailable(_chain([(0, 3, first), (0, 4, second)]), tmp_path)

    # Single unwindowed checkpoint claiming shard 1 (missing shard 0)
    shard1_only = _publish(
        tmp_path, round_id=9, shard_index=1, accumulated=[1.0, 2.0, 3.0, 4.0], window=None
    )
    _unavailable(_chain([(1, 9, shard1_only)]), tmp_path)

    # Negative window offset returned by a mocked checkpoint
    neg_ckpt = RoundCheckpoint(
        task_id=TASK,
        epoch=1,
        checkpoint_cid="cid-10",
        rounds_aggregated=1,
        vector_length=4,
        accumulated_delta=[1.0, 2.0, 3.0, 4.0],
        round_delta=[1.0, 2.0, 3.0, 4.0],
        shard_index=0,
        window_offset=-1,
        window_length=5,
    )
    monkeypatch.setattr(gm, "fetch_verified_checkpoint", lambda *_a, **_k: neg_ckpt)
    _unavailable(_chain([(0, 10, b"\xaa" * 32)]), tmp_path)
