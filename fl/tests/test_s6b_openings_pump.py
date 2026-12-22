"""S6b unblock condition 1: the data-plane drain must keep the worker's
ON-CHAIN openings flowing while it is parked on the aggregator.

The deadlock this guards against is three-way and only bites when the
aggregator waits for the chain's exclusion set before folding:

    worker parked in wait_for_round_sketch  (needs the aggregator's seed)
      → aggregator withholds the seed       (needs the chain's exclusion)
        → chain cannot compute the exclusion (needs every participant's
          on-chain openings — including this worker's)
          → which only this parked worker can submit.

The fix is that the seed wait drives ``chain_openings.poll()`` on every idle
iteration. These tests pin that behaviour at the seam, without gRPC.
"""

from __future__ import annotations

import pytest

from flchain_fl.worker import AggregatorClient, SeedNotReadyTimeout


class _Response:
    def __init__(self, ready: bool, seed: bytes = b"", dropped=()):
        self.ready = ready
        self.sketch_seed = seed
        self.dropped_worker_ids = list(dropped)


class _FakeClient(AggregatorClient):
    """Only the seed poll is exercised — bypass the gRPC constructor."""

    def __init__(self, ready_after: int):
        self._ready_after = ready_after
        self.polls = 0

    def get_round_sketch_seed(self, *, worker_id, task_id, epoch):
        self.polls += 1
        if self.polls > self._ready_after:
            return _Response(True, b"\x07" * 32, ["dropped-1"])
        return _Response(False)


def test_seed_wait_drives_the_openings_pump_while_parked():
    client = _FakeClient(ready_after=3)
    pumped = []

    seed, dropped = client.wait_for_round_sketch(
        worker_id="w",
        task_id=0,
        epoch=1,
        timeout=5.0,
        interval=0.0,
        on_wait=lambda: pumped.append(1),
    )

    assert seed == b"\x07" * 32
    assert dropped == ["dropped-1"]
    # One pump per NOT-ready poll; the ready poll returns without pumping.
    assert len(pumped) == 3


def test_a_failing_pump_never_aborts_the_round_leg():
    """A chain hiccup during the park must not take down the data-plane leg:
    the opening is retried next iteration, the round still finalizes."""
    client = _FakeClient(ready_after=2)

    def _boom():
        raise RuntimeError("chain RPC down")

    seed, _ = client.wait_for_round_sketch(
        worker_id="w", task_id=0, epoch=1, timeout=5.0, interval=0.0, on_wait=_boom
    )
    assert seed == b"\x07" * 32


def test_seed_wait_without_a_pump_is_unchanged():
    """on_wait is optional — pre-S6b callers keep working."""
    client = _FakeClient(ready_after=1)
    seed, _ = client.wait_for_round_sketch(
        worker_id="w", task_id=0, epoch=1, timeout=5.0, interval=0.0
    )
    assert seed == b"\x07" * 32


def test_seed_wait_still_times_out_with_a_pump_attached():
    """The pump must not extend the round budget (unblock condition 4): the
    drain stays inside its armed watchdog window."""
    client = _FakeClient(ready_after=10_000)
    pumped = []
    with pytest.raises(SeedNotReadyTimeout):
        client.wait_for_round_sketch(
            worker_id="w",
            task_id=0,
            epoch=1,
            timeout=0.0,
            interval=0.0,
            on_wait=lambda: pumped.append(1),
        )


def test_chain_openings_pins_finalized_head_and_caches_merkle_tree(monkeypatch):
    import flchain_fl.chain_openings as openings_mod
    from flchain_fl.chain_openings import ChainOpeningsSubmitter
    from flchain_fl.sketch import coordinate_merkle_proof

    pinned_hash = "0x" + "ab" * 32
    seen_block_hashes: list[tuple[str, str | None]] = []
    submitted: list[list[dict]] = []

    class _PinnedChain:
        def __init__(self):
            self.attempt = 1

        def get_round(self, task_id):
            raise AssertionError("should prefer get_finalized_round when available")

        def get_finalized_round(self, task_id):
            return {
                "phase": "SeedFinalized",
                "round_id": 1,
                "attempt": self.attempt,
                "seed": b"\x22" * 32,
                "finalized_head": pinned_hash,
            }

        def get_task_epoch(self, task_id, *, block_hash=None):
            seen_block_hashes.append(("epoch", block_hash))
            return 3

        def get_round_context_hash(self, task_id, *, block_hash=None):
            seen_block_hashes.append(("ctx", block_hash))
            return b"\x33" * 32

        def submit_openings(self, task_id, openings):
            submitted.append(openings)

    build_calls = []
    orig_build = openings_mod._build_coordinate_merkle_levels

    def tracked_build(values, salts):
        build_calls.append(len(values))
        return orig_build(values, salts)

    monkeypatch.setattr(openings_mod, "_build_coordinate_merkle_levels", tracked_build)

    chain = _PinnedChain()
    submitter = ChainOpeningsSubmitter(chain, 0, sketch_dim=4)
    values = [(-1) ** i * (i + 1) for i in range(16)]
    salts = [bytes([i]) * 16 for i in range(16)]
    submitter.retain(3, {"quantized_values": values, "salts": salts})

    ev1 = submitter.poll()
    assert ev1 is not None and ev1["attempt"] == 1
    assert seen_block_hashes == [("epoch", pinned_hash), ("ctx", pinned_hash)]
    # Verify cached proof matches reference coordinate_merkle_proof byte-for-byte.
    for entry in submitted[0]:
        idx = values.index(entry["value"])
        assert entry["siblings"] == coordinate_merkle_proof(values, salts, idx)

    # New attempt on same epoch reuses the cached Merkle tree without rebuilding!
    chain.attempt = 2
    ev2 = submitter.poll()
    assert ev2 is not None and ev2["attempt"] == 2
    assert build_calls == [16]


def test_chain_openings_bounds_poll_with_backoff():
    from flchain_fl.chain_openings import ChainOpeningsSubmitter

    now = [100.0]
    calls = []

    class _FlakyChain:
        def get_round(self, task_id):
            calls.append(now[0])
            raise ConnectionError("rpc unavailable")

        def get_task_epoch(self, task_id):
            return 1

        def get_round_context_hash(self, task_id):
            return b"\x00" * 32

        def submit_openings(self, task_id, openings):
            pass

    submitter = ChainOpeningsSubmitter(
        _FlakyChain(),
        0,
        sketch_dim=4,
        initial_backoff_seconds=2.0,
        max_backoff_seconds=8.0,
        clock=lambda: now[0],
    )
    with pytest.raises(ConnectionError):
        submitter.poll()
    assert len(calls) == 1
    # Inside backoff window: poll returns None immediately without hitting RPC.
    now[0] += 1.0
    assert submitter.poll() is None
    assert len(calls) == 1
    # Past backoff window: retries and doubles backoff to 4s.
    now[0] += 1.5
    with pytest.raises(ConnectionError):
        submitter.poll()
    assert len(calls) == 2
    now[0] += 3.0
    assert submitter.poll() is None
    assert len(calls) == 2


def test_get_round_context_hash_pins_finalized_head_and_unwraps_some_sketch_config():
    from flchain_fl.chain_client import SubstrateRPCClient
    from flchain_fl.round_context import RoundContext

    client = object.__new__(SubstrateRPCClient)
    finalized_hash = "0x" + "77" * 32
    queries = []
    client._get_finalized_head_hash = lambda: finalized_hash

    def fake_query(module, storage, params, *, block_hash=None):
        queries.append((module, storage, params, block_hash))
        if (module, storage) == ("Aggregation", "Rounds"):
            return {"round_id": 4, "attempt": 2, "phase": "SeedFinalized"}
        if (module, storage) == ("TaskRegistry", "Tasks"):
            return {
                "model_hash": "0x" + "11" * 32,
                "verification_profile": {"V2Sketch": None},
                "sketch_config": {"Some": {"params_id": list(b"\x55" * 32)}},
            }
        return None

    def fake_constant(module, name, *, block_hash=None):
        queries.append((module, name, [], block_hash))
        return type("_Const", (), {"value": 8})()

    client._query_value = fake_query
    client._retry_rpc = lambda _label, fn: fn()
    client._substrate = type(
        "_Sub",
        (),
        {
            "get_block_hash": staticmethod(lambda n: "0x" + "22" * 32),
            "get_constant": staticmethod(fake_constant),
        },
    )()

    got = client.get_round_context_hash(9, shard_id=1)
    expected = RoundContext(
        protocol_version=8,
        genesis_hash=b"\x22" * 32,
        task_id=9,
        round_id=4,
        attempt=2,
        shard_id=1,
        model_hash=b"\x11" * 32,
        params_id=b"\x55" * 32,
        verification_profile="V2Sketch",
    ).hash()
    assert got == expected
    assert queries == [
        ("Aggregation", "Rounds", [9, 1], finalized_hash),
        ("TaskRegistry", "Tasks", [9], finalized_hash),
        ("Aggregation", "FlProtocolVersion", [], finalized_hash),
    ]
