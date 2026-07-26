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
