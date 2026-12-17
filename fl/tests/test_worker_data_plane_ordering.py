"""Worker ordering invariants around threshold plan authorization."""

from __future__ import annotations

from types import SimpleNamespace

import pytest
from flchain_fl.sketch import coordinate_merkle_root
from flchain_fl.worker import _submit_v2_data_plane

WORKER_ID = "worker-opening-first"
TASK_ID = 73
EPOCH = 11
SHARD_INDEX = 2


def _v2_update() -> dict[str, object]:
    values = [7, -3, 19, 5]
    salts = [bytes([index + 1]) * 16 for index in range(len(values))]
    return {
        "quantized_values": values,
        "salts": salts,
        "update_root": coordinate_merkle_root(values, salts),
        "prepared_payload": {
            "durable": True,
            "payload_root": b"p" * 32,
            "masked_payload_hash": b"m" * 32,
        },
    }


class _OrderingClient:
    threshold_unmask_enabled = True

    def __init__(self, *, opening_outcome: str = "accepted") -> None:
        self.events: list[str] = []
        self.opening_outcome = opening_outcome

    def submit_v2_vector(self, **_kwargs):
        self.events.append("vector")
        return 1

    def wait_for_round_sketch(self, **_kwargs):
        self.events.append("seed")
        return b"s" * 32, []

    def submit_sketch_opening(self, **_kwargs):
        self.events.append("opening")
        if self.opening_outcome == "rpc-error":
            raise ConnectionError("opening ACK was lost")
        if self.opening_outcome == "persistence-error":
            raise RuntimeError("completion receipt persistence failed")
        return SimpleNamespace(accepted=self.opening_outcome == "accepted")

    def reveal_threshold_shares(self, **_kwargs):
        # This method starts by polling GetThresholdUnmaskPlan in the real
        # client, so reaching it means plan freeze/reveal is now possible.
        self.events.append("plan-and-reveal")
        return SimpleNamespace(accepted=True, complete=False)

    def get_round_sketch_seed(self, **_kwargs):
        self.events.append("seed-status")
        return SimpleNamespace(ready=True, dropped_worker_ids=[])

    def get_round_anchor(self, **_kwargs):
        self.events.append("anchor")
        return SimpleNamespace(ready=True)


def test_threshold_plan_is_polled_only_after_opening_durable_ack():
    client = _OrderingClient()

    _submit_v2_data_plane(
        client,
        worker_id=WORKER_ID,
        task_id=TASK_ID,
        epoch=EPOCH,
        shard_index=SHARD_INDEX,
        v2_update=_v2_update(),
        sketch_dim=3,
        seed_timeout=0.1,
    )

    assert client.events[:4] == [
        "vector",
        "seed",
        "opening",
        "plan-and-reveal",
    ]


@pytest.mark.parametrize(
    "opening_outcome", ["rpc-error", "persistence-error", "rejected"]
)
def test_opening_failure_window_never_polls_or_reveals_threshold_plan(
    opening_outcome,
):
    client = _OrderingClient(opening_outcome=opening_outcome)

    with pytest.raises((ConnectionError, RuntimeError)):
        _submit_v2_data_plane(
            client,
            worker_id=WORKER_ID,
            task_id=TASK_ID,
            epoch=EPOCH,
            shard_index=SHARD_INDEX,
            v2_update=_v2_update(),
            sketch_dim=3,
            seed_timeout=0.1,
        )

    assert client.events == ["vector", "seed", "opening"]


class _ReplayClock:
    def __init__(self):
        self.now = 0.0
        self.renewals = []
        self.polls = []

    def monotonic(self):
        return self.now

    def sleep(self, seconds):
        assert 0 < seconds <= 1
        self.now += seconds

    def arm(self, *, epoch):
        self.renewals.append((epoch, self.now))


class _HeldClient(_OrderingClient):
    """Use the real seed wait with scripted finalized heads and a virtual clock."""

    def __init__(self, monkeypatch, *, ready_at=4):
        from flchain_fl import worker

        super().__init__()
        self.clock = _ReplayClock()
        monkeypatch.setattr(worker, "time", self.clock)
        self._chain_client = self
        self.wait_for_round_sketch = (
            worker.AggregatorClient.wait_for_round_sketch.__get__(self)
        )
        self.ready_at = ready_at
        self.observed = []
        self.gate_reads = []
        self.height_reads = []
        self.height = 100
        self.pending = True
        self.initial = {}
        self.changes = {}

    def get_finalized_receipt_authority(self, task_id, *, shard_index):
        self.observed.append((task_id, shard_index))
        n = len(self.observed)
        snapshot = {
            "authority_source": "live",
            "task_epoch": EPOCH,
            "round_id": 18,
            "attempt": 3,
            "leader": "bonded-leader",
            "shard_index": SHARD_INDEX,
            "phase": "Open" if n == 1 else "SeedFinalized",
            "phase_deadline": 140,
            "finalized_head": f"0x{n:064x}",
        }
        return snapshot | (self.initial if n == 1 else self.changes)

    def get_block_number_at(self, block_hash):
        self.height_reads.append(block_hash)
        if isinstance(self.height, Exception):
            raise self.height
        return self.height

    def get_round_audit_pending(self, task_id, *, shard_index, block_hash):
        self.gate_reads.append((task_id, shard_index, block_hash))
        if isinstance(self.pending, Exception):
            raise self.pending
        return self.pending

    def get_round_sketch_seed(self, **_kwargs):
        return SimpleNamespace(
            ready=self.clock.now >= self.ready_at,
            sketch_seed=b"s" * 32,
            dropped_worker_ids=[],
        )

    def run(self, *, seed_timeout=1.0):
        return _submit_v2_data_plane(
            self,
            worker_id=WORKER_ID,
            task_id=TASK_ID,
            epoch=EPOCH,
            shard_index=SHARD_INDEX,
            v2_update=_v2_update(),
            sketch_dim=3,
            seed_timeout=seed_timeout,
            round_watchdog=self.clock,
            on_wait=lambda: self.clock.polls.append(self.clock.now),
        )


def test_replay_keeps_one_upload_pumps_openings_and_rechecks_same_head(
    monkeypatch, capsys
):
    client = _delayed_release(monkeypatch, ready_at=4, released_at=4)
    assert client.run().accepted
    assert client.events == ["vector", "opening", "plan-and-reveal", "anchor"]
    assert client.observed == [(TASK_ID, SHARD_INDEX)] * 5
    assert client.gate_reads == [
        (TASK_ID, SHARD_INDEX, f"0x{n:064x}") for n in (2, 3, 4, 5)
    ]
    assert client.height_reads == [f"0x{5:064x}"]
    assert client.clock.renewals == [(EPOCH, t) for t in (1, 2, 3)]
    assert {1.0, 2.0, 3.0} <= set(client.clock.polls)
    assert capsys.readouterr().out.count("worker_waiting_for_replay") == 1


@pytest.mark.parametrize(
    "pending", [False, None, 1, "true", ConnectionError("unavailable")]
)
def test_unconfirmed_gate_does_not_extend_seed_wait(monkeypatch, pending):
    from flchain_fl.worker import SeedNotReadyTimeout

    client = _HeldClient(monkeypatch)
    client.pending = pending
    with pytest.raises(SeedNotReadyTimeout):
        client.run()
    assert client.events == ["vector"]
    assert client.clock.renewals == []
    assert client.clock.now == 1


@pytest.mark.parametrize(
    "change",
    [
        {"authority_source": "terminal"},
        {"task_epoch": EPOCH + 1},
        {"shard_index": 0},
        {"phase": "Open"},
        {"phase": "OpeningsVerified"},
        {"phase": "Aborted"},
        {"round_id": 19},
        {"attempt": 4},
        {"attempt": True},
        {"leader": "replacement"},
        {"round_id": False},
        {"finalized_head": None},
        {"leader": ""},
    ],
)
def test_different_or_malformed_round_cannot_renew_watchdog(monkeypatch, change):
    from flchain_fl.worker import SeedNotReadyTimeout

    client = _HeldClient(monkeypatch)
    client.changes = change
    with pytest.raises(SeedNotReadyTimeout):
        client.run()
    assert client.events == ["vector"]
    assert client.clock.renewals == []


def test_no_authority_at_upload_cannot_adopt_later_attempt(monkeypatch):
    from flchain_fl.worker import SeedNotReadyTimeout

    client = _HeldClient(monkeypatch)
    client.initial = {"finalized_head": None}
    with pytest.raises(SeedNotReadyTimeout):
        client.run()
    assert client.clock.renewals == client.gate_reads == []


def test_stalled_replay_has_one_nonrenewable_absolute_limit(monkeypatch):
    from flchain_fl import worker

    monkeypatch.setattr(worker, "_MAX_REPLAY_SEED_WAIT", 2.5)
    client = _HeldClient(monkeypatch)
    with pytest.raises(worker.SeedNotReadyTimeout):
        client.run()
    assert client.clock.now == 2.5
    assert client.clock.renewals == [(EPOCH, 1), (EPOCH, 2)]
    assert client.events == ["vector"]


def test_endpoint_failure_while_waiting_still_propagates(monkeypatch):
    client = _HeldClient(monkeypatch)
    read = client.get_round_sketch_seed

    def failed_after_one_hold(**kwargs):
        if client.clock.now >= 2:
            raise ConnectionError("connection lost")
        return read(**kwargs)

    client.get_round_sketch_seed = failed_after_one_hold
    with pytest.raises(ConnectionError, match="connection lost"):
        client.run()
    assert client.clock.renewals == [(EPOCH, 1)]
    assert client.events == ["vector"]


def test_replay_release_without_seed_does_not_renew_or_open(monkeypatch):
    from flchain_fl.worker import SeedNotReadyTimeout

    client = _HeldClient(monkeypatch)
    read = client.get_round_audit_pending

    def released(task_id, **kwargs):
        client.pending = client.clock.now < 2
        return read(task_id, **kwargs)

    client.get_round_audit_pending = released
    with pytest.raises(SeedNotReadyTimeout):
        client.run()
    assert client.clock.renewals == [(EPOCH, 1)]
    assert client.clock.now == 2
    assert client.events == ["vector"]


def _delayed_release(monkeypatch, *, ready_at=3, released_at=2):
    client = _HeldClient(monkeypatch, ready_at=ready_at)
    read = client.get_finalized_receipt_authority

    def authority(*args, **kwargs):
        if client.clock.now >= released_at:
            client.changes = {"phase": "OpeningsVerified"}
            client.pending = False
        return read(*args, **kwargs)

    client.get_finalized_receipt_authority = authority
    return client


def test_seed_arrives_one_poll_after_confirmed_release_without_reupload(monkeypatch, capsys):
    client = _delayed_release(monkeypatch)
    assert client.run().accepted
    assert client.events == ["vector", "opening", "plan-and-reveal", "anchor"]
    assert client.clock.renewals == [(EPOCH, 1)]
    assert client.gate_reads == [
        (TASK_ID, SHARD_INDEX, f"0x{n:064x}") for n in (2, 3, 4)
    ]
    assert 2 in client.clock.polls
    assert capsys.readouterr().out.count("worker_waiting_for_released_seed") == 1


def test_release_cannot_start_a_wait_without_a_preceding_hold(monkeypatch):
    from flchain_fl.worker import SeedNotReadyTimeout

    client = _delayed_release(monkeypatch, released_at=1)
    with pytest.raises(SeedNotReadyTimeout):
        client.run()
    assert client.events == ["vector"]
    assert client.clock.renewals == []
    assert client.clock.now == 1


@pytest.mark.parametrize("limit,expected", [(5400, 3), (2.5, 2.5)])
def test_release_without_seed_stops_at_first_of_two_limits(monkeypatch, limit, expected):
    from flchain_fl import worker

    monkeypatch.setattr(worker, "_MAX_REPLAY_SEED_WAIT", limit)
    client = _delayed_release(monkeypatch, ready_at=10)
    with pytest.raises(worker.SeedNotReadyTimeout):
        client.run()
    assert client.events == ["vector"]
    assert client.clock.renewals == [(EPOCH, 1)]
    assert client.clock.now == expected


@pytest.mark.parametrize("gate", [True, None, 0, "false", ConnectionError("no head")])
def test_ambiguous_release_does_not_open_or_extend(monkeypatch, gate):
    from flchain_fl.worker import SeedNotReadyTimeout

    client = _delayed_release(monkeypatch)
    read = client.get_round_audit_pending

    def checked(*args, **kwargs):
        if client.clock.now >= 2:
            client.pending = gate
        return read(*args, **kwargs)

    client.get_round_audit_pending = checked
    with pytest.raises(SeedNotReadyTimeout):
        client.run()
    assert client.clock.renewals == [(EPOCH, 1)]
    assert client.clock.now == 2
    assert client.events == ["vector"]


@pytest.mark.parametrize(
    "changed", [{"attempt": 4}, {"leader": "other"}, {"phase": "Aborted"}, {"task_epoch": EPOCH + 1}]
)
def test_ready_seed_needs_original_authority_after_handoff(monkeypatch, changed):
    from flchain_fl.worker import SeedNotReadyTimeout

    client = _delayed_release(monkeypatch)
    read = client.get_finalized_receipt_authority

    def authority(*args, **kwargs):
        state = read(*args, **kwargs)
        return state | changed if client.clock.now >= 3 else state

    client.get_finalized_receipt_authority = authority
    with pytest.raises(SeedNotReadyTimeout):
        client.run()
    assert client.events == ["vector"]
    assert client.clock.renewals == [(EPOCH, 1)]


def test_frozen_finalized_height_only_allows_thirty_second_handoff(monkeypatch):
    from flchain_fl.worker import SeedNotReadyTimeout

    client = _delayed_release(monkeypatch, released_at=100, ready_at=180)
    with pytest.raises(SeedNotReadyTimeout):
        client.run(seed_timeout=60.0)
    assert client.events == ["vector"]
    assert len(client.clock.renewals) == 1
    assert client.clock.now - client.clock.renewals[0][1] == pytest.approx(90.0)


def _advancing_release(monkeypatch, *, ready_at=217):
    client = _delayed_release(monkeypatch, released_at=120, ready_at=ready_at)
    read = client.get_block_number_at

    def height(head):
        client.height = 100 + int((client.clock.now - 120) // 3)
        return read(head)

    client.get_block_number_at = height
    return client


@pytest.mark.parametrize("ready_at", [151, 204, 217])
def test_released_seed_can_span_several_progress_checks(monkeypatch, capsys, ready_at):
    # A finalized release and gRPC readiness can be many blocks apart.
    client = _advancing_release(monkeypatch, ready_at=ready_at)
    assert client.run(seed_timeout=60.0).accepted
    assert client.clock.renewals == [(EPOCH, pytest.approx(60.0, abs=0.2))]
    assert client.events == ["vector", "opening", "plan-and-reveal", "anchor"]
    assert client.height_reads == [row[2] for row in client.gate_reads[1:]]
    assert len(client.height_reads) >= 3
    output = capsys.readouterr().out
    assert output.count("worker_waiting_for_released_seed") == 1
    assert output.count("worker_awaiting_seed_progress") == len(client.height_reads) - 2


def test_early_aggregator_seed_cannot_bypass_pending_replay(monkeypatch):
    from flchain_fl.worker import SeedNotReadyTimeout

    client = _HeldClient(monkeypatch, ready_at=2)
    with pytest.raises(SeedNotReadyTimeout):
        client.run()
    assert client.events == ["vector"]
    assert client.clock.renewals == [(EPOCH, 1)]
    assert not client.height_reads


@pytest.mark.parametrize("height", [True, None, -1, 0, 99, 140, "101", OSError("missing header")])
def test_release_needs_a_live_monotone_header_even_at_seed(monkeypatch, height):
    from flchain_fl.worker import SeedNotReadyTimeout

    client = _delayed_release(monkeypatch)
    read = client.get_block_number_at

    def changed(head):
        if client.clock.now >= 3:
            client.height = height
        return read(head)

    client.get_block_number_at = changed
    with pytest.raises(SeedNotReadyTimeout):
        client.run()
    assert client.events == ["vector"]
    assert client.clock.renewals == [(EPOCH, 1)]


@pytest.mark.parametrize(
    "change",
    [
        {"phase_deadline": None},
        {"phase_deadline": True},
        {"phase_deadline": 141},
        {"phase_deadline": 2**64},
        {"attempt": 4},
        {"leader": "new"},
        {"phase": "Aborted"},
        {"shard_index": SHARD_INDEX + 1},
    ],
)
def test_progress_cannot_move_a_released_deadline_or_attempt(monkeypatch, change):
    from flchain_fl.worker import SeedNotReadyTimeout

    client = _advancing_release(monkeypatch)
    read = client.get_finalized_receipt_authority

    def moved(*args, **kwargs):
        state = read(*args, **kwargs)
        return state | change if client.clock.now >= 150 else state

    client.get_finalized_receipt_authority = moved
    with pytest.raises(SeedNotReadyTimeout):
        client.run(seed_timeout=60.0)
    assert client.events == ["vector"]
    assert len(client.clock.renewals) == 1
    assert client.clock.now - client.clock.renewals[0][1] == pytest.approx(90.0)


def test_gate_cannot_return_to_pending_after_confirmed_release(monkeypatch):
    from flchain_fl.worker import SeedNotReadyTimeout

    client = _delayed_release(monkeypatch, ready_at=9)
    read = client.get_finalized_receipt_authority

    def regressed(*args, **kwargs):
        state = read(*args, **kwargs)
        if client.clock.now >= 3:
            client.pending = True
            return state | {"phase": "SeedFinalized"}
        return state

    client.get_finalized_receipt_authority = regressed
    with pytest.raises(SeedNotReadyTimeout):
        client.run()
    assert client.events == ["vector"]
    assert client.clock.renewals == [(EPOCH, 1)]


@pytest.mark.parametrize("limit", [188.5, 5400.0])
def test_progress_does_not_extend_absolute_or_chain_deadline(monkeypatch, limit):
    from flchain_fl import worker

    monkeypatch.setattr(worker, "_MAX_REPLAY_SEED_WAIT", limit)
    client = _advancing_release(monkeypatch, ready_at=300)
    with pytest.raises(worker.SeedNotReadyTimeout):
        client.run(seed_timeout=60.0)
    assert client.events == ["vector"]
    assert len(client.clock.renewals) == 1
    assert client.clock.now == pytest.approx(min(limit, client.clock.renewals[0][1] + 180))


@pytest.mark.parametrize("progress", [False, True])
def test_ready_rpc_crossing_a_poll_window_needs_new_progress(monkeypatch, progress):
    from flchain_fl.worker import SeedNotReadyTimeout

    client = _delayed_release(monkeypatch)
    read = client.get_round_sketch_seed

    def delayed(**kwargs):
        response = read(**kwargs)
        if response.ready:
            client.clock.now += 0.1
            if progress:
                client.height += 1
        return response

    client.get_round_sketch_seed = delayed
    if progress:
        assert client.run().accepted
        assert client.events == ["vector", "opening", "plan-and-reveal", "anchor"]
    else:
        with pytest.raises(SeedNotReadyTimeout):
            client.run()
        assert client.events == ["vector"]
    assert client.clock.renewals == [(EPOCH, 1)]


def test_ready_gate_rpc_cannot_overrun_absolute_wait_limit(monkeypatch):
    from flchain_fl import worker

    monkeypatch.setattr(worker, "_MAX_REPLAY_SEED_WAIT", 3.1)
    client = _delayed_release(monkeypatch)
    read = client.get_block_number_at

    def delayed(head):
        if client.clock.now >= 3:
            client.clock.now += 0.1
            client.height += 1
        return read(head)

    client.get_block_number_at = delayed
    with pytest.raises(worker.SeedNotReadyTimeout):
        client.run()
    assert client.events == ["vector"]
    assert client.clock.renewals == [(EPOCH, 1)]
