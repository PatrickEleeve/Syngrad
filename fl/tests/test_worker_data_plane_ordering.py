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
