"""Worker finality pacing for V2 rounds (nightly shard-ranges smoke regression).

The 2026-09-22 nightly failure: once round 1 finalized, the BEST head already
carried task epoch 2, but the aggregator's GRANDPA-finalized receipt
authority still reported round 1's archived epoch 1 until round 2's ``Open``
was itself finalized. Workers trained epoch 2 in that window, were rejected
with FAILED_PRECONDITION "request epoch is not the current finalized chain
task epoch", discarded the trained round and retrained — desynchronising the
shard's threshold cohort past its ACK barrier across three attempts.
"""

from __future__ import annotations

from types import SimpleNamespace

import pytest

from flchain_fl.chain_client import InMemoryChainClient
from flchain_fl.chain_openings import ChainOpeningsSubmitter
from flchain_fl.leader import RoundLeader
from flchain_fl.object_store import LocalDirObjectStore
from flchain_fl.verifier import DAFetcher, RoundVerifier
from flchain_fl.worker import _finalized_round_wait_reason

WORKER = "in-memory-worker"


def test_empty_epoch_rescue_revokes_bootstrap_until_new_finalized_open():
    client = InMemoryChainClient()
    client.create_task(0, "aa" * 32, num_shards=2)
    client.bond_aggregator()
    for shard in range(2):
        client.crank_round(0, shard_index=shard)
        assert _finalized_round_wait_reason(client, 0, shard, 1) is None
        with pytest.raises(ValueError, match="ShardWithoutCommitments"):
            client.close_commits(0, shard_index=shard)
    client.skip_empty_task_epoch(0)
    assert not client.finalized_epoch_rounds
    for shard in range(2):
        assert client.get_round(0, shard_index=shard)["phase"] == "Closed"
        assert _finalized_round_wait_reason(client, 0, shard, 2) is not None
        assert client.round_outcomes[(0, shard, 1)]["task_epoch"] == 1
        assert client.get_canonical_checkpoint(0, shard_index=shard) is None
        client.crank_round(0, shard_index=shard)
        assert client.get_round(0, shard_index=shard)["round_id"] == 2
        assert _finalized_round_wait_reason(client, 0, shard, 2) is None


class _Anchor:
    def get_round_anchor(self, task_id: int, epoch: int):
        return {"ready": True, "transcript_hash": b"\x07" * 32}

    def get_global_model(self, task_id: int):
        return 1, [0.5, -0.25]


class _Evaluator:
    def evaluate(self, checkpoint):
        return (42, b"\x33" * 32)


def _finalize_one_round(tmp_path) -> InMemoryChainClient:
    """Drive round 1 of a single-shard V2 task to Finalized."""
    client = InMemoryChainClient()
    client.create_task(0, "aa" * 32)
    client.bond_aggregator()
    epoch = client.get_task_epoch(0)
    client.submit_commitment(
        0,
        {
            "worker_id": WORKER,
            "epoch": epoch,
            "shard_index": 0,
            "vector_meta": {"vector_len": 8, "chunk_count": 1},
        },
    )
    client.crank_round(0)
    leader = RoundLeader(
        client,
        0,
        anchor=_Anchor(),
        store=LocalDirObjectStore(tmp_path),
        checkpoint_model="demo",
        commit_grace_seconds=0.0,
    )
    assert leader.run_once()["event"] == "leader_commits_closed"
    assert leader.run_once()["event"] == "leader_seed_finalized"
    submitter = ChainOpeningsSubmitter(client, 0, sketch_dim=4)
    submitter.retain(
        epoch,
        {
            "quantized_values": [(-1) ** i * (i + 1) for i in range(8)],
            "salts": [bytes([i]) * 16 for i in range(8)],
        },
    )
    assert submitter.poll() is not None
    assert leader.run_once()["event"] == "leader_openings_closed"
    assert leader.run_once()["event"] == "leader_proposed"
    RoundVerifier(
        client,
        0,
        da_fetcher=DAFetcher(base_dir=str(tmp_path)),
        loss_evaluator=_Evaluator(),
    ).run_once()
    assert client.get_round(0)["phase"] == "Finalized"
    return client


def test_worker_waits_between_epoch_advance_and_next_round_open(tmp_path):
    client = _finalize_one_round(tmp_path)
    first_epoch = 1
    # The finalized last-shard round already advanced the task epoch — this
    # is the epoch `_resolve_round_epoch` hands the worker loop.
    next_epoch = client.get_task_epoch(0)
    assert next_epoch == first_epoch + 1

    # The aggregator's refresher reads THIS authority: still the terminal
    # round, still the previous epoch. Any data-plane RPC for next_epoch is
    # rejected in this window, so the worker must not train yet.
    authority = client.get_finalized_receipt_authority(0, shard_index=0)
    assert authority["authority_source"] == "terminal"
    assert authority["task_epoch"] == first_epoch
    reason = _finalized_round_wait_reason(client, 0, 0, next_epoch)
    assert reason == "finalized head still shows the previous round"

    # Once the next round's Open is finalized, both views agree and the
    # worker proceeds.
    client.crank_round(0)
    authority = client.get_finalized_receipt_authority(0, shard_index=0)
    assert (authority["authority_source"], authority["task_epoch"]) == (
        "live",
        next_epoch,
    )
    assert _finalized_round_wait_reason(client, 0, 0, next_epoch) is None


def test_worker_waits_before_the_first_round_is_opened():
    client = InMemoryChainClient()
    client.create_task(0, "aa" * 32)
    client.bond_aggregator()
    epoch = client.get_task_epoch(0)
    assert (
        _finalized_round_wait_reason(client, 0, 0, epoch)
        == "round not opened at the finalized head"
    )
    client.crank_round(0)
    assert _finalized_round_wait_reason(client, 0, 0, epoch) is None


def test_worker_waits_while_the_finalized_epoch_lags_a_live_round():
    chain = SimpleNamespace(
        get_finalized_receipt_authority=lambda task_id, shard_index: {
            "authority_source": "live",
            "task_epoch": 1,
        }
    )
    assert _finalized_round_wait_reason(chain, 0, 1, 2) == (
        "finalized task epoch is 1, not 2"
    )
    assert _finalized_round_wait_reason(chain, 0, 1, 1) is None


def test_finality_read_failure_is_a_wait_not_a_round_failure():
    def broken(task_id, shard_index):
        raise ConnectionError("finalized head unavailable")

    reason = _finalized_round_wait_reason(
        SimpleNamespace(get_finalized_receipt_authority=broken), 0, 0, 3
    )
    assert reason is not None and "finalized head unavailable" in reason


def test_backends_without_finalized_authority_are_not_gated():
    assert _finalized_round_wait_reason(SimpleNamespace(), 0, 0, 5) is None


def test_gate_reads_the_workers_own_shard():
    seen: list[int] = []

    def reader(task_id, shard_index):
        seen.append(shard_index)
        return {"authority_source": "live", "task_epoch": 4}

    chain = SimpleNamespace(get_finalized_receipt_authority=reader)
    assert _finalized_round_wait_reason(chain, 0, 1, 4) is None
    assert seen == [1]


# --- threshold setup tolerates one aggregator refresh of authority skew ----

grpc = pytest.importorskip("grpc")
pytest.importorskip("cryptography")

import flchain_fl.worker as worker_module
from flchain_fl.worker import (
    AggregatorClient,
    _is_finalized_authority_skew,
)


class _Rpc(grpc.RpcError):
    def __init__(self, code, details=""):
        super().__init__(details)
        self._code = code
        self._details = details

    def code(self):
        return self._code

    def details(self):
        return self._details


_EPOCH_SKEW = "request epoch is not the current finalized chain task epoch"
_ATTEMPT_SKEW = "threshold setup does not match the current chain round attempt"


def test_authority_skew_classifier_is_exact():
    failed = grpc.StatusCode.FAILED_PRECONDITION
    assert _is_finalized_authority_skew(_Rpc(failed, _EPOCH_SKEW))
    assert _is_finalized_authority_skew(_Rpc(failed, _ATTEMPT_SKEW))
    assert not _is_finalized_authority_skew(
        _Rpc(failed, "worker is not registered for epoch")
    )
    assert not _is_finalized_authority_skew(
        _Rpc(failed, "task epoch is already finalized and settled")
    )
    assert not _is_finalized_authority_skew(
        _Rpc(grpc.StatusCode.INVALID_ARGUMENT, _EPOCH_SKEW)
    )
    assert not _is_finalized_authority_skew(RuntimeError(_EPOCH_SKEW))


def _fake_threshold_client(monkeypatch, responses, chain_fields):
    """A client whose PrepareThresholdUnmask replays ``responses``."""
    from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey

    monkeypatch.setattr(
        worker_module,
        "_rust_privacy",
        SimpleNamespace(
            shamir_split_key=None, sign_key_share_v2=None, verify_key_share_v2=None
        ),
    )
    requests: list = []
    mask_private = X25519PrivateKey.generate()

    def prepare(request, **_kwargs):
        requests.append(request)
        item = responses.pop(0)
        if isinstance(item, Exception):
            raise item
        return item

    fields = iter(chain_fields)
    client = SimpleNamespace(
        _threshold_unmask_enabled=True,
        _chain_client=SimpleNamespace(),
        _stub=SimpleNamespace(PrepareThresholdUnmask=prepare),
        _cleanup_session_state=lambda epoch: None,
        _threshold_chain_fields=lambda task_id, shard_index: next(fields),
        _threshold_mask_keypair=lambda *args: (
            mask_private,
            mask_private.public_key().public_bytes_raw(),
        ),
        _threshold_identity_keypair=lambda worker_id: (b"i" * 32, b"I" * 32),
        _threshold_relay_keypair=lambda *args: SimpleNamespace(
            public_key=b"R" * 32, private_key=b"r" * 32
        ),
        _threshold_store=lambda worker_id: None,
        _call_with_retry=lambda operation, invoke: invoke(),
        _rpc_call_kwargs=dict,
        _sleep=lambda seconds: None,
    )
    return client, requests


def _prepare(client, *, timeout):
    return AggregatorClient.prepare_threshold_unmask(
        client,
        worker_id="worker-0",
        task_id=0,
        epoch=2,
        shard_index=1,
        timeout=timeout,
        poll_interval=0.0,
    )


class _Stop(Exception):
    """Ends the roster loop after the behaviour under test."""


def test_threshold_setup_retries_authority_skew_with_a_fresh_chain_view(
    monkeypatch,
):
    genesis = b"g" * 32
    client, requests = _fake_threshold_client(
        monkeypatch,
        [
            _Rpc(grpc.StatusCode.FAILED_PRECONDITION, _EPOCH_SKEW),
            _Rpc(grpc.StatusCode.FAILED_PRECONDITION, _ATTEMPT_SKEW),
            _Stop(),
        ],
        # Initial read, then one fresh read after each skew rejection: the
        # worker's finalized view moves from attempt 1 to attempt 2.
        [(genesis, 2, 1), (genesis, 2, 1), (genesis, 2, 2)],
    )
    # Both skew rejections are absorbed (the trained round is kept); only
    # the sentinel ends the loop.
    with pytest.raises(_Stop):
        _prepare(client, timeout=60.0)
    assert [(r.chain_round_id, r.attempt) for r in requests] == [
        (2, 1),
        (2, 1),
        (2, 2),
    ]


def test_threshold_setup_skew_past_the_deadline_is_raised(monkeypatch):
    skew = _Rpc(grpc.StatusCode.FAILED_PRECONDITION, _EPOCH_SKEW)
    client, requests = _fake_threshold_client(monkeypatch, [skew], [(b"g" * 32, 2, 1)])
    with pytest.raises(grpc.RpcError) as caught:
        _prepare(client, timeout=0.0)
    assert caught.value is skew
    assert len(requests) == 1


def test_threshold_setup_does_not_retry_other_rejections(monkeypatch):
    rejection = _Rpc(
        grpc.StatusCode.FAILED_PRECONDITION, "worker is not registered for epoch"
    )
    client, requests = _fake_threshold_client(
        monkeypatch, [rejection], [(b"g" * 32, 2, 1)]
    )
    with pytest.raises(grpc.RpcError) as caught:
        _prepare(client, timeout=60.0)
    assert caught.value is rejection
    assert len(requests) == 1


def test_prepare_threshold_unmask_rejects_duplicate_chain_pubkey(monkeypatch):
    from flchain_fl.worker import (
        THRESHOLD_UNMASK_PROTOCOL_VERSION,
        _threshold_share_context,
    )

    dup_pubkey = b"\x77" * 32
    participants = [
        SimpleNamespace(
            worker_id=f"worker-{i}",
            holder_id=i + 1,
            dh_public_key=bytes([i + 1]) * 32,
            identity_public_key=bytes([i + 11]) * 32,
            relay_public_key=bytes([i + 21]) * 32,
            chain_pubkey=dup_pubkey,
            key_binding_signature=b"\x55" * 64,
            self_mask_commitment=bytes([i + 31]) * 32,
        )
        for i in range(3)
    ]
    response = SimpleNamespace(
        ready=True,
        protocol_version=THRESHOLD_UNMASK_PROTOCOL_VERSION,
        setup_chain_round_id=2,
        setup_attempt=1,
        threshold=2,
        context_id=1,
        cohort_hash=b"\x99" * 32,
        participants=participants,
    )
    client, _requests = _fake_threshold_client(
        monkeypatch, [response], [(b"g" * 32, 2, 1)]
    )
    client._production_mode = False
    monkeypatch.setattr(
        "flchain_fl.worker._verify_threshold_chain_signature",
        lambda *_a, **_k: True,
    )
    with pytest.raises(RuntimeError, match="duplicate chain_pubkey"):
        _prepare(client, timeout=60.0)

    # Unknown secret_kind must also be rejected instead of defaulting to self_mask_seed.
    round_state = {
        "context": SimpleNamespace(
            genesis_hash=b"g" * 32,
            task_id=0,
            epoch=2,
            shard_id=1,
            chain_round=2,
            attempt=1,
        ),
        "cohort_hash": b"\x99" * 32,
        "threshold": 2,
        "participants_by_id": {
            "worker-0": {
                "chain_pubkey": b"\x11" * 32,
                "dh_public_key": b"\x22" * 32,
                "identity_public_key": b"\x33" * 32,
            }
        },
    }
    with pytest.raises(ValueError, match="unknown threshold secret_kind"):
        _threshold_share_context(round_state, "worker-0", 99)
