"""72h soak gate evaluation over synthetic sample series (M1-D)."""

from __future__ import annotations

import json

from flchain_fl.soak import SoakSample, collect_sample, evaluate_soak, load_samples


def _series(
    *,
    hours: float = 73.0,
    interval: float = 60.0,
    blocks_per_sample: int = 20,
    peers: int = 2,
    epochs: int = 5,
    rewards: int = 1200,
    stall_from: float | None = None,
    stall_seconds: float = 0.0,
    gap_at: float | None = None,
    gap_seconds: float = 0.0,
    finality_lag: int = 2,
) -> list[SoakSample]:
    """A healthy 72h+ run, optionally with an injected stall or collector gap."""
    samples = []
    t = 0.0
    block = 100
    total = hours * 3600.0
    while t <= total:
        in_stall = stall_from is not None and stall_from <= t < stall_from + stall_seconds
        if samples and not in_stall:
            block += blocks_per_sample
        progress = t / total
        samples.append(
            SoakSample(
                timestamp=1_700_000_000.0 + t,
                block_number=block,
                finalized_number=max(0, block - finality_lag),
                peers=peers,
                task_epoch=1 + int(progress * epochs),
                verified_commitments=3,
                reward_total=int(progress * rewards),
                slash_total=int(progress * 2),
            )
        )
        step = interval
        if gap_at is not None and gap_at <= t < gap_at + step:
            step += gap_seconds
        t += step
    return samples


def test_healthy_72h_run_passes():
    report = evaluate_soak(_series())
    assert report.passed, report.to_dict()
    assert report.duration_hours >= 72
    by_criterion = {f.criterion: f.passed for f in report.findings}
    assert by_criterion["economics"] is True
    assert by_criterion["epoch-progress"] is True


def test_short_run_fails_duration_only():
    report = evaluate_soak(_series(hours=10.0))
    assert not report.passed
    failed = {f.criterion for f in report.findings if not f.passed}
    assert failed == {"duration"}


def test_block_stall_fails_gate():
    report = evaluate_soak(_series(stall_from=36 * 3600.0, stall_seconds=900.0))
    failed = {f.criterion for f in report.findings if not f.passed}
    assert "block-production" in failed


def test_collector_gap_fails_continuity():
    report = evaluate_soak(_series(gap_at=48 * 3600.0, gap_seconds=1800.0))
    failed = {f.criterion for f in report.findings if not f.passed}
    assert "sampling-continuity" in failed


def test_flat_rewards_and_epoch_fail_economics():
    report = evaluate_soak(_series(rewards=0, epochs=0))
    failed = {f.criterion for f in report.findings if not f.passed}
    assert failed == {"economics", "epoch-progress"}
    # ... and the checks can be waived for infra-only soaks.
    waived = evaluate_soak(
        _series(rewards=0, epochs=0), require_rewards=False, require_epoch_advance=False
    )
    assert waived.passed


def test_dropped_peers_fail_connectivity():
    samples = _series()
    starved = samples[: len(samples) // 2] + [
        SoakSample(
            timestamp=s.timestamp,
            block_number=s.block_number,
            finalized_number=s.finalized_number,
            peers=0,
            task_epoch=s.task_epoch,
            verified_commitments=s.verified_commitments,
            reward_total=s.reward_total,
            slash_total=s.slash_total,
        )
        for s in samples[len(samples) // 2 :]
    ]
    report = evaluate_soak(starved)
    failed = {f.criterion for f in report.findings if not f.passed}
    assert "connectivity" in failed


def test_single_sample_peer_blip_passes_connectivity():
    """A one-sample reconnect blip must not void the run (window criterion)."""
    samples = _series()
    blip_index = len(samples) // 2
    s = samples[blip_index]
    samples[blip_index] = SoakSample(
        timestamp=s.timestamp,
        block_number=s.block_number,
        finalized_number=s.finalized_number,
        peers=0,
        task_epoch=s.task_epoch,
        verified_commitments=s.verified_commitments,
        reward_total=s.reward_total,
        slash_total=s.slash_total,
    )
    report = evaluate_soak(samples)
    by_criterion = {f.criterion: f.passed for f in report.findings}
    assert by_criterion["connectivity"] is True, report.to_dict()


def test_sustained_peer_outage_fails_connectivity_window():
    """An outage longer than the window limit fails even if peers recover."""
    samples = _series()
    outage_start = len(samples) // 3
    outage_samples = 10  # 10 consecutive minutes at 60s interval > 300s limit
    for index in range(outage_start, outage_start + outage_samples):
        s = samples[index]
        samples[index] = SoakSample(
            timestamp=s.timestamp,
            block_number=s.block_number,
            finalized_number=s.finalized_number,
            peers=0,
            task_epoch=s.task_epoch,
            verified_commitments=s.verified_commitments,
            reward_total=s.reward_total,
            slash_total=s.slash_total,
        )
    report = evaluate_soak(samples)
    failed = {f.criterion for f in report.findings if not f.passed}
    assert "connectivity" in failed


def test_too_few_samples_fail():
    assert not evaluate_soak([]).passed
    assert not evaluate_soak(_series()[:1]).passed


def test_load_samples_roundtrip(tmp_path):
    samples = _series(hours=1.0)
    path = tmp_path / "soak.jsonl"
    path.write_text(
        "\n".join(
            json.dumps(
                {
                    "timestamp": s.timestamp,
                    "block_number": s.block_number,
                    "finalized_number": s.finalized_number,
                    "peers": s.peers,
                    "task_epoch": s.task_epoch,
                    "verified_commitments": s.verified_commitments,
                    "reward_total": s.reward_total,
                    "slash_total": s.slash_total,
                }
            )
            for s in samples
        )
        + "\n"
    )
    assert load_samples(path) == samples


class _FakeChain:
    def get_block_number(self):
        return 424

    def get_peer_count(self):
        return 2

    def get_task_epoch(self, task_id):
        return 7

    def list_commitments(self, task_id):
        return [{"worker": "a"}, {"worker": "b"}]

    def get_reward_balance(self, worker):
        return {"alice": 400, "bob": 800}[worker]

    def get_slash_count(self, worker):
        return {"alice": 1, "bob": 0}[worker]


def test_collect_sample_shapes_record():
    sample = collect_sample(_FakeChain(), task_id=0, workers=["alice", "bob"], timestamp=123.0)
    assert sample == {
        "timestamp": 123.0,
        "block_number": 424,
        "finalized_number": 0,
        "peers": 2,
        "task_epoch": 7,
        "verified_commitments": 2,
        "reward_total": 1200,
        "slash_total": 1,
    }


def test_collect_sample_fails_closed_on_worker_rpc_error():
    import pytest

    class _FailingSlashChain(_FakeChain):
        def get_slash_count(self, worker):
            if worker == "bob":
                raise ConnectionError("rpc unavailable")
            return 1

    with pytest.raises(ConnectionError, match="rpc unavailable"):
        collect_sample(_FailingSlashChain(), task_id=0, workers=["alice", "bob"], timestamp=123.0)


def test_mid_run_block_regression_fails_per_step_monotonicity():
    samples = _series()
    # Inject a chain reset mid-run while keeping final block > initial block.
    mid = len(samples) // 2
    s = samples[mid]
    samples[mid] = SoakSample(
        timestamp=s.timestamp,
        block_number=10,
        finalized_number=8,
        peers=s.peers,
        task_epoch=s.task_epoch,
        verified_commitments=s.verified_commitments,
        reward_total=s.reward_total,
        slash_total=s.slash_total,
    )
    assert samples[-1].block_number > samples[0].block_number
    report = evaluate_soak(samples)
    assert not report.passed
    failed = {f.criterion for f in report.findings if not f.passed}
    assert "block-monotonicity" in failed
    assert "finality" in failed


def test_sample_gap_aligned_with_block_stall_limit():
    # A 400s sampling gap exceeds a 300s block-stall limit and must fail
    # sampling-continuity even if caller passes a larger max_sample_gap_seconds.
    samples = _series(gap_at=36 * 3600.0, gap_seconds=340.0)
    report = evaluate_soak(
        samples,
        max_sample_gap_seconds=600.0,
        max_block_stall_seconds=300.0,
    )
    failed = {f.criterion for f in report.findings if not f.passed}
    assert "sampling-continuity" in failed


def test_sample_with_error_marker_fails_integrity():
    samples = _series()
    s = samples[len(samples) // 2]
    samples[len(samples) // 2] = SoakSample(
        timestamp=s.timestamp,
        block_number=s.block_number,
        finalized_number=s.finalized_number,
        peers=s.peers,
        task_epoch=s.task_epoch,
        verified_commitments=s.verified_commitments,
        reward_total=s.reward_total,
        slash_total=s.slash_total,
        error="rpc timeout",
    )
    report = evaluate_soak(samples)
    assert not report.passed
    failed = {f.criterion for f in report.findings if not f.passed}
    assert "sample-integrity" in failed


def test_stalled_finality_fails_gate():
    # Blocks keep being authored but GRANDPA never advances: the lag grows
    # past the limit and the finality criterion fails.
    frozen = [
        SoakSample(
            timestamp=s.timestamp,
            block_number=s.block_number,
            finalized_number=100,
            peers=s.peers,
            task_epoch=s.task_epoch,
            verified_commitments=s.verified_commitments,
            reward_total=s.reward_total,
            slash_total=s.slash_total,
        )
        for s in _series()
    ]
    report = evaluate_soak(frozen)
    failed = {f.criterion for f in report.findings if not f.passed}
    assert failed == {"finality"}
    # ... and can be waived for pre-GRANDPA sample files.
    assert evaluate_soak(frozen, require_finality=False).passed
