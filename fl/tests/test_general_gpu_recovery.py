import signal

import pytest

from flchain_fl import general_lm_checkpoint
from flchain_fl.compute_general_gpu import run_gpu_attempt


def test_failed_gpu_rank_restarts_from_durable_midpoint(tmp_path, monkeypatch):
    spec = {"steps": 50}
    checkpoint = tmp_path / "interrupted" / "step-00000025"
    calls = []
    alarms = []
    monkeypatch.setattr(signal, "alarm", alarms.append)

    def read_snapshot(path, observed_spec):
        assert (path, observed_spec) == (checkpoint, spec)
        assert path.is_dir()
        return {"version": 2, "step": 25}

    def run(spec, model, tokens, output, *, resume=None, stop_after=None, **kwargs):
        calls.append((output, resume))
        output.mkdir()
        if stop_after:
            checkpoint.mkdir()
        elif output.name.endswith("-0"):
            raise ConnectionError("rank lost its data link")
        else:
            (output / "checkpoint.json").write_text("{}")
            (output / "result.json").write_text("{}")

    monkeypatch.setattr(general_lm_checkpoint, "read_snapshot", read_snapshot)
    with pytest.raises(ConnectionError):
        run_gpu_attempt(
            spec,
            tmp_path,
            tmp_path,
            run,
            mode="resume",
            restart_count=0,
            first_continuation_seconds=90,
        )
    assert not (tmp_path / "training").exists()
    run_gpu_attempt(
        spec,
        tmp_path,
        tmp_path,
        run,
        mode="resume",
        restart_count=1,
        first_continuation_seconds=90,
    )
    assert alarms == [90, 0]
    assert calls == [
        (tmp_path / "interrupted", None),
        (tmp_path / ".training-attempt-0", checkpoint),
        (tmp_path / ".training-attempt-1", checkpoint),
    ]
    assert (tmp_path / "training" / "result.json").is_file()


@pytest.mark.parametrize(
    "manifest", [None, {"version": 1, "step": 25}, {"version": 2, "step": 24}]
)
def test_gpu_rank_restart_refuses_incomplete_or_wrong_checkpoint(
    tmp_path, monkeypatch, manifest
):
    def read_snapshot(path, spec):
        if manifest is None:
            raise ValueError("snapshot missing")
        return manifest

    def run(*args, **kwargs):
        pytest.fail("invalid checkpoint must not run training")

    monkeypatch.setattr(general_lm_checkpoint, "read_snapshot", read_snapshot)
    with pytest.raises(ValueError, match="snapshot missing|midpoint checkpoint"):
        run_gpu_attempt(
            {"steps": 50}, tmp_path, tmp_path, run, mode="resume", restart_count=1
        )
    assert not (tmp_path / "training").exists()
