"""Controls for the experiment adapters, not a certification of PoTT security."""

from __future__ import annotations

import copy
import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

from . import fixtures as f
from .run import digest, validate_records, verify_baseline


@pytest.fixture
def config():
    value = json.loads(Path(__file__).with_name("config.json").read_text())
    # Small profile for adapter tests only; measured campaigns use unchanged config.
    value.update(k=4, batch_size=2)
    return value


@pytest.fixture
def trained(config, tmp_path):
    trainer, session, recorder = f.prepare(config, 500, tmp_path)
    trainer.train_steps(config["k"])
    chain = f.commit_context(config, 500, session, recorder, trainer)
    profile = f.cal._runtime_profile(
        trainer,
        model_name=config["model"],
        batch_size=config["batch_size"],
        max_grad_norm=config["max_grad_norm"],
        scale_log2=config["scale_log2"],
    )
    return trainer, session, recorder, chain, f.cal.runtime_profile_fingerprint(profile)


def test_round_codec_replays_exactly(config, trained):
    _, session, _, chain, fingerprint = trained
    reveal = f.reveal(session, chain, 500, [0, 1, 2])
    result = f.audit(
        config, chain, f.decode_reveal(f.encode_reveal(reveal)), [0, 1, 2], fingerprint
    )
    assert result.verdict.value == "pass"
    assert result.steps_reexecuted == 3 and result.max_deviation == 0


def test_saved_trial_replays_with_committed_update(config, tmp_path):
    # Use fresh processes as the campaign does. PyTorch configures its thread
    # pools only once per process.
    config_path = tmp_path / "config.json"
    config_path.write_text(json.dumps(config))

    def cli(module, *args):
        return json.loads(
            subprocess.check_output(
                [sys.executable, "-m", f"experiments.audit_campaign.{module}", *args],
                cwd=f.ROOT,
                env={**os.environ, **config["numeric_environment"]},
                text=True,
                timeout=180,
            )
        )

    row = cli(
        "run",
        "--phase",
        "e0",
        "--trial",
        "500",
        "--config",
        config_path,
        "--output",
        tmp_path,
    )
    assert row["verdict"] == "PASS", row
    path = tmp_path / row["artifact_name"]
    context = f.cal.read_json_artifact(path)["chain_context"]
    assert len(bytes.fromhex(context["update_root"])) == 32
    assert context["vector_len"] > 0
    assert context["audit_beacon"] == f.seed_for(config, 500, "audit-beacon").hex()
    result = cli("replay", path)
    assert result["verdict"] == row["verdict"]
    assert result["reason"] == row["reason"]
    assert result["max_deviation"] == row["max_deviation"]
    assert result["steps_reexecuted"] == config["m"]


@pytest.mark.parametrize(
    "case",
    [
        "wrong_api_scope",
        "missing_reveal",
        "reexecutor_exception",
        "nonfinite_reexecutor",
        "incompatible_profile",
    ],
)
def test_infrastructure_faults_abstain(config, trained, case):
    _, session, _, chain, fingerprint = trained
    result = f.audit(
        config,
        chain,
        f.reveal(session, chain, 500, [0, 1, 2]),
        [0, 1, 2],
        fingerprint,
        case,
    )
    assert result.verdict.value == "inconclusive"


def test_zero_skip_adapter_matches_whole_training(config, trained, tmp_path):
    original, _, original_recorder, _, _ = trained
    trainer, _, recorder = f.prepare(config, 500, tmp_path / "paired")
    f.train_with_skips(trainer, recorder, config["k"], [])
    assert f.LocalTrainer.flatten_parameters(
        trainer.model
    ) == f.LocalTrainer.flatten_parameters(original.model)
    assert recorder.transcript.leaves == original_recorder.transcript.leaves


def test_skip_really_avoids_forward_backward_optimizer_and_is_detected(
    config, tmp_path
):
    trainer, session, recorder = f.prepare(config, 500, tmp_path)
    counts = {"forward": 0, "backward": 0, "optimizer": 0}

    def forward_hook(*_args):
        counts["forward"] += 1

    handle = trainer.model.register_forward_hook(forward_hook)
    first = next(trainer.model.parameters())

    def backward_hook(gradient):
        counts["backward"] += 1
        return gradient

    grad_handle = first.register_hook(backward_hook)
    original_step = trainer.optimizer.step

    def count_step(*args, **kwargs):
        counts["optimizer"] += 1
        return original_step(*args, **kwargs)

    trainer.optimizer.step = count_step
    f.train_with_skips(trainer, recorder, config["k"], [0])
    handle.remove()
    grad_handle.remove()
    assert counts == {"forward": 3, "backward": 3, "optimizer": 3}
    chain = f.commit_context(config, 500, session, recorder, trainer)
    profile = f.cal._runtime_profile(
        trainer,
        model_name=config["model"],
        batch_size=config["batch_size"],
        max_grad_norm=config["max_grad_norm"],
        scale_log2=config["scale_log2"],
    )
    result = f.audit(
        config,
        chain,
        f.reveal(session, chain, 500, [0, 1, 2]),
        [0, 1, 2],
        f.cal.runtime_profile_fingerprint(profile),
    )
    assert result.verdict.value == "fail"
    assert "reexecution_mismatch" in [finding.kind for finding in result.findings]


@pytest.mark.parametrize("optimizer", [False, True])
def test_splice_is_really_discontinuous_and_has_valid_merkle_paths(
    config, trained, optimizer
):
    _, session, recorder, chain, _ = trained
    before = session._states.load(1, 500, 0)
    f.splice(config, session, recorder, chain, 500, optimizer=optimizer)
    reveal = f.reveal(session, chain, 500, [0, 1, 2])
    if optimizer:
        assert before[1]["optimizer_before"] != reveal["steps"][1]["optimizer_before"]
    else:
        assert reveal["steps"][0]["state_after"] != reveal["steps"][1]["state_before"]
    from flchain_fl.pott import (
        optimizer_state_hash,
        state_hash,
        transcript_leaf,
        verify_merkle_path,
    )

    version = reveal["hyper_params"]["pott_version"]
    for entry in reveal["steps"]:
        leaf = transcript_leaf(
            entry["index"],
            state_hash(entry["state_before"], version=version),
            optimizer_state_hash(entry["optimizer_before"], version=version),
            state_hash(entry["state_after"], version=version),
            entry["grad_norm_quantized"],
        )
        assert verify_merkle_path(
            leaf,
            entry["index"],
            [bytes.fromhex(x) for x in entry["leaf_path"]],
            chain.metadata["transcript_root"],
        )


# The measured v1 campaign ran against the locked `aeb4faa` baseline, where
# the next two contracts were strict expected failures. ADR 0042 (reveal v2)
# closes them at the auditor API; that is a code-level regression only, not
# the dev-chain/admission closure docs/research/audit_binding_followup.md asks
# for, and it does not re-grade the archived L0 results.
@pytest.mark.parametrize("audited", [[0, 1, 2], [0, 2, 3]], ids=["adjacent", "gap"])
@pytest.mark.parametrize("optimizer", [False, True])
def test_security_contract_rejects_spliced_trajectory(
    config, trained, optimizer, audited
):
    trainer, session, recorder, chain, fingerprint = trained
    f.splice(config, session, recorder, chain, 500, optimizer=optimizer)
    result = f.audit(
        config,
        chain,
        f.reveal(session, chain, 500, audited),
        audited,
        fingerprint,
    )
    assert result.verdict.value == "fail"
    assert "trajectory_discontinuity" in [finding.kind for finding in result.findings]


@pytest.mark.parametrize(
    "case", ["wrong_task_label", "wrong_epoch_label", "wrong_shard_label"]
)
def test_security_contract_rejects_mislabelled_reveal(config, trained, case):
    _, session, _, chain, fingerprint = trained
    result = f.audit(
        config,
        chain,
        f.reveal(session, chain, 500, [0, 1, 2]),
        [0, 1, 2],
        fingerprint,
        case,
    )
    assert result.verdict.value == "fail"
    assert [finding.kind for finding in result.findings] == ["reveal_context_mismatch"]


def test_security_contract_rejects_replay_into_a_new_epoch(config, trained):
    # ADR 0043: the reveal opens the seed's beacon, so an old round's seed no
    # longer derives for the relabelled epoch.
    _, session, _, chain, fingerprint = trained
    result = f.audit(
        config,
        chain,
        f.reveal(session, chain, 500, [0, 1, 2]),
        [0, 1, 2],
        fingerprint,
        "replay_new_epoch",
    )
    assert result.verdict.value == "fail"
    assert [finding.kind for finding in result.findings] == ["round_seed_mismatch"]


def test_security_contract_rejects_final_update_mismatch(config, trained):
    # ADR 0045: the committed update is opened at beacon-selected coordinates
    # and compared with the trajectory's own start/final states.
    _, session, _, chain, fingerprint = trained
    result = f.audit(
        config,
        chain,
        f.reveal(session, chain, 500, [0, 1, 2]),
        [0, 1, 2],
        fingerprint,
        "final_update_mismatch",
    )
    assert result.verdict.value == "fail"
    assert [finding.kind for finding in result.findings] == ["update_binding_mismatch"]


# Optimizer-state continuity (ADR 0049, PoTT v3). A leaf binds the optimizer
# state BEFORE its step; v3 additionally pins the round's starting state to
# empty and makes the reveal open each audited step's successor state, which
# the auditor compares with the re-executed one. Neither forgery saves compute
# -- every step is a real forward/backward on the committed batch -- but each
# moves the trajectory to an attacker-chosen place, so they are a poisoning /
# steering channel, not free-riding. The controls below prove each forgery is
# genuine; the contracts after them were strict xfails before v3.


def _committed(config, trainer, session, recorder, round_id=500):
    chain = f.commit_context(config, round_id, session, recorder, trainer)
    profile = f.cal._runtime_profile(
        trainer,
        model_name=config["model"],
        batch_size=config["batch_size"],
        max_grad_norm=config["max_grad_norm"],
        scale_log2=config["scale_log2"],
    )
    return chain, f.cal.runtime_profile_fingerprint(profile)


def _final_drift(trained, trainer):
    honest = f.LocalTrainer.flatten_parameters(trained[0].model)
    forged = f.LocalTrainer.flatten_parameters(trainer.model)
    return max(abs(a - b) for a, b in zip(honest, forged, strict=True))


@pytest.fixture
def forged_momentum(config, tmp_path):
    trainer, session, recorder = f.prepare(config, 500, tmp_path / "forged")
    f.train_with_forged_momentum(trainer, recorder, config["k"])
    chain, fingerprint = _committed(config, trainer, session, recorder)
    return trainer, session, recorder, chain, fingerprint


@pytest.fixture
def injected_o0(config, tmp_path):
    trainer, session, recorder = f.prepare(config, 500, tmp_path / "injected")
    f.train_with_injected_initial_momentum(trainer, config["k"], value=0.05)
    chain, fingerprint = _committed(config, trainer, session, recorder)
    return trainer, session, recorder, chain, fingerprint


def test_forged_momentum_really_steers_every_step(config, trained, forged_momentum):
    trainer, session, recorder, chain, _ = forged_momentum
    states = session._states.load(chain.task_id, 500, chain.shard_index)
    hyper = recorder.transcript.hyper_params
    for index in range(1, config["k"]):
        entry = states[index]
        assert entry["state_before"] == states[index - 1]["state_after"]
        batch = [
            session._records[i]
            for i in recorder.transcript.steps[index]["batch_indices"]
        ]
        # Same state, same batch, no optimizer state: the plain gradient step.
        plain = f.reexecutor(config).step(
            state_before=entry["state_before"],
            optimizer_before=[],
            batch=batch,
            hyper_params=hyper,
        )
        drift = [a - p for a, p in zip(entry["state_after"], plain, strict=True)]
        assert max(abs(d - f.STEER_PER_STEP) for d in drift) < 1e-6
    assert _final_drift(trained, trainer) > 10 * config["epsilon"]


def test_injected_initial_momentum_really_shifts_the_trajectory(
    config, trained, injected_o0
):
    trainer, session, _, chain, _ = injected_o0
    states = session._states.load(chain.task_id, 500, chain.shard_index)
    assert any(v != 0.0 for v in states[0]["optimizer_before"])
    for index in range(1, config["k"]):
        assert states[index]["state_before"] == states[index - 1]["state_after"]
    assert _final_drift(trained, trainer) > 10 * config["epsilon"]


@pytest.mark.parametrize("audited", [[0, 1, 2], [0, 2, 3]], ids=["adjacent", "gap"])
def test_security_contract_rejects_forged_momentum(config, forged_momentum, audited):
    _, session, _, chain, fingerprint = forged_momentum
    result = f.audit(
        config, chain, f.reveal(session, chain, 500, audited), audited, fingerprint
    )
    assert result.verdict.value == "fail"
    # Step 0 is honest; its successor state is the forged buffer of step 1.
    assert {
        (finding.kind, finding.step) for finding in result.findings
    } >= {("optimizer_state_mismatch", 0)}


@pytest.mark.parametrize("audited", [[0, 1, 2], [0, 2, 3]], ids=["adjacent", "gap"])
def test_security_contract_rejects_injected_initial_momentum(
    config, injected_o0, audited
):
    _, session, _, chain, fingerprint = injected_o0
    result = f.audit(
        config, chain, f.reveal(session, chain, 500, audited), audited, fingerprint
    )
    assert result.verdict.value == "fail"
    assert ("optimizer_state_not_reset", 0) in {
        (finding.kind, finding.step) for finding in result.findings
    }


def test_duplicate_missing_and_policy_mix_cannot_be_summarized(config):
    row = {
        "round_id": 1,
        "attack_type": "honest",
        "config_sha256": digest(config),
        "source_sha": config["source_sha"],
        "verdict": "PASS",
    }
    validate_records([row], [(1, "honest")], config)
    for rows in [
        [row, row],
        [],
        [dict(row, config_sha256="00" * 32)],
        [dict(row, source_sha="bad")],
        [dict(row, verdict=True)],
    ]:
        with pytest.raises(ValueError):
            validate_records(copy.deepcopy(rows), [(1, "honest")], config)


def test_committed_overlay_is_allowed_but_core_changes_are_rejected(tmp_path):
    def git(*args):
        return subprocess.check_output(
            [
                "git",
                "-c",
                "user.name=Campaign test",
                "-c",
                "user.email=campaign@example.invalid",
                *args,
            ],
            cwd=tmp_path,
            text=True,
            stderr=subprocess.DEVNULL,
        ).strip()

    git("init", "-q")
    (tmp_path / "fl").mkdir()
    core = tmp_path / "fl" / "auditor.py"
    core.write_text("baseline\n")
    git("add", ".")
    git("commit", "-qm", "baseline")
    baseline = git("rev-parse", "HEAD")
    (tmp_path / "experiment.txt").write_text("research overlay\n")
    git("add", ".")
    git("commit", "-qm", "research overlay")
    assert verify_baseline(baseline, tmp_path) == git("rev-parse", "HEAD")
    core.write_text("changed auditor\n")
    with pytest.raises(subprocess.CalledProcessError):
        verify_baseline(baseline, tmp_path)
