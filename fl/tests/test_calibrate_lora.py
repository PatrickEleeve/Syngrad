"""LoRA calibration harness: explicit base, zero dropout, base bound into
the runtime fingerprint.

The hub is unreachable from CI containers, so every test builds a tiny GPT-2
base locally and stages it in a temporary directory, the same way a
calibration VM stages a baked or GCS-copied base.
"""

from __future__ import annotations

import json
import os
import sys

import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "..", "scripts"))

import calibrate_audit_epsilon as cal  # noqa: E402

torch = pytest.importorskip("torch")
transformers = pytest.importorskip("transformers")
pytest.importorskip("peft")

from flchain_fl.model_zoo import (  # noqa: E402
    assert_no_active_dropout,
    build_lora_trainer,
)
from flchain_fl.runtime_profile import (  # noqa: E402
    build_runtime_profile,
    runtime_profile_fingerprint,
    validate_runtime_profile,
)


def _stage_tiny_gpt2(path, *, seed: int = 0) -> str:
    # GPT2Config keeps its 0.1 attn/resid/embd dropout defaults on purpose:
    # the trainer, not the staged snapshot, must turn dropout off.
    config = transformers.GPT2Config(
        vocab_size=64, n_positions=32, n_embd=16, n_layer=1, n_head=2
    )
    assert config.attn_pdrop == 0.1
    torch.manual_seed(seed)
    transformers.GPT2LMHeadModel(config).save_pretrained(str(path))
    return str(path)


@pytest.fixture(autouse=True)
def _fresh_templates():
    cal._LORA_BASES.clear()
    yield
    cal._LORA_BASES.clear()


@pytest.fixture
def base(tmp_path):
    return cal.LoraBase(source=_stage_tiny_gpt2(tmp_path / "base"))


def _emit(lora_base, **overrides):
    kwargs = dict(
        model_name="lora",
        rounds=2,
        steps=3,
        batch_size=4,
        max_grad_norm=10.0,
        scale_log2=16,
        campaign_id="lora-test",
        phase="calibration",
        host_id="worker-a",
        lora_base=lora_base,
    )
    kwargs.update(overrides)
    return cal.emit(**kwargs)


def test_trainer_zeroes_every_dropout_of_a_gpt2_base(base):
    trainer = build_lora_trainer(
        batch_size=4, max_grad_norm=10.0, base_model=base.source
    )
    config = trainer.model.config
    assert config.attn_pdrop == config.resid_pdrop == config.embd_pdrop == 0.0
    dropouts = [
        module
        for module in trainer.model.modules()
        if isinstance(module, torch.nn.Dropout)
    ]
    assert dropouts and all(module.p == 0.0 for module in dropouts)
    assert type(trainer.optimizer).__name__ == "SGD"


def test_active_dropout_is_refused_at_build_time(base):
    trainer = build_lora_trainer(
        batch_size=4, max_grad_norm=10.0, base_model=base.source
    )
    trainer.model.base_model.model.transformer.drop.p = 0.1
    with pytest.raises(ValueError, match="active dropout"):
        assert_no_active_dropout(trainer.model)


def test_lora_round_trip_replays_exactly_and_binds_the_base(base):
    bundle = _emit(base)
    cal.validate_bundle(bundle)
    identity = bundle["runtime_profile"]["model_identity"]
    assert identity["family"] == "lora"
    assert identity["lora_dropout"] == 0.0
    assert identity["target_modules"] == sorted(identity["target_modules"])
    # The host-local staging path never reaches an artifact.
    assert base.source not in json.dumps(bundle)

    report = cal.build_audit_report(
        json.loads(json.dumps(bundle)),
        audit_host_id="verifier-b",
        margin=8.0,
        evaluation_epsilon=None,
        confidence=0.95,
        max_fp=0.001,
        lora_base=base,
    )
    assert report["runtime_compatible"] is True
    assert report["calibration_selection"]["max"] == 0.0


def test_same_weights_at_another_path_share_one_fingerprint(base, tmp_path):
    elsewhere = cal.LoraBase(source=_stage_tiny_gpt2(tmp_path / "copy"))
    first = _emit(base)["model_runtime_fingerprint"]
    cal._LORA_BASES.clear()
    assert _emit(elsewhere)["model_runtime_fingerprint"] == first


def test_different_base_weights_change_the_fingerprint_and_fail_replay(
    base, tmp_path
):
    other = cal.LoraBase(source=_stage_tiny_gpt2(tmp_path / "other", seed=1))
    bundle = _emit(base)
    other_bundle = _emit(other)
    assert (
        bundle["runtime_profile"]["model_identity"]["base_weights_sha256"]
        != other_bundle["runtime_profile"]["model_identity"]["base_weights_sha256"]
    )
    assert bundle["model_runtime_fingerprint"] != other_bundle[
        "model_runtime_fingerprint"
    ]

    report = cal.build_audit_report(
        json.loads(json.dumps(bundle)),
        audit_host_id="verifier-b",
        margin=8.0,
        evaluation_epsilon=None,
        confidence=0.95,
        max_fp=0.001,
        lora_base=other,
    )
    assert report["runtime_compatible"] is False


def test_staged_copy_must_match_the_expected_weights_hash(base):
    good = _emit(base)["runtime_profile"]["model_identity"]["base_weights_sha256"]
    cal._LORA_BASES.clear()
    pinned = cal.LoraBase(source=base.source, expected_weights_sha256=good)
    assert _emit(pinned)["runtime_profile"]["model_identity"][
        "base_weights_sha256"
    ] == good

    wrong = cal.LoraBase(source=base.source, expected_weights_sha256="0" * 64)
    with pytest.raises(ValueError, match="does not match --lora-base-sha256"):
        _emit(wrong)


@pytest.mark.parametrize("revision", [None, "main", "v1.0", "ABCDEF" * 6 + "0123"])
def test_hub_base_needs_a_commit_hash(revision):
    spec = cal.LoraBase(source="Qwen/Qwen2.5-0.5B", revision=revision)
    with pytest.raises(ValueError, match="40-hex commit hash"):
        spec.validate()


def test_hub_base_with_a_commit_hash_is_accepted():
    cal.LoraBase(source="Qwen/Qwen2.5-0.5B", revision="0" * 40).validate()


def test_lora_needs_an_explicit_base_and_other_models_refuse_one(
    base, monkeypatch
):
    # The worker's environment variable is never a calibration input.
    monkeypatch.setenv("FLCHAIN_LORA_BASE", base.source)
    with pytest.raises(ValueError, match="requires --lora-base"):
        cal.build("lora", 4, 10.0)
    with pytest.raises(ValueError, match="does not apply"):
        cal.build("demo", 4, 10.0, lora_base=base)


def test_built_copies_do_not_share_training_state(base):
    first = cal.build("lora", 4, 10.0, lora_base=base)
    second = cal.build("lora", 4, 10.0, lora_base=base)
    first.train_steps(2)
    trained = dict(first.model.named_parameters())
    fresh = dict(second.model.named_parameters())
    assert any(
        not torch.equal(trained[name], fresh[name])
        for name in trained
        if trained[name].requires_grad
    )


def test_runtime_profile_requires_identity_only_for_lora(base):
    trainer = cal.build("lora", 4, 10.0, lora_base=base)
    profile = build_runtime_profile(
        trainer, model_name="lora", batch_size=4, max_grad_norm=10.0, scale_log2=16
    )
    runtime_profile_fingerprint(profile)

    missing = dict(profile)
    del missing["model_identity"]
    with pytest.raises(ValueError, match="bind its base model identity"):
        validate_runtime_profile(missing)

    bad_hash = json.loads(json.dumps(profile))
    bad_hash["model_identity"]["base_weights_sha256"] = "nope"
    with pytest.raises(ValueError, match="base_weights_sha256"):
        validate_runtime_profile(bad_hash)

    dropout = json.loads(json.dumps(profile))
    dropout["model_identity"]["lora_dropout"] = 0.1
    with pytest.raises(ValueError, match="lora_dropout"):
        validate_runtime_profile(dropout)

    stray = json.loads(json.dumps(profile))
    stray["model"] = "mnist-cnn"
    with pytest.raises(ValueError, match="only the lora family"):
        validate_runtime_profile(stray)


def test_worker_registry_builds_lora_from_an_explicit_base(base):
    from flchain_fl.model_zoo import build_trainer

    trainer = build_trainer(
        "lora", batch_size=4, max_grad_norm=10.0, lora_base=base.source
    )
    assert trainer.model_identity["family"] == "lora"
