import pytest

torch = pytest.importorskip("torch")
from flchain_fl.pretraining import (
    LMConfig,
    ByteBatches,
    build_pretrainer,
    evaluate,
    save_checkpoint,
    load_checkpoint,
)
from flchain_fl.model_zoo import build_trainer
from flchain_fl import model_registry


@pytest.fixture
def corpus(tmp_path):
    path = tmp_path / "train.txt"
    path.write_text("abcd" * 128, encoding="utf-8")
    return str(path)


def small(path):
    return build_pretrainer(
        path, batch_size=2, config=LMConfig(context=8, width=16, heads=2, layers=1)
    )


def test_shift_and_causality(corpus):
    data = ByteBatches(corpus, 8, 2)
    row = data.record(0)
    assert torch.equal(row["input_ids"][1:], row["labels"][:-1])
    model = small(corpus).model.eval()
    x = torch.tensor([[1, 2, 3, 4]])
    changed = x.clone()
    changed[0, 3] = 99
    with torch.no_grad():
        assert torch.equal(model(x)[:, :3], model(changed)[:, :3])


def test_real_text_training_reduces_loss(corpus):
    trainer = small(corpus)
    initial = evaluate(trainer, corpus)["loss"]
    original = {k: v.clone() for k, v in trainer.model.state_dict().items()}
    assert trainer.train_steps(25).num_steps == 25
    assert evaluate(trainer, corpus)["loss"] < initial
    assert all(p.requires_grad for p in trainer.model.parameters())
    assert any(
        not torch.equal(v, original[k]) for k, v in trainer.model.state_dict().items()
    )


def test_resume_matches_uninterrupted_training(corpus, tmp_path):
    full = small(corpus)
    full.train_steps(7)
    split = small(corpus)
    split.train_steps(3)
    checkpoint = str(tmp_path / "model.pt")
    save_checkpoint(split, checkpoint, 3)
    resumed = small(corpus)
    assert load_checkpoint(resumed, checkpoint) == 3
    resumed.train_steps(4)
    for key, value in full.model.state_dict().items():
        assert torch.equal(value, resumed.model.state_dict()[key])
    assert full.data_loader.cursor == resumed.data_loader.cursor
    other = tmp_path / "other.txt"
    other.write_text("different corpus" * 20)
    with pytest.raises(ValueError, match="mismatch"):
        load_checkpoint(small(str(other)), checkpoint)


def test_invalid_data_and_config(tmp_path):
    with pytest.raises(ValueError):
        LMConfig(width=15, heads=2)
    empty = tmp_path / "empty"
    empty.write_text("")
    with pytest.raises(ValueError, match="at least"):
        small(str(empty))


def test_registry_and_nonlocal_gates(corpus, monkeypatch):
    monkeypatch.setattr(model_registry, "_FACTORIES", {})
    monkeypatch.setenv("FLCHAIN_DEPLOYMENT_MODE", "local")
    model_registry.register_trainer("custom-text", lambda **kwargs: small(corpus))
    assert build_trainer("custom-text", batch_size=2, max_grad_norm=1).model is not None
    for name in ("demo", "custom-text"):
        with pytest.raises(ValueError):
            model_registry.register_trainer(name, lambda **kwargs: small(corpus))
    monkeypatch.setenv("FLCHAIN_TRAIN_TEXT", corpus)
    assert build_trainer("byte-lm", batch_size=2, max_grad_norm=1).model is not None
    for mode in ("production", "devnet", "typo"):
        monkeypatch.setenv("FLCHAIN_DEPLOYMENT_MODE", mode)
        for name in ("custom-text", "byte-lm"):
            with pytest.raises(ValueError):
                build_trainer(name, batch_size=2, max_grad_norm=1)


def test_pretraining_updates_use_existing_vector_layout(corpus):
    from flchain_fl.model_vector import flatten_state, apply_mean_delta

    a, b = small(corpus), small(corpus)
    original = {k: v.clone() for k, v in a.model.state_dict().items()}
    base, manifest = flatten_state(original)
    a.train_steps(1)
    b.train_steps(2)
    va, ma = flatten_state(a.model.state_dict())
    vb, mb = flatten_state(b.model.state_dict())
    assert ma == mb == manifest
    delta = [(x + y) / 2 - z for x, y, z in zip(va, vb, base, strict=True)]
    merged = apply_mean_delta(original, delta, manifest)
    restored = {
        k: torch.tensor(v).reshape(original[k].shape) for k, v in merged.items()
    }
    a.model.load_state_dict(restored, strict=True)
    for key, tensor in a.model.state_dict().items():
        assert torch.isfinite(tensor).all(), key
    assert evaluate(a, corpus)["loss"] > 0


def test_pretrainer_runtime_profile_validates_byte_lm_identity(corpus):
    from flchain_fl.runtime_profile import (
        build_runtime_profile,
        runtime_profile_fingerprint,
        validate_runtime_profile,
    )

    trainer = small(corpus)
    profile = build_runtime_profile(
        trainer,
        model_name="byte-lm",
        batch_size=2,
        max_grad_norm=1.0,
        scale_log2=16,
    )
    validate_runtime_profile(profile)
    assert len(runtime_profile_fingerprint(profile)) == 64

    bad = dict(profile, model_identity={**profile["model_identity"], "heads": 0})
    with pytest.raises(ValueError, match="heads"):
        validate_runtime_profile(bad)


def test_save_checkpoint_fsyncs_unique_temp_file_and_evaluate_guards_exp_overflow(
    corpus, tmp_path, monkeypatch
):
    import math
    import os

    trainer = small(corpus)
    fsync_calls = []
    real_fsync = os.fsync
    monkeypatch.setattr(os, "fsync", lambda fd: (fsync_calls.append(fd), real_fsync(fd))[1])

    ckpt = tmp_path / "ckpt.pt"
    save_checkpoint(trainer, str(ckpt), 1)
    assert ckpt.exists()
    assert len(fsync_calls) == 1
    assert list(tmp_path.glob("*.tmp")) == []

    # Guard math.exp(loss) overflow when loss is huge.
    trainer.loss_fn = lambda out, _batch: torch.tensor(1000.0)
    metrics = evaluate(trainer, corpus)
    assert metrics["loss"] == pytest.approx(1000.0)
    assert math.isinf(metrics["byte_perplexity"]) and metrics["byte_perplexity"] > 0
