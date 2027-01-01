"""Checkpoint loss evaluation (spec 14 data plane). Torch-gated."""

import pytest

torch = pytest.importorskip("torch")

from flchain_fl.da_checkpoint import RoundCheckpoint
from flchain_fl.loss_eval import (
    CheckpointLossEvaluator,
    ValidationSetSpec,
)
from flchain_fl.model_vector import flatten_state


def _demo_spec(num_samples: int = 128, seed: int = 1337) -> ValidationSetSpec:
    return ValidationSetSpec(model="demo", seed=seed, num_samples=num_samples)


def _demo_v2_spec(num_samples: int = 128, seed: int = 1337) -> ValidationSetSpec:
    return ValidationSetSpec(model="demo-v2", seed=seed, num_samples=num_samples)


def _checkpoint(accumulated, round_delta, model="demo") -> RoundCheckpoint:
    return RoundCheckpoint(
        task_id=0,
        epoch=1,
        checkpoint_cid="cid",
        rounds_aggregated=1,
        vector_length=len(accumulated),
        model=model,
        accumulated_delta=accumulated,
        round_delta=round_delta,
    )


def test_validation_set_hash_pins_the_canonical_descriptor():
    digest = _demo_spec().hash()
    assert len(digest) == 32
    assert digest == _demo_spec().hash()  # deterministic
    assert digest != ValidationSetSpec("demo", 1338, 128).hash()
    assert digest != _demo_v2_spec().hash()
    assert digest != ValidationSetSpec("mnist-cnn", 1337, 128).hash()
    assert digest != ValidationSetSpec("demo", 1337, 129).hash()


def test_demo_eval_base_matches_worker_initial_model():
    # The evaluator's deterministic init must be byte-for-byte the worker's
    # (same manual_seed(0) draw sequence, same parameter names/layout) —
    # otherwise the base+delta reconstruction evaluates the wrong model.
    from flchain_fl.worker import build_demo_trainer

    trainer = build_demo_trainer(batch_size=16, max_grad_norm=1.0)
    worker_flat, worker_manifest = flatten_state(trainer.model.state_dict())

    task = CheckpointLossEvaluator(_demo_spec())._eval_task()
    assert task.manifest == worker_manifest
    assert task.base_vector == worker_flat


def test_demo_v2_eval_matches_worker_model_and_validation_contract():
    from flchain_fl.model_zoo import build_trainer

    spec = _demo_v2_spec(num_samples=80, seed=2026)
    trainer = build_trainer("demo-v2", batch_size=16, max_grad_norm=1.0)
    worker_flat, worker_manifest = flatten_state(trainer.model.state_dict())
    task = CheckpointLossEvaluator(spec)._eval_task()

    assert task.manifest == worker_manifest
    assert task.base_vector == worker_flat
    assert task.manifest.total == 256

    # The evaluator derives labels from the same seed-0 ground-truth weight
    # used by worker.build_demo_trainer, while validation examples use the
    # independently pinned validation-set seed.
    torch.manual_seed(0)
    _ = torch.randn(128, 255)
    true_weight = torch.randn(255, 1)
    generator = torch.Generator().manual_seed(spec.seed)
    expected_x = torch.randn(spec.num_samples, 255, generator=generator)
    expected_noise = 0.01 * torch.randn(spec.num_samples, 1, generator=generator)
    expected_y = expected_x @ true_weight + expected_noise
    actual_x = torch.cat([inputs for inputs, _targets in task.batches])
    actual_y = torch.cat([targets for _inputs, targets in task.batches])
    assert torch.equal(actual_x, expected_x)
    assert torch.equal(actual_y, expected_y)


def test_demo_v2_zero_delta_evaluates_to_zero_milli():
    spec = _demo_v2_spec()
    evaluator = CheckpointLossEvaluator(spec)
    total = evaluator._eval_task().manifest.total
    zeros = [0.0] * total
    assert evaluator.evaluate(_checkpoint(zeros, zeros, model="demo-v2")) == (
        0,
        spec.hash(),
    )


def test_zero_delta_evaluates_to_zero_milli():
    spec = _demo_spec()
    evaluator = CheckpointLossEvaluator(spec)
    total = evaluator._eval_task().manifest.total
    result = evaluator.evaluate(_checkpoint([0.0] * total, [0.0] * total))
    assert result == (0, spec.hash())


def test_improving_round_reports_positive_delta():
    evaluator = CheckpointLossEvaluator(_demo_spec())
    task = evaluator._eval_task()
    # Reconstruct the demo ground truth (same draw sequence as the worker),
    # then propose the exact solution: previous = random init, proposed =
    # true weights -> validation loss must drop.
    torch.manual_seed(0)
    _ = torch.randn(128, 8)
    true_weight = torch.randn(8, 1)
    target_flat, target_manifest = flatten_state(
        {"linear.weight": true_weight.T.contiguous(), "linear.bias": torch.zeros(1)}
    )
    assert target_manifest == task.manifest
    accumulated = [
        target_flat[i] - task.base_vector[i] for i in range(task.manifest.total)
    ]
    result = evaluator.evaluate(_checkpoint(accumulated, list(accumulated)))
    assert result is not None
    milli, vset = result
    assert milli > 0
    assert vset == evaluator.spec.hash()


def test_family_mismatch_and_v1_checkpoints_return_none():
    evaluator = CheckpointLossEvaluator(_demo_spec())
    total = evaluator._eval_task().manifest.total
    zeros = [0.0] * total
    assert evaluator.evaluate(_checkpoint(zeros, zeros, model="mnist-cnn")) is None
    v1 = RoundCheckpoint(
        task_id=0, epoch=1, checkpoint_cid="cid", rounds_aggregated=1, vector_length=0
    )
    assert evaluator.evaluate(v1) is None


def test_vector_shorter_than_model_returns_none():
    evaluator = CheckpointLossEvaluator(_demo_spec())
    assert evaluator.evaluate(_checkpoint([0.0], [0.0])) is None


def test_mnist_eval_zero_delta_is_zero():
    spec = ValidationSetSpec(model="mnist-cnn", seed=7, num_samples=64)
    evaluator = CheckpointLossEvaluator(spec)
    total = evaluator._eval_task().manifest.total
    zeros = [0.0] * total
    assert evaluator.evaluate(_checkpoint(zeros, zeros, model="mnist-cnn")) == (
        0,
        spec.hash(),
    )


def test_from_env_gating():
    assert CheckpointLossEvaluator.from_env({}) is None
    evaluator = CheckpointLossEvaluator.from_env(
        {
            "VERIFIER_EVAL_MODEL": "demo",
            "VERIFIER_EVAL_SEED": "5",
            "VERIFIER_EVAL_SAMPLES": "32",
        }
    )
    assert evaluator is not None
    assert evaluator.spec == ValidationSetSpec("demo", 5, 32)


def test_unsupported_family_rejected():
    with pytest.raises(ValueError, match="unsupported eval model family"):
        CheckpointLossEvaluator(ValidationSetSpec("resnet", 0, 16))


# --- lora family (transformers + peft, optional heavy deps) -----------------


@pytest.fixture(scope="module")
def tiny_base(tmp_path_factory):
    """A LOCAL deterministic tiny GPT-2 base (no network dependency)."""
    transformers = pytest.importorskip("transformers")
    pytest.importorskip("peft")
    torch.manual_seed(1234)
    config = transformers.GPT2Config(
        n_layer=1, n_head=2, n_embd=8, vocab_size=64, n_positions=32
    )
    model = transformers.GPT2LMHeadModel(config)
    path = tmp_path_factory.mktemp("lora") / "tiny-gpt2"
    model.save_pretrained(path)
    return str(path)


def _lora_spec(base: str, *, seed: int = 7, num_samples: int = 32, **params):
    merged = {"base": base, **{k: str(v) for k, v in params.items()}}
    return ValidationSetSpec(
        model="lora",
        seed=seed,
        num_samples=num_samples,
        params=tuple(sorted(merged.items())),
    )


def test_lora_hash_pins_the_effective_adapter_config(tiny_base):
    explicit = CheckpointLossEvaluator(_lora_spec(tiny_base, lora_r=4, lora_alpha=8))
    defaulted = CheckpointLossEvaluator(_lora_spec(tiny_base))
    # Defaults are merged into the hashed identity: explicit == defaulted.
    assert explicit.spec.hash() == defaulted.spec.hash()
    different = CheckpointLossEvaluator(_lora_spec(tiny_base, lora_r=8))
    assert different.spec.hash() != explicit.spec.hash()


def test_lora_eval_base_matches_worker_trainer(tiny_base):
    from flchain_fl.model_vector import flatten_trainable_state
    from flchain_fl.model_zoo import build_lora_trainer

    trainer = build_lora_trainer(
        batch_size=4, max_grad_norm=1.0, base_model=tiny_base, lora_r=4, lora_alpha=8
    )
    worker_flat, worker_manifest = flatten_trainable_state(trainer.model)
    task = CheckpointLossEvaluator(_lora_spec(tiny_base))._eval_task()
    assert task.manifest == worker_manifest
    assert task.base_vector == worker_flat


def test_lora_zero_delta_evaluates_to_zero_milli(tiny_base):
    spec = _lora_spec(tiny_base)
    evaluator = CheckpointLossEvaluator(spec)
    total = evaluator._eval_task().manifest.total
    zeros = [0.0] * total
    assert evaluator.evaluate(_checkpoint(zeros, zeros, model="lora")) == (
        0,
        evaluator.spec.hash(),
    )


def test_lora_trained_adapter_reports_positive_delta(tiny_base):
    from flchain_fl.model_vector import flatten_trainable_state
    from flchain_fl.model_zoo import build_lora_trainer

    evaluator = CheckpointLossEvaluator(_lora_spec(tiny_base, num_samples=64))
    task = evaluator._eval_task()
    # The tiny random base starts at ~ln(vocab) loss; the default 5e-4 lr
    # moves it by <1 milli, so train hard enough for a robust signal.
    trainer = build_lora_trainer(
        batch_size=8,
        max_grad_norm=5.0,
        base_model=tiny_base,
        lora_r=4,
        lora_alpha=8,
        learning_rate=0.05,
    )
    trainer.train_steps(150)  # genuinely reduces loss on the synthetic task
    trained_flat, _ = flatten_trainable_state(trainer.model)
    accumulated = [
        trained_flat[i] - task.base_vector[i] for i in range(task.manifest.total)
    ]
    result = evaluator.evaluate(
        _checkpoint(accumulated, list(accumulated), model="lora")
    )
    assert result is not None
    milli, vset = result
    assert milli > 0
    assert vset == evaluator.spec.hash()


def test_end_to_end_verifier_reports_real_loss(tmp_path):
    """Full slice: v2 DA checkpoint published -> verifier fetches through the
    manifest hash chain -> real evaluator -> report_round_loss on-chain."""
    from flchain_fl.chain_client import InMemoryChainClient
    from flchain_fl.da_manifest import build_round_manifest
    from flchain_fl.sketch import aggregate_sketch_hash, wrap_i128
    from flchain_fl.verifier import (
        DAFetcher,
        RoundVerifier,
        participant_root_from_accounts,
    )

    client = InMemoryChainClient()
    client.create_task(0, "aa" * 32)
    client.bond_aggregator()
    client.crank_round(0)
    client.submit_commitment(0, {"epoch": client.get_task_epoch(0), "worker_id": "w1"})
    client.close_commits(0)
    client.finalize_seed(0)
    client.submit_openings(0, [{"value": 3}, {"value": -2}], worker_id="w1")
    client.close_openings(0)
    sketch_hash = aggregate_sketch_hash([wrap_i128(3), wrap_i128(-2)])

    spec = ValidationSetSpec(model="demo", seed=99, num_samples=64)
    evaluator = CheckpointLossEvaluator(spec)
    task = evaluator._eval_task()
    torch.manual_seed(0)
    _ = torch.randn(128, 8)
    true_weight = torch.randn(8, 1)
    target_flat, _manifest = flatten_state(
        {"linear.weight": true_weight.T.contiguous(), "linear.bias": torch.zeros(1)}
    )
    accumulated = [
        target_flat[i] - task.base_vector[i] for i in range(task.manifest.total)
    ]
    state = client.get_round(0)
    checkpoint = RoundCheckpoint(
        task_id=0,
        epoch=1,
        checkpoint_cid="bafy-checkpoint",
        rounds_aggregated=1,
        vector_length=len(accumulated),
        model="demo",
        accumulated_delta=accumulated,
        round_delta=list(accumulated),
    )
    manifest, objects = build_round_manifest(
        task_id=0,
        round_id=int(state["round_id"]),
        attempt=int(state["attempt"]),
        epoch=1,
        transcript_bytes=b'{"transcript":1}',
        checkpoint_bytes=checkpoint.to_canonical_json(),
        checkpoint_cid="bafy-checkpoint",
        replicas=["ipfs"],
    )
    for key, payload in objects.items():
        path = tmp_path / key
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(payload)
    client.propose_aggregate(
        0,
        participant_root=participant_root_from_accounts(["w1"]),
        transcript_root=b"\x02" * 32,
        aggregate_sketch_hash=sketch_hash,
        checkpoint_cid=b"bafy-checkpoint",
        da_manifest_hash=manifest.manifest_hash(),
    )

    verifier = RoundVerifier(
        client,
        0,
        da_fetcher=DAFetcher(base_dir=str(tmp_path)),
        loss_evaluator=evaluator,
    )
    verdict = verifier.run_once()
    assert verdict.approve is True
    round_id = int(verdict.round_id)
    (reported,) = client.round_loss_reports[(0, 0, round_id)].values()
    assert reported > 0  # loss went down: positive milli delta
    assert client.round_loss_validation[(0, 0, round_id)] == spec.hash()


def test_lora_revision_pins_the_hashed_identity(tiny_base):
    # An unpinned spec keeps the pre-revision hash (back-compat); a pinned
    # revision changes the identity so mixed committees fail loudly at the
    # chain's first-report-pins check instead of comparing losses across
    # different base weights.
    unpinned = CheckpointLossEvaluator(_lora_spec(tiny_base))
    pinned = CheckpointLossEvaluator(_lora_spec(tiny_base, revision="abc123"))
    assert pinned.spec.hash() != unpinned.spec.hash()
    assert ("revision", "abc123") in pinned.spec.params
    assert not any(k == "revision" for k, _ in unpinned.spec.params)


def test_from_env_reads_lora_revision(tiny_base):
    env = {
        "VERIFIER_EVAL_MODEL": "lora",
        "VERIFIER_EVAL_LORA_BASE": tiny_base,
        "VERIFIER_EVAL_LORA_REVISION": "deadbeef",
    }
    pinned = CheckpointLossEvaluator.from_env(env)
    assert ("revision", "deadbeef") in pinned.spec.params
    env.pop("VERIFIER_EVAL_LORA_REVISION")
    assert not any(
        k == "revision" for k, _ in CheckpointLossEvaluator.from_env(env).spec.params
    )


def test_lora_local_base_loads_with_revision_set(tiny_base):
    # Local-path bases ignore the revision (it only selects hub snapshots);
    # a pinned spec must still build and evaluate against a local base.
    evaluator = CheckpointLossEvaluator(_lora_spec(tiny_base, revision="v1.0"))
    task = evaluator._eval_task()
    assert task.manifest.total > 0


def test_empty_model_and_short_round_delta_and_overflow_return_none(monkeypatch):
    evaluator = CheckpointLossEvaluator(_demo_spec())
    total = evaluator._eval_task().manifest.total
    zeros = [0.0] * total

    # Empty / whitespace model must be rejected instead of bypassing family check.
    assert evaluator.evaluate(_checkpoint(zeros, zeros, model="")) is None
    assert evaluator.evaluate(_checkpoint(zeros, zeros, model="   ")) is None

    # Short round_delta must return None instead of IndexError.
    assert evaluator.evaluate(_checkpoint(zeros, [0.0])) is None

    # Huge finite loss difference that overflows * 1000.0 must return None.
    losses = iter([1e308, -1e308])
    monkeypatch.setattr(evaluator, "_mean_loss", lambda _t, _v: next(losses))
    assert evaluator.evaluate(_checkpoint(zeros, zeros, model="demo")) is None


def test_num_samples_rejects_bool_nonpositive_and_unbounded():
    for bad in (True, False, 0, -5, 1_000_000):
        with pytest.raises(ValueError, match="num_samples"):
            CheckpointLossEvaluator(ValidationSetSpec("demo", 1337, bad))
    with pytest.raises(ValueError, match="seed"):
        CheckpointLossEvaluator(ValidationSetSpec("demo", True, 16))


def test_lora_eval_zeroes_config_dropout(tiny_base):
    from flchain_fl.model_zoo import assert_no_active_dropout

    evaluator = CheckpointLossEvaluator(_lora_spec(tiny_base))
    task = evaluator._eval_task()
    assert_no_active_dropout(task.model)
