"""Tests for LocalTrainer in flchain_fl.trainer."""

import pytest

torch = pytest.importorskip("torch")
nn = torch.nn

from flchain_fl.trainer import LocalTrainer, TrainerConfig, TrainResult


def _make_linear_problem(in_features=4, out_features=1, num_samples=64, batch_size=8):
    """Create a simple linear regression problem with a known learnable pattern."""
    torch.manual_seed(0)

    # True weight: y = X @ w_true + noise
    w_true = torch.randn(in_features, out_features)
    x = torch.randn(num_samples, in_features)
    y = x @ w_true + 0.01 * torch.randn(num_samples, out_features)

    class _SimpleLoader:
        def __init__(self, x, y, bs):
            self.x = x
            self.y = y
            self.bs = bs

        def __iter__(self):
            for i in range(0, len(self.x), self.bs):
                yield {
                    "input": self.x[i : i + self.bs],
                    "target": self.y[i : i + self.bs],
                }

    loader = _SimpleLoader(x, y, batch_size)

    def loss_fn(output, batch):
        return nn.functional.mse_loss(output, batch["target"])

    class _ForwardModel(nn.Module):
        """Wraps nn.Linear so forward takes the dict batch."""

        def __init__(self, linear):
            super().__init__()
            self.linear = linear

        def forward(self, **kwargs):
            return self.linear(kwargs["input"])

    model = nn.Linear(in_features, out_features)
    wrapped = _ForwardModel(model)
    optimizer = torch.optim.SGD(wrapped.parameters(), lr=0.01)
    return wrapped, optimizer, loader, loss_fn


class TestTrainBasicModel:
    """Train a simple model and verify loss decreases."""

    def test_train_basic_model(self):
        model, optimizer, loader, loss_fn = _make_linear_problem()
        trainer = LocalTrainer(
            model=model,
            optimizer=optimizer,
            data_loader=loader,
            loss_fn=loss_fn,
        )

        result_few = trainer.train_steps(5)
        assert isinstance(result_few, TrainResult)
        assert result_few.num_steps == 5
        assert result_few.num_samples > 0
        assert result_few.loss > 0.0

    def test_loss_decreases_with_training(self):
        model, optimizer, loader, loss_fn = _make_linear_problem(
            num_samples=128, batch_size=16
        )
        trainer = LocalTrainer(
            model=model,
            optimizer=optimizer,
            data_loader=loader,
            loss_fn=loss_fn,
        )

        # Measure loss at step 1 vs step 200 (cumulative).
        result_early = trainer.train_steps(1)
        early_loss = result_early.loss

        result_later = trainer.train_steps(200)
        later_loss = result_later.loss

        # After 201 total steps on a learnable regression, loss must decrease.
        assert later_loss < early_loss, (
            f"Expected loss to decrease: early={early_loss:.4f}, later={later_loss:.4f}"
        )

    def test_zero_steps_returns_zero_result(self):
        model, optimizer, loader, loss_fn = _make_linear_problem()
        trainer = LocalTrainer(
            model=model, optimizer=optimizer, data_loader=loader, loss_fn=loss_fn
        )
        result = trainer.train_steps(0)
        assert result.num_steps == 0
        assert result.num_samples == 0
        assert result.gradient_norm == 0.0


class TestGradientNormComputation:
    """After a backward pass, the gradient norm should be positive."""

    def test_gradient_norm_computation(self):
        model, optimizer, loader, loss_fn = _make_linear_problem()
        trainer = LocalTrainer(
            model=model, optimizer=optimizer, data_loader=loader, loss_fn=loss_fn
        )

        result = trainer.train_steps(1)
        assert result.gradient_norm > 0.0

    def test_compute_gradient_norm_static(self):
        model = nn.Linear(4, 2)
        x = torch.randn(8, 4)
        y = torch.randint(0, 2, (8,))
        loss = nn.functional.cross_entropy(model(x), y)
        loss.backward()

        norm = LocalTrainer.compute_gradient_norm(model)
        assert norm > 0.0

    def test_compute_gradient_norm_no_grad_returns_zero(self):
        model = nn.Linear(4, 2)
        # No backward pass has been performed, so no gradients exist.
        norm = LocalTrainer.compute_gradient_norm(model)
        assert norm == 0.0

    def test_round_gradient_norm_averages_every_step(self):
        class _ScalarModel(nn.Module):
            def __init__(self):
                super().__init__()
                self.weight = nn.Parameter(torch.tensor(0.0))

            def forward(self, **batch):
                return self.weight * batch["input"]

        model = _ScalarModel()
        optimizer = torch.optim.SGD(model.parameters(), lr=0.0)
        loader = [
            {"input": torch.tensor([1.0])},
            {"input": torch.tensor([1.0, 1.0, 1.0])},
        ]
        trainer = LocalTrainer(
            model=model,
            optimizer=optimizer,
            data_loader=loader,
            loss_fn=lambda output, _batch: output.sum(),
        )

        result = trainer.train_steps(2)

        # The two optimizer-step norms are 1 and 3. This deliberately uses
        # unequal batch sizes to pin the telemetry contract to a per-step
        # arithmetic mean (2.0), not a sample-weighted value (2.5).
        assert result.gradient_norm == pytest.approx(2.0)
        assert result.num_samples == 4


class TestNonFiniteTrainingFailsClosed:
    @pytest.mark.parametrize("max_grad_norm", [True, "1.0"])
    def test_trainer_config_requires_real_clip_norm(self, max_grad_norm):
        with pytest.raises(ValueError, match="max_grad_norm"):
            TrainerConfig(max_grad_norm=max_grad_norm)

    @pytest.mark.parametrize("log_interval", [True, 1.5, -1])
    def test_trainer_config_requires_non_negative_integer_log_interval(
        self, log_interval
    ):
        with pytest.raises(ValueError, match="log_interval"):
            TrainerConfig(log_interval=log_interval)

    @pytest.mark.parametrize("steps", [True, 1.5, -1, 1 << 32])
    def test_step_count_must_fit_protocol_integer(self, steps):
        model, optimizer, loader, loss_fn = _make_linear_problem()
        trainer = LocalTrainer(
            model=model,
            optimizer=optimizer,
            data_loader=loader,
            loss_fn=loss_fn,
        )

        with pytest.raises(ValueError, match="num_steps"):
            trainer.train_steps(steps)

    @pytest.mark.parametrize("bad_loss", [float("nan"), float("inf"), float("-inf")])
    def test_non_finite_loss_is_rejected_before_backward(self, bad_loss):
        model, optimizer, loader, _loss_fn = _make_linear_problem()
        trainer = LocalTrainer(
            model=model,
            optimizer=optimizer,
            data_loader=loader,
            loss_fn=lambda output, _batch: output.sum() * 0.0 + bad_loss,
        )

        with pytest.raises(FloatingPointError, match="loss is not finite"):
            trainer.train_steps(1)

    def test_non_finite_gradient_is_rejected_before_clipping(self):
        model, optimizer, loader, loss_fn = _make_linear_problem()
        first_parameter = next(model.parameters())
        first_parameter.register_hook(lambda grad: torch.full_like(grad, float("nan")))
        trainer = LocalTrainer(
            model=model,
            optimizer=optimizer,
            data_loader=loader,
            loss_fn=loss_fn,
            config=TrainerConfig(max_grad_norm=1.0),
        )

        with pytest.raises(FloatingPointError, match="gradient"):
            trainer.train_steps(1)

    def test_optimizer_parameter_explosion_is_rejected(self):
        model, optimizer, loader, loss_fn = _make_linear_problem()
        real_step = optimizer.step

        def exploding_step(*args, **kwargs):
            result = real_step(*args, **kwargs)
            with torch.no_grad():
                next(model.parameters()).fill_(float("inf"))
            return result

        optimizer.step = exploding_step
        trainer = LocalTrainer(
            model=model,
            optimizer=optimizer,
            data_loader=loader,
            loss_fn=loss_fn,
        )

        with pytest.raises(FloatingPointError, match="model state"):
            trainer.train_steps(1)

    def test_optimizer_state_explosion_is_rejected(self):
        model, optimizer, loader, loss_fn = _make_linear_problem()
        real_step = optimizer.step

        def exploding_state_step(*args, **kwargs):
            result = real_step(*args, **kwargs)
            optimizer.state[next(model.parameters())]["bad_moment"] = torch.tensor(
                float("nan")
            )
            return result

        optimizer.step = exploding_state_step
        trainer = LocalTrainer(
            model=model,
            optimizer=optimizer,
            data_loader=loader,
            loss_fn=loss_fn,
        )

        with pytest.raises(FloatingPointError, match="optimizer state"):
            trainer.train_steps(1)

    def test_non_scalar_loss_has_explicit_contract_error(self):
        model, optimizer, loader, _loss_fn = _make_linear_problem()
        trainer = LocalTrainer(
            model=model,
            optimizer=optimizer,
            data_loader=loader,
            loss_fn=lambda output, _batch: output.reshape(-1),
        )

        with pytest.raises(ValueError, match="scalar tensor"):
            trainer.train_steps(1)

    def test_single_element_vector_loss_is_not_a_scalar(self):
        model, optimizer, loader, _loss_fn = _make_linear_problem()
        trainer = LocalTrainer(
            model=model,
            optimizer=optimizer,
            data_loader=loader,
            loss_fn=lambda output, _batch: output.reshape(-1)[:1],
        )

        with pytest.raises(ValueError, match="scalar tensor"):
            trainer.train_steps(1)


class TestGradientClipping:
    """With max_grad_norm set, gradient norms should stay bounded."""

    def test_gradient_clipping(self):
        max_norm = 0.5
        model, optimizer, loader, loss_fn = _make_linear_problem()
        config = TrainerConfig(max_grad_norm=max_norm)
        trainer = LocalTrainer(
            model=model,
            optimizer=optimizer,
            data_loader=loader,
            loss_fn=loss_fn,
            config=config,
        )

        result = trainer.train_steps(10)
        # The public telemetry averages every step after clipping, so it must
        # itself remain within the configured clip bound.
        assert result.gradient_norm >= 0.0
        assert result.gradient_norm <= max_norm + 1e-6

    def test_clipping_limits_gradient_norm(self):
        """Directly verify that clip_grad_norm_ is effective."""
        model = nn.Linear(4, 2)
        x = torch.randn(8, 4)
        y = torch.randint(0, 2, (8,))
        loss = nn.functional.cross_entropy(model(x), y)
        loss.backward()

        max_norm = 0.1
        nn.utils.clip_grad_norm_(model.parameters(), max_norm)

        clipped_norm = LocalTrainer.compute_gradient_norm(model)
        assert clipped_norm <= max_norm + 1e-6, (
            f"Clipped norm {clipped_norm} exceeds max_norm {max_norm}"
        )


# --- PoTT v4 state helpers (ADR 0052) ------------------------------------


def _frozen_base_model():
    torch.manual_seed(0)
    model = torch.nn.Sequential(torch.nn.Linear(2, 2), torch.nn.Linear(2, 1))
    model[0].requires_grad_(False)
    return model


def test_trainable_only_flatten_skips_frozen_parameters_in_order():
    model = _frozen_base_model()
    full = LocalTrainer.flatten_parameters(model)
    trainable = LocalTrainer.flatten_parameters(model, trainable_only=True)
    assert len(full) == 9
    assert trainable == full[6:]


def test_frozen_root_tracks_frozen_parameters_only():
    model = _frozen_base_model()
    root = LocalTrainer.frozen_parameters_root(model)
    with torch.no_grad():
        model[1].weight.add_(1.0)
    assert LocalTrainer.frozen_parameters_root(model) == root
    with torch.no_grad():
        model[0].weight[0, 0] += 1.0
    assert LocalTrainer.frozen_parameters_root(model) != root


@pytest.mark.parametrize("dtype", [torch.float32, torch.bfloat16])
def test_typed_optimizer_layout_round_trips_through_the_v4_hash(dtype):
    from flchain_fl.pott import (
        OPTIMIZER_TAG_BF16,
        OPTIMIZER_TAG_F32,
        OPTIMIZER_TAG_U64,
        optimizer_state_hash,
    )
    from flchain_fl.step_reexec import _optimizer_markers

    torch.manual_seed(0)
    model = torch.nn.Linear(2, 1).to(dtype)
    optimizer = torch.optim.AdamW(model.parameters(), lr=0.01)
    model(torch.ones(1, 2, dtype=dtype)).sum().backward()
    optimizer.step()
    layout = LocalTrainer.flatten_optimizer_state(optimizer, typed=True)
    tag = OPTIMIZER_TAG_F32 if dtype is torch.float32 else OPTIMIZER_TAG_BF16
    # weight: position 1, three entries (exp_avg, exp_avg_sq, step).
    assert layout[:4] == [1.0, 3.0, float(tag), 2.0]
    step_header = 2 + 2 * (2 + 2)
    assert layout[step_header : step_header + 3] == [
        float(OPTIMIZER_TAG_U64),
        1.0,
        1.0,
    ]
    assert len(optimizer_state_hash(layout, version=4)) == 32
    markers = _optimizer_markers(optimizer, typed=True)
    assert [layout[i] for i in markers[:4]] == [1.0, 3.0, float(tag), 2.0]
    assert LocalTrainer.flatten_optimizer_state(optimizer) != layout


def test_typed_optimizer_layout_restores_bit_exactly():
    from flchain_fl.step_reexec import _prime_optimizer_state

    torch.manual_seed(0)
    model = torch.nn.Linear(2, 1)
    optimizer = torch.optim.SGD(model.parameters(), lr=0.1, momentum=0.9)
    for _ in range(2):
        optimizer.zero_grad()
        model(torch.ones(1, 2)).sum().backward()
        optimizer.step()
    layout = LocalTrainer.flatten_optimizer_state(optimizer, typed=True)

    torch.manual_seed(0)
    other = torch.nn.Linear(2, 1)
    restored = torch.optim.SGD(other.parameters(), lr=0.1, momentum=0.9)
    _prime_optimizer_state(other, restored, layout, typed=True)
    assert LocalTrainer.flatten_optimizer_state(restored, typed=True) == layout
    corrupted = list(layout)
    corrupted[1] = 2.0  # entry count
    with pytest.raises(ValueError):
        _prime_optimizer_state(other, restored, corrupted, typed=True)


def test_raw_storage_bytes_match_the_values_and_ignore_views():
    import struct

    torch = pytest.importorskip("torch")
    from flchain_fl.trainer import _raw_storage_bytes

    values = torch.tensor([[1.5, -2.0, 3.25], [0.5, 4.0, -0.75]])
    assert _raw_storage_bytes(values) == struct.pack("<6f", *values.flatten().tolist())
    # A strided view hashes as its own values, not the storage it shares.
    column = values[:, 1]
    assert _raw_storage_bytes(column) == struct.pack("<2f", -2.0, 4.0)
    assert _raw_storage_bytes(values.to(torch.bfloat16)) == b"".join(
        struct.pack("<f", v)[2:] for v in values.flatten().tolist()
    )
    assert _raw_storage_bytes(torch.zeros(0)) == b""
    # A 1B-parameter base must hash in one pass; 64 MiB stays well under a second.
    big = torch.zeros(16 * 1024 * 1024)
    import time

    start = time.perf_counter()
    assert len(_raw_storage_bytes(big)) == 64 * 1024 * 1024
    assert time.perf_counter() - start < 5.0


def test_untyped_optimizer_state_rejects_bool_entries():
    model = torch.nn.Linear(2, 1)
    optimizer = torch.optim.SGD(model.parameters(), lr=0.1)
    param = next(model.parameters())
    optimizer.state[param] = {"flag": True}
    with pytest.raises(TypeError, match="bool"):
        LocalTrainer.flatten_optimizer_state(optimizer, typed=False)

    optimizer.state[param] = {"mask": torch.tensor([True, False])}
    with pytest.raises(TypeError, match="bool"):
        LocalTrainer.flatten_optimizer_state(optimizer, typed=False)


def test_train_steps_moves_list_and_tuple_batches_to_device():
    class TrackingTensor(torch.Tensor):
        moved_to: list[torch.device] = []

        def to(self, *args, **kwargs):
            if args and isinstance(args[0], torch.device):
                TrackingTensor.moved_to.append(args[0])
            return super().to(*args, **kwargs)

    TrackingTensor.moved_to = []
    model = torch.nn.Linear(2, 1)
    optimizer = torch.optim.SGD(model.parameters(), lr=0.1)
    x = torch.ones(2, 2).as_subclass(TrackingTensor)
    y = torch.zeros(2, 1).as_subclass(TrackingTensor)
    trainer = LocalTrainer(
        model=model,
        optimizer=optimizer,
        data_loader=[(x, y), [x, y]],
        loss_fn=lambda out, batch: ((out - batch[1]) ** 2).mean(),
    )
    # Use model wrapper that accepts (x, y) tuple/list.
    trainer.model = torch.nn.Module()
    trainer.model.linear = model
    trainer.model.forward = lambda batch: model(batch[0])
    result = trainer.train_steps(2)
    assert result.num_steps == 2
    assert len(TrackingTensor.moved_to) >= 4


def test_runtime_profile_self_test_restores_cursor_and_rejects_bool_nan():
    from flchain_fl.runtime_profile import build_runtime_profile, determinism_self_test

    class CursorLoader:
        def __init__(self):
            self.cursor = 0

        def __iter__(self):
            while True:
                self.cursor += 1
                yield (torch.ones(2, 2), torch.zeros(2, 1))

    class TupleLinear(torch.nn.Module):
        def __init__(self):
            super().__init__()
            self.linear = torch.nn.Linear(2, 1)

        def forward(self, batch):
            return self.linear(batch[0])

    model = TupleLinear()
    optimizer = torch.optim.SGD(model.parameters(), lr=0.1)
    loader = CursorLoader()
    trainer = LocalTrainer(
        model=model,
        optimizer=optimizer,
        data_loader=loader,
        loss_fn=lambda out, batch: ((out - batch[1]) ** 2).mean(),
        config=TrainerConfig(max_grad_norm=1.0),
    )
    determinism_self_test(trainer)
    assert loader.cursor == 0

    with pytest.raises(ValueError, match="batch_size"):
        build_runtime_profile(
            trainer, model_name="demo", batch_size=True, max_grad_norm=1.0, scale_log2=16
        )
    with pytest.raises(ValueError, match="max_grad_norm"):
        build_runtime_profile(
            trainer,
            model_name="demo",
            batch_size=2,
            max_grad_norm=float("nan"),
            scale_log2=16,
        )
    with pytest.raises(ValueError, match="max_grad_norm"):
        build_runtime_profile(
            trainer, model_name="demo", batch_size=2, max_grad_norm=True, scale_log2=16
        )
    with pytest.raises(ValueError, match="scale_log2"):
        build_runtime_profile(
            trainer, model_name="demo", batch_size=2, max_grad_norm=1.0, scale_log2=True
        )
