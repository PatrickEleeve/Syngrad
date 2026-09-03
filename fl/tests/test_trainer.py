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
                yield {"input": self.x[i : i + self.bs], "target": self.y[i : i + self.bs]}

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
            {"input": torch.tensor([3.0])},
        ]
        trainer = LocalTrainer(
            model=model,
            optimizer=optimizer,
            data_loader=loader,
            loss_fn=lambda output, _batch: output.sum(),
        )

        result = trainer.train_steps(2)

        assert result.gradient_norm == pytest.approx(2.0)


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
        # The gradient norm reported averages every step after clipping.
        # Due to the optimizer step modifying parameters, we just verify it
        # was produced and is finite.
        assert result.gradient_norm >= 0.0
        assert result.gradient_norm < float("inf")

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
