"""Tests for the Opacus DP-SGD integration (flchain_fl.dp.attach_dp_to_model).

Gated on torch + opacus, which are optional heavy deps not installed in the
default CI job, so these skip there and run wherever the privacy extras are
present.
"""

import math

import pytest

torch = pytest.importorskip("torch")
pytest.importorskip("opacus")

from torch import nn
from torch.utils.data import DataLoader, TensorDataset

from flchain_fl.dp import DPConfig, attach_dp_to_model


def _tiny_setup(n=64, dim=8):
    x = torch.randn(n, dim)
    y = (x.sum(dim=1, keepdim=True) > 0).float()
    loader = DataLoader(TensorDataset(x, y), batch_size=8, shuffle=True)
    model = nn.Linear(dim, 1)
    optim = torch.optim.SGD(model.parameters(), lr=0.05)
    return model, optim, loader


def test_attach_dp_to_model_makes_training_private():
    model, optim, loader = _tiny_setup()
    config = DPConfig(max_grad_norm=1.0, target_epsilon=8.0, target_delta=1e-5)
    model, optim, loader, engine = attach_dp_to_model(model, optim, loader, config, epochs=1)

    # Opacus swaps in a DP optimizer that performs per-sample clipping + noise.
    assert type(optim).__name__.lower().startswith("dp") or hasattr(optim, "noise_multiplier")

    # Run a few private steps and confirm the privacy budget is tracked.
    loss_fn = nn.BCEWithLogitsLoss()
    for xb, yb in loader:
        optim.zero_grad()
        loss_fn(model(xb), yb).backward()
        optim.step()

    eps = engine.get_epsilon(delta=1e-5)
    assert eps > 0.0
    assert math.isfinite(eps)  # finite (not NaN)


def test_attach_dp_to_model_fixed_sigma_path():
    model, optim, loader = _tiny_setup()
    # target_epsilon=None -> use an explicit noise multiplier instead.
    config = DPConfig(noise_multiplier=1.1, max_grad_norm=1.0, target_epsilon=None)
    model, optim, loader, engine = attach_dp_to_model(model, optim, loader, config)
    assert engine is not None
    # One private step must not raise.
    loss_fn = nn.BCEWithLogitsLoss()
    xb, yb = next(iter(loader))
    optim.zero_grad()
    loss_fn(model(xb), yb).backward()
    optim.step()
