"""Explicit, process-local extensions. Never load code named by a chain task."""

from __future__ import annotations

import os
import re
from typing import Callable

from .config import normalize_deployment_mode
from .trainer import LocalTrainer

_RESERVED = frozenset({"demo", "demo-v2", "mnist", "mnist-cnn", "lora", "byte-lm"})
_FACTORIES: dict[str, Callable[..., LocalTrainer]] = {}


def register_trainer(name: str, factory: Callable[..., LocalTrainer]) -> None:
    """Register trusted application code before starting a local worker.

    Factories accept batch_size and max_grad_norm keyword arguments and return
    LocalTrainer. Installation/import is the operator's responsibility; remote
    task metadata cannot import or execute an arbitrary Python module.
    """
    if not isinstance(name, str) or not re.fullmatch(r"[a-z][a-z0-9-]*", name):
        raise ValueError("trainer name must be a lowercase slug")
    if name in _RESERVED or name in _FACTORIES:
        raise ValueError(f"trainer already registered or reserved: {name}")
    if not callable(factory):
        raise TypeError("trainer factory must be callable")
    _FACTORIES[name] = factory


def registered_trainers() -> tuple[str, ...]:
    return tuple(sorted(_FACTORIES))


def require_local_training() -> None:
    mode = normalize_deployment_mode(os.getenv("FLCHAIN_DEPLOYMENT_MODE", "local"))
    if mode != "local":
        raise ValueError("extension trainers are local-only pending audit integration")


def build_registered_trainer(name: str, **kwargs) -> LocalTrainer:
    require_local_training()
    trainer = _FACTORIES[name](**kwargs)
    if not isinstance(trainer, LocalTrainer):
        raise TypeError("trainer factory must return LocalTrainer")
    return trainer
