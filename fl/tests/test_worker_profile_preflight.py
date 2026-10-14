"""Worker execution-profile preflight (ADR 0044).

A fingerprint-matched verifier FAILs a transcript whose hyperparameters leave
the chain-pinned profile, so an honest worker must refuse to train one.
"""

from __future__ import annotations

import pytest

from flchain_fl.chain_client import InMemoryChainClient
from flchain_fl.worker import preflight_execution_profile

torch = pytest.importorskip("torch")

TASK = 4


def _trainer(batch_size=8, max_grad_norm=10.0):
    from flchain_fl.model_zoo import build_trainer

    return build_trainer("demo", batch_size=batch_size, max_grad_norm=max_grad_norm)


def _fingerprint(trainer, batch_size=8, max_grad_norm=10.0):
    from flchain_fl.runtime_profile import (
        build_runtime_profile,
        runtime_profile_fingerprint,
    )

    return bytes.fromhex(
        runtime_profile_fingerprint(
            build_runtime_profile(
                trainer,
                model_name="demo",
                batch_size=batch_size,
                max_grad_norm=max_grad_norm,
                scale_log2=16,
            )
        )
    )


def _chain(fingerprint):
    chain = InMemoryChainClient()
    chain.task_audit_policies = {
        TASK: {"policy_id": 3, "model_runtime_fingerprint": fingerprint}
    }
    return chain


def _preflight(chain, trainer, mode, batch_size=8):
    return preflight_execution_profile(
        chain,
        task_id=TASK,
        trainer=trainer,
        model_name="demo",
        batch_size=batch_size,
        max_grad_norm=10.0,
        scale_log2=16,
        deployment_mode=mode,
    )


def test_the_calibrated_profile_is_verified():
    trainer = _trainer()
    event = _preflight(_chain(_fingerprint(trainer)), trainer, "production")
    assert event["event"] == "execution_profile_verified"
    assert event["policy_id"] == 3


def test_production_refuses_an_off_profile_worker():
    calibrated = _fingerprint(_trainer(batch_size=8))
    cheaper = _trainer(batch_size=1)
    with pytest.raises(RuntimeError, match="an audit would FAIL this profile"):
        _preflight(_chain(calibrated), cheaper, "production", batch_size=1)


def test_development_reports_an_off_profile_worker():
    calibrated = _fingerprint(_trainer(batch_size=8))
    event = _preflight(_chain(calibrated), _trainer(batch_size=1), "devnet", batch_size=1)
    assert event["event"] == "execution_profile_mismatch"
    assert event["policy_fingerprint"] == calibrated.hex()


def test_production_refuses_a_task_without_an_audit_policy():
    with pytest.raises(RuntimeError, match="no audit-execution policy"):
        _preflight(InMemoryChainClient(), _trainer(), "production")


def test_development_tolerates_a_task_without_an_audit_policy():
    event = _preflight(InMemoryChainClient(), _trainer(), "devnet")
    assert event["event"] == "execution_profile_unchecked"


def test_the_uncalibrated_seed_policy_neither_blocks_nor_verifies():
    # No verifier runtime can match the public-testnet placeholder, so no
    # audit can FAIL this worker under it; halting would only stop the net.
    event = _preflight(_chain(b"\x01" * 32), _trainer(batch_size=1), "production", batch_size=1)
    assert event["event"] == "execution_profile_uncalibrated_seed_policy"


def _adamw_trainer():
    trainer = _trainer()
    trainer.optimizer = torch.optim.AdamW(trainer.model.parameters(), lr=1e-3)
    return trainer


def test_production_refuses_an_unauditable_optimizer():
    # PoTT v3 cannot decide AdamW state continuity (ADR 0049), so no policy
    # can cover it and an honest production worker must not train it.
    with pytest.raises(RuntimeError, match="not auditable"):
        _preflight(_chain(b"\x02" * 32), _adamw_trainer(), "production")


def test_development_reports_an_unauditable_optimizer():
    event = _preflight(_chain(b"\x02" * 32), _adamw_trainer(), "devnet")
    assert event["event"] == "execution_profile_unauditable"
    assert "AdamW" in event["detail"]


def test_runtime_profile_rejects_a_non_auditable_optimizer_name():
    from flchain_fl.runtime_profile import build_runtime_profile, validate_runtime_profile

    profile = build_runtime_profile(
        _trainer(), model_name="demo", batch_size=8, max_grad_norm=10.0, scale_log2=16
    )
    validate_runtime_profile(profile)
    profile["optimizer"] = "AdamW"
    with pytest.raises(ValueError, match="not auditable"):
        validate_runtime_profile(profile)
