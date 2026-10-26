"""The aggregator reads FLCHAIN_DEPLOYMENT_MODE through one strict helper."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from flchain_fl import aggregator


def test_deployment_mode_defaults_to_local():
    assert aggregator._deployment_mode({}) == "local"
    assert aggregator._is_production({}) is False


@pytest.mark.parametrize("value", ["production", " Production ", "PRODUCTION"])
def test_is_production_accepts_canonical_spellings(value):
    assert aggregator._is_production({"FLCHAIN_DEPLOYMENT_MODE": value}) is True


@pytest.mark.parametrize("value", ["prod", "prodution", "production-eu", ""])
def test_deployment_mode_typo_fails_closed(value):
    # A typo used to read as "not production" and drop every production gate.
    with pytest.raises(ValueError, match="FLCHAIN_DEPLOYMENT_MODE"):
        aggregator._is_production({"FLCHAIN_DEPLOYMENT_MODE": value})


def test_startup_preflight_rejects_mode_typo():
    with pytest.raises(ValueError, match="FLCHAIN_DEPLOYMENT_MODE"):
        aggregator._run_startup_preflight(
            host="0.0.0.0",
            has_tls=False,
            env={"FLCHAIN_DEPLOYMENT_MODE": "prod"},
        )


def test_module_reads_the_mode_only_through_the_helper():
    source = Path(aggregator.__file__).read_text(encoding="utf-8")
    assert source.count('"FLCHAIN_DEPLOYMENT_MODE"') == 1


def test_log_exception_records_type_and_fields(capsys):
    aggregator._log_exception("demo_event", KeyError("missing"), task_id=7)

    record = json.loads(capsys.readouterr().out.strip())
    assert record == {
        "event": "demo_event",
        "error_type": "KeyError",
        "error": "'missing'",
        "task_id": 7,
    }
