"""Runtime-fingerprint declarations (ADR 0050).

The chain schedules a task only on workers that declared the task policy's
runtime fingerprint, and draws audit committees only from verifiers that
declared it, so both daemons must declare at startup or refuse to start.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest

from flchain_fl.chain_client import (
    MAX_RUNTIME_FINGERPRINTS,
    InMemoryChainClient,
    SubstrateRPCClient,
    normalize_runtime_fingerprints,
)
from flchain_fl.worker import (
    _SEED_POLICY_FINGERPRINT,
    declare_worker_runtime_fingerprints,
)

torch = pytest.importorskip("torch")

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from scripts import verifier_loop  # noqa: E402

TASK = 4


@pytest.mark.parametrize(
    "method", ["set_worker_runtime_fingerprints", "set_verifier_runtime_fingerprints"]
)
def test_runtime_fingerprint_declaration_uses_real_h256_scale_encoding(method):
    from scalecodec.base import RuntimeConfigurationObject
    from scalecodec.type_registry import load_type_registry_preset

    golden = json.loads(
        (ROOT / "fl/tests/vectors/runtime_fingerprints.json").read_text()
    )
    runtime = RuntimeConfigurationObject()
    runtime.update_type_registry(load_type_registry_preset("core"))
    calls = []

    class Substrate:
        def compose_call(self, **call):
            assert call["call_module"] == "TaskRegistry"
            assert call["call_function"] == method
            encoded = runtime.create_scale_object("Vec<H256>").encode(
                call["call_params"]["fingerprints"]
            )
            assert str(encoded) == "0x" + golden["scale_hex"]
            calls.append(call)
            return encoded

    client = object.__new__(SubstrateRPCClient)
    client._substrate = Substrate()
    client._signer = object()
    client._submit_call = lambda call, **kwargs: call
    getattr(client, method)([bytes.fromhex(raw) for raw in golden["fingerprints"]])
    assert len(calls) == 1


def _trainer():
    from flchain_fl.model_zoo import build_trainer

    return build_trainer("demo", batch_size=8, max_grad_norm=10.0)


def _declare(chain, trainer, mode="production"):
    return declare_worker_runtime_fingerprints(
        chain,
        task_id=TASK,
        trainer=trainer,
        model_name="demo",
        batch_size=8,
        max_grad_norm=10.0,
        scale_log2=16,
        deployment_mode=mode,
    )


def test_normalize_matches_the_pallet_rules():
    a, b = b"\xa1" * 32, b"\xb2" * 32
    assert normalize_runtime_fingerprints([a, "0x" + b.hex()]) == [a, b]
    with pytest.raises(ValueError, match="non-zero"):
        normalize_runtime_fingerprints([b"\x00" * 32])
    with pytest.raises(ValueError, match="distinct"):
        normalize_runtime_fingerprints([a, a])
    with pytest.raises(ValueError, match="32 bytes"):
        normalize_runtime_fingerprints([b"\x01" * 31])
    too_many = [bytes([i + 1]) * 32 for i in range(MAX_RUNTIME_FINGERPRINTS + 1)]
    with pytest.raises(ValueError, match="at most"):
        normalize_runtime_fingerprints(too_many)


def test_worker_declares_its_local_fingerprint():
    chain = InMemoryChainClient()
    event = _declare(chain, _trainer())
    assert event["event"] == "runtime_fingerprints_declared"
    declared = chain.worker_runtime_fingerprints[""]
    assert len(declared) == 1
    assert declared[0].hex() == event["fingerprints"][0]


def test_worker_also_declares_the_uncalibrated_seed_policy():
    chain = InMemoryChainClient()
    chain.task_audit_policies = {
        TASK: {"policy_id": 0, "model_runtime_fingerprint": _SEED_POLICY_FINGERPRINT}
    }
    _declare(chain, _trainer())
    declared = chain.worker_runtime_fingerprints[""]
    assert declared[-1] == _SEED_POLICY_FINGERPRINT
    assert len(declared) == 2


class _RejectingChain(InMemoryChainClient):
    def set_worker_runtime_fingerprints(self, fingerprints, *, worker_id=""):
        raise RuntimeError("WorkerInactive")


def test_production_worker_refuses_to_start_when_declaration_fails():
    with pytest.raises(RuntimeError, match="runtime-fingerprint declaration failed"):
        _declare(_RejectingChain(), _trainer())


def test_development_worker_reports_a_failed_declaration():
    event = _declare(_RejectingChain(), _trainer(), mode="local")
    assert event["event"] == "runtime_fingerprints_declare_failed"


def _declare_verifier(chain, scales=(16,)):
    return verifier_loop.declare_verifier_runtime_fingerprints(
        chain,
        model_name="demo",
        batch_size=8,
        max_grad_norm=10.0,
        scale_log2s=scales,
    )


def test_unpooled_verifier_declares_nothing():
    chain = InMemoryChainClient()
    assert (
        _declare_verifier(chain)["event"] == "runtime_fingerprints_not_pooled_verifier"
    )
    assert not chain.__dict__.get("verifier_runtime_fingerprints")


def test_pooled_verifier_declares_one_fingerprint_per_scale():
    chain = InMemoryChainClient()
    chain.verifier_pool = {""}
    event = _declare_verifier(chain, scales=(16, 20))
    assert event["event"] == "runtime_fingerprints_declared"
    declared = chain.verifier_runtime_fingerprints[""]
    assert len(declared) == 2 and declared[0] != declared[1]


def test_pooled_verifier_refuses_to_start_when_declaration_fails():
    class Rejecting(InMemoryChainClient):
        def set_verifier_runtime_fingerprints(self, fingerprints, *, verifier_id=""):
            raise RuntimeError("NotBondedVerifier")

    chain = Rejecting()
    chain.verifier_pool = {""}
    with pytest.raises(RuntimeError, match="refusing to start a pooled verifier"):
        _declare_verifier(chain)


def test_declared_scales_parse_the_environment(monkeypatch):
    monkeypatch.delenv("VERIFIER_SCALE_LOG2S", raising=False)
    assert verifier_loop._declared_scale_log2s() == (16,)
    monkeypatch.setenv("VERIFIER_SCALE_LOG2S", "16, 20,16")
    assert verifier_loop._declared_scale_log2s() == (16, 20)
    monkeypatch.setenv("VERIFIER_SCALE_LOG2S", "x")
    with pytest.raises(RuntimeError):
        verifier_loop._declared_scale_log2s()
