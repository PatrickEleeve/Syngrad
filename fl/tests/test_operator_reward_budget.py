import importlib
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))


@pytest.mark.parametrize("script", ["deploy_task", "run_experiment"])
@pytest.mark.parametrize("budget", [None, 0, 17])
def test_operator_forwards_reward_budget(monkeypatch, script, budget):
    calls = []

    class Client:
        def __init__(self, *args, **kwargs):
            pass

        def wait_until_ready(self, **kwargs):
            pass

        def create_task(self, *args, **kwargs):
            calls.append(kwargs)

        def register_worker(self, *_):
            pass

        def assign_task(self, *_):
            pass

        def _query_value(self, module, item, keys=None):
            if item == "NextTaskId":
                return 0
            return {"model_hash": "ab" * 32,
                    "sketch_config": {"params_id": "0x" + calls[-1]["params_id"].hex()}}

    import flchain_fl
    import flchain_fl.chain_client as chain_client

    monkeypatch.setitem(sys.modules, "flchain_fl._substrate", SimpleNamespace())
    module = importlib.import_module(f"scripts.{script}")
    monkeypatch.setattr(flchain_fl, "SubstrateRPCClient", Client)
    monkeypatch.setattr(chain_client, "SubstrateRPCClient", Client)
    if script == "deploy_task":
        monkeypatch.setattr(module, "SubstrateRPCClient", Client)
    args = [script, "--signer", "operator", "--reward-budget", str(budget)]
    if budget is None:
        args = args[:-2]
    if script == "run_experiment":
        import flchain_fl.worker as worker

        monkeypatch.setattr(worker, "FLWorker", lambda **kwargs: SimpleNamespace())
        monkeypatch.setattr(module, "_run_chain_only_rounds", lambda *args: None)
        args += ["--rounds", "0", "--dp-target-epsilon", "1"]
    monkeypatch.setattr(sys, "argv", args)
    assert module.main() == 0
    assert calls[0]["reward_budget"] == (10_000 if budget is None else budget)


@pytest.mark.parametrize("script", ["deploy_task", "run_experiment"])
def test_operator_rejects_negative_reward_budget(monkeypatch, script):
    monkeypatch.setitem(sys.modules, "flchain_fl._substrate", SimpleNamespace())
    module = importlib.import_module(f"scripts.{script}")
    monkeypatch.setattr(sys, "argv", [script, "--reward-budget", "-1"])
    with pytest.raises(SystemExit) as error:
        module.main()
    assert error.value.code == 2
