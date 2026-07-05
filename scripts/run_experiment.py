"""Multi-epoch local experiment driver.

The chain fixes a task's epoch at creation (there is no on-chain epoch
advancement yet — that is part of the pending V2 round-driver work), so a
single task can only ever hold one epoch of commitments. This driver produces
a multi-epoch training curve the honest way under today's semantics: one task
per round, created with ``epoch = round``, trained on a *persistent* demo
model so the gradient norm genuinely evolves as the model converges, with a
V2Sketch commitment submitted per shard.

Watch it live on the dashboard (``python3 scripts/dashboard.py``): the
per-epoch commitment bars and the mean-gradient-norm curve fill in as rounds
complete.

Usage (against ``scripts/local_testnet.sh up``):

    python3 scripts/run_experiment.py --rounds 5 --allow-dev-keys

Local-only: uses //Alice dev keys and the insecure demo RSA group.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import time
from pathlib import Path

_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(_ROOT / "fl"))


def _reexec_into_venv_if_needed() -> None:
    """If deps are missing but scripts/setup.sh created .venv, re-exec into it.

    Lets `python3 scripts/run_experiment.py` work from any shell without
    activating the virtualenv first.
    """
    try:
        import substrateinterface  # noqa: F401

        return
    except ImportError:
        pass
    root = _ROOT
    venv_python = (
        root / ".venv" / "Scripts" / "python.exe"
        if os.name == "nt"
        else root / ".venv" / "bin" / "python"
    )
    if venv_python.exists() and Path(sys.executable).resolve() != venv_python.resolve():
        if os.name == "nt":
            # execv on Windows mangles argv quoting; spawn instead.
            import subprocess

            raise SystemExit(subprocess.call([str(venv_python), *sys.argv]))
        os.execv(str(venv_python), [str(venv_python), *sys.argv])
    raise SystemExit(
        "missing Python dependencies (substrate-interface). "
        "Run: bash scripts/setup.sh"
    )


_reexec_into_venv_if_needed()


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--rpc-url", default="ws://127.0.0.1:9944")
    parser.add_argument("--rounds", type=int, default=5, help="training rounds (one task+epoch each)")
    parser.add_argument("--local-steps", type=int, default=50, help="SGD steps per shard submission")
    parser.add_argument("--shards", type=int, default=0, help="shards to submit per round (0 = all)")
    parser.add_argument("--dp-sigma", type=float, default=0.3,
                        help="DP noise multiplier on the committed norm (default lower than "
                             "production so the convergence curve is visible through the noise)")
    parser.add_argument("--dp-target-epsilon", type=float, default=0.0,
                        help="override the RDP budget cap (0 = auto-size to fit all planned "
                             "submissions at the chosen sigma; local demo only)")
    parser.add_argument("--round-interval", type=float, default=0.0, help="seconds between rounds")
    parser.add_argument("--signer", default="//Alice")
    parser.add_argument("--allow-dev-keys", action="store_true",
                        help="set CHAIN_ALLOW_DEV_KEYS=1 (required for //Alice etc.)")
    args = parser.parse_args()

    if args.allow_dev_keys:
        os.environ["CHAIN_ALLOW_DEV_KEYS"] = "1"

    from flchain_fl.chain_client import SubstrateRPCClient
    from flchain_fl.config import FLConfig
    from flchain_fl.vss_prover import PublicParams
    from flchain_fl.worker import FLWorker, build_demo_trainer

    config = FLConfig()
    config.privacy.dp_sigma = args.dp_sigma
    config.privacy.use_rust_vss = True
    config.worker.worker_id = "experiment-0"
    config.worker.local_steps = max(50, args.local_steps)

    num_shards_planned = len(config.privacy.crt_primes) if args.shards <= 0 else args.shards
    if args.dp_target_epsilon > 0:
        config.privacy.dp_target_epsilon = args.dp_target_epsilon
    else:
        # Auto-size the budget so the whole experiment fits at this sigma —
        # a smaller sigma spends epsilon faster. Local demo only; production
        # keeps the strict default budget.
        from flchain_fl.dp import RDPAccountant

        planned = args.rounds * num_shards_planned
        config.privacy.dp_target_epsilon = 1.05 * RDPAccountant().projected_epsilon(
            additional_steps=planned,
            sigma=config.privacy.dp_sigma,
            delta=config.privacy.dp_delta,
            sampling_rate=config.privacy.dp_sampling_rate,
        )
        print(
            json.dumps(
                {
                    "dp_sigma": config.privacy.dp_sigma,
                    "planned_submissions": planned,
                    "auto_epsilon_budget": round(config.privacy.dp_target_epsilon, 3),
                }
            ),
            flush=True,
        )

    client = SubstrateRPCClient(
        args.rpc_url,
        signer_uri=args.signer,
        sudo_uri=args.signer,
        # The node authors blocks itself (Aura); manual-seal RPC is unavailable.
        auto_seal=os.getenv("CHAIN_AUTO_SEAL", "0") == "1",
    )
    client.wait_until_ready(timeout=60)
    params = PublicParams.demo(config.privacy.crt_primes)
    num_shards = num_shards_planned

    # Assignment requires at least one registered (bonded) worker.
    client.register_worker(config.worker.worker_id)

    def prepare_task(epoch: int) -> int:
        """Create + assign a fresh task whose fixed epoch is this round."""
        task_id = int(client._query_value("TaskRegistry", "NextTaskId") or 0)
        client.create_task(
            task_id,
            config.chain.model_hash,
            crt_primes=config.privacy.crt_primes,
            threshold=params.threshold,
            min_train_steps=config.worker.local_steps,
            epoch=epoch,
            public_params=params,
        )
        client.assign_task(task_id)
        if client._query_value("FlPow", "TaskPublicParams", [task_id]) is None:
            client.set_public_params(task_id, params)
        return task_id

    # Round 1's task must exist before FLWorker's bootstrap runs, so bootstrap
    # sees it and skips its own (epoch-1-only) create_task path.
    config.chain.task_id = prepare_task(epoch=1)
    worker = FLWorker(config=config, chain_client=client)

    # One persistent model across all rounds: the gradient norm on the
    # dashboard then shows real convergence, not independent cold starts.
    trainer = build_demo_trainer(
        batch_size=config.worker.batch_size,
        max_grad_norm=config.privacy.max_gradient_norm,
    )

    for round_index in range(1, args.rounds + 1):
        epoch = round_index
        task_id = config.chain.task_id if round_index == 1 else prepare_task(epoch)
        worker.config.chain.task_id = task_id

        for shard in range(num_shards):
            result = worker.process_v2_training_round(
                trainer=trainer, shard_index=shard, epoch=epoch
            )
            print(
                json.dumps(
                    {
                        "round": round_index,
                        "task_id": task_id,
                        "epoch": epoch,
                        "shard": shard,
                        "quantized_norm": result.quantized_norm,
                        "loss": round(result.loss, 6),
                        "num_steps": result.num_steps,
                    }
                ),
                flush=True,
            )
        if args.round_interval > 0 and round_index < args.rounds:
            time.sleep(args.round_interval)

    print(json.dumps({"done": True, "rounds": args.rounds, "shards_per_round": num_shards}), flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
