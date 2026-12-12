"""Multi-epoch local experiment driver.

Runs N training rounds against a single on-chain task: each round submits
V2Sketch commitments for the task's current epoch and then cranks the
permissionless `advance_task_epoch` extrinsic (gated on-chain on the epoch
having verified commitments). The model persists across rounds so model/loss
behavior evolves; the displayed norm remains untrusted worker telemetry.

Watch it live on the dashboard (``python3 scripts/dashboard.py``): the
per-epoch commitment bars and the explicitly labelled untrusted norm-telemetry
curve fill in as rounds complete.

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


def _reexec_into_venv_if_needed() -> None:
    """If deps are missing but scripts/setup.sh created .venv, re-exec into it.

    Lets `python3 scripts/run_experiment.py` work from any shell without
    activating the virtualenv first.
    """
    try:
        import flchain_fl._substrate as substrateinterface  # noqa: F401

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
        "missing Python dependencies (substrate-interface). Run: bash scripts/setup.sh"
    )


_reexec_into_venv_if_needed()


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--rpc-url", default="ws://127.0.0.1:9944")
    parser.add_argument("--reward-budget", type=int, default=10_000,
                        help="Per-task reward escrow (use 0 while rewards are halted)")
    parser.add_argument(
        "--rounds", type=int, default=5, help="training rounds (one task+epoch each)"
    )
    parser.add_argument(
        "--local-steps", type=int, default=50, help="SGD steps per shard submission"
    )
    parser.add_argument(
        "--shards", type=int, default=0, help="shards to submit per round (0 = all)"
    )
    parser.add_argument(
        "--dp-sigma",
        type=float,
        default=0.3,
        help="DP noise multiplier on the committed norm (default lower than "
        "production so the convergence curve is visible through the noise)",
    )
    parser.add_argument(
        "--dp-target-epsilon",
        type=float,
        default=0.0,
        help="override the RDP budget cap (0 = auto-size to fit all planned "
        "submissions at the chosen sigma; local demo only)",
    )
    parser.add_argument(
        "--round-interval", type=float, default=0.0, help="seconds between rounds"
    )
    parser.add_argument(
        "--v2-loop",
        action="store_true",
        help="drive the full V2 closed loop: masked vector chunks to the "
        "aggregator, delayed-seed sketch audit, FedAvg global model "
        "update, and redistribution to every worker each round",
    )
    parser.add_argument(
        "--aggregator",
        default="127.0.0.1:8080",
        help="aggregator gRPC target (v2 loop only)",
    )
    parser.add_argument(
        "--settle",
        action="store_true",
        help="run the economics each round: record contributions, resolve "
        "pending audits from worker-revealed DP material, settle the "
        "epoch (rewards/reputation/slashes), prune settled epochs",
    )
    parser.add_argument(
        "--byzantine-shard",
        type=int,
        default=-1,
        help="corrupt this shard's revealed DP sigma so its audit fails "
        "and settlement slashes the worker (requires --settle)",
    )
    parser.add_argument("--signer", default="//Alice")
    parser.add_argument(
        "--allow-dev-keys",
        action="store_true",
        help="set CHAIN_ALLOW_DEV_KEYS=1 (required for //Alice etc.)",
    )
    args = parser.parse_args()
    if args.reward_budget < 0:
        parser.error("--reward-budget must be non-negative")

    if args.allow_dev_keys:
        os.environ["CHAIN_ALLOW_DEV_KEYS"] = "1"

    from flchain_fl.chain_client import SubstrateRPCClient
    from flchain_fl.config import FLConfig
    from flchain_fl.worker import FLWorker

    config = FLConfig()
    config.privacy.dp_sigma = args.dp_sigma
    config.worker.worker_id = "experiment-0"
    config.worker.local_steps = max(50, args.local_steps)

    num_shards_planned = (
        len(config.privacy.crt_primes) if args.shards <= 0 else args.shards
    )
    num_shards_planned = min(num_shards_planned, len(config.privacy.crt_primes))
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
            threshold=len(config.privacy.crt_primes),
            min_train_steps=config.worker.local_steps,
            epoch=epoch,
            reward_budget=args.reward_budget,
        )
        client.assign_task(task_id)
        return task_id

    # Round 1's task must exist before FLWorker's bootstrap runs, so bootstrap
    # sees it and skips its own (epoch-1-only) create_task path.
    config.chain.task_id = prepare_task(epoch=1)
    worker = FLWorker(config=config, chain_client=client)

    if args.v2_loop:
        _run_v2_closed_loop(args, config, worker, prepare_task, num_shards)
    else:
        _run_chain_only_rounds(args, config, worker, prepare_task, num_shards)

    print(
        json.dumps(
            {"done": True, "rounds": args.rounds, "shards_per_round": num_shards}
        ),
        flush=True,
    )
    return 0


def _run_chain_only_rounds(args, config, worker, prepare_task, num_shards) -> None:
    """Original mode: chain commitments only, no aggregator round driver."""
    from flchain_fl.worker import build_demo_trainer

    # One persistent model across all rounds so the training trajectory is not
    # a sequence of independent cold starts. The dashboard norm remains
    # worker-reported telemetry, not convergence or security evidence.
    trainer = build_demo_trainer(
        batch_size=config.worker.batch_size,
        max_grad_norm=config.privacy.max_gradient_norm,
    )

    task_id = config.chain.task_id
    client = worker.chain_client
    for round_index in range(1, args.rounds + 1):
        epoch = client.get_task_epoch(task_id)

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
                        "untrusted_quantized_norm_telemetry": result.quantized_norm,
                        "loss": round(result.loss, 6),
                        "num_steps": result.num_steps,
                    }
                ),
                flush=True,
            )
        client.advance_task_epoch(task_id)
        if args.round_interval > 0 and round_index < args.rounds:
            time.sleep(args.round_interval)


def _run_v2_closed_loop(args, config, worker, prepare_task, num_workers) -> None:
    """Full V2 closed loop against the live chain + aggregator.

    N workers (one per shard) each round: train from the shared global model,
    commit the update on-chain (V2Sketch), upload the masked vector in chunks,
    open the delayed-seed sketch coordinates, and pull the FedAvg-updated
    global model back before the next round. The aggregator unmasks the
    coordinate-wise sum (pairwise masks cancel), audits it against the
    Merkle-verified openings, and folds the mean delta into the global model.

    The demo chain uses a single funded account, so its contributions must use
    distinct shard indices to satisfy the on-chain uniqueness key. Under
    protocol 4 those shards are independent one-member Prepare cohorts: this
    path validates payload-root/finality/opening/fold control flow, but it is
    **not** evidence of pairwise-masking privacy or dropout recovery. That
    acceptance path requires distinct chain accounts assigned to the same
    shard (the cluster harness/tests provide that topology)."""
    import torch

    from flchain_fl.model_vector import flatten_state, unflatten
    from flchain_fl.worker import (
        AggregatorClient,
        build_demo_trainer,
        build_sketch_opening,
    )

    actors = []
    for index in range(num_workers):
        aggregator_client = AggregatorClient(args.aggregator, secure_agg_protocol="dh")
        aggregator_client.wait_until_ready(timeout=30)
        trainer = build_demo_trainer(
            batch_size=config.worker.batch_size,
            max_grad_norm=config.privacy.max_gradient_norm,
        )
        init_flat, manifest = flatten_state(trainer.model.state_dict())
        actors.append(
            {
                "worker_id": f"v2-worker-{index}",
                "client": aggregator_client,
                "trainer": trainer,
                "init_flat": init_flat,
                "manifest": manifest,
            }
        )

    def load_global_into(actor, accumulated_delta) -> None:
        if not accumulated_delta:
            return
        base = actor["init_flat"]
        updated = [base[i] + float(accumulated_delta[i]) for i in range(len(base))]
        state = unflatten(updated, actor["manifest"])
        actor["trainer"].model.load_state_dict(
            {key: torch.tensor(value) for key, value in state.items()}
        )

    task_id = config.chain.task_id
    chain = worker.chain_client
    # Accumulated global delta BEFORE the current round — the v2 DA
    # checkpoint derives its per-round delta from it (post − pre).
    previous_accumulated: list[float] = []
    for round_index in range(1, args.rounds + 1):
        epoch = chain.get_task_epoch(task_id)

        # Phase 0: registration + pull the current global model.
        for actor in actors:
            actor["client"].register_worker(actor["worker_id"], epoch)
            snapshot = actor["client"].get_global_model(
                worker_id=actor["worker_id"], task_id=task_id
            )
            load_global_into(actor, list(snapshot.accumulated_delta))

        # Phase 1: local training + on-chain V2Sketch commitment per worker.
        results = []
        for index, actor in enumerate(actors):

            def prepare_payload(*, quantized_values, task_id, epoch, shard_index, **_):
                return actor["client"].prepare_v2_payload(
                    worker_id=actor["worker_id"],
                    task_id=task_id,
                    epoch=epoch,
                    shard_index=shard_index,
                    quantized_values=quantized_values,
                )

            result = worker.process_v2_training_round(
                trainer=actor["trainer"],
                shard_index=index,
                epoch=epoch,
                payload_preparer=prepare_payload,
            )
            results.append(result)

        # Phase 2: protocol-4 payload-root-bound vector upload. Because this
        # single-signer demo maps one actor to each shard, each actor belongs
        # to an independent one-member masking cohort (see the docstring).
        for index, actor in enumerate(actors):
            update = results[index].v2_update
            actor["client"].submit_v2_vector(
                worker_id=actor["worker_id"],
                task_id=task_id,
                epoch=epoch,
                shard_index=index,
                quantized_values=update["quantized_values"],
                commitment_ref=update["update_root"],
                prepared_payload=update["prepared_payload"],
            )

        # Phase 3: delayed-seed sketch openings (Merkle-bound to the on-chain
        # update roots); the aggregator finalizes on the last one.
        for index, actor in enumerate(actors):
            update = results[index].v2_update
            seed = actor["client"].wait_for_round_sketch_seed(
                worker_id=actor["worker_id"], task_id=task_id, epoch=epoch, timeout=60
            )
            opening = build_sketch_opening(
                worker_id=actor["worker_id"],
                task_id=task_id,
                epoch=epoch,
                shard_index=index,
                quantized_values=update["quantized_values"],
                salts=update["salts"],
                update_root=update["update_root"],
                sketch_seed=seed,
                sketch_dim=config.verification.sketch_dim,
            )
            actor["client"].submit_sketch_opening(
                worker_id=actor["worker_id"],
                task_id=task_id,
                epoch=epoch,
                opening=opening,
            )

        # Phase 4: the round is aggregated — report the new global state.
        snapshot = actors[0]["client"].get_global_model(
            worker_id=actors[0]["worker_id"], task_id=task_id
        )
        print(
            json.dumps(
                {
                    "round": round_index,
                    "task_id": task_id,
                    "epoch": epoch,
                    "workers": len(actors),
                    "rounds_aggregated": int(snapshot.rounds_aggregated),
                    "mean_loss": round(
                        sum(result.loss for result in results) / len(results), 6
                    ),
                    "global_delta_l2": round(
                        sum(x * x for x in snapshot.accumulated_delta) ** 0.5, 6
                    ),
                }
            ),
            flush=True,
        )
        if int(snapshot.rounds_aggregated) != round_index:
            raise RuntimeError(
                f"aggregator did not finalize round {round_index} "
                f"(rounds_aggregated={snapshot.rounds_aggregated})"
            )
        # M2 round anchoring: drive the on-chain Aggregation round state
        # machine for the finalized aggregator round. The bonded signer is
        # the only aggregator on the local testnet, so it is always the
        # elected round leader; finalize_unattested (dev bridge) updates the
        # canonical checkpoint and advances the task training epoch.
        anchor = actors[0]["client"].get_round_anchor(
            worker_id=actors[0]["worker_id"], task_id=task_id, epoch=epoch
        )
        epoch_advanced_by_round = False
        if anchor.ready:
            if round_index == 1:
                try:
                    chain.bond_aggregator()
                except Exception as exc:  # already bonded on reruns
                    print(f"bond_aggregator: {exc}", flush=True)
                try:
                    # Local demo cadence: allow back-to-back rounds instead of
                    # the default ~10-block interval.
                    chain.set_round_interval(task_id, 1)
                except Exception as exc:
                    print(f"set_round_interval: {exc}", flush=True)
            round_state = _wait_for_open_round(chain, task_id)
            chain.close_commits(task_id)
            chain.finalize_seed(task_id)
            # Spec 12 (M3): V2.1 commitments (vector_meta present) require
            # on-chain coordinate openings before the proposal, and the
            # proposed aggregate_sketch_hash must equal the chain's
            # wrapping-i128 sum over the CHAIN-derived coordinates (not the
            # aggregator's delayed-seed sketch, which lives in the
            # transcript). All demo commitments are signed by the single
            # funded account, so exactly one opening set (binding the first
            # commitment, shard 0) is submitted.
            chain_sketch_hash = bytes(anchor.aggregate_sketch_hash)
            if hasattr(chain, "get_round_context_hash"):
                chain_sketch_hash = _submit_chain_openings(
                    chain,
                    task_id,
                    results[0].v2_update,
                    sketch_dim=config.verification.sketch_dim,
                )
            # M6 dual-layer DA: publish transcript + checkpoint + manifest to
            # the configured object store (FLCHAIN_OBJECT_STORE=s3|local) and
            # bind the REAL manifest hash on-chain; zeros when no store is
            # configured (legacy dev behaviour).
            checkpoint_cid = f"local-round-{round_index}"
            da_manifest_hash, bound_transcript_root = _publish_round_da(
                chain,
                task_id,
                round_state,
                epoch=epoch,
                anchor=anchor,
                checkpoint_cid=checkpoint_cid,
                snapshot=snapshot,
                previous_delta=previous_accumulated,
            )
            chain.propose_aggregate(
                task_id,
                participant_root=bytes(anchor.participant_set_hash),
                # DA published: bind the byte-verifiable transcript root;
                # storeless runs keep the aggregator's anchor hash (legacy,
                # verifier reports the dimension unverified).
                transcript_root=(
                    bound_transcript_root
                    if bound_transcript_root is not None
                    else bytes(anchor.transcript_hash)
                ),
                aggregate_sketch_hash=chain_sketch_hash,
                checkpoint_cid=checkpoint_cid,
                da_manifest_hash=da_manifest_hash,
            )
            chain.finalize_unattested(task_id)
            checkpoint = chain.get_canonical_checkpoint(task_id)
            if checkpoint is None or int(checkpoint["round_id"]) != int(
                round_state["round_id"]
            ):
                raise RuntimeError(
                    f"canonical checkpoint missing/stale after finalizing round "
                    f"{round_state['round_id']} (epoch {epoch}): {checkpoint}"
                )
            epoch_advanced_by_round = True
            try:  # permissionless bookkeeping; non-fatal if it races
                chain.settle_round(task_id, int(round_state["round_id"]))
            except Exception as exc:
                print(f"settle_round: {exc}", flush=True)
            print(
                json.dumps(
                    {
                        "round_anchored": epoch,
                        "chain_round": int(round_state["round_id"]),
                    }
                ),
                flush=True,
            )

        # A Finalized round already advanced the training epoch; otherwise
        # fall back to the fl-pow crank (gated on this epoch's verified
        # commitments, which the phase-1 submissions produced). Spec 18
        # chains REJECT the crank for V2Sketch tasks
        # (EpochAdvanceProfileMismatch — the epoch advances only via round
        # finalization), so the fallback is best-effort.
        if not epoch_advanced_by_round:
            try:
                chain.advance_task_epoch(task_id)
            except Exception as exc:
                print(f"advance_task_epoch fallback rejected: {exc}", flush=True)

        previous_accumulated = [float(x) for x in snapshot.accumulated_delta]

        if args.settle:
            _settle_round(args, worker, chain, task_id, epoch)
        if args.round_interval > 0 and round_index < args.rounds:
            time.sleep(args.round_interval)


def _publish_round_da(
    chain,
    task_id: int,
    round_state,
    *,
    epoch: int,
    anchor,
    checkpoint_cid: str,
    snapshot,
    previous_delta: list[float] | None = None,
) -> tuple[bytes, bytes | None]:
    """M6: publish the round's DA objects; returns ``(manifest_hash,
    transcript_root)`` — the byte-bound transcript root to propose with, or
    ``None`` when no store is configured.

    The checkpoint payload is version 2 (``da_checkpoint.RoundCheckpoint``):
    it carries the accumulated global delta after this round plus this
    round's contribution (post − ``previous_delta``), so a verifier can
    rebuild both models and evaluate the round's validation-loss delta from
    this one object. The publish itself is the shared
    ``da_publisher.publish_round_da`` routine (same byte layout as any
    future leader daemon).

    Returns 32 zero bytes when no object store is configured (the proposal
    then commits to no manifest, pre-M6 semantics)."""
    import json as _json

    from flchain_fl.da_publisher import (
        TRANSCRIPT_BINDING,
        build_round_checkpoint,
        publish_round_da,
        transcript_root_of,
    )
    from flchain_fl.object_store import build_object_store

    try:
        store = build_object_store()
    except Exception as exc:  # noqa: BLE001 - misconfigured DA is loud but non-fatal here
        print(f"da: object store disabled: {exc}", flush=True)
        return b"\x00" * 32, None
    if store is None:
        return b"\x00" * 32, None

    round_id = int(round_state["round_id"])
    attempt = int(round_state.get("attempt", 1))
    transcript = {
        "binding": TRANSCRIPT_BINDING,
        "task_id": int(task_id),
        "epoch": int(epoch),
        "round_id": round_id,
        "attempt": attempt,
        "participant_set_hash": bytes(anchor.participant_set_hash).hex(),
        "aggregator_transcript_hash": bytes(anchor.transcript_hash).hex(),
        "aggregate_sketch_hash": bytes(anchor.aggregate_sketch_hash).hex(),
        "num_workers": int(anchor.num_workers),
    }
    checkpoint = build_round_checkpoint(
        task_id=int(task_id),
        epoch=int(epoch),
        checkpoint_cid=checkpoint_cid,
        rounds_aggregated=int(snapshot.rounds_aggregated),
        model="demo",
        accumulated_delta=list(snapshot.accumulated_delta),
        previous_delta=previous_delta,
    )
    _manifest, digest = publish_round_da(
        store,
        task_id=int(task_id),
        round_id=round_id,
        attempt=attempt,
        epoch=int(epoch),
        transcript=transcript,
        checkpoint=checkpoint,
    )
    print(
        _json.dumps({"da_published": round_id, "manifest_hash": digest.hex()}),
        flush=True,
    )
    return digest, transcript_root_of(transcript)


def _submit_chain_openings(chain, task_id: int, v2_update, *, sketch_dim: int) -> bytes:
    """Spec 12 (M3): submit the worker's V2.1 coordinate openings for the
    chain-derived coordinates and freeze the participant set.

    Returns the aggregate sketch hash the chain will recompute (the
    wrapping-i128 sum of the submitted contributions), which the leader must
    echo in ``propose_aggregate``."""
    from flchain_fl.sketch import (
        aggregate_sketch_hash,
        coordinate_merkle_proof,
        derive_opening_seed,
        derive_signed_coordinates,
        wrap_i128,
    )

    state = chain.get_round(task_id)
    raw_seed = state.get("seed")
    if isinstance(raw_seed, str):
        seed = bytes.fromhex(raw_seed.replace("0x", ""))
    else:
        seed = bytes(raw_seed or b"")
    ctx_hash = chain.get_round_context_hash(task_id, 0)
    opening_seed = derive_opening_seed(seed, ctx_hash)

    values = [int(value) for value in v2_update["quantized_values"]]
    salts = [bytes(salt) for salt in v2_update["salts"]]
    count = min(int(sketch_dim), len(values))
    coords = derive_signed_coordinates(opening_seed, len(values), count)
    openings = [
        {
            "value": values[coord.index],
            "salt": salts[coord.index],
            "siblings": coordinate_merkle_proof(values, salts, coord.index),
        }
        for coord in coords
    ]
    chain.submit_openings(task_id, openings)
    chain.close_openings(task_id)
    sketch = [wrap_i128(coord.sign * values[coord.index]) for coord in coords]
    return aggregate_sketch_hash(sketch)


def _wait_for_open_round(chain, task_id: int, timeout: float = 120.0):
    """Crank until the task's current chain round is in ``Open``.

    ``crank_round`` is permissionless and fails deterministically with
    ``IntervalNotElapsed``/``DeadlineNotReached`` when there is nothing to do,
    so failures are simply retried until the cadence lets the round open."""
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        state = chain.get_round(task_id)
        if state is not None and state["phase"] == "Open":
            return state
        try:
            chain.crank_round(task_id)
        except Exception:
            pass  # interval/deadline not reached yet — retry
        time.sleep(2.0)
    raise TimeoutError(
        f"no Open aggregation round for task {task_id} within {timeout}s"
    )


def _settle_round(args, worker, chain, task_id: int, epoch: int) -> None:
    """Drive the epoch's economics: contributions, audits, settlement."""
    from flchain_fl.settlement import AuditorDaemon, AuditReveal, SettlementDriver

    settlement = SettlementDriver(chain)
    recorded = settlement.record_contributions(task_id, epoch)

    auditor = AuditorDaemon(chain)

    def selected_reveal(
        worker_id: str, selected_task: int, selected_epoch: int, shard: int
    ):
        material = worker.consume_audit_reveal(
            worker_id, selected_task, selected_epoch, shard
        )
        if material is None:
            return None
        material = dict(material)
        if args.byzantine_shard >= 0 and shard == args.byzantine_shard:
            # Byzantine injection: reveal a different sigma than committed.
            material["dp_sigma"] = material["dp_sigma"] * 3.0
        return AuditReveal(**material)

    outcomes = auditor.wait_and_resolve(
        task_id,
        reveal_provider=selected_reveal,
        timeout=30.0,
    )

    account = chain.account_id
    snapshot = settlement.settle(epoch, task_id=task_id, workers=[account])
    print(
        json.dumps(
            {
                "settled_epoch": epoch,
                "contributions_recorded": recorded,
                "audits_resolved": len(outcomes),
                "audits_failed": sum(1 for o in outcomes if not o.passed),
                "reward_balance": snapshot.reward_balances.get(account, 0),
                "reputation": snapshot.reputations.get(account, 0),
                "slash_count": snapshot.slash_counts.get(account, 0),
                "reserved_bond": chain.get_reserved_balance(account),
            }
        ),
        flush=True,
    )


if __name__ == "__main__":
    raise SystemExit(main())
