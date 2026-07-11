#!/usr/bin/env python3
"""Devnet operator loop: resolve pending audits + settle epochs continuously.

FL-PoW schedules probabilistic audits on ~5% of submissions; if nobody
resolves them the pending queue hits its on-chain bound and every further
submission fails with TooManyPendingAudits (observed in practice: the FL
layer froze at epoch 57 while the chain kept finalizing happily). Rewards
similarly only move when epochs are settled, and settling prunes old
verified commitments before *their* bound fills up.

Since spec 11 this loop is also the permissionless driver of the Aggregation
pallet's round state machine for V2 tasks: `crank_round` every pass (opens
round 1, times out stalled attempts — rotating the leader — and opens the
next round after the cadence interval), plus the `finalize_unattested` dev
bridge and `settle_round` bookkeeping. V1 tasks keep the legacy fl-pow
`advance_task_epoch` crank.

Run one instance per devnet (any machine), e.g. in the worker image:

  docker run -d --name flchain-operator --restart unless-stopped \
      --network docker_default -v <repo>/fl:/app/fl:ro \
      -v <repo>/scripts/auditor_settle_loop.py:/app/loop.py:ro \
      -e PYTHONPATH=/app/fl -e CHAIN_ALLOW_DEV_KEYS=1 \
      --entrypoint python docker-worker /app/loop.py

Devnet caveat: pending audits are resolved as PASSED without checking DP
reveal material — the reveal transport (worker -> auditor) is not deployed
yet, and failing them would slash honest workers. Replace with
AuditorDaemon.resolve_pending(+reveals) once the reveal channel exists.
"""

from __future__ import annotations

import os
import time
import traceback

from flchain_fl.chain_client import SubstrateRPCClient
from flchain_fl.settlement import PASS_SCORE_BPS, SettlementDriver

RPC_URL = os.getenv("CHAIN_RPC_URL", "ws://node:9944")
TASK_ID = int(os.getenv("TASK_ID", "0"))
INTERVAL = float(os.getenv("OPERATOR_INTERVAL_SECONDS", "30"))
SETTLE_LAG = 1  # settle epochs strictly older than (current - SETTLE_LAG)
# Audit verdicts are a committee threshold vote (ceil(2c/3) of the DPoS
# delegates). On the dev/devnet chains the operator holds the well-known
# delegate keys and casts all votes itself; a production operator only
# controls its own delegate key and relies on the other validators' loops.
COMMITTEE_URIS = [
    uri.strip()
    for uri in os.getenv("OPERATOR_COMMITTEE_URIS", "//Alice,//Bob,//Charlie").split(",")
    if uri.strip()
]


def build_chain() -> SubstrateRPCClient:
    return SubstrateRPCClient(
        RPC_URL,
        signer_uri=os.getenv("CHAIN_SIGNER_URI", "//Alice"),
        sudo_uri=os.getenv("CHAIN_SUDO_URI", "//Alice"),
        auto_seal=False,
    )


def main() -> None:
    chain = build_chain()
    driver = SettlementDriver(chain)
    last_settled = int(os.getenv("OPERATOR_START_EPOCH", "0"))

    print(f"operator loop: rpc={RPC_URL} task={TASK_ID} interval={INTERVAL}s", flush=True)
    while True:
        try:
            # 0. DEVNET WORKAROUND: the fl-pow pallet has no prune path for
            # AuditResults (unlike VerifiedCommitments); once the bounded vec
            # fills, resolve_audit fails forever and the FL pipeline deadlocks
            # (observed live at epoch 74). Until the runtime adds
            # prune_audit_results, clear the storage via sudo before it fills.
            results = chain._query_value("FlPow", "AuditResults", [TASK_ID]) or []
            if len(results) > 32:
                sub = chain._substrate
                key = sub.create_storage_key("FlPow", "AuditResults", [TASK_ID])
                inner = sub.compose_call(
                    call_module="System",
                    call_function="kill_storage",
                    call_params={"keys": [key.to_hex()]},
                )
                call = sub.compose_call(
                    call_module="Sudo", call_function="sudo", call_params={"call": inner.value}
                )
                nonce = sub.get_account_nonce(chain._sudo_signer.ss58_address)
                ext = sub.create_signed_extrinsic(call=call, keypair=chain._sudo_signer, nonce=nonce)
                sub.submit_extrinsic(ext, wait_for_inclusion=False)
                print(f"audit-results近上限({len(results)}), kill_storage submitted", flush=True)

            # 0b. Drive round/epoch progress, split by verification profile
            # (spec 11):
            #
            # * V2 tasks: the Aggregation pallet is the epoch driver — a
            #   Finalized round advances task.epoch. The operator runs the
            #   PERMISSIONLESS side of the state machine every pass:
            #   `crank_round` (open round 1 / time out a stalled attempt,
            #   rotating the leader / open the next round after the cadence
            #   interval), plus `finalize_unattested` (dev bridge) and
            #   `settle_round` bookkeeping. The leader-only transitions
            #   (close_commits/finalize_seed/propose_aggregate) belong to the
            #   bonded aggregator, not this loop.
            # * V1 tasks: keep the legacy fl-pow `advance_task_epoch` crank
            #   (gated on-chain on >=1 verified commitment for the epoch).
            try:
                profile = chain.get_task_verification_profile(TASK_ID)
            except Exception:
                profile = None
                traceback.print_exc()
            if profile == "V2Sketch":
                try:
                    chain.crank_round(TASK_ID)
                    state = chain.get_round(TASK_ID) or {}
                    print(
                        f"crank_round: round={state.get('round_id')} "
                        f"attempt={state.get('attempt')} phase={state.get('phase')}",
                        flush=True,
                    )
                except Exception as exc:
                    # Deterministic "nothing to do" outcomes are expected on
                    # most passes; anything else is worth logging.
                    message = str(exc)
                    if not any(
                        marker in message
                        for marker in (
                            "DeadlineNotReached",
                            "IntervalNotElapsed",
                            "TaskNotAssignable",
                            "TaskNotFound",
                            "NoAggregators",
                        )
                    ):
                        traceback.print_exc()
                try:
                    state = chain.get_round(TASK_ID)
                    if state and state.get("phase") == "Attesting":
                        chain.finalize_unattested(TASK_ID)
                        print(f"round {state['round_id']} finalized (unattested dev bridge)", flush=True)
                    elif state and state.get("phase") == "Finalized":
                        chain.settle_round(TASK_ID, int(state["round_id"]))
                        print(f"round {state['round_id']} settled", flush=True)
                except Exception:
                    traceback.print_exc()
            elif profile == "V1Norm":
                try:
                    cur = chain.get_task_epoch(TASK_ID)
                    if any(int(dict(x).get("epoch", -1)) == cur for x in chain.list_commitments(TASK_ID)):
                        chain.advance_task_epoch(TASK_ID)
                        new = chain.get_task_epoch(TASK_ID)
                        if new != cur:
                            print(f"advanced epoch {cur} -> {new}", flush=True)
                except Exception:
                    traceback.print_exc()

            # 1. Drain pending audits (devnet: resolve as passed, see docstring).
            for entry in chain.list_pending_audits(TASK_ID):
                try:
                    chain.resolve_audit(
                        task_id=TASK_ID,
                        worker=str(entry["worker"]),
                        epoch=int(entry["epoch"]),
                        shard_index=int(entry["shard_index"]),
                        passed=True,
                        audit_score_bps=PASS_SCORE_BPS,
                        committee_uris=COMMITTEE_URIS,
                    )
                    print(f"audit resolved: epoch={entry['epoch']} worker={entry['worker']}", flush=True)
                except Exception:
                    traceback.print_exc()

            # 2. Record contributions + settle every fully-elapsed epoch.
            current = chain.get_task_epoch(TASK_ID)
            for past in range(last_settled + 1, max(current - SETTLE_LAG, last_settled)):
                try:
                    recorded = driver.record_contributions(TASK_ID, past)
                    driver.settle(past, task_id=TASK_ID)
                    print(f"settled epoch {past} (contributions={recorded})", flush=True)
                except Exception:
                    traceback.print_exc()
                last_settled = past
        except Exception:
            traceback.print_exc()
            # A node restart leaves the websocket permanently broken; rebuild
            # the client (and the driver holding it) so the next pass works.
            try:
                chain = build_chain()
                driver = SettlementDriver(chain)
                print("rpc client reconnected", flush=True)
            except Exception:
                traceback.print_exc()
        time.sleep(INTERVAL)


if __name__ == "__main__":
    main()
