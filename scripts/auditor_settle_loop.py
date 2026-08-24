#!/usr/bin/env python3
"""Operator loop: verify selected DP reveals and settle epochs continuously.

FL-PoW schedules probabilistic audits on the manifest-defined fraction of
submissions (25% in the current production profile); if nobody
resolves them the pending queue hits its on-chain bound and every further
submission fails with TooManyPendingAudits (observed in practice: the FL
layer froze at epoch 57 while the chain kept finalizing happily). Rewards
similarly only move when epochs are settled, and settling prunes old
verified commitments before *their* bound fills up.

Since spec 11 this loop is also the permissionless driver of the Aggregation
pallet's round state machine for V2 tasks: `crank_round` every pass (opens
round 1, times out stalled attempts — rotating the leader — and opens the
next round after the cadence interval), plus the `finalize_unattested` dev
bridge and `settle_round` bookkeeping. Per-shard rounds (phase 5): the
V2 driver runs once per shard in ``OPERATOR_SHARDS`` (comma separated,
default the legacy shard 0). V1 tasks keep the legacy fl-pow
`advance_task_epoch` crank.

Set ``OPERATOR_UNATTESTED_FINALIZE=0`` whenever verifier sidecars run —
the dev bridge would otherwise race the attestation committee and finalize
rounds before any vote lands. Default: on in local/dev mode (legacy
single-daemon behaviour), off in ``FLCHAIN_DEPLOYMENT_MODE=production``.

Run one instance per devnet (any machine), e.g. in the worker image:

  docker run -d --name flchain-operator --restart unless-stopped \
      --network docker_default -v <repo>/fl:/app/fl:ro \
      -v <repo>/scripts/auditor_settle_loop.py:/app/loop.py:ro \
      -e PYTHONPATH=/app/fl -e CHAIN_ALLOW_DEV_KEYS=1 \
      --entrypoint python docker-worker /app/loop.py

Workers publish DP reveal material only after the corresponding commitment is
present in ``PendingAudits``.  Configure the worker and this operator with the
same private ``FLCHAIN_DP_AUDIT_REVEAL_DIR``. Missing reveals wait for
``AUDIT_REVEAL_GRACE_BLOCKS`` and then fail; they are never treated as passing.
A local-only unverified bypass exists for emergency development use, but is
explicit and rejected in production.
"""

from __future__ import annotations

import os
import time
import traceback

from flchain_fl.audit_transport import AuditRevealStore, AuditRevealStoreError
from flchain_fl.chain_client import SubstrateRPCClient, _validate_signer_uri
from flchain_fl.settlement import AuditorDaemon, PASS_SCORE_BPS, SettlementDriver

RPC_URL = os.getenv("CHAIN_RPC_URL", "ws://node:9944")
TASK_ID = int(os.getenv("TASK_ID", "0"))
INTERVAL = float(os.getenv("OPERATOR_INTERVAL_SECONDS", "30"))
# Per-shard rounds (phase 5): shards whose round state machines this
# operator cranks/settles (comma separated; default the legacy shard 0).
OPERATOR_SHARDS = [
    int(raw) for raw in os.getenv("OPERATOR_SHARDS", "0").split(",") if raw.strip()
]
SETTLE_LAG = 1  # settle epochs strictly older than (current - SETTLE_LAG)
DEPLOYMENT_MODE = os.getenv("FLCHAIN_DEPLOYMENT_MODE", "local").strip().lower()
REVEAL_DIRECTORY = os.getenv("FLCHAIN_DP_AUDIT_REVEAL_DIR")
MIN_DP_SIGMA_QUANTIZED = int(os.getenv("MIN_DP_SIGMA_QUANTIZED", "0"))
AUDIT_REVEAL_GRACE_BLOCKS = int(os.getenv("AUDIT_REVEAL_GRACE_BLOCKS", "20"))


def _env_flag(name: str, default: bool = False) -> bool:
    raw = os.getenv(name)
    if raw is None:
        return default
    return raw.strip().lower() in {"1", "true", "yes", "on"}


# Attesting -> Finalized via the `finalize_unattested` DEV BRIDGE. With the
# verifier sidecars attesting for real (and the leader daemon proposing),
# this operator call would race the committee and finalize rounds BEFORE any
# vote lands — so it must be off wherever verifiers run. Default: on for
# local/dev (legacy single-daemon behaviour), off in production mode (where
# the chain's genesis `allow_unattested_finalize=false` rejects it anyway).
UNATTESTED_FINALIZE = _env_flag(
    "OPERATOR_UNATTESTED_FINALIZE", DEPLOYMENT_MODE != "production"
)


ALLOW_UNVERIFIED_AUDITS = _env_flag("OPERATOR_ALLOW_UNVERIFIED_AUDITS", False)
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
    # OPERATOR_SIGNER_URI gives the operator its own key so it never shares
    # a nonce sequence with a worker (see docs/SOAK_M1_RESULTS.md §7.5);
    # CHAIN_SIGNER_URI stays as the fallback for existing deployments.
    signer_uri = os.getenv("OPERATOR_SIGNER_URI") or os.getenv("CHAIN_SIGNER_URI")
    sudo_uri = os.getenv("CHAIN_SUDO_URI")
    if DEPLOYMENT_MODE == "production":
        # Never fall back to the well-known dev keys in production: a bare
        # `//Alice` signer would cast committee votes with a public key.
        if not signer_uri:
            raise RuntimeError(
                "OPERATOR_SIGNER_URI (or CHAIN_SIGNER_URI) is required in "
                "production; refusing to fall back to the well-known dev key"
            )
        signer_env = (
            "OPERATOR_SIGNER_URI"
            if os.getenv("OPERATOR_SIGNER_URI")
            else "CHAIN_SIGNER_URI"
        )
        _validate_signer_uri(signer_env, signer_uri)
        # Audit voting, settlement, prune, and round cranks are permissionless
        # signed calls. Do not require the cold Root key in the auditor
        # container (Codex P1). If an operator optionally sets CHAIN_SUDO_URI,
        # still reject a well-known dev seed.
        if sudo_uri:
            _validate_signer_uri("CHAIN_SUDO_URI", sudo_uri)
    return SubstrateRPCClient(
        RPC_URL,
        signer_uri=signer_uri or "//Alice",
        sudo_uri=sudo_uri,
        auto_seal=False,
    )


def validate_audit_transport_config(
    *,
    deployment_mode: str,
    reveal_directory: str | None,
    allow_unverified_audits: bool,
    committee_uris: list[str] | None = None,
) -> None:
    """Reject unsafe audit-loop settings before any vote is cast."""
    if deployment_mode.strip().lower() != "production":
        return
    if allow_unverified_audits:
        raise RuntimeError(
            "OPERATOR_ALLOW_UNVERIFIED_AUDITS is forbidden in production"
        )
    if not reveal_directory:
        raise RuntimeError(
            "FLCHAIN_DP_AUDIT_REVEAL_DIR is required in production"
        )
    # The `//Alice,//Bob,//Charlie` default is the local/dev committee and
    # must never reach production: those keys are public.
    for uri in committee_uris or []:
        _validate_signer_uri("OPERATOR_COMMITTEE_URIS", uri)


class _SinglePendingAuditChain:
    """Delegate all calls except expose exactly one pending audit to a daemon."""

    def __init__(self, chain, entry: dict) -> None:
        self._chain = chain
        self._entry = dict(entry)

    def list_pending_audits(self, task_id: int) -> list[dict]:
        if int(self._entry.get("task_id", task_id)) != int(task_id):
            return []
        return [dict(self._entry)]

    def __getattr__(self, name: str):
        return getattr(self._chain, name)


def drain_pending_audits(
    chain,
    *,
    task_id: int,
    reveal_store: AuditRevealStore | None,
    committee_uris: list[str] | None,
    min_dp_sigma_quantized: int = 0,
    allow_unverified_audits: bool = False,
    reveal_grace_blocks: int = 20,
) -> tuple[int, int, int]:
    """Resolve available verified reveals; return ``(resolved, skipped, bypassed)``.

    Entries are handled individually so one missing worker reveal cannot make
    ``AuditorDaemon`` fail unrelated workers.  If an RPC vote fails after a
    reveal is consumed, the reveal is atomically put back for a later retry.
    """
    resolved = 0
    skipped = 0
    bypassed = 0
    for raw_entry in chain.list_pending_audits(task_id):
        entry = dict(raw_entry)
        key = (
            str(entry["worker"]),
            int(task_id),
            int(entry["epoch"]),
            int(entry["shard_index"]),
        )
        reveal = None
        if reveal_store is not None:
            try:
                reveal = reveal_store.consume(*key)
            except AuditRevealStoreError as exc:
                skipped += 1
                print(
                    f"audit reveal rejected: epoch={key[2]} worker={key[0]} "
                    f"error={exc}",
                    flush=True,
                )
                continue

        if reveal is None:
            if allow_unverified_audits:
                chain.resolve_audit(
                    task_id=task_id,
                    worker=key[0],
                    epoch=key[2],
                    shard_index=key[3],
                    passed=True,
                    audit_score_bps=PASS_SCORE_BPS,
                    committee_uris=committee_uris or None,
                )
                bypassed += 1
                print(
                    "UNVERIFIED DEV AUDIT BYPASS: "
                    f"epoch={key[2]} worker={key[0]}",
                    flush=True,
                )
            else:
                requested_at = entry.get("requested_at")
                # The pallet always sets requested_at when scheduling an audit,
                # but if it is ever absent (older storage shape) do not skip
                # the entry forever — treat it as past its deadline and let the
                # failed-reveal path resolve it.
                if requested_at is None:
                    expired = True
                elif hasattr(chain, "get_block_number"):
                    expired = int(chain.get_block_number()) >= int(requested_at) + max(
                        1, int(reveal_grace_blocks)
                    )
                else:
                    expired = False
                if expired:
                    daemon = AuditorDaemon(
                        _SinglePendingAuditChain(chain, entry),
                        min_dp_sigma_quantized=min_dp_sigma_quantized,
                        committee_uris=committee_uris,
                    )
                    outcomes = daemon.resolve_pending(task_id, {})
                    resolved += len(outcomes)
                    print(
                        f"audit failed after reveal deadline: epoch={key[2]} "
                        f"worker={key[0]}",
                        flush=True,
                    )
                else:
                    skipped += 1
                    print(
                        f"audit awaiting selected reveal: epoch={key[2]} worker={key[0]}",
                        flush=True,
                    )
            continue

        daemon = AuditorDaemon(
            _SinglePendingAuditChain(chain, entry),
            min_dp_sigma_quantized=min_dp_sigma_quantized,
            committee_uris=committee_uris,
        )
        try:
            outcomes = daemon.resolve_pending(task_id, {key: reveal})
        except Exception:
            # Preserve the one-shot reveal if voting/RPC failed. Duplicate
            # committee votes are ignored by the chain client on retry.
            if reveal_store is not None:
                reveal_store.publish(*key, reveal)
            raise
        for outcome in outcomes:
            resolved += 1
            print(
                f"audit resolved: epoch={outcome.epoch} worker={outcome.worker} "
                f"passed={outcome.passed} reason={outcome.reason}",
                flush=True,
            )
    return resolved, skipped, bypassed


def _build_chain_with_retry() -> SubstrateRPCClient:
    while True:
        try:
            return build_chain()
        except OSError as exc:
            # Startup dependency (node not up yet) — keep retrying instead of
            # dying on first boot. Config errors (RuntimeError/SystemExit) are
            # not caught here and fail fast.
            print(
                f"operator startup dependency unavailable: {exc}; "
                f"retrying in {INTERVAL}s",
                flush=True,
            )
            time.sleep(INTERVAL)


def main() -> None:
    validate_audit_transport_config(
        deployment_mode=DEPLOYMENT_MODE,
        reveal_directory=REVEAL_DIRECTORY,
        allow_unverified_audits=ALLOW_UNVERIFIED_AUDITS,
        committee_uris=COMMITTEE_URIS,
    )
    chain = _build_chain_with_retry()
    driver = SettlementDriver(chain)
    reveal_store = (
        AuditRevealStore(REVEAL_DIRECTORY) if REVEAL_DIRECTORY else None
    )
    last_settled = int(os.getenv("OPERATOR_START_EPOCH", "0"))

    print(
        f"operator loop: rpc={RPC_URL} task={TASK_ID} interval={INTERVAL}s "
        f"unattested_finalize={int(UNATTESTED_FINALIZE)}",
        flush=True,
    )
    while True:
        try:
            # 0. AuditResults is a bounded vec; once it fills, resolve_audit
            # fails forever and the FL pipeline deadlocks. Reclaim near the cap
            # via the runtime's signed prune_audit_results (the same path
            # SettlementDriver.settle uses at settle time) instead of a sudo
            # kill_storage. Retention-gated on-chain (RetentionNotElapsed) —
            # tolerate and let a later pass retry. Production relies solely on
            # the per-epoch settle prune; the ad-hoc emergency prune is
            # dev-only.
            results = chain._query_value("FlPow", "AuditResults", [TASK_ID]) or []
            if len(results) > 32 and DEPLOYMENT_MODE != "production":
                try:
                    chain.prune_audit_results(
                        TASK_ID, before_epoch=chain.get_task_epoch(TASK_ID) + 1
                    )
                except Exception as exc:  # noqa: BLE001 - retention window
                    if "RetentionNotElapsed" not in str(exc):
                        traceback.print_exc()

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
            #   bonded aggregator — scripts/leader_loop.py, not this loop.
            # * V1 tasks: keep the legacy fl-pow `advance_task_epoch` crank
            #   (gated on-chain on >=1 verified commitment for the epoch).
            try:
                profile = chain.get_task_verification_profile(TASK_ID)
            except Exception:
                profile = None
                traceback.print_exc()
            if profile == "V2Sketch":
                # Per-shard rounds (phase 5): the permissionless side of the
                # state machine runs once per configured shard
                # (OPERATOR_SHARDS, default the legacy shard 0).
                for shard in OPERATOR_SHARDS:
                    try:
                        chain.crank_round(TASK_ID, shard_index=shard)
                        state = chain.get_round(TASK_ID, shard_index=shard) or {}
                        print(
                            f"crank_round[shard {shard}]: round={state.get('round_id')} "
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
                        state = chain.get_round(TASK_ID, shard_index=shard)
                        if state and state.get("phase") == "Attesting":
                            # With OPERATOR_UNATTESTED_FINALIZE=0 the round stays
                            # Attesting until the verifier committee's quorum
                            # finalizes (or challenges) it — the dev bridge would
                            # race and preempt the vote.
                            if UNATTESTED_FINALIZE:
                                chain.finalize_unattested(TASK_ID, shard_index=shard)
                                print(
                                    f"round {state['round_id']} (shard {shard}) "
                                    "finalized (unattested dev bridge)",
                                    flush=True,
                                )
                        elif state and state.get("phase") == "Finalized":
                            chain.settle_round(
                                TASK_ID, int(state["round_id"]), shard_index=shard
                            )
                            print(
                                f"round {state['round_id']} (shard {shard}) settled",
                                flush=True,
                            )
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

            # 1. Verify and resolve only those selected audits whose private
            # reveal has arrived. Missing reveals never pass by default.
            try:
                drain_pending_audits(
                    chain,
                    task_id=TASK_ID,
                    reveal_store=reveal_store,
                    committee_uris=COMMITTEE_URIS,
                    min_dp_sigma_quantized=MIN_DP_SIGMA_QUANTIZED,
                    allow_unverified_audits=ALLOW_UNVERIFIED_AUDITS,
                    reveal_grace_blocks=AUDIT_REVEAL_GRACE_BLOCKS,
                )
            except Exception:
                traceback.print_exc()

            # 2. Record contributions + settle every fully-elapsed epoch.
            current = chain.get_task_epoch(TASK_ID)
            for past in range(last_settled + 1, max(current - SETTLE_LAG, last_settled)):
                try:
                    recorded = driver.record_contributions(TASK_ID, past)
                    driver.settle(past, task_id=TASK_ID)
                    print(f"settled epoch {past} (contributions={recorded})", flush=True)
                    last_settled = past
                except Exception:
                    traceback.print_exc()
                    # Do not advance past a failed / still-open epoch: later
                    # tasks' recipients would never be revisited (Codex P1).
                    break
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
