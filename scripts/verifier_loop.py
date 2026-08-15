#!/usr/bin/env python3
"""Per-validator verifier sidecar loop (M4).

Runs next to each validator with THAT validator's delegate key
(``CHAIN_SIGNER_URI``). Every pass it checks each configured task's current
aggregation round: if the round is ``Attesting`` it recomputes the
chain-checkable dimensions (aggregate sketch from the on-chain
``RoundOpenings`` of the frozen ``RoundParticipants``; advisory
participant-root comparison; transcript root is not checkable until the
Phase 6 DA layer) and submits a hash-bound ``attest_round`` vote. With
``ceil(2c/3)`` validators running this loop, rounds finalize (or get
challenged) without the ``finalize_unattested`` dev bridge — the
production-spec posture is ``aggregation.allow_unattested_finalize=false``.

P2b transcript audit (optional but load-bearing): set ``VERIFIER_POTT=1``
and ``VERIFIER_EVAL_MODEL`` and each pass ALSO plays this account's part in
the commit-reveal audit vote, re-executing a beacon-selected slice of the
audited worker's claimed trajectory (docs/FLPOW_SECURITY.md S1). Without it
the verdict is "a reveal showed up", which cannot distinguish real training
from a well-formed fabrication.

Spec 14 loss reporting (optional): set ``VERIFIER_EVAL_MODEL``
(``demo``/``mnist-cnn``; requires torch and the independent DA store
``VERIFIER_DA_URL``/``VERIFIER_DA_DIR``) and an approving pass also
evaluates the round's v2 DA checkpoint on the fixed validation set
(``VERIFIER_EVAL_SEED``/``VERIFIER_EVAL_SAMPLES``) and submits
``report_round_loss`` alongside the vote.

Deploy (docker compose profile ``verifier``, one per validator machine):

  CHAIN_RPC_URL=ws://node:9944 CHAIN_SIGNER_URI=<validator-suri> \
      TASK_ID=0 python scripts/verifier_loop.py

Reuses the operator-loop skeleton: reconnect on websocket death, idempotent
passes (duplicate votes are rejected deterministically on-chain and
tolerated here), exception-tolerant.
"""

from __future__ import annotations

import json
import os
import time
import traceback

from flchain_fl.chain_client import SubstrateRPCClient
from flchain_fl.verifier import RoundVerifier

RPC_URL = os.getenv("CHAIN_RPC_URL", "ws://node:9944")
TASK_IDS = [
    int(raw)
    for raw in os.getenv("VERIFIER_TASK_IDS", os.getenv("TASK_ID", "0")).split(",")
    if raw.strip()
]
INTERVAL = float(os.getenv("VERIFIER_INTERVAL_SECONDS", "15"))
# Per-shard rounds phase 3: one verifier instance per (task, shard).
SHARDS = [
    int(raw)
    for raw in os.getenv("VERIFIER_SHARDS", "0").split(",")
    if raw.strip()
]
POTT = os.getenv("VERIFIER_POTT", "").strip().lower() in {"1", "true", "yes", "on"}


def build_audit_voter(chain):
    """This account's commit-reveal audit voter, or `None` if PoTT is off.

    Built with a real `TranscriptAuditor` when the model family is
    configured. A verifier WITHOUT one falls back to "a reveal showed up",
    which is exactly the verdict P2b exists to replace — so this refuses to
    build a voter it cannot back with re-execution, rather than quietly
    voting on nothing.
    """
    if not POTT:
        return None
    from flchain_fl.audit_committee import AuditCommitteeVoter
    from flchain_fl.audit_transport import AuditRevealStore
    from flchain_fl.step_reexec import TorchStepReexecutor
    from flchain_fl.transcript_audit import TranscriptAuditor

    model_name = os.getenv("VERIFIER_EVAL_MODEL", "").strip()
    if not model_name:
        raise RuntimeError(
            "VERIFIER_POTT=1 needs VERIFIER_EVAL_MODEL: without the model "
            "family the auditor cannot re-execute a step, and a verifier that "
            "votes without re-executing is the pre-P2b behaviour"
        )

    def factory():
        from flchain_fl.model_zoo import build_trainer

        trainer = build_trainer(
            model_name,
            batch_size=int(os.getenv("VERIFIER_EVAL_BATCH_SIZE", "8")),
            max_grad_norm=float(os.getenv("MAX_GRADIENT_NORM", "10.0")),
        )
        return trainer.model, trainer.optimizer, trainer.loss_fn

    epsilon_raw = os.getenv("VERIFIER_POTT_EPSILON", "").strip()
    auditor = TranscriptAuditor(
        chain,
        reexecutor=TorchStepReexecutor(factory),
        epsilon=float(epsilon_raw) if epsilon_raw else None,
    )
    return AuditCommitteeVoter(
        chain,
        account_pubkey=chain.account_pubkey(None),
        reveal_store=AuditRevealStore(os.environ["FLCHAIN_DP_AUDIT_REVEAL_DIR"]),
        auditor=auditor,
        state_path=os.getenv("FLCHAIN_AUDIT_VOTE_STATE") or None,
        grace_blocks=int(os.getenv("VERIFIER_AUDIT_GRACE_BLOCKS", "20")),
    )


def build_chain() -> SubstrateRPCClient:
    signer_uri = os.getenv("CHAIN_SIGNER_URI")
    if not signer_uri:
        raise SystemExit(
            "CHAIN_SIGNER_URI is required (this validator's delegate key); "
            "set it before starting the verifier loop"
        )
    return SubstrateRPCClient(
        RPC_URL,
        signer_uri=signer_uri,
        auto_seal=False,
    )


def _build_chain_with_retry() -> SubstrateRPCClient:
    while True:
        try:
            return build_chain()
        except OSError as exc:
            # Startup dependency (node not up yet) — keep retrying instead of
            # dying on first boot. Config errors (SystemExit for a missing
            # CHAIN_SIGNER_URI, RuntimeError for a rejected dev key) are not
            # caught here and fail fast.
            print(
                f"verifier startup dependency unavailable: {exc}; "
                f"retrying in {INTERVAL}s",
                flush=True,
            )
            time.sleep(INTERVAL)


def main() -> None:
    chain = _build_chain_with_retry()
    verifiers = {
        (task_id, shard): RoundVerifier(chain, task_id, shard_index=shard)
        for task_id in TASK_IDS
        for shard in SHARDS
    }
    audit_voter = build_audit_voter(chain)

    print(
        f"verifier loop: rpc={RPC_URL} tasks={TASK_IDS} interval={INTERVAL}s",
        flush=True,
    )
    while True:
        try:
            for (task_id, _shard), verifier in verifiers.items():
                try:
                    verdict = verifier.run_once()
                    if verdict is not None:
                        print(verdict.to_json(), flush=True)
                    if audit_voter is not None:
                        for event in audit_voter.run_once(task_id):
                            print(json.dumps(event), flush=True)
                except Exception as exc:
                    # Deterministic "nothing to do"/"already voted" outcomes
                    # are expected; anything else is worth a traceback.
                    message = str(exc)
                    if not any(
                        marker in message
                        for marker in (
                            "DuplicateAttestation",
                            "PhaseMismatch",
                            "NotCommitteeMember",
                            "ProposalHashMismatch",
                        )
                    ):
                        traceback.print_exc()
        except Exception:
            traceback.print_exc()
            # A node restart leaves the websocket permanently broken;
            # rebuild the client (and the verifiers holding it).
            try:
                chain = build_chain()
                verifiers = {
                    (task_id, shard): RoundVerifier(chain, task_id, shard_index=shard)
                    for task_id in TASK_IDS
                    for shard in SHARDS
                }
                # Rebuild the voter too: it holds the dead client, and its
                # PERSISTED pending commitments are replayed from disk, so an
                # owed reveal survives the reconnect (an unrevealed
                # commitment is slashed on-chain).
                audit_voter = build_audit_voter(chain)
                print("rpc client reconnected", flush=True)
            except Exception:
                traceback.print_exc()
        time.sleep(INTERVAL)


if __name__ == "__main__":
    main()
