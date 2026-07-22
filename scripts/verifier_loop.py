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


def build_chain() -> SubstrateRPCClient:
    return SubstrateRPCClient(
        RPC_URL,
        signer_uri=os.environ["CHAIN_SIGNER_URI"],
        auto_seal=False,
    )


def main() -> None:
    chain = build_chain()
    verifiers = {
        (task_id, shard): RoundVerifier(chain, task_id, shard_index=shard)
        for task_id in TASK_IDS
        for shard in SHARDS
    }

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
                print("rpc client reconnected", flush=True)
            except Exception:
                traceback.print_exc()
        time.sleep(INTERVAL)


if __name__ == "__main__":
    main()
