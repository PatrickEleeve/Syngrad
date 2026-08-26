#!/usr/bin/env bash
# Three-daemon V2 round smoke — the production round path with NO
# run_experiment involvement:
#
#   node + aggregator          (scripts/local_testnet.sh up)
#   worker daemon              commits, uploads, submits spec-12 openings
#   leader daemon              close_commits/finalize_seed/close_openings,
#                              publishes the round DA objects, proposes
#   verifier daemon            attests (committee of 1 on the dev chain),
#                              evaluates the v2 DA checkpoint, reports loss
#   operator daemon            cranks rounds + settles; the unattested dev
#                              bridge is OFF, so any finalization observed
#                              MUST have come from committee attestation
#
# Success criteria (polled from chain storage, PER SHARD — the default
# smoke drives the legacy shard-0 round; SMOKE_SHARD_RANGES=1 drives one
# round per worker shard concurrently):
#   1. Aggregation.CanonicalCheckpoint(task, shard) is set for every shard
#      (a round Finalized — by construction via attest_round, the bridge is
#      disabled),
#   2. Aggregation.RoundLossReports(task, shard, round) is non-empty for
#      every shard (the verifier's checkpoint loss evaluation landed
#      on-chain), and
#   3. multi-shard only: task.epoch advanced past 1 — the all-shards epoch
#      barrier (spec 21/22) actually fired.
#
# SMOKE_STREAMING=1 (B3 of docs/PRODUCTION_READINESS.md): workers upload
# their masked vectors over the M6 streaming data plane
# (WorkerDataPlaneV2.StreamGradientChunks) instead of unary chunks, and
# persist the aggregator's signed per-chunk receipts to a local store.
# The smoke then additionally requires, per worker:
#   4. the receipt store is non-empty, and every receipt's sr25519
#      signature verifies over its declared historical V2 or payload-bound
#      V3 digest under the aggregator's (bonded //Alice) key, with at least
#      one current payload-protocol receipt — the live proof of the
#      streaming-receipts path that previously had unit coverage only.
#
# Local-only helper: dev keys, --alice, one machine. Not for production.
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
RUN_DIR="${FLCHAIN_RUN_DIR:-$ROOT_DIR/.run/flchain}"
PID_DIR="$RUN_DIR/pids"
LOG_DIR="$RUN_DIR/logs"
DA_DIR="$RUN_DIR/da"
mkdir -p "$PID_DIR" "$LOG_DIR" "$DA_DIR"
export PYTHONPATH="$ROOT_DIR/fl${PYTHONPATH:+:$PYTHONPATH}"

PYTHON_BIN="${FLCHAIN_PYTHON:-python3}"
WS_URL="${NODE_RPC_WS_URL:-ws://127.0.0.1:9944}"
AGGREGATOR_URL="${AGGREGATOR_URL:-127.0.0.1:8080}"
TASK_ID="${TASK_ID:-0}"
TIMEOUT_SECONDS="${SMOKE_TIMEOUT_SECONDS:-420}"
STREAMING="${SMOKE_STREAMING:-0}"
RECEIPT_ROOT="$RUN_DIR/receipts"
# Multi-worker: distinct dev signers per worker (all endowed at genesis).
WORKERS="${SMOKE_WORKERS:-2}"
WORKER_SIGNERS=("//Bob" "//Charlie" "//Dave" "//Eve")
if (( WORKERS < 1 || WORKERS > ${#WORKER_SIGNERS[@]} )); then
  echo "SMOKE_WORKERS must be 1..${#WORKER_SIGNERS[@]}" >&2
  exit 1
fi

# start_daemon <name> [VAR=value…] <command…> — VAR=value pairs first, then
# the command (env(1) semantics: the first non-assignment token is the
# program to run).
start_daemon() {
  local name="$1"
  shift
  if [[ -f "$PID_DIR/$name.pid" ]] && kill -0 "$(cat "$PID_DIR/$name.pid")" 2>/dev/null; then
    echo "$name already running (pid $(cat "$PID_DIR/$name.pid"))"
    return 0
  fi
  (
    cd "$ROOT_DIR"
    nohup env "$@" >"$LOG_DIR/$name.log" 2>&1 &
    echo $! >"$PID_DIR/$name.pid"
  )
  echo "$name started (pid $(cat "$PID_DIR/$name.pid"))"
}

stop_all() {
  for name in leader verifier operator worker-smoke worker-smoke-1 worker-smoke-2 worker-smoke-3 worker-smoke-4; do
    if [[ -f "$PID_DIR/$name.pid" ]]; then
      kill "$(cat "$PID_DIR/$name.pid")" 2>/dev/null || true
      rm -f "$PID_DIR/$name.pid"
    fi
  done
  bash "$ROOT_DIR/scripts/local_testnet.sh" down || true
}

if [[ "${1:-}" == "down" ]]; then
  stop_all
  exit 0
fi

# 1. ONE set of VSS public params shared by the chain task AND the
#    aggregator — deploying with ad-hoc demo params while the aggregator
#    serves its own defaults yields a params_id mismatch that the worker
#    (correctly) refuses.
PARAMS_FILE="$RUN_DIR/params.json"
if [[ ! -f "$PARAMS_FILE" ]]; then
  "$PYTHON_BIN" "$ROOT_DIR/scripts/gen_params.py" \
    --insecure-demo --num-shards 4 --threshold 2 --out "$PARAMS_FILE"
fi
export FLCHAIN_PARAMS_FILE="$PARAMS_FILE"  # picked up by the aggregator

# 2. Node + aggregator via the existing harness. Drop any global-model
#    state file left by a previous run (AGGREGATOR_STATE_FILE default):
#    the fresh chain restarts rounds from zero, and restoring a stale
#    model would make the smoke non-hermetic.
rm -f "${CHECKPOINT_PATH:-/tmp/flchain_checkpoints}/v2_global_model.json"
# Multi-worker note: the aggregator's own shard assignment is
# registration-order based while the workers follow the on-chain scheduler;
# the two orderings disagreed live (both workers rejected with "shard_index
# mismatch", then DuplicateCommitment on the epoch retry). Workers now
# declare their chain-resolved shard at registration
# (WorkerRegisterRequest.chain_shard_index) and the aggregator adopts it,
# so no FLCHAIN_TRUST_WORKER_SHARD escape hatch is needed here.
# SMOKE_SHARD_RANGES=1 (per-shard phases 2+5): workers commit only their
# shard's coordinate window, the aggregator partitions masking groups by
# shard (scattering each group's mean into the full-length vector), and —
# since spec 21 scopes a chain round's participants to same-shard
# commitments — the daemons run CONCURRENT per-shard rounds: one leader/
# verifier/operator instance per shard, with the all-shards epoch barrier
# gating task.epoch. The scheduler assigns worker i shard (i-1) first, so
# the active shard set is 0..WORKERS-1.
SMOKE_SHARDS="0"
if [[ "${SMOKE_SHARD_RANGES:-0}" == "1" ]]; then
  export FLCHAIN_SHARD_RANGES=1
  SMOKE_SHARDS=$(seq -s, 0 $((WORKERS - 1)))
fi
# The aggregator signs M4 submission receipts with the bonded aggregator
# key when CHAIN_SIGNER_URI is set (inherited through local_testnet.sh's
# env passthrough — same mechanism as FLCHAIN_PARAMS_FILE). Always on in
# the smoke: it mirrors the production compose posture, and the streaming
# variant's receipt verification depends on it.
export CHAIN_SIGNER_URI="${CHAIN_SIGNER_URI:-//Alice}"
export CHAIN_ALLOW_DEV_KEYS="${CHAIN_ALLOW_DEV_KEYS:-1}"
if [[ "$STREAMING" == "1" ]]; then
  # Fresh receipt stores per run — stale receipts would satisfy the
  # non-empty check without exercising THIS run's streaming path.
  rm -rf "$RECEIPT_ROOT"
  mkdir -p "$RECEIPT_ROOT"
fi
bash "$ROOT_DIR/scripts/local_testnet.sh" up

# 3. Create the V2Sketch task (idempotent: an existing identical task is
#    validated and accepted by deploy_task's read-back).
# --min-steps 8: the on-chain minimum overrides the worker's LOCAL_STEPS,
# and the default 50 steps at the default DP_SIGMA=0.8 projects a
# per-round epsilon (~167) beyond DP_TARGET_EPSILON=100 — the worker's DP
# policy then (correctly) refuses to train at all.
env CHAIN_ALLOW_DEV_KEYS=1 CHAIN_SIGNER_URI=//Alice CHAIN_SUDO_URI=//Alice \
  "$PYTHON_BIN" "$ROOT_DIR/scripts/deploy_task.py" \
  --rpc "$WS_URL" --task-id "$TASK_ID" --params-file "$PARAMS_FILE" \
  --min-steps 8

# 4. Bond the aggregator (leader identity) + tight round cadence.
ACTIVE_SIGNERS=("${WORKER_SIGNERS[@]:0:$WORKERS}")
SIGNER_LIST=$(IFS=,; echo "${ACTIVE_SIGNERS[*]}")
env CHAIN_ALLOW_DEV_KEYS=1 CHAIN_RPC_URL="$WS_URL" TASK_ID="$TASK_ID" \
  SMOKE_WORKER_SIGNERS="$SIGNER_LIST" \
  "$PYTHON_BIN" - <<'PY'
import os
from flchain_fl.chain_client import SubstrateRPCClient

chain = SubstrateRPCClient(
    os.environ["CHAIN_RPC_URL"], signer_uri="//Alice", sudo_uri="//Alice", auto_seal=False
)
chain.wait_until_ready()
task_id = int(os.environ["TASK_ID"])
try:  # already bonded on reruns
    print("bond_aggregator:", chain.bond_aggregator())
except Exception as exc:
    print(f"bond_aggregator: {exc}")
try:  # back-to-back rounds for the smoke cadence
    print("set_round_interval:", chain.set_round_interval(task_id, 1))
except Exception as exc:
    print(f"set_round_interval: {exc}")
# Pre-create every worker's FlPow record NOW, while //Alice has no
# competing daemons: worker bootstrap only issues its (sudo-signed)
# update_worker_record when the record is absent, so pre-creating them
# removes the workers' shared-signer calls — otherwise they race the
# operator/leader/verifier nonce stream and can starve at boot.
from substrateinterface import Keypair

for signer in os.environ["SMOKE_WORKER_SIGNERS"].split(","):
    account = Keypair.create_from_uri(signer.strip()).ss58_address
    try:
        print(
            f"update_worker_record[{signer}]:",
            chain.update_worker_record(worker_account=account),
        )
    except Exception as exc:
        print(f"update_worker_record[{signer}]: {exc}")
PY

# 5. The three daemons + one worker.
start_daemon leader \
  CHAIN_RPC_URL="$WS_URL" CHAIN_SIGNER_URI=//Alice CHAIN_ALLOW_DEV_KEYS=1 \
  TASK_ID="$TASK_ID" AGGREGATOR_URL="$AGGREGATOR_URL" \
  LEADER_SHARDS="$SMOKE_SHARDS" \
  FLCHAIN_OBJECT_STORE=local FLCHAIN_DA_DIR="$DA_DIR" \
  LEADER_INTERVAL_SECONDS=3 LEADER_OPENINGS_GRACE_SECONDS=30 \
  "$PYTHON_BIN" "$ROOT_DIR/scripts/leader_loop.py"

start_daemon verifier \
  CHAIN_RPC_URL="$WS_URL" CHAIN_SIGNER_URI=//Alice CHAIN_ALLOW_DEV_KEYS=1 \
  TASK_ID="$TASK_ID" VERIFIER_INTERVAL_SECONDS=3 \
  VERIFIER_SHARDS="$SMOKE_SHARDS" \
  VERIFIER_DA_DIR="$DA_DIR" VERIFIER_EVAL_MODEL=demo \
  "$PYTHON_BIN" "$ROOT_DIR/scripts/verifier_loop.py"

start_daemon operator \
  CHAIN_RPC_URL="$WS_URL" CHAIN_SIGNER_URI=//Alice CHAIN_SUDO_URI=//Alice \
  CHAIN_ALLOW_DEV_KEYS=1 TASK_ID="$TASK_ID" \
  OPERATOR_SHARDS="$SMOKE_SHARDS" \
  OPERATOR_INTERVAL_SECONDS=5 OPERATOR_UNATTESTED_FINALIZE=0 \
  "$PYTHON_BIN" "$ROOT_DIR/scripts/auditor_settle_loop.py"

# DP_TARGET_EPSILON=1000 (dev-only): the fl-pow adaptive difficulty
# (CurrentDifficultyK, genesis 50) overrides both LOCAL_STEPS and the task
# min-steps, and 50 steps at the default sigma 0.8 projects epsilon ~167
# per round — beyond the default 100 budget before the FIRST round. Keep
# the default sigma (larger sigmas inflate the DP noise past the tiny demo
# VSS secret range — observed live as "quantized gradient norm exceeds
# VSS range") and raise the smoke budget to fit a handful of rounds.
# MAX_GRADIENT_NORM=0.04: the committed value is the PRIVATIZED norm
# (scalar + sigma*C gaussian noise) clipped to C, quantized at
# 2^16/unit against the demo group's p_min = 3599 — so a round passes
# iff min(clip(privatized), C) * 65536 < 3599, i.e. the noise draw is a
# per-(worker, task, epoch)-deterministic ~coin-flip whenever
# C >= 0.055 (observed live: one run all-pass, the next all-fail, every
# retry burning DP budget). With C * 65536 = 2621 < 3599 the clip bound
# itself is below the range threshold: overflow is STRUCTURALLY
# impossible, no dice. Epsilon depends only on sigma, so the budget
# math is unchanged.
for ((i = 1; i <= WORKERS; i++)); do
  start_daemon "worker-smoke-$i" \
    CHAIN_BACKEND=substrate CHAIN_RPC_URL="$WS_URL" \
    CHAIN_SIGNER_URI="${WORKER_SIGNERS[$((i - 1))]}" \
    CHAIN_SUDO_URI=//Alice CHAIN_ALLOW_DEV_KEYS=1 \
    CHAIN_AUTO_SEAL=0 TASK_ID="$TASK_ID" USE_RUST_VSS=1 \
    AGGREGATOR_URL="$AGGREGATOR_URL" WORKER_ID="smoke-worker-$i" \
    LOCAL_STEPS=8 DP_TARGET_EPSILON=1000 MAX_GRADIENT_NORM=0.04 \
    FLCHAIN_SHARD_RANGES="${FLCHAIN_SHARD_RANGES:-0}" \
    FLCHAIN_STREAMING="$STREAMING" \
    FLCHAIN_RECEIPT_DIR="$([[ "$STREAMING" == "1" ]] && echo "$RECEIPT_ROOT/worker-$i" || echo "")" \
    MAX_ROUNDS=0 ROUND_INTERVAL_SECONDS=3 \
    "$PYTHON_BIN" -m flchain_fl.worker
done

# 6. Poll the chain for the success criteria (per shard; the multi-shard
#    mode additionally requires the all-shards epoch barrier to have fired).
POLL_STATUS=0
env CHAIN_ALLOW_DEV_KEYS=1 CHAIN_RPC_URL="$WS_URL" TASK_ID="$TASK_ID" \
  SMOKE_SHARDS="$SMOKE_SHARDS" \
  SMOKE_TIMEOUT_SECONDS="$TIMEOUT_SECONDS" "$PYTHON_BIN" - <<'PY' || POLL_STATUS=$?
import json
import os
import time

from flchain_fl.chain_client import SubstrateRPCClient

chain = SubstrateRPCClient(
    os.environ["CHAIN_RPC_URL"], signer_uri="//Alice", auto_seal=False
)
chain.wait_until_ready()
task_id = int(os.environ["TASK_ID"])
shards = [int(raw) for raw in os.environ["SMOKE_SHARDS"].split(",") if raw.strip()]
deadline = time.time() + float(os.environ["SMOKE_TIMEOUT_SECONDS"])
last = ""
while time.time() < deadline:
    per_shard: dict[int, dict] = {}
    for shard in shards:
        checkpoint = chain.get_canonical_checkpoint(task_id, shard_index=shard)
        state = chain.get_round(task_id, shard_index=shard) or {}
        reports = None
        if checkpoint is not None:
            # Spec 21: RoundLossReports is keyed (task, shard, round).
            reports = chain._query_value(
                "Aggregation",
                "RoundLossReports",
                [task_id, shard, int(checkpoint["round_id"])],
            )
        per_shard[shard] = {
            "checkpoint": checkpoint,
            "phase": state.get("phase"),
            "round_id": state.get("round_id"),
            "reports": reports,
        }
    status = " | ".join(
        f"shard {shard}: round={info['round_id']} phase={info['phase']} "
        f"checkpoint={info['checkpoint']}"
        for shard, info in per_shard.items()
    )
    if status != last:
        print(status, flush=True)
        last = status
    if all(
        info["checkpoint"] is not None and info["reports"] for info in per_shard.values()
    ):
        # Multi-shard: the barrier must have advanced the training epoch
        # past 1 (each shard finalized round 1 for epoch 1).
        epoch = int(chain.get_task_epoch(task_id))
        if len(shards) > 1 and epoch < 2:
            time.sleep(3)
            continue
        print(
            json.dumps(
                {
                    "smoke": "PASS",
                    "task_epoch": epoch,
                    "shards": {
                        str(shard): {
                            "finalized_round": int(info["checkpoint"]["round_id"]),
                            "loss_reports": [
                                [str(who), int(delta)]
                                for who, delta in list(info["reports"])
                            ],
                        }
                        for shard, info in per_shard.items()
                    },
                }
            ),
            flush=True,
        )
        raise SystemExit(0)
    time.sleep(3)
raise SystemExit(
    "smoke FAILED: not every shard reached an attested finalization "
    "with a loss report in time"
)
PY
if [[ "$POLL_STATUS" != 0 ]]; then
  echo "--- recent daemon logs ---"
  for name in leader verifier operator worker-smoke-1 worker-smoke-2 aggregator node; do
    echo "== $name =="
    tail -n 20 "$LOG_DIR/$name.log" 2>/dev/null || true
  done
  exit "$POLL_STATUS"
fi

# 7. Streaming variant: the round went through, now prove the STREAMING
#    plane carried it — every worker logged a v2_streamed upload (the
#    unary path is byte-equivalent on-chain, so this event is the
#    discriminator) — and that the RECEIPTS did too: every worker
#    persisted signed per-chunk receipts from the streaming acks, and
#    each signature verifies over the locally recomputed versioned digest
#    under the aggregator's key.
if [[ "$STREAMING" == "1" ]]; then
  for ((i = 1; i <= WORKERS; i++)); do
    if ! grep -q '"event": "v2_streamed"' "$LOG_DIR/worker-smoke-$i.log"; then
      echo "streaming smoke FAILED: worker-smoke-$i never streamed (no v2_streamed event)"
      exit 1
    fi
  done
  RECEIPT_STATUS=0
  env RECEIPT_ROOT="$RECEIPT_ROOT" SMOKE_WORKERS="$WORKERS" \
    SMOKE_WORKER_SIGNERS="$(IFS=,; echo "${WORKER_SIGNERS[*]:0:$WORKERS}")" \
    AGGREGATOR_SIGNER_URI="$CHAIN_SIGNER_URI" \
    "$PYTHON_BIN" - <<'PY' || RECEIPT_STATUS=$?
import json
import os

from substrateinterface import Keypair

from flchain_fl.payload_manifest import PAYLOAD_PROTOCOL_VERSION
from flchain_fl.receipts import (
    COMPLETION_RECEIPT_INDEX,
    COMPLETION_RECEIPT_PROTOCOL_VERSION,
    ReceiptStore,
    receipt_digest,
    receipt_digest_v3,
)

root = os.environ["RECEIPT_ROOT"]
signers = [s.strip() for s in os.environ["SMOKE_WORKER_SIGNERS"].split(",") if s.strip()]
aggregator = Keypair.create_from_uri(os.environ["AGGREGATOR_SIGNER_URI"])
summary = {}
for index, signer_uri in enumerate(signers, start=1):
    worker_key = Keypair.create_from_uri(signer_uri)
    receipts = ReceiptStore(f"{root}/worker-{index}").load()
    if not receipts:
        raise SystemExit(
            f"streaming smoke FAILED: worker-{index} persisted no receipts "
            "(streaming acks carried none?)"
        )
    if all(int(r.round_id) == 0 and int(r.attempt) == 0 for r in receipts):
        raise SystemExit(
            f"streaming smoke FAILED: worker-{index} receipts are all bound to "
            "round (0, 0) — the aggregator never learned the live round, so "
            "an on-chain selective-omission challenge could never verify"
        )
    current_payload_receipts = 0
    completion_receipts = 0
    for receipt in receipts:
        signer_pub = bytes.fromhex(receipt.signer)
        if signer_pub != bytes(aggregator.public_key):
            raise SystemExit(
                f"streaming smoke FAILED: worker-{index} receipt signed by "
                f"unexpected key {receipt.signer}"
            )
        signature = bytes.fromhex(receipt.signature)
        protocol_version = int(receipt.protocol_version)
        payload_root = bytes.fromhex(receipt.payload_root)
        payload_hash = bytes.fromhex(receipt.payload_hash)
        if protocol_version:
            if len(payload_root) != 32:
                raise SystemExit(
                    f"streaming smoke FAILED: worker-{index} versioned receipt "
                    "has no exact 32-byte payload root"
                )
            digest = receipt_digest_v3(
                protocol_version,
                bytes(worker_key.public_key),
                receipt.task_id,
                receipt.shard_index,
                receipt.round_id,
                receipt.attempt,
                receipt.scope,
                payload_root,
                receipt.index,
                payload_hash,
            )
            if protocol_version == PAYLOAD_PROTOCOL_VERSION:
                current_payload_receipts += 1
            if protocol_version == COMPLETION_RECEIPT_PROTOCOL_VERSION:
                if int(receipt.index) != COMPLETION_RECEIPT_INDEX:
                    raise SystemExit(
                        f"streaming smoke FAILED: worker-{index} protocol-6 "
                        "receipt does not use the completion sentinel"
                    )
                completion_receipts += 1
        else:
            if payload_root:
                raise SystemExit(
                    f"streaming smoke FAILED: worker-{index} unversioned receipt "
                    "carries ambiguous payload-root bytes"
                )
            digest = receipt_digest(
                bytes(worker_key.public_key),
                receipt.task_id,
                receipt.round_id,
                receipt.attempt,
                receipt.scope,
                receipt.index,
                payload_hash,
                shard_index=receipt.shard_index,
            )
        if not Keypair(public_key=signer_pub, ss58_format=42).verify(
            digest, signature
        ):
            raise SystemExit(
                f"streaming smoke FAILED: worker-{index} receipt "
                f"(scope={receipt.scope}, index={receipt.index}) signature "
                "does not verify over the recomputed digest"
            )
    if current_payload_receipts == 0:
        raise SystemExit(
            f"streaming smoke FAILED: worker-{index} persisted no current "
            f"payload-protocol-{PAYLOAD_PROTOCOL_VERSION} receipt"
        )
    summary[f"worker-{index}"] = {
        "total": len(receipts),
        "payload_v3": current_payload_receipts,
        "completion_v6": completion_receipts,
    }
print(json.dumps({"streaming_receipts": "VERIFIED", "per_worker": summary}))
PY
  if [[ "$RECEIPT_STATUS" != 0 ]]; then
    echo "--- recent daemon logs ---"
    for name in worker-smoke-1 worker-smoke-2 aggregator; do
      echo "== $name =="
      tail -n 20 "$LOG_DIR/$name.log" 2>/dev/null || true
    done
    exit "$RECEIPT_STATUS"
  fi
fi
echo "three-daemon smoke PASSED (logs in $LOG_DIR; 'bash scripts/three_daemon_smoke.sh down' to stop)"
