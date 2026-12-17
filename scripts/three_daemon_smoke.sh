#!/usr/bin/env bash
# Three-daemon V2 round smoke — the production round path with NO
# run_experiment involvement:
#
#   node + aggregator          (scripts/local_testnet.sh up)
#   worker daemon cohorts      five distinct workers per shard commit, upload,
#                              exchange threshold-unmask shares, submit openings
#   leader daemon              close_commits/finalize_seed/close_openings,
#                              publishes the round DA objects, proposes
#   verifier daemon            attests (committee of 1 on the dev chain),
#                              evaluates the v2 DA checkpoint, reports loss
#   operator daemon            cranks rounds + settles; the unattested dev
#                              bridge is OFF, so any finalization observed
#                              MUST have come from committee attestation
#
# Success criteria (polled from chain storage, PER SHARD — the default
# smoke drives one five-worker shard-0 cohort; SMOKE_SHARD_RANGES=1 drives
# two disjoint five-worker shard cohorts concurrently):
#   1. Aggregation.CanonicalCheckpoint(task, shard) is set for every shard
#      (a round Finalized — by construction via attest_round, the bridge is
#      disabled),
#   2. Aggregation.RoundLossReports(task, shard, round) is non-empty for
#      every shard (the verifier's checkpoint loss evaluation landed
#      on-chain), and
#   3. multi-shard only: task.epoch advanced past 1 — the all-shards epoch
#      barrier (spec 21/22) actually fired.
#
# SMOKE_STRICT_POTT=1 requires the empty epoch to recover and then completes
# a real, transcript-bound five-worker round with rewards halted.
# SMOKE_EMPTY_EPOCH=1 replaces the round pipeline with the dedicated
# spec-46 recovery acceptance: workers are registered and the task is
# Assigned, but no worker daemon ever runs, so epoch 1 produces zero
# verified commitments. The operator daemon's crank must fire the
# permissionless skip once the grace window elapses — the variant asserts
# the EmptyTaskEpochSkipped event and the finalized epoch advance.
# The ordinary variants use permissive dev genesis (RequireTranscript=false)
# and may complete epoch 1 normally; they do not prove recovery. This variant
# enables both binding gates and checks the real epoch-one admission error.
#
# Every variant requires, per worker, at least one payload-root-bound
# protocol-6 completion receipt whose sr25519 signature verifies under the
# bonded aggregator/leader key. SMOKE_STREAMING=1 additionally requires the
# M6 streaming event and a current payload-protocol transport receipt.
#
# Local-only helper: dev keys, --alice, one machine. Not for production.
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
RUN_DIR="${FLCHAIN_RUN_DIR:-$ROOT_DIR/.run/flchain}"
PID_DIR="$RUN_DIR/pids"
LOG_DIR="$RUN_DIR/logs"
DA_DIR="$RUN_DIR/da"
mkdir -p "$PID_DIR" "$LOG_DIR" "$DA_DIR"
export PYTHONPATH="$ROOT_DIR:$ROOT_DIR/fl${PYTHONPATH:+:$PYTHONPATH}"

WS_URL="${NODE_RPC_WS_URL:-ws://127.0.0.1:9944}"
AGGREGATOR_URL="${AGGREGATOR_URL:-127.0.0.1:8080}"
TASK_ID="${TASK_ID:-0}"
TIMEOUT_SECONDS="${SMOKE_TIMEOUT_SECONDS:-420}"
STREAMING="${SMOKE_STREAMING:-0}"
EMPTY_EPOCH="${SMOKE_EMPTY_EPOCH:-0}"
SMOKE_MODEL="${SMOKE_MODEL:-demo-v2}"
export SMOKE_STRICT_POTT="${SMOKE_STRICT_POTT:-0}"
export FLCHAIN_STRICT_DEV_GENESIS=0
TASK_OPTIONS=(--min-steps 8)
if [[ "$EMPTY_EPOCH" == 1 || "$SMOKE_STRICT_POTT" == 1 ]]; then
  export FLCHAIN_STRICT_DEV_GENESIS=1
  TASK_OPTIONS=(--min-steps 50 --reward-budget 0)
  # demo-v2 has 128 records. The chain caps total samples by the dataset.
  export BATCH_SIZE=2
fi
if [[ "$SMOKE_STRICT_POTT" == 1 ]]; then
  if [[ "$EMPTY_EPOCH" == 1 || "$SMOKE_MODEL" != demo-v2 || "${SMOKE_NUM_SHARDS:-1}" != 1 ]]; then
    echo "strict PoTT smoke requires one demo-v2 shard and active workers" >&2
    exit 1
  fi
  export FLCHAIN_POTT=1
  # Keep the strict success fixture independent of whether heterogeneous
  # minibatches request a full committee on this single-validator chain.
  export SMOKE_STRICT_DATA="${SMOKE_STRICT_DATA:-aligned}"
  case "$SMOKE_STRICT_DATA" in
    aligned|diverse|replay) ;;
    *) echo "SMOKE_STRICT_DATA must be aligned, diverse or replay" >&2; exit 1 ;;
  esac
else
  unset SMOKE_STRICT_DATA
fi
WORKER_MODULE=(flchain_fl.worker)
if [[ "${SMOKE_STRICT_DATA:-}" == aligned ]]; then
  WORKER_MODULE=(scripts.strict_pott_smoke)
elif [[ "${SMOKE_STRICT_DATA:-}" == replay ]]; then
  WORKER_MODULE=(scripts.replay_smoke worker)
  # 200 vote blocks + 600 challenge blocks. Do not use the local
  # observe-only shortcut while the chain is holding an audit.
  TIMEOUT_SECONDS="${SMOKE_TIMEOUT_SECONDS:-5400}"
  export AGGREGATOR_ENFORCE_EXCLUSION=1
  export AGGREGATOR_ROUND_ABORT_SECONDS=600
  export AGGREGATOR_REPLAY_ABORT_SECONDS=5400
  export AGGREGATOR_EXCLUSION_WAIT_SECONDS=6000
  # Keep the normal substrate watchdog, including during a long replay.
  export FL_WORKER_ROUND_WATCHDOG_SECONDS=180
fi
export WORKER_MODEL="$SMOKE_MODEL"
export MODEL_HASH="$SMOKE_MODEL"
RECEIPT_ROOT="$RUN_DIR/receipts"
PRIVATE_STATE_DIR="$RUN_DIR/private-state"
# Protocol-6 functional topology: five distinct worker accounts per shard.
# The shard-range variant uses two disjoint five-worker cohorts; all daemons
# still run on one CI host, which proves reachability rather than operator
# independence.
NUM_SHARDS="${SMOKE_NUM_SHARDS:-1}"
SHARD_THRESHOLD="${SMOKE_SHARD_THRESHOLD:-1}"
WORKERS="${SMOKE_WORKERS:-5}"
WORKER_SIGNERS=("//Charlie" "//Dave" "//Eve" "//Ferdie" "//One" "//Two" "//Four" "//Five" "//Six" "//Seven")
if (( WORKERS < 1 || WORKERS > ${#WORKER_SIGNERS[@]} )); then
  echo "SMOKE_WORKERS must be 1..${#WORKER_SIGNERS[@]}" >&2
  exit 1
fi
if (( NUM_SHARDS < 1 || WORKERS != NUM_SHARDS * 5 )); then
  echo "smoke requires exactly five distinct workers per shard" >&2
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
  for name in leader verifier operator worker-smoke worker-smoke-{1..10} replay-voter-{1..7}; do
    if [[ -f "$PID_DIR/$name.pid" ]]; then
      kill "$(cat "$PID_DIR/$name.pid")" 2>/dev/null || true
      rm -f "$PID_DIR/$name.pid"
    fi
  done
  bash "$ROOT_DIR/scripts/local_testnet.sh" down || true
}

dump_recent_logs() {
  echo "--- recent daemon logs ---"
  for name in leader verifier operator aggregator node; do
    echo "== $name =="
    tail -n 20 "$LOG_DIR/$name.log" 2>/dev/null || true
  done
  for ((i = 1; i <= WORKERS; i++)); do
    echo "== worker-smoke-$i =="
    tail -n 20 "$LOG_DIR/worker-smoke-$i.log" 2>/dev/null || true
  done
}

if [[ "${1:-}" == "down" ]]; then
  stop_all
  exit 0
fi

# shellcheck source=scripts/lib/local-python.sh
source "$ROOT_DIR/scripts/lib/local-python.sh"
flchain_select_local_python "$ROOT_DIR"
if [[ -z "${FLCHAIN_PYTHON:-}" ]]; then
  echo "Smoke requires Python 3.11 or newer. Set FLCHAIN_PYTHON or install the project virtualenv." >&2
  exit 1
fi
export FLCHAIN_PYTHON
PYTHON_BIN="$FLCHAIN_PYTHON"

# 1. The chain task and the aggregator must agree on the shard count. Since
#    FL protocol 9 (ADR 0055) there are no VSS public params to share; the
#    aggregator reads the count from AGGREGATOR_NUM_SHARDS.
export AGGREGATOR_NUM_SHARDS="$NUM_SHARDS"

# 2. Node + aggregator via the existing harness. Drop any global-model
#    state file left by a previous run (AGGREGATOR_STATE_FILE default):
#    the fresh chain restarts rounds from zero, and restoring a stale
#    model would make the smoke non-hermetic.
rm -f "${CHECKPOINT_PATH:-/tmp/flchain_checkpoints}/v2_global_model.json"
# Workers declare their chain-resolved shard at gRPC registration
# (WorkerRegisterRequest.chain_shard_index), and the aggregator adopts it; no
# FLCHAIN_TRUST_WORKER_SHARD escape hatch is used.
# SMOKE_SHARD_RANGES=1 (per-shard phases 2+5): workers commit only their
# shard's coordinate window, the aggregator partitions masking groups by
# shard (scattering each group's mean into the full-length vector), and —
# since spec 21 scopes a chain round's participants to same-shard
# commitments — the daemons run CONCURRENT per-shard rounds: one leader/
# verifier/operator instance per shard, with the all-shards epoch barrier
# gating task.epoch. Capacity-1 workers form disjoint five-account cohorts,
# so every process resolves exactly one shard.
SMOKE_SHARDS="0"
if [[ "${SMOKE_SHARD_RANGES:-0}" == "1" ]]; then
  export FLCHAIN_SHARD_RANGES=1
  SMOKE_SHARDS=$(seq -s, 0 $((NUM_SHARDS - 1)))
fi
# The aggregator signs M4 submission receipts with the bonded aggregator
# key when CHAIN_SIGNER_URI is set (inherited through local_testnet.sh's
# env passthrough — same mechanism as AGGREGATOR_NUM_SHARDS). Always on in
# the smoke: it mirrors the production compose posture, and every variant's
# protocol-6 receipt verification depends on it.
export CHAIN_SIGNER_URI=//Bob
export CHAIN_ALLOW_DEV_KEYS=1
# The daemon loops now default FLCHAIN_DEPLOYMENT_MODE to production; this
# single-host rehearsal opts back into the local posture explicitly.
export FLCHAIN_DEPLOYMENT_MODE=local
# Do not inherit an operator shell's chain or sudo target into the local
# aggregator/daemons. Explicit setup commands below opt into //Alice only for
# their short, sequential governance calls.
export CHAIN_RPC_URL="$WS_URL"
export CHAIN_SUDO_URI=
# Exercise protocol 6 in every live variant and keep each private state class
# distinct. The run directory is ephemeral in CI.
export FLCHAIN_THRESHOLD_UNMASK=1
export AGGREGATOR_SHARDS="$SMOKE_SHARDS"
export FLCHAIN_UNMASK_RELAY_STATE_FILE="$PRIVATE_STATE_DIR/aggregator-threshold-relay.json"
export FLCHAIN_AGGREGATOR_ROUND_STATE_FILE="$PRIVATE_STATE_DIR/aggregator-rounds.sqlite3"
export AGGREGATOR_STATE_FILE="$PRIVATE_STATE_DIR/aggregator-model.json"
rm -rf "$RECEIPT_ROOT" "$RUN_DIR/worker-state"
rm -f "$FLCHAIN_UNMASK_RELAY_STATE_FILE" "$FLCHAIN_AGGREGATOR_ROUND_STATE_FILE" \
  "$FLCHAIN_AGGREGATOR_ROUND_STATE_FILE-wal" \
  "$FLCHAIN_AGGREGATOR_ROUND_STATE_FILE-shm" "$AGGREGATOR_STATE_FILE"
mkdir -p "$RECEIPT_ROOT" "$RUN_DIR/worker-state" "$PRIVATE_STATE_DIR"
chmod 700 "$RECEIPT_ROOT" "$RUN_DIR/worker-state" "$PRIVATE_STATE_DIR"
if [[ "${SMOKE_STRICT_DATA:-}" == replay && "${SMOKE_REPLAY_CASE:-}" == four ]]; then
  # Each run must demonstrate a new unscored seed fixation, even on retry.
  replay_ops_dir="$(mktemp -d "$PRIVATE_STATE_DIR/replay-ops.XXXXXXXX")"
  export FLCHAIN_OPS_REPORT_PATH="$replay_ops_dir/ops.json"
fi
bash "$ROOT_DIR/scripts/local_testnet.sh" up

if [[ "${SMOKE_STRICT_DATA:-}" == replay ]]; then
  export FLCHAIN_AUDIT_REVEAL_STORE=local
  export FLCHAIN_SINGLE_HOST_REHEARSAL=1
  export FLCHAIN_DP_AUDIT_REVEAL_DIR="$PRIVATE_STATE_DIR/replay-store"
  export OPERATOR_AUDIT_CLEANUP_STATE="$PRIVATE_STATE_DIR/replay-cleanup.json"
  export SMOKE_REPLAY_LOG_DIR="$LOG_DIR"
  mkdir -p "$FLCHAIN_DP_AUDIT_REVEAL_DIR"
  chmod 700 "$FLCHAIN_DP_AUDIT_REVEAL_DIR"
  for i in {1..7}; do
    start_daemon "replay-voter-$i" \
      CHAIN_SIGNER_URI="//SmokeReplay//$i" CHAIN_SUDO_URI= \
      VERIFIER_POTT=1 VERIFIER_EVAL_BATCH_SIZE=2 MAX_GRADIENT_NORM=0.0008 \
      VERIFIER_DA_DIR="$DA_DIR" VERIFIER_SCALE_LOG2S=16 \
      FLCHAIN_AUDIT_VOTE_STATE="$PRIVATE_STATE_DIR/voter-$i.json" \
      "$PYTHON_BIN" -m scripts.replay_smoke voter --index "$i"
  done
  "$PYTHON_BIN" -m scripts.replay_smoke pool
fi

# 3. Create the V2Sketch task (idempotent: an existing identical task is
#    validated and accepted by deploy_task's read-back).
# The on-chain minimum overrides the worker's LOCAL_STEPS,
# and the default 50 steps at the default DP_SIGMA=0.8 projects a
# per-round epsilon (~167) beyond DP_TARGET_EPSILON=100 — the worker's DP
# policy then (correctly) refuses to train at all.
env CHAIN_ALLOW_DEV_KEYS=1 CHAIN_SIGNER_URI=//Alice CHAIN_SUDO_URI=//Alice \
  "$PYTHON_BIN" "$ROOT_DIR/scripts/deploy_task.py" \
  --rpc "$WS_URL" --task-id "$TASK_ID" \
  --num-shards "$NUM_SHARDS" --threshold "$SHARD_THRESHOLD" \
  --model "$SMOKE_MODEL" "${TASK_OPTIONS[@]}"

# 4. Bond the aggregator (leader identity) + tight round cadence.
ACTIVE_SIGNERS=("${WORKER_SIGNERS[@]:0:$WORKERS}")
SIGNER_LIST=$(IFS=,; echo "${ACTIVE_SIGNERS[*]}")
env CHAIN_ALLOW_DEV_KEYS=1 CHAIN_RPC_URL="$WS_URL" TASK_ID="$TASK_ID" \
  SMOKE_WORKER_SIGNERS="$SIGNER_LIST" SMOKE_NUM_SHARDS="$NUM_SHARDS" \
  SMOKE_SHARD_RANGES="${SMOKE_SHARD_RANGES:-0}" SMOKE_MODEL="$SMOKE_MODEL" \
  SMOKE_EMPTY_EPOCH="$EMPTY_EPOCH" \
  SMOKE_EVIDENCE_FILE="$LOG_DIR/empty-epoch-baseline.json" \
  "$PYTHON_BIN" - <<'PY'
import json
import math
import os
import time

from flchain_fl.chain_client import SubstrateRPCClient
from flchain_fl.model_vector import flatten_state, flatten_trainable_state
from flchain_fl.model_zoo import build_trainer
from flchain_fl._substrate import Keypair

controller = SubstrateRPCClient(
    os.environ["CHAIN_RPC_URL"], signer_uri="//Alice", sudo_uri="//Alice", auto_seal=False
)
controller.wait_until_ready()
task_id = int(os.environ["TASK_ID"])
num_shards = int(os.environ["SMOKE_NUM_SHARDS"])
signers = [
    signer.strip()
    for signer in os.environ["SMOKE_WORKER_SIGNERS"].split(",")
    if signer.strip()
]

# Keep the receipt/leader signer distinct from the validator/verifier and
# worker nonce streams.
aggregator = SubstrateRPCClient(
    os.environ["CHAIN_RPC_URL"], signer_uri="//Bob", sudo_uri="//Alice", auto_seal=False
)
try:  # already bonded on reruns
    print("bond_aggregator:", aggregator.bond_aggregator())
except Exception as exc:
    if "AggregatorAlreadyBonded" not in str(exc):
        raise SystemExit(f"bond_aggregator failed: {exc}") from exc
    print(f"bond_aggregator: already bonded ({exc})")
try:  # back-to-back rounds for the smoke cadence
    print("set_round_interval:", controller.set_round_interval(task_id, 1))
except Exception as exc:
    raise SystemExit(f"set_round_interval failed: {exc}") from exc

# Register every TaskRegistry worker synchronously before assignment. Starting
# daemons first used to hide an impossible schedule behind a 10-minute timeout.
if os.environ["FLCHAIN_STRICT_DEV_GENESIS"] == "1":
    from scripts.strict_pott_smoke import fingerprint
    declared = fingerprint(os.environ["SMOKE_MODEL"])
for signer in signers:
    worker_chain = SubstrateRPCClient(
        os.environ["CHAIN_RPC_URL"], signer_uri=signer, sudo_uri="//Alice", auto_seal=False
    )
    print(
        f"register_worker[{signer}]:",
        worker_chain.register_worker(
            signer,
            gpu_memory_gb=16,
            bandwidth_mbps=1_000,
            reliability_bps=9_500,
            max_concurrent_shards=1,
        ),
    )
    if os.environ["FLCHAIN_STRICT_DEV_GENESIS"] == "1":
        worker_chain.set_worker_runtime_fingerprints([declared])
    account = Keypair.create_from_uri(signer).ss58_address
    try:
        print(
            f"update_worker_record[{signer}]:",
            controller.update_worker_record(worker_account=account),
        )
    except Exception as exc:
        raise SystemExit(f"update_worker_record[{signer}] failed: {exc}") from exc

print("assign_task:", controller.assign_task(task_id))

# Read the assignment from one GRANDPA-finalized snapshot and fail in seconds,
# not after the daemon poll timeout. Every shard must have exactly five
# distinct identities and every capacity-1 worker exactly one placement.
deadline = time.time() + 60
while True:
    finalized = controller._get_finalized_head_hash()
    task = controller._query_value(
        "TaskRegistry", "Tasks", [task_id], block_hash=finalized
    )
    assignments = controller._query_value(
        "TaskRegistry", "TaskAssignments", [task_id], block_hash=finalized
    ) or []
    if task is not None and len(assignments) == num_shards * 5:
        break
    if time.time() >= deadline:
        raise SystemExit(
            f"finalized assignment missing: task={task!r} assignments={assignments!r}"
        )
    time.sleep(1)

placements = [dict(raw) for raw in assignments]
for shard in range(num_shards):
    cohort = {
        str(record.get("worker_id", record.get("worker", "")))
        for record in placements
        if int(record.get("shard_index", -1)) == shard
    }
    if len(cohort) != 5:
        raise SystemExit(
            f"shard {shard} finalized cohort has {len(cohort)} identities, expected 5"
        )
worker_counts = {}
for record in placements:
    worker = str(record.get("worker_id", record.get("worker", "")))
    worker_counts[worker] = worker_counts.get(worker, 0) + 1
if len(worker_counts) != len(signers) or any(count != 1 for count in worker_counts.values()):
    raise SystemExit(f"capacity-1 worker placement mismatch: {worker_counts}")
print({"finalized_assignment": "VERIFIED", "placements": placements})

# Fail in seconds when the selected fixture cannot satisfy the task's
# per-commit V2 sketch bound. The pallet deliberately rejects vectors shorter
# than sketch_dim; waiting for every daemon to submit the same invalid shape
# only hides a deterministic deployment error behind the smoke timeout.
sketch = task.get("sketch_config", {}) if isinstance(task, dict) else {}
if isinstance(sketch, dict) and "Some" in sketch:
    sketch = sketch["Some"]
sketch_dim = int(sketch.get("sketch_dim", 0)) if isinstance(sketch, dict) else 0
trainer = build_trainer(
    os.environ["SMOKE_MODEL"], batch_size=int(os.environ.get("BATCH_SIZE", "8")), max_grad_norm=0.0008
)
if bool(getattr(trainer, "adapter_only", False)):
    vector, _ = flatten_trainable_state(trainer.model)
else:
    vector, _ = flatten_state(trainer.model.state_dict())
full_vector_len = len(vector)
per_commit_len = (
    math.ceil(full_vector_len / num_shards)
    if os.environ["SMOKE_SHARD_RANGES"] == "1"
    else full_vector_len
)
if sketch_dim <= 0 or per_commit_len < sketch_dim:
    raise SystemExit(
        "smoke model is incompatible with the on-chain sketch bound: "
        f"model={os.environ['SMOKE_MODEL']} full_vector_len={full_vector_len} "
        f"per_commit_len={per_commit_len} sketch_dim={sketch_dim}"
    )
print(
    {
        "vector_shape_preflight": "VERIFIED",
        "model": os.environ["SMOKE_MODEL"],
        "full_vector_len": full_vector_len,
        "per_commit_len": per_commit_len,
        "sketch_dim": sketch_dim,
    }
)

if os.environ["SMOKE_EMPTY_EPOCH"] == "1":
    head = controller._get_finalized_head_hash()
    def query(module, name, params=None):
        return controller._query_value(module, name, params, block_hash=head)
    initial_task = query("TaskRegistry", "Tasks", [task_id])
    started = query("TaskRegistry", "TaskEpochStartedAt", [task_id])
    number = query("System", "Number")
    grace = controller._constant("FlPow", "EmptyEpochGraceBlocks", default=0,
                                 required=True, block_hash=head)
    transcript = query("FlPow", "RequireTranscript")
    if not isinstance(initial_task, dict) or initial_task.get("epoch") != 1:
        raise SystemExit("empty-epoch setup requires a fresh epoch-1 task")
    if initial_task.get("status") not in ("Assigned", {"Assigned": None}):
        raise SystemExit("empty-epoch setup requires an Assigned task")
    if any(type(value) is not int for value in (started, number, grace)):
        raise SystemExit("empty-epoch setup has malformed block metadata")
    if not (0 <= started <= number < started + grace) or grace < 1:
        raise SystemExit("empty-epoch setup must finish before the grace deadline")
    from scripts.strict_pott_smoke import check_gates
    check_gates(controller, head)
    if query("FlPow", "DefaultAuditPolicy") is None:
        raise SystemExit("missing dev audit policy")
    from scripts.strict_pott_smoke import check_admission
    from flchain_fl.pott import dataset_root

    # Exercise normal signed calls on an assigned worker. A dataset
    # precommit made now must never make the current epoch auditable.
    worker = SubstrateRPCClient(os.environ["CHAIN_RPC_URL"], signer_uri=signers[0],
                                sudo_uri=None, auto_seal=False)
    root = dataset_root(list(range(50)), salt=os.urandom(32))
    worker.commit_task_dataset(task_id, root, 50)
    check_admission(initial_task, 1, worker.account_id)
    if query("FlPow", "VerifiedCommitments", [task_id]) != []:
        raise SystemExit("empty-epoch setup already has verified work")
    if query("TaskRegistry", "TaskCompletionRequests", [task_id]) is not None:
        raise SystemExit("empty-epoch setup has a completion request")
    if query("Aggregation", "CanonicalCheckpoint", [task_id, 0]) is not None:
        raise SystemExit("empty-epoch setup already has a checkpoint")
    baseline = dict(task_id=task_id, epoch=1, block_hash=head, block_number=number,
                    started_at=started, grace_blocks=grace, require_transcript=transcript,
                    worker=worker.account_id, dataset_root=list(root))
    with open(os.environ["SMOKE_EVIDENCE_FILE"], "w", encoding="utf-8") as output:
        json.dump(baseline, output, sort_keys=True)
    print({"empty_epoch_baseline": baseline}, flush=True)
PY

# 5. The three role daemons + threshold worker cohort(s). The empty-epoch
#    variant starts ONLY the operator: its crank is the component under
#    test, and no worker may ever produce a commitment.
if [[ "$EMPTY_EPOCH" != "1" ]]; then
  start_daemon leader \
    CHAIN_RPC_URL="$WS_URL" CHAIN_SIGNER_URI=//Bob CHAIN_SUDO_URI= \
    CHAIN_ALLOW_DEV_KEYS=1 \
    TASK_ID="$TASK_ID" AGGREGATOR_URL="$AGGREGATOR_URL" \
    LEADER_CHECKPOINT_MODEL="$SMOKE_MODEL" \
    LEADER_SHARDS="$SMOKE_SHARDS" \
    FLCHAIN_OBJECT_STORE=local FLCHAIN_DA_DIR="$DA_DIR" \
    LEADER_INTERVAL_SECONDS=3 LEADER_OPENINGS_GRACE_SECONDS=30 \
    "$PYTHON_BIN" "$ROOT_DIR/scripts/leader_loop.py"

  start_daemon verifier \
    CHAIN_RPC_URL="$WS_URL" CHAIN_SIGNER_URI=//Alice CHAIN_SUDO_URI= \
    CHAIN_ALLOW_DEV_KEYS=1 \
    TASK_ID="$TASK_ID" VERIFIER_INTERVAL_SECONDS=3 \
    VERIFIER_SHARDS="$SMOKE_SHARDS" \
    VERIFIER_DA_DIR="$DA_DIR" VERIFIER_EVAL_MODEL="$SMOKE_MODEL" \
    "$PYTHON_BIN" "$ROOT_DIR/scripts/verifier_loop.py"
fi

start_daemon operator \
  CHAIN_RPC_URL="$WS_URL" CHAIN_SIGNER_URI=//Three OPERATOR_SIGNER_URI=//Three \
  CHAIN_SUDO_URI= CHAIN_ALLOW_DEV_KEYS=1 TASK_ID="$TASK_ID" \
  OPERATOR_SHARDS="$SMOKE_SHARDS" \
  OPERATOR_INTERVAL_SECONDS=5 OPERATOR_UNATTESTED_FINALIZE=0 \
  OPERATOR_RESOLVE_AUDITS=0 \
  "$PYTHON_BIN" "$ROOT_DIR/scripts/auditor_settle_loop.py"

if [[ "$EMPTY_EPOCH" != "1" ]]; then
# DP_TARGET_EPSILON=1000 (dev-only): the fl-pow adaptive difficulty
# (CurrentDifficultyK, genesis 50) overrides both LOCAL_STEPS and the task
# min-steps, and 50 steps at the default sigma 0.8 projects epsilon ~167
# per round — beyond the default 100 budget before the FIRST round. Keep
# the default sigma (larger sigmas inflate the DP noise past the tiny demo
# VSS secret range — observed live as "quantized gradient norm exceeds
# VSS range") and raise the smoke budget to fit a handful of rounds.
# MAX_GRADIENT_NORM=0.0008: the smoke generates its current one-prime demo
# group with p_min=59. The committed PRIVATIZED norm is clipped to C and
# quantized at 2^16/unit, so 0.0008 * 65536 rounds to 52 < 59. Overflow is
# therefore structurally impossible for every deterministic DP draw. Do not
# reuse the old 0.04 setting: that was safe only for the retired p_min=3599
# demo group. Epsilon depends on sigma rather than C, so the budget math above
# is unchanged.
for ((i = 1; i <= WORKERS; i++)); do
  WORKER_STATE_DIR="$RUN_DIR/worker-state/worker-$i"
  start_daemon "worker-smoke-$i" \
    CHAIN_BACKEND=substrate CHAIN_RPC_URL="$WS_URL" \
    CHAIN_SIGNER_URI="${WORKER_SIGNERS[$((i - 1))]}" \
    CHAIN_SUDO_URI= CHAIN_ALLOW_DEV_KEYS=1 \
    CHAIN_AUTO_SEAL=0 TASK_ID="$TASK_ID" \
    AGGREGATOR_URL="$AGGREGATOR_URL" WORKER_ID="smoke-worker-$i" \
    LOCAL_STEPS=8 DP_TARGET_EPSILON=1000 MAX_GRADIENT_NORM=0.0008 \
    FLCHAIN_SHARD_RANGES="${FLCHAIN_SHARD_RANGES:-0}" \
    FLCHAIN_THRESHOLD_UNMASK=1 \
    FLCHAIN_THRESHOLD_UNMASK_STATE_DIR="$WORKER_STATE_DIR/threshold" \
    FLCHAIN_RECEIPT_DIR="$RECEIPT_ROOT/worker-$i" \
    FLCHAIN_POTT_DIR="$WORKER_STATE_DIR/pott" \
    FLCHAIN_DP_STATE_FILE="$WORKER_STATE_DIR/dp-accountant.json" \
    FLCHAIN_VRF_SEED_FILE="$WORKER_STATE_DIR/vrf.seed" \
    FLCHAIN_PREPARED_PAYLOAD_DIR="$WORKER_STATE_DIR/prepared-payloads" \
    FLCHAIN_STREAMING="$STREAMING" \
    MAX_ROUNDS=0 ROUND_INTERVAL_SECONDS=3 \
    "$PYTHON_BIN" -m "${WORKER_MODULE[@]}"
done
fi

# 6. Poll the chain for the success criteria (per shard; the multi-shard
#    mode additionally requires the all-shards epoch barrier to have fired).
#    The empty-epoch variant instead waits for the spec-46 rescue: the
#    task's epoch 1 must advance only via a finalized
#    EmptyTaskEpochSkipped — the evidence the acceptance was written for.
POLL_STATUS=0
if [[ "$EMPTY_EPOCH" == "1" ]]; then
env CHAIN_ALLOW_DEV_KEYS=1 CHAIN_RPC_URL="$WS_URL" TASK_ID="$TASK_ID" \
  SMOKE_TIMEOUT_SECONDS="$TIMEOUT_SECONDS" \
  SMOKE_EVIDENCE_FILE="$LOG_DIR/empty-epoch-baseline.json" \
  "$PYTHON_BIN" - <<'PY' || POLL_STATUS=$?
import json
import os
import time
from flchain_fl.chain_client import SubstrateRPCClient

chain = SubstrateRPCClient(os.environ["CHAIN_RPC_URL"], signer_uri="//Alice", auto_seal=False)
chain.wait_until_ready()
task_id = int(os.environ["TASK_ID"])
with open(os.environ["SMOKE_EVIDENCE_FILE"], encoding="utf-8") as source:
    baseline = json.load(source)
if baseline["task_id"] != task_id or baseline["epoch"] != 1:
    raise SystemExit("empty-epoch baseline belongs to another task/epoch")
deadline = time.monotonic() + float(os.environ["SMOKE_TIMEOUT_SECONDS"])
next_block = baseline["block_number"] + 1

def query_at(head, module, name, params=None):
    return chain._query_value(module, name, params, block_hash=head)

def empty_state(head):
    if query_at(head, "FlPow", "VerifiedCommitments", [task_id]) != []:
        raise SystemExit("empty-epoch evidence contains verified work")
    if query_at(head, "Aggregation", "CanonicalCheckpoint", [task_id, 0]) is not None:
        raise SystemExit("empty-epoch evidence contains a checkpoint")

while time.monotonic() < deadline:
    head = chain._get_finalized_head_hash()
    number = query_at(head, "System", "Number")
    if type(number) is not int or number < next_block - 1:
        raise SystemExit("empty-epoch finalized block number is malformed or regressed")
    task = query_at(head, "TaskRegistry", "Tasks", [task_id])
    if not isinstance(task, dict) or type(task.get("epoch")) is not int:
        raise SystemExit("empty-epoch finalized task is unavailable or malformed")
    empty_state(head)
    while next_block <= number:
        if time.monotonic() >= deadline:
            raise SystemExit("empty-epoch evidence scan timed out")
        block_hash = chain._substrate.get_block_hash(next_block)
        if not block_hash:
            raise SystemExit("empty-epoch finalized block hash is unavailable")
        # RPC/decoding errors must fail the job, never authorize PASS.
        events = chain._substrate.get_events(block_hash)
        if not isinstance(events, list):
            raise SystemExit("empty-epoch finalized events are malformed")
        for record in events:
            value = record.value
            if not isinstance(value, dict):
                raise SystemExit("empty-epoch event record is malformed")
            if (value.get("module_id"), value.get("event_id")) != ("FlPow", "EmptyTaskEpochSkipped"):
                continue
            attrs = value.get("attributes")
            if isinstance(attrs, (list, tuple)) and len(attrs) == 3:
                attrs = dict(zip(("task_id", "skipped_epoch", "epoch"), attrs))
            if not isinstance(attrs, dict) or any(type(attrs.get(key)) is not int for key in ("task_id", "skipped_epoch", "epoch")):
                raise SystemExit("empty-epoch skip event attributes are malformed")
            if attrs["task_id"] != task_id:
                continue
            if (attrs["skipped_epoch"], attrs["epoch"]) != (1, 2):
                raise SystemExit("empty-epoch skip event has the wrong transition")
            if next_block < baseline["started_at"] + baseline["grace_blocks"]:
                raise SystemExit("empty-epoch skip occurred before its grace deadline")
            before_hash = chain._substrate.get_block_hash(next_block - 1)
            if not before_hash:
                raise SystemExit("empty-epoch pre-skip block is unavailable")
            before = query_at(before_hash, "TaskRegistry", "Tasks", [task_id])
            after = query_at(block_hash, "TaskRegistry", "Tasks", [task_id])
            if not isinstance(before, dict) or before.get("epoch") != 1:
                raise SystemExit("empty-epoch pre-skip task was not in epoch 1")
            if not isinstance(after, dict) or after.get("epoch") != 2 or task["epoch"] < 2:
                raise SystemExit("empty-epoch skip is not reflected in finalized state")
            if query_at(before_hash, "TaskRegistry", "TaskEpochStartedAt", [task_id]) != baseline["started_at"]:
                raise SystemExit("empty-epoch initial grace window changed")
            empty_state(before_hash)
            empty_state(block_hash)
            for snapshot in (before_hash, block_hash):
                entry = query_at(snapshot, "TaskRegistry", "WorkerDatasetCommitments",
                                 [task_id, baseline["worker"]])
                if not entry or entry["effective_from_epoch"] != 2 or entry["n_records"] != 50:
                    raise SystemExit("dataset did not become eligible in epoch two")
                from flchain_fl.chain_client import _hash32_bytes
                if list(_hash32_bytes(entry["data_root"])) != baseline["dataset_root"]:
                    raise SystemExit("dataset changed during recovery")
                from scripts.strict_pott_smoke import check_gates
                check_gates(chain, snapshot)
            from scripts.strict_pott_smoke import check_admission
            check_admission(after, 2, baseline["worker"])
            empty_state(chain._get_finalized_head_hash())
            print(json.dumps(dict(smoke="PASS", variant="empty-epoch", task_id=task_id,
                                  skipped_epoch=1, epoch=2, skip_block=next_block,
                                  skip_block_hash=block_hash, finalized_head=head,
                                  grace_blocks=baseline["grace_blocks"],
                                  require_transcript=baseline["require_transcript"])), flush=True)
            raise SystemExit(0)
        next_block += 1
    if task["epoch"] != 1:
        raise SystemExit("empty-epoch task advanced without a matching finalized skip event")
    time.sleep(3)
raise SystemExit("empty-epoch smoke FAILED: no finalized epoch-1 skip before timeout")
PY
else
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
bound_head = None
replay = None
if os.getenv("SMOKE_STRICT_DATA") == "replay":
    from scripts.replay_smoke import ReplayEvidence
    replay = ReplayEvidence(chain)
while time.time() < deadline:
    if os.environ["SMOKE_STRICT_POTT"] == "1" and bound_head is None:
        from scripts.strict_pott_smoke import strict_cohort_ready
        current = chain._get_finalized_head_hash()
        if strict_cohort_ready(chain, task_id, current):
            bound_head = current
            print({"strict_transcripts": len(replay.keys) if replay else 5, "epoch": 2, "finalized_head": current}, flush=True)
    if replay is not None and bound_head is not None:
        replay.observe()
        if replay.aborted():
            raise SystemExit(0)
    per_shard: dict[int, dict] = {}
    for shard in shards:
        checkpoint = chain.get_canonical_checkpoint(task_id, shard_index=shard)
        state = chain.get_round(task_id, shard_index=shard) or {}
        if replay is None and state.get("phase") == "SeedFinalized" and chain.get_round_audit_pending(
            task_id, shard_index=shard, block_hash=chain._get_finalized_head_hash()
        ):
            raise SystemExit(
                f"shard {shard}: cohort replay required, no audit committee in this "
                "development fixture. Finalization is blocked and evidence retained."
            )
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
        if os.environ["SMOKE_STRICT_POTT"] == "1":
            from scripts.strict_pott_smoke import check_gates
            if bound_head is None:
                time.sleep(3)
                continue
            check_gates(chain, chain._get_finalized_head_hash())
        # Multi-shard: the barrier must have advanced the training epoch
        # past 1 (each shard finalized round 1 for epoch 1).
        epoch = int(chain.get_task_epoch(task_id))
        if replay is not None and not replay.complete():
            time.sleep(3)
            continue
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
fi
if [[ "$POLL_STATUS" != 0 ]]; then
  dump_recent_logs
  exit "$POLL_STATUS"
fi

if [[ "$EMPTY_EPOCH" == "1" ]]; then
  echo "empty-epoch smoke PASSED (logs in $LOG_DIR; 'bash scripts/three_daemon_smoke.sh down' to stop)"
  exit 0
fi

# An expected terminal abort has no completed aggregate or completion receipts.
if [[ "${SMOKE_STRICT_DATA:-}" == replay && "${SMOKE_REPLAY_CASE:-}" =~ ^(offline|unavailable|invalid)$ ]]; then
  echo "negative committee replay case verified"
  exit 0
fi

if [[ "${SMOKE_STRICT_DATA:-}" == replay && "${SMOKE_REPLAY_CASE:-}" == four ]]; then
  # The fifth holder must have exchanged both share kinds with all four
  # peers before going offline. Only the remaining four submit and open.
  if ! grep -q '"event": "offline_after_share_barrier"' "$LOG_DIR/worker-smoke-5.log"; then
    echo "missing fifth worker's threshold setup evidence" >&2
    exit 1
  fi
  "$PYTHON_BIN" - <<'PY'
import json
import os
from pathlib import Path

report = json.loads(Path(os.environ["FLCHAIN_OPS_REPORT_PATH"]).read_text(encoding="utf-8"))
count = report["summary"].get("rounds_folded_unscored_cohort")
if type(count) is not int or count != 1:
    raise SystemExit(f"expected one unscored seed fixation, observed {count!r}")
print(json.dumps({"event": "unscored_seed_verified", "count": count}))
PY
  WORKERS=4
fi

# Keep release diagnostics independent of signature verification so the
# evidence survives a receipt-count failure. Never print worker log bodies.
WAIT_STATUS=0
if [[ "${SMOKE_STRICT_DATA:-}" == replay ]]; then
  "$PYTHON_BIN" - "$LOG_DIR" "$WORKERS" <<'PY' || WAIT_STATUS=$?
import json
from pathlib import Path
import sys

def events(name):
    for line in (Path(sys.argv[1]) / name).read_text(encoding="utf-8").splitlines():
        if not line.startswith("{"):
            continue
        try:
            event = json.loads(line)
        except ValueError:
            continue
        if event.get("epoch") == 2:
            yield event


def identity(event):
    return tuple(event[k] for k in ("task_id", "shard_index", "round_id", "attempt"))


# The daemons in this fixture share one host and monotonic clock. The
# refresher can notice release first. A signed delta can be negative.
seen = {
    identity(e): e["monotonic_ms"] for e in events("aggregator.log")
    if e.get("event") == "aggregator_replay_release_seen"
}
failed = []
for index in range(1, int(sys.argv[2]) + 1):
    counts = {"holds": 0, "handoffs": 0, "progress": 0, "timeouts": 0, "received": 0}
    first = None
    timing = {}
    for event in events(f"worker-smoke-{index}.log"):
        kind = event.get("event")
        if kind == "worker_waiting_for_replay":
            counts["holds"] += 1
        elif kind == "worker_waiting_for_released_seed":
            counts["handoffs"] += 1
            first = event
        elif kind == "worker_awaiting_seed_progress":
            counts["progress"] += 1
        elif kind == "worker_replay_seed_received":
            counts["received"] += 1
            key = identity(event)
            if first and identity(first) == key:
                timing["handoff_ms"] = event["monotonic_ms"] - first["monotonic_ms"]
            if key in seen:
                timing["after_refresh_ms"] = event["monotonic_ms"] - seen[key]
        elif event.get("error_type") == "SeedNotReadyTimeout":
            counts["timeouts"] += 1
    print(json.dumps({"event": "replay_seed_wait", "worker": index, **counts, **timing}))
    if counts["timeouts"] or counts["holds"] != 1 or counts["received"] != 1:
        failed.append(index)
if failed:
    raise SystemExit(f"expected one uninterrupted replay wait per worker, failed {failed}")
PY
fi

# 7. Every completed round must leave verifiable protocol-6 completion evidence for
#    every worker. The streaming variant additionally proves that the M6 path
#    carried the payload and produced current-protocol transport receipts.
if [[ "$STREAMING" == "1" ]]; then
  for ((i = 1; i <= WORKERS; i++)); do
    if ! grep -q '"event": "v2_streamed"' "$LOG_DIR/worker-smoke-$i.log"; then
      echo "streaming smoke FAILED: worker-smoke-$i never streamed (no v2_streamed event)"
      dump_recent_logs
      exit 1
    fi
  done
fi

RECEIPT_STATUS=0
env RECEIPT_ROOT="$RECEIPT_ROOT" SMOKE_WORKERS="$WORKERS" \
  SMOKE_STREAMING="$STREAMING" \
  SMOKE_WORKER_SIGNERS="$(IFS=,; echo "${WORKER_SIGNERS[*]:0:$WORKERS}")" \
  AGGREGATOR_SIGNER_URI="$CHAIN_SIGNER_URI" \
  "$PYTHON_BIN" - <<'PY' || RECEIPT_STATUS=$?
import json
import os

from flchain_fl._substrate import Keypair

from flchain_fl.payload_manifest import PAYLOAD_PROTOCOL_VERSION
from flchain_fl.receipts import (
    COMPLETION_RECEIPT_INDEX,
    COMPLETION_RECEIPT_PROTOCOL_VERSION,
    ReceiptStore,
    SCOPE_CHUNK,
    receipt_digest,
    receipt_digest_v3,
)

root = os.environ["RECEIPT_ROOT"]
streaming = os.environ["SMOKE_STREAMING"] == "1"
signers = [s.strip() for s in os.environ["SMOKE_WORKER_SIGNERS"].split(",") if s.strip()]
aggregator = Keypair.create_from_uri(os.environ["AGGREGATOR_SIGNER_URI"])
summary = {}
for index, signer_uri in enumerate(signers, start=1):
    worker_key = Keypair.create_from_uri(signer_uri)
    receipts = ReceiptStore(f"{root}/worker-{index}").load()
    if not receipts:
        raise SystemExit(
            f"protocol-6 smoke FAILED: worker-{index} persisted no receipts"
        )
    if all(int(r.round_id) == 0 and int(r.attempt) == 0 for r in receipts):
        raise SystemExit(
            f"protocol-6 smoke FAILED: worker-{index} receipts are all bound to "
            "round (0, 0) — the aggregator never learned the live round, so "
            "an on-chain selective-omission challenge could never verify"
        )
    current_payload_receipts = 0
    completion_receipts = 0
    current_chunks = set()
    for receipt in receipts:
        signer_pub = bytes.fromhex(receipt.signer)
        if signer_pub != bytes(aggregator.public_key):
            raise SystemExit(
                f"protocol-6 smoke FAILED: worker-{index} receipt signed by "
                f"unexpected key {receipt.signer}"
            )
        signature = bytes.fromhex(receipt.signature)
        protocol_version = int(receipt.protocol_version)
        payload_root = bytes.fromhex(receipt.payload_root)
        payload_hash = bytes.fromhex(receipt.payload_hash)
        if protocol_version:
            if len(payload_root) != 32:
                raise SystemExit(
                    f"protocol-6 smoke FAILED: worker-{index} versioned receipt "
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
                current_chunks.add((
                    receipt.task_id, receipt.shard_index, receipt.round_id,
                    receipt.attempt, receipt.scope, receipt.index,
                ))
            if protocol_version == COMPLETION_RECEIPT_PROTOCOL_VERSION:
                if int(receipt.index) != COMPLETION_RECEIPT_INDEX:
                    raise SystemExit(
                        f"protocol-6 smoke FAILED: worker-{index} completion "
                        "receipt does not use the completion sentinel"
                    )
                if int(receipt.scope) != SCOPE_CHUNK:
                    raise SystemExit(
                        f"protocol-6 smoke FAILED: worker-{index} completion "
                        "receipt does not use chunk scope"
                    )
                completion_receipts += 1
        else:
            if payload_root:
                raise SystemExit(
                    f"protocol-6 smoke FAILED: worker-{index} unversioned receipt "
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
                f"protocol-6 smoke FAILED: worker-{index} receipt "
                f"(scope={receipt.scope}, index={receipt.index}) signature "
                "does not verify over the recomputed digest"
            )
    if completion_receipts == 0:
        raise SystemExit(
            f"protocol-6 smoke FAILED: worker-{index} persisted no signed "
            "completion receipt"
        )
    if streaming and current_payload_receipts == 0:
        raise SystemExit(
            f"streaming smoke FAILED: worker-{index} persisted no current "
            f"payload-protocol-{PAYLOAD_PROTOCOL_VERSION} receipt"
        )
    if os.environ.get("SMOKE_STRICT_DATA") == "replay":
        if not current_payload_receipts or current_payload_receipts != len(current_chunks):
            raise SystemExit(
                f"worker-{index} has {current_payload_receipts} payload receipts "
                f"for {len(current_chunks)} unique chunks during replay"
            )
        if completion_receipts != 1:
            raise SystemExit(f"worker-{index} expected one completion after replay")
    summary[f"worker-{index}"] = {
        "total": len(receipts),
        "payload_current": current_payload_receipts,
        "completion_v6": completion_receipts,
    }
print(json.dumps({"protocol_6_receipts": "VERIFIED", "per_worker": summary}))
PY
if [[ "$RECEIPT_STATUS" != 0 ]]; then
  dump_recent_logs
  exit "$RECEIPT_STATUS"
fi
if [[ "$WAIT_STATUS" != 0 ]]; then
  exit "$WAIT_STATUS"
fi
echo "three-daemon smoke PASSED (logs in $LOG_DIR; 'bash scripts/three_daemon_smoke.sh down' to stop)"
