#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
VENV_DIR="$ROOT_DIR/.venv"
INSTALL_RECEIPT="$VENV_DIR/.flchain-install-receipt.json"
RUN_DIR="${FLCHAIN_RUN_DIR:-$ROOT_DIR/.run/flchain}"
PID_DIR="$RUN_DIR/pids"
LOG_DIR="$RUN_DIR/logs"
mkdir -p "$PID_DIR" "$LOG_DIR"

# shellcheck source=scripts/lib/release-assets.sh
source "$ROOT_DIR/scripts/lib/release-assets.sh"
FLCHAIN_VERSION="${FLCHAIN_VERSION:-$FLCHAIN_DEFAULT_VERSION}"
FLCHAIN_BUILD_FROM_SOURCE="${FLCHAIN_BUILD_FROM_SOURCE:-0}"
flchain_release_version >/dev/null
case "$FLCHAIN_BUILD_FROM_SOURCE" in
  0|1) ;;
  *)
    echo "FLCHAIN_BUILD_FROM_SOURCE must be 0 or 1" >&2
    exit 2
    ;;
esac

# A prebuilt node must not accidentally import FL code from the checkout. The
# verified release wheel installed by setup.sh is the ordinary runtime. An
# editable checkout is permitted only under the explicit developer opt-in.
if [[ "$FLCHAIN_BUILD_FROM_SOURCE" == "1" ]]; then
  export PYTHONPATH="$ROOT_DIR/fl${PYTHONPATH:+:$PYTHONPATH}"
  PYTHON_RUNTIME_FLAGS=()
else
  unset PYTHONPATH
  PYTHON_RUNTIME_FLAGS=(-I)
fi

# Prefer the project virtualenv created by a Python role. A node-only command
# intentionally remains usable without Python; Python is required lazily only
# when an aggregator, worker, or dashboard command is selected.
# shellcheck source=scripts/lib/local-python.sh
source "$ROOT_DIR/scripts/lib/local-python.sh"
flchain_select_local_python "$ROOT_DIR"
PYTHON_BIN="${FLCHAIN_PYTHON:-}"

NODE_RPC_HTTP_URL="${NODE_RPC_HTTP_URL:-http://127.0.0.1:9944}"
NODE_RPC_WS_URL="${NODE_RPC_WS_URL:-ws://127.0.0.1:9944}"
AGGREGATOR_HOST="${AGGREGATOR_HOST:-127.0.0.1}"
AGGREGATOR_PORT="${AGGREGATOR_PORT:-8080}"
AGGREGATOR_URL="${AGGREGATOR_URL:-${AGGREGATOR_HOST}:${AGGREGATOR_PORT}}"
NODE_BIN_OVERRIDE="${FLCHAIN_NODE_BIN:-}"
if [[ -n "$NODE_BIN_OVERRIDE" ]]; then
  FLCHAIN_NODE_BIN="$NODE_BIN_OVERRIDE"
elif [[ "$FLCHAIN_BUILD_FROM_SOURCE" == "1" ]]; then
  FLCHAIN_NODE_BIN="$ROOT_DIR/target/debug/flchain-node"
else
  FLCHAIN_NODE_BIN=""
fi

usage() {
  cat <<'EOF'
Usage:
  scripts/local_testnet.sh node
  scripts/local_testnet.sh up [worker-count]
  scripts/local_testnet.sh worker [worker-id]
  scripts/local_testnet.sh workers [count]
  scripts/local_testnet.sh smoke
  scripts/local_testnet.sh experiment [args…]   # multi-epoch run_experiment.py
  scripts/local_testnet.sh dashboard [args…]    # dashboard.py → http://127.0.0.1:8090/
  scripts/local_testnet.sh status
  scripts/local_testnet.sh logs [node|aggregator|worker-<id>]
  scripts/local_testnet.sh down

Local-only helper:
  This script uses dev authorities, //Alice, and temporary node keys. Do not use
  it for production or internet-reachable hosts.

Node binary selection:
  default                         verified prebuilt FLCHAIN_VERSION release
  FLCHAIN_NODE_BIN=/absolute/path explicit user-provided binary override
  FLCHAIN_BUILD_FROM_SOURCE=1     developer-only cargo build into target/

Python roles:
  'up' requires:     bash scripts/setup.sh --role aggregator (or worker)
  worker/smoke/experiment require: bash scripts/setup.sh --role worker
EOF
}

pid_file() {
  echo "$PID_DIR/$1.pid"
}

log_file() {
  echo "$LOG_DIR/$1.log"
}

is_running() {
  local name="$1"
  local file marker pid marker_pid recorded_birth _identity actual_birth
  file="$(pid_file "$name")"
  marker="$(runtime_file "$name")"
  [[ -f "$file" && -f "$marker" ]] || return 1
  IFS= read -r pid < "$file"
  [[ "$pid" =~ ^[1-9][0-9]*$ ]] || return 1
  kill -0 "$pid" 2>/dev/null || return 1
  IFS=$'\t' read -r marker_pid recorded_birth _identity < "$marker"
  [[ "$marker_pid" == "$pid" && -n "$recorded_birth" ]] || return 1
  actual_birth="$(process_birth_token "$pid")" || return 1
  [[ "$actual_birth" == "$recorded_birth" ]]
}

process_birth_token() {
  local pid="$1" token
  [[ "$pid" =~ ^[1-9][0-9]*$ ]] || return 1
  token="$(LC_ALL=C ps -o lstart= -p "$pid" 2>/dev/null)" || return 1
  token="${token#"${token%%[![:space:]]*}"}"
  token="${token%"${token##*[![:space:]]}"}"
  [[ -n "$token" ]] || return 1
  printf '%s\n' "$token"
}

record_process_runtime() {
  local name="$1" pid="$2" identity="$3" birth
  birth="$(process_birth_token "$pid")" || return 1
  printf '%s\t%s\t%s\n' "$pid" "$birth" "$identity" >"$(runtime_file "$name")"
}

python_lock_path() {
  printf '%s/%s\n' \
    "$(flchain_release_cache_dir "$FLCHAIN_VERSION")" \
    "flchain-native-python-lock-$FLCHAIN_VERSION.toml"
}

wait_for_node() {
  if ! command -v curl >/dev/null 2>&1; then
    echo "curl is required for the lightweight node health check" >&2
    return 1
  fi
  local deadline response
  deadline=$((SECONDS + 60))
  while (( SECONDS < deadline )); do
    if response="$(curl --fail --silent --show-error --max-time 2 \
      --header 'Content-Type: application/json' \
      --data '{"jsonrpc":"2.0","id":1,"method":"state_getRuntimeVersion","params":[]}' \
      "$NODE_RPC_HTTP_URL" 2>/dev/null)" &&
      grep -Eq '"result"[[:space:]]*:' <<<"$response"
    then
      return 0
    fi
    sleep 1
  done
  echo "Timed out waiting for node RPC" >&2
  return 1
}

wait_for_aggregator() {
  "$PYTHON_BIN" "${PYTHON_RUNTIME_FLAGS[@]}" - "$AGGREGATOR_HOST" "$AGGREGATOR_PORT" <<'PY'
import socket
import sys
import time

host = sys.argv[1]
port = int(sys.argv[2])
deadline = time.time() + 30
while time.time() < deadline:
    try:
        with socket.create_connection((host, port), timeout=2):
            raise SystemExit(0)
    except OSError:
        time.sleep(1)
raise SystemExit("Timed out waiting for aggregator")
PY
}

check_python_modules() {
  "$PYTHON_BIN" "${PYTHON_RUNTIME_FLAGS[@]}" - "$@" <<'PY'
import importlib.util
import sys

missing = [name for name in sys.argv[1:] if importlib.util.find_spec(name) is None]
if missing:
    raise SystemExit(f"Missing Python modules: {', '.join(missing)}")
PY
}

require_python_interpreter() {
  if [[ -z "$PYTHON_BIN" ]] ||
    ! "$PYTHON_BIN" -c 'import sys; raise SystemExit(0 if sys.version_info >= (3, 11) else 1)' 2>/dev/null
  then
    echo "Python >= 3.11 is required for aggregator and worker roles" >&2
    return 1
  fi
}

require_python_role() {
  local role="$1"
  require_python_interpreter
  if [[ "$FLCHAIN_BUILD_FROM_SOURCE" != "1" ]]; then
    if [[ "$FLCHAIN_VERSION" != "$FLCHAIN_DEFAULT_VERSION" ]]; then
      echo "This checkout's prebuilt Python runtime is fixed to $FLCHAIN_DEFAULT_VERSION; use that release checkout instead of overriding FLCHAIN_VERSION" >&2
      return 1
    fi
    local expected_python="$ROOT_DIR/.venv/bin/python"
    if [[ ! -x "$expected_python" ]]; then
      echo "The verified $role environment is missing: $expected_python" >&2
      return 1
    fi
    local selected_prefix expected_prefix
    selected_prefix="$("$PYTHON_BIN" -c 'import os, sys; print(os.path.realpath(sys.prefix))')"
    expected_prefix="$(cd "$VENV_DIR" && pwd -P)"
    if [[ "$selected_prefix" != "$expected_prefix" ]]; then
      echo "Prebuilt Python roles must use the .venv created by setup; FLCHAIN_PYTHON overrides are developer-only" >&2
      return 1
    fi
    PYTHON_BIN="$expected_python"
  fi
  local runtime_args=(
    --role "$role"
    --expected-version "$FLCHAIN_VERSION"
    --source-mode "$FLCHAIN_BUILD_FROM_SOURCE"
  )
  if [[ "$FLCHAIN_BUILD_FROM_SOURCE" != "1" ]]; then
    runtime_args+=(
      --expected-prefix "$VENV_DIR"
      --receipt "$INSTALL_RECEIPT"
      --lock "$(python_lock_path)"
    )
  fi
  if ! "$PYTHON_BIN" "$ROOT_DIR/scripts/check_python_runtime.py" "${runtime_args[@]}"
  then
    echo "The $role runtime is not ready for the fixed $FLCHAIN_VERSION release." >&2
    echo "Run: bash scripts/setup.sh --role $role" >&2
    return 1
  fi
}

python_runtime_fingerprint() {
  local role="$1"
  local runtime_args=(
    --role "$role"
    --expected-version "$FLCHAIN_VERSION"
    --source-mode "$FLCHAIN_BUILD_FROM_SOURCE"
    --print-fingerprint
  )
  if [[ "$FLCHAIN_BUILD_FROM_SOURCE" != "1" ]]; then
    runtime_args+=(
      --expected-prefix "$VENV_DIR"
      --receipt "$INSTALL_RECEIPT"
      --lock "$(python_lock_path)"
    )
  fi
  "$PYTHON_BIN" "$ROOT_DIR/scripts/check_python_runtime.py" "${runtime_args[@]}"
}

runtime_file() {
  echo "$PID_DIR/$1.runtime"
}

require_running_runtime() {
  local name="$1" role="$2" expected recorded marker_pid recorded_birth actual_pid file
  expected="$(python_runtime_fingerprint "$role")"
  file="$(runtime_file "$name")"
  if [[ ! -f "$file" ]]; then
    echo "$name predates runtime tracking; run 'scripts/local_testnet.sh down' before restarting it" >&2
    return 1
  fi
  IFS=$'\t' read -r marker_pid recorded_birth recorded < "$file"
  IFS= read -r actual_pid < "$(pid_file "$name")"
  if [[ "$marker_pid" != "$actual_pid" ]]; then
    echo "$name runtime marker is not bound to its current PID; run 'scripts/local_testnet.sh down' before continuing" >&2
    return 1
  fi
  if ! is_running "$name"; then
    echo "$name runtime marker does not match the live process; remove the stale run state before continuing" >&2
    return 1
  fi
  if [[ "$recorded" != "$expected" ]]; then
    echo "$name is running with a different Python runtime; run 'scripts/local_testnet.sh down' before continuing" >&2
    return 1
  fi
}

prepare_node_binary() {
  if [[ -n "$NODE_BIN_OVERRIDE" ]]; then
    if [[ ! -x "$FLCHAIN_NODE_BIN" ]]; then
      echo "FLCHAIN_NODE_BIN is not executable: $FLCHAIN_NODE_BIN" >&2
      return 1
    fi
    return 0
  fi

  if [[ "$FLCHAIN_BUILD_FROM_SOURCE" == "1" ]]; then
    (
      cd "$ROOT_DIR"
      cargo build -p flchain-node >/dev/null
    )

    if [[ ! -x "$FLCHAIN_NODE_BIN" ]]; then
      echo "Expected node binary at $FLCHAIN_NODE_BIN after source build" >&2
      return 1
    fi
    return 0
  fi

  local platform release_os release_arch downloaded_bin
  if [[ "$FLCHAIN_VERSION" != "$FLCHAIN_DEFAULT_VERSION" ]]; then
    echo "This checkout's prebuilt node is fixed to $FLCHAIN_DEFAULT_VERSION; use the matching release checkout instead of overriding FLCHAIN_VERSION" >&2
    return 1
  fi
  platform="$(flchain_release_platform)"
  IFS=$'\t' read -r release_os release_arch <<<"$platform"
  downloaded_bin="$(flchain_fetch_release_checksum_asset \
    "$(flchain_node_asset_name "$release_os" "$release_arch")")"
  chmod 0755 "$downloaded_bin"
  if [[ ! -x "$downloaded_bin" ]]; then
    echo "Verified node asset is not executable: $downloaded_bin" >&2
    return 1
  fi
  FLCHAIN_NODE_BIN="$downloaded_bin"
}

start_node() {
  if is_running node; then
    local _marker_pid _birth identity
    IFS=$'\t' read -r _marker_pid _birth identity < "$(runtime_file node)"
    if [[ "$identity" != "node" ]]; then
      echo "node process marker has an unexpected identity; run 'scripts/local_testnet.sh down' before continuing" >&2
      return 1
    fi
    echo "node already running (pid $(cat "$(pid_file node)"))"
    return 0
  fi

  prepare_node_binary
  local chain_spec=dev
  if [[ "${FLCHAIN_STRICT_DEV_GENESIS:-0}" == 1 ]]; then
    # Only harden a freshly generated development spec. Never accept an
    # operator chain path or modify a production spec for this fixture.
    chain_spec="$RUN_DIR/strict-dev.json"
    "$FLCHAIN_NODE_BIN" build-spec --chain dev --disable-default-bootnode > "$chain_spec"
    PYTHONPATH="$ROOT_DIR:$ROOT_DIR/scripts:$ROOT_DIR/fl" "$PYTHON_BIN" - "$chain_spec" "$ROOT_DIR/chain/specs/production-genesis-patch.json" <<'PY'
import json
import os
import sys
from pathlib import Path

from strict_pott_smoke import fingerprint

path = Path(sys.argv[1])
spec = json.loads(path.read_text())
if spec["chainType"] != "Development":
    raise SystemExit("strict smoke requires development genesis")
seed = json.loads(Path(sys.argv[2]).read_text())["flPow"]["defaultAuditPolicy"]
model = os.environ.get("WORKER_MODEL", "demo-v2")
# Keep the visibly uncalibrated seed manifest hash. No payout test uses this policy.
seed["modelRuntimeFingerprint"] = list(fingerprint(model))
spec["genesis"]["runtimeGenesis"]["patch"]["flPow"].update(
    requireTranscript=True, requirePayloadRoot=True, defaultAuditPolicy=seed
)
spec["genesis"]["runtimeGenesis"]["patch"]["computeGovernance"]["rewardsHalted"] = True
if os.getenv("SMOKE_STRICT_DATA") == "replay":
    from scripts.replay_smoke import fund_dev_committee
    fund_dev_committee(spec)
path.write_text(json.dumps(spec))
PY
  fi
  local rpc_methods="Safe"
  if [[ "${FLCHAIN_LOCAL_UNSAFE_RPC:-0}" == "1" ]]; then
    rpc_methods="Unsafe"
  fi

  (
    cd "$ROOT_DIR"
    nohup "$FLCHAIN_NODE_BIN" \
      --chain "$chain_spec" \
      --tmp \
      --alice \
      --unsafe-force-node-key-generation \
      --rpc-port 9944 \
      --rpc-methods "$rpc_methods" \
      >"$(log_file node)" 2>&1 &
    local_pid=$!
    echo "$local_pid" >"$(pid_file node)"
    if ! record_process_runtime node "$local_pid" node; then
      kill "$local_pid" 2>/dev/null || true
      rm -f "$(pid_file node)" "$(runtime_file node)"
      exit 1
    fi
  )
  if ! wait_for_node; then
    stop_all >/dev/null || true
    return 1
  fi
  sleep 1
  if ! is_running node; then
    echo "node exited during startup; inspect $(log_file node)" >&2
    rm -f "$(pid_file node)" "$(runtime_file node)"
    return 1
  fi
  echo "node started (pid $(cat "$(pid_file node)")) using $FLCHAIN_NODE_BIN"
  echo "local-only dev node: --alice and temporary node-key generation are enabled"
}

start_aggregator() {
  if is_running aggregator; then
    require_running_runtime aggregator aggregator
    echo "aggregator already running (pid $(cat "$(pid_file aggregator)"))"
    return 0
  fi
  check_python_modules grpc
  local runtime_fingerprint
  runtime_fingerprint="$(python_runtime_fingerprint aggregator)"

  (
    cd "$ROOT_DIR"
    # CHAIN_RPC_URL lets the aggregator keep its signed submission receipts
    # bound to the LIVE round (round_id/attempt); without it every receipt
    # is signed with (0, 0) and cannot back an on-chain selective-omission
    # challenge.
    nohup env AGGREGATOR_HOST=127.0.0.1 AGGREGATOR_PORT="$AGGREGATOR_PORT" \
      CHAIN_RPC_URL="${CHAIN_RPC_URL:-$NODE_RPC_WS_URL}" \
      AGGREGATOR_SHARDS="${AGGREGATOR_SHARDS:-0}" \
      "$PYTHON_BIN" "${PYTHON_RUNTIME_FLAGS[@]}" -m flchain_fl.aggregator \
      >"$(log_file aggregator)" 2>&1 &
    local_pid=$!
    echo "$local_pid" >"$(pid_file aggregator)"
    if ! record_process_runtime aggregator "$local_pid" "$runtime_fingerprint"; then
      kill "$local_pid" 2>/dev/null || true
      rm -f "$(pid_file aggregator)" "$(runtime_file aggregator)"
      exit 1
    fi
  )
  wait_for_aggregator
  sleep 1
  if ! is_running aggregator; then
    echo "aggregator exited during startup; another process may already own $AGGREGATOR_HOST:$AGGREGATOR_PORT" >&2
    tail -n 20 "$(log_file aggregator)" >&2 || true
    rm -f "$(pid_file aggregator)" "$(runtime_file aggregator)"
    return 1
  fi
  echo "aggregator started (pid $(cat "$(pid_file aggregator)"))"
}

start_worker() {
  local worker_id="${1:-worker-0}"
  local name="worker-${worker_id}"
  if is_running "$name"; then
    require_running_runtime "$name" worker
    echo "$name already running (pid $(cat "$(pid_file "$name")"))"
    return 0
  fi
  check_python_modules grpc flchain_fl._substrate torch flchain_privacy
  local runtime_fingerprint
  runtime_fingerprint="$(python_runtime_fingerprint worker)"

  (
    cd "$ROOT_DIR"
    nohup env \
      CHAIN_BACKEND=substrate \
      CHAIN_RPC_URL="$NODE_RPC_WS_URL" \
      CHAIN_SIGNER_URI=//Alice \
      CHAIN_SUDO_URI=//Alice \
      CHAIN_ALLOW_DEV_KEYS=1 \
      CHAIN_AUTO_SEAL="${CHAIN_AUTO_SEAL:-0}" \
      TASK_ID=0 \
      AGGREGATOR_URL="$AGGREGATOR_URL" \
      WORKER_ID="$worker_id" \
      LOCAL_STEPS=50 \
      MAX_ROUNDS=0 \
      ROUND_INTERVAL_SECONDS=5 \
      "$PYTHON_BIN" "${PYTHON_RUNTIME_FLAGS[@]}" -m flchain_fl.worker \
      >"$(log_file "$name")" 2>&1 &
    local_pid=$!
    echo "$local_pid" >"$(pid_file "$name")"
    if ! record_process_runtime "$name" "$local_pid" "$runtime_fingerprint"; then
      kill "$local_pid" 2>/dev/null || true
      rm -f "$(pid_file "$name")" "$(runtime_file "$name")"
      exit 1
    fi
  )
  sleep 1
  if ! is_running "$name"; then
    echo "$name exited during startup" >&2
    tail -n 20 "$(log_file "$name")" >&2 || true
    rm -f "$(pid_file "$name")" "$(runtime_file "$name")"
    return 1
  fi
  echo "$name started (pid $(cat "$(pid_file "$name")")); local-only //Alice signer)"
}

start_workers() {
  local count="${1:-0}"
  if [[ "$count" -le 0 ]]; then
    return 0
  fi

  local index
  for ((index = 0; index < count; index++)); do
    start_worker "worker-${index}"
  done
}

smoke_test() {
  start_node
  start_aggregator
  check_python_modules grpc flchain_fl._substrate torch flchain_privacy
  (
    cd "$ROOT_DIR"
    env \
      CHAIN_BACKEND=substrate \
      CHAIN_RPC_URL="$NODE_RPC_WS_URL" \
      CHAIN_SIGNER_URI=//Alice \
      CHAIN_SUDO_URI=//Alice \
      CHAIN_ALLOW_DEV_KEYS=1 \
      CHAIN_AUTO_SEAL="${CHAIN_AUTO_SEAL:-0}" \
      TASK_ID=0 \
      AGGREGATOR_URL="$AGGREGATOR_URL" \
      WORKER_ID=smoke-worker \
      LOCAL_STEPS=50 \
      MAX_ROUNDS=1 \
      ROUND_INTERVAL_SECONDS=0 \
      "$PYTHON_BIN" "${PYTHON_RUNTIME_FLAGS[@]}" -m flchain_fl.worker
  )

  "$PYTHON_BIN" "${PYTHON_RUNTIME_FLAGS[@]}" - "$NODE_RPC_WS_URL" <<'PY'
import os
import sys
from flchain_fl.chain_client import SubstrateRPCClient

os.environ["CHAIN_ALLOW_DEV_KEYS"] = "1"
client = SubstrateRPCClient(sys.argv[1], signer_uri="//Alice", sudo_uri="//Alice")
commitments = client.list_commitments(0)
if not commitments:
    raise SystemExit("No commitments found on task 0 after smoke run")
last = commitments[-1]
print(
    {
        "commitment_count": len(commitments),
        "last_epoch": last["epoch"],
        "last_num_samples": last["num_samples"],
    }
)
PY
}

show_status() {
  for name in node aggregator; do
    if is_running "$name"; then
      echo "$name: running (pid $(cat "$(pid_file "$name")"))"
    else
      echo "$name: stopped"
    fi
  done

  for file in "$PID_DIR"/worker-*.pid; do
    [[ -e "$file" ]] || continue
    local_name="$(basename "$file" .pid)"
    if is_running "$local_name"; then
      echo "$local_name: running (pid $(cat "$file"))"
    else
      echo "$local_name: stopped"
    fi
  done
}

show_logs() {
  local name="${1:-node}"
  tail -n 50 "$(log_file "$name")"
}

stop_all() {
  local stopped=0
  for file in "$PID_DIR"/*.pid; do
    [[ -e "$file" ]] || continue
    name="$(basename "$file" .pid)"
    IFS= read -r pid < "$file"
    if is_running "$name"; then
      kill "$pid" || true
      stopped=1
    elif [[ "$pid" =~ ^[1-9][0-9]*$ ]] && kill -0 "$pid" 2>/dev/null; then
      echo "skipping stale $name PID $pid; its process identity no longer matches" >&2
    fi
    rm -f "$file"
    rm -f "$(runtime_file "$name")"
  done
  if [[ "$stopped" -eq 1 ]]; then
    sleep 1
  fi
  echo "all local FLChain services stopped"
}

command="${1:-}"
case "$command" in
  node)
    start_node
    ;;
  up)
    requested_workers="${2:-${FLCHAIN_WORKER_COUNT:-0}}"
    if [[ "$requested_workers" -gt 0 ]]; then
      require_python_role worker
    else
      require_python_role aggregator
    fi
    start_node
    start_aggregator
    start_workers "$requested_workers"
    ;;
  worker)
    require_python_role worker
    start_node
    start_aggregator
    start_worker "${2:-worker-0}"
    ;;
  workers)
    require_python_role worker
    start_node
    start_aggregator
    start_workers "${2:-${FLCHAIN_WORKER_COUNT:-4}}"
    ;;
  experiment)
    shift
    require_python_role worker
    start_node
    start_aggregator
    exec "$PYTHON_BIN" "${PYTHON_RUNTIME_FLAGS[@]}" "$ROOT_DIR/scripts/run_experiment.py" --allow-dev-keys "$@"
    ;;
  dashboard)
    shift
    require_python_role aggregator
    exec "$PYTHON_BIN" "$ROOT_DIR/scripts/dashboard.py" "$@"
    ;;
  smoke)
    require_python_role worker
    smoke_test
    ;;
  status)
    show_status
    ;;
  logs)
    show_logs "${2:-node}"
    ;;
  down)
    stop_all
    ;;
  *)
    usage
    exit 1
    ;;
esac
