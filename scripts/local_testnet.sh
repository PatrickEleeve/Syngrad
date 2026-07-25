#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
RUN_DIR="${FLCHAIN_RUN_DIR:-$ROOT_DIR/.run/flchain}"
PID_DIR="$RUN_DIR/pids"
LOG_DIR="$RUN_DIR/logs"
mkdir -p "$PID_DIR" "$LOG_DIR"
export PYTHONPATH="$ROOT_DIR/fl${PYTHONPATH:+:$PYTHONPATH}"

# Prefer the project virtualenv created by scripts/setup.sh; override with
# FLCHAIN_PYTHON if you manage your own environment.
if [[ -z "${FLCHAIN_PYTHON:-}" && -x "$ROOT_DIR/.venv/bin/python" ]]; then
  FLCHAIN_PYTHON="$ROOT_DIR/.venv/bin/python"
fi
PYTHON_BIN="${FLCHAIN_PYTHON:-python3}"

NODE_RPC_HTTP_URL="${NODE_RPC_HTTP_URL:-http://127.0.0.1:9944}"
NODE_RPC_WS_URL="${NODE_RPC_WS_URL:-ws://127.0.0.1:9944}"
AGGREGATOR_HOST="${AGGREGATOR_HOST:-127.0.0.1}"
AGGREGATOR_PORT="${AGGREGATOR_PORT:-8080}"
AGGREGATOR_URL="${AGGREGATOR_URL:-${AGGREGATOR_HOST}:${AGGREGATOR_PORT}}"
FLCHAIN_NODE_BIN="${FLCHAIN_NODE_BIN:-$ROOT_DIR/target/debug/flchain-node}"
FLCHAIN_SKIP_NODE_BUILD="${FLCHAIN_SKIP_NODE_BUILD:-0}"

usage() {
  cat <<'EOF'
Usage:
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
  local file
  file="$(pid_file "$name")"
  [[ -f "$file" ]] || return 1
  local pid
  pid="$(cat "$file")"
  kill -0 "$pid" 2>/dev/null
}

wait_for_node() {
  "$PYTHON_BIN" - "$NODE_RPC_HTTP_URL" <<'PY'
import json
import sys
import time
import urllib.error
import urllib.request

url = sys.argv[1]
payload = json.dumps(
    {"jsonrpc": "2.0", "id": 1, "method": "state_getRuntimeVersion", "params": []}
).encode()
deadline = time.time() + 60
while time.time() < deadline:
    try:
        req = urllib.request.Request(
            url,
            data=payload,
            headers={"Content-Type": "application/json"},
        )
        with urllib.request.urlopen(req, timeout=2) as resp:
            body = json.loads(resp.read().decode())
        if "result" in body:
            raise SystemExit(0)
    except (OSError, urllib.error.URLError, urllib.error.HTTPError, json.JSONDecodeError):
        pass
    time.sleep(1)
raise SystemExit("Timed out waiting for node RPC")
PY
}

wait_for_aggregator() {
  "$PYTHON_BIN" - "$AGGREGATOR_HOST" "$AGGREGATOR_PORT" <<'PY'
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
  "$PYTHON_BIN" - "$@" <<'PY'
import importlib.util
import sys

missing = [name for name in sys.argv[1:] if importlib.util.find_spec(name) is None]
if missing:
    raise SystemExit(f"Missing Python modules: {', '.join(missing)}")
PY
}

prepare_node_binary() {
  if [[ "$FLCHAIN_SKIP_NODE_BUILD" == "1" ]]; then
    if [[ ! -x "$FLCHAIN_NODE_BIN" ]]; then
      echo "FLCHAIN_SKIP_NODE_BUILD=1 requires an executable node binary at $FLCHAIN_NODE_BIN" >&2
      return 1
    fi
    return 0
  fi

  (
    cd "$ROOT_DIR"
    cargo build -p flchain-node >/dev/null
  )

  if [[ ! -x "$FLCHAIN_NODE_BIN" ]]; then
    echo "Expected node binary at $FLCHAIN_NODE_BIN after build" >&2
    return 1
  fi
}

start_node() {
  if is_running node; then
    echo "node already running (pid $(cat "$(pid_file node)"))"
    return 0
  fi

  prepare_node_binary
  local rpc_methods="Safe"
  if [[ "${FLCHAIN_LOCAL_UNSAFE_RPC:-0}" == "1" ]]; then
    rpc_methods="Unsafe"
  fi

  (
    cd "$ROOT_DIR"
    nohup "$FLCHAIN_NODE_BIN" \
      --chain dev \
      --tmp \
      --alice \
      --unsafe-force-node-key-generation \
      --rpc-port 9944 \
      --rpc-methods "$rpc_methods" \
      >"$(log_file node)" 2>&1 &
    echo $! >"$(pid_file node)"
  )
  wait_for_node
  echo "node started (pid $(cat "$(pid_file node)")) using $FLCHAIN_NODE_BIN"
  echo "local-only dev node: --alice and temporary node-key generation are enabled"
}

start_aggregator() {
  if is_running aggregator; then
    echo "aggregator already running (pid $(cat "$(pid_file aggregator)"))"
    return 0
  fi
  check_python_modules grpc

  (
    cd "$ROOT_DIR"
    # CHAIN_RPC_URL lets the aggregator keep its signed submission receipts
    # bound to the LIVE round (round_id/attempt); without it every receipt
    # is signed with (0, 0) and cannot back an on-chain selective-omission
    # challenge.
    nohup env AGGREGATOR_HOST=127.0.0.1 AGGREGATOR_PORT="$AGGREGATOR_PORT" \
      CHAIN_RPC_URL="${CHAIN_RPC_URL:-$NODE_RPC_WS_URL}" \
      AGGREGATOR_SHARDS="${AGGREGATOR_SHARDS:-0}" \
      "$PYTHON_BIN" -m flchain_fl.aggregator \
      >"$(log_file aggregator)" 2>&1 &
    echo $! >"$(pid_file aggregator)"
  )
  wait_for_aggregator
  echo "aggregator started (pid $(cat "$(pid_file aggregator)"))"
}

start_worker() {
  local worker_id="${1:-worker-0}"
  local name="worker-${worker_id}"
  if is_running "$name"; then
    echo "$name already running (pid $(cat "$(pid_file "$name")"))"
    return 0
  fi
  check_python_modules grpc substrateinterface torch flchain_privacy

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
      USE_RUST_VSS=1 \
      AGGREGATOR_URL="$AGGREGATOR_URL" \
      WORKER_ID="$worker_id" \
      LOCAL_STEPS=50 \
      MAX_ROUNDS=0 \
      ROUND_INTERVAL_SECONDS=5 \
      "$PYTHON_BIN" -m flchain_fl.worker \
      >"$(log_file "$name")" 2>&1 &
    echo $! >"$(pid_file "$name")"
  )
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
  check_python_modules grpc substrateinterface torch flchain_privacy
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
      USE_RUST_VSS=1 \
      AGGREGATOR_URL="$AGGREGATOR_URL" \
      WORKER_ID=smoke-worker \
      LOCAL_STEPS=50 \
      MAX_ROUNDS=1 \
      ROUND_INTERVAL_SECONDS=0 \
      "$PYTHON_BIN" -m flchain_fl.worker
  )

  "$PYTHON_BIN" - "$NODE_RPC_WS_URL" <<'PY'
import os
import sys
sys.path.insert(0, "fl")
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
    pid="$(cat "$file")"
    if kill -0 "$pid" 2>/dev/null; then
      kill "$pid" || true
      stopped=1
    fi
    rm -f "$file"
  done
  if [[ "$stopped" -eq 1 ]]; then
    sleep 1
  fi
  echo "all local FLChain services stopped"
}

command="${1:-}"
case "$command" in
  up)
    start_node
    start_aggregator
    start_workers "${2:-${FLCHAIN_WORKER_COUNT:-0}}"
    ;;
  worker)
    start_node
    start_aggregator
    start_worker "${2:-worker-0}"
    ;;
  workers)
    start_node
    start_aggregator
    start_workers "${2:-${FLCHAIN_WORKER_COUNT:-4}}"
    ;;
  experiment)
    shift
    start_node
    start_aggregator
    exec "$PYTHON_BIN" "$ROOT_DIR/scripts/run_experiment.py" --allow-dev-keys "$@"
    ;;
  dashboard)
    shift
    exec "$PYTHON_BIN" "$ROOT_DIR/scripts/dashboard.py" "$@"
    ;;
  smoke)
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
