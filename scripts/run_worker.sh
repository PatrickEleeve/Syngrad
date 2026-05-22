#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
export PYTHONPATH="$ROOT_DIR/fl${PYTHONPATH:+:$PYTHONPATH}"

export CHAIN_BACKEND="${CHAIN_BACKEND:-substrate}"
export CHAIN_RPC_URL="${CHAIN_RPC_URL:-ws://127.0.0.1:9944}"
: "${CHAIN_SIGNER_URI:?Set CHAIN_SIGNER_URI to a Substrate signer URI. For local dev keys, also set CHAIN_ALLOW_DEV_KEYS=1 explicitly.}"
export CHAIN_SIGNER_URI
export CHAIN_SUDO_URI="${CHAIN_SUDO_URI:-$CHAIN_SIGNER_URI}"
export CHAIN_ALLOW_DEV_KEYS="${CHAIN_ALLOW_DEV_KEYS:-0}"
export CHAIN_AUTO_SEAL="${CHAIN_AUTO_SEAL:-0}"
export TASK_ID="${TASK_ID:-0}"
export USE_RUST_VSS="${USE_RUST_VSS:-1}"
export AGGREGATOR_URL="${AGGREGATOR_URL:-127.0.0.1:8080}"
export WORKER_ID="${WORKER_ID:-worker-0}"
export LOCAL_STEPS="${LOCAL_STEPS:-50}"
export MAX_ROUNDS="${MAX_ROUNDS:-1}"
export ROUND_INTERVAL_SECONDS="${ROUND_INTERVAL_SECONDS:-0}"

cd "$ROOT_DIR"
exec python3 -m flchain_fl.worker
