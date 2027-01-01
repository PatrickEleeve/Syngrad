#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
VENV_DIR="$ROOT_DIR/.venv"
INSTALL_RECEIPT="$VENV_DIR/.flchain-install-receipt.json"
BUILD_FROM_SOURCE="${FLCHAIN_BUILD_FROM_SOURCE:-0}"
# shellcheck source=scripts/lib/release-assets.sh
source "$ROOT_DIR/scripts/lib/release-assets.sh"
FLCHAIN_VERSION="${FLCHAIN_VERSION:-$FLCHAIN_DEFAULT_VERSION}"
flchain_release_version >/dev/null
case "$BUILD_FROM_SOURCE" in
  0|1) ;;
  *)
    echo "FLCHAIN_BUILD_FROM_SOURCE must be 0 or 1" >&2
    exit 2
    ;;
esac
if [[ "$BUILD_FROM_SOURCE" == "1" ]]; then
  export PYTHONPATH="$ROOT_DIR/fl${PYTHONPATH:+:$PYTHONPATH}"
  PYTHON_RUNTIME_FLAGS=()
else
  unset PYTHONPATH
  PYTHON_RUNTIME_FLAGS=(-I)
fi

if [[ -z "${FLCHAIN_PYTHON:-}" && -x "$ROOT_DIR/.venv/bin/python" ]]; then
  FLCHAIN_PYTHON="$ROOT_DIR/.venv/bin/python"
fi
PYTHON_BIN="${FLCHAIN_PYTHON:-python3}"
if [[ "$BUILD_FROM_SOURCE" != "1" ]]; then
  if [[ "$FLCHAIN_VERSION" != "$FLCHAIN_DEFAULT_VERSION" ]]; then
    echo "This checkout's prebuilt worker is fixed to $FLCHAIN_DEFAULT_VERSION; use that release checkout instead of overriding FLCHAIN_VERSION" >&2
    exit 1
  fi
  expected_python="$VENV_DIR/bin/python"
  if [[ ! -x "$expected_python" ]]; then
    echo "Worker runtime missing. Run: bash scripts/setup.sh --role worker" >&2
    exit 1
  fi
  selected_prefix="$("$PYTHON_BIN" -c 'import os, sys; print(os.path.realpath(sys.prefix))')"
  expected_prefix="$(cd "$VENV_DIR" && pwd -P)"
  if [[ "$selected_prefix" != "$expected_prefix" ]]; then
    echo "Prebuilt workers must use the .venv created by setup; FLCHAIN_PYTHON overrides are developer-only" >&2
    exit 1
  fi
  PYTHON_BIN="$expected_python"
fi
runtime_args=(
  --role worker
  --expected-version "$FLCHAIN_VERSION"
  --source-mode "$BUILD_FROM_SOURCE"
)
if [[ "$BUILD_FROM_SOURCE" != "1" ]]; then
  runtime_args+=(
    --expected-prefix "$VENV_DIR"
    --receipt "$INSTALL_RECEIPT"
    --lock "$(flchain_release_cache_dir "$FLCHAIN_VERSION")/flchain-native-python-lock-$FLCHAIN_VERSION.toml"
  )
fi
if ! "$PYTHON_BIN" "$ROOT_DIR/scripts/check_python_runtime.py" "${runtime_args[@]}"
then
  echo "Worker runtime missing or incompatible with $FLCHAIN_VERSION." >&2
  echo "Run: bash scripts/setup.sh --role worker" >&2
  exit 1
fi

export CHAIN_BACKEND="${CHAIN_BACKEND:-substrate}"
export CHAIN_RPC_URL="${CHAIN_RPC_URL:-ws://127.0.0.1:9944}"
: "${CHAIN_SIGNER_URI:?Set CHAIN_SIGNER_URI to a Substrate signer URI. For local dev keys, also set CHAIN_ALLOW_DEV_KEYS=1 explicitly.}"
export CHAIN_SIGNER_URI
export CHAIN_ALLOW_DEV_KEYS="${CHAIN_ALLOW_DEV_KEYS:-0}"
if [[ "${FLCHAIN_DEPLOYMENT_MODE:-local}" == "production" && "${CHAIN_ALLOW_DEV_KEYS}" == "1" ]]; then
  echo "CHAIN_ALLOW_DEV_KEYS=1 is forbidden when FLCHAIN_DEPLOYMENT_MODE=production" >&2
  exit 1
fi
export CHAIN_AUTO_SEAL="${CHAIN_AUTO_SEAL:-0}"
export TASK_ID="${TASK_ID:-0}"
export AGGREGATOR_URL="${AGGREGATOR_URL:-127.0.0.1:8080}"
export WORKER_ID="${WORKER_ID:-worker-0}"
export LOCAL_STEPS="${LOCAL_STEPS:-50}"
export MAX_ROUNDS="${MAX_ROUNDS:-1}"
export ROUND_INTERVAL_SECONDS="${ROUND_INTERVAL_SECONDS:-0}"

cd "$ROOT_DIR"
exec "$PYTHON_BIN" "${PYTHON_RUNTIME_FLAGS[@]}" -m flchain_fl.worker
