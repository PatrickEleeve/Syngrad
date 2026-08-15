#!/usr/bin/env bash
# One-command development setup for macOS and Linux (including Windows via WSL2).
#
#   bash scripts/setup.sh          # install/verify everything (idempotent)
#   bash scripts/setup.sh doctor   # check only, install nothing
#
# What it sets up:
#   1. System build dependencies (protobuf, clang/CLT, pkg-config, openssl)
#   2. Rust toolchain via rustup (version pinned by rust-toolchain.toml)
#   3. Python virtualenv at .venv with the FL package + substrate/torch extras
#   4. The flchain_privacy PyO3 wheel (Rust -> Python bindings)
#
# Native Windows (outside WSL) is not supported for building the Substrate
# node — use WSL2 (this script) or Docker (docker/docker-compose.yml).

set -euo pipefail

ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
VENV_DIR="$ROOT_DIR/.venv"
MODE="${1:-setup}"

# ---------- helpers ----------------------------------------------------------

BOLD=$'\033[1m'; RED=$'\033[31m'; GREEN=$'\033[32m'; YELLOW=$'\033[33m'; RESET=$'\033[0m'
say()  { echo "${BOLD}==>${RESET} $*"; }
ok()   { echo "  ${GREEN}✓${RESET} $*"; }
warn() { echo "  ${YELLOW}!${RESET} $*"; }
bad()  { echo "  ${RED}✗${RESET} $*"; FAILURES=$((FAILURES + 1)); }
FAILURES=0

OS="$(uname -s)"
IS_WSL=0
if [[ "$OS" == "Linux" ]] && grep -qi microsoft /proc/version 2>/dev/null; then
  IS_WSL=1
fi

require_supported_platform() {
  case "$OS" in
    Darwin|Linux) ;;
    *)
      echo "Unsupported platform: $OS"
      echo "On Windows, run this inside WSL2 (Ubuntu recommended) or use Docker:"
      echo "  docker compose --env-file docker/compose.env.example -f docker/docker-compose.yml up -d"
      exit 1
      ;;
  esac
}

warn_slow_windows_mount() {
  if [[ "$IS_WSL" == "1" && "$ROOT_DIR" == /mnt/* ]]; then
    warn "repo lives on a Windows drive mount ($ROOT_DIR)."
    warn "Rust builds here are ~10x slower and flakier. Strongly consider:"
    warn "  git clone <repo> ~/FLChain && cd ~/FLChain && bash scripts/setup.sh"
  fi
}

# Pick a Python >= 3.11 interpreter for creating the venv.
find_python() {
  local candidate
  for candidate in python3.12 python3.11 python3.13 python3 python; do
    if command -v "$candidate" >/dev/null 2>&1; then
      if "$candidate" -c 'import sys; raise SystemExit(0 if sys.version_info >= (3, 11) else 1)' 2>/dev/null; then
        echo "$candidate"
        return 0
      fi
    fi
  done
  return 1
}

# ---------- doctor checks ----------------------------------------------------

doctor() {
  say "flchain doctor — $OS$( [[ "$IS_WSL" == "1" ]] && echo ' (WSL)' )"
  warn_slow_windows_mount

  if command -v cargo >/dev/null 2>&1; then
    ok "cargo: $(cargo --version)"
  else
    bad "cargo not found (rustup not installed, or ~/.cargo/env not sourced)"
  fi

  if command -v protoc >/dev/null 2>&1; then
    ok "protoc: $(protoc --version)"
  else
    bad "protoc not found (needed by the Substrate p2p build)"
  fi

  local py
  if py="$(find_python)"; then
    ok "python: $($py --version) ($py)"
  else
    bad "no Python >= 3.11 found"
  fi

  if [[ -x "$VENV_DIR/bin/python" ]]; then
    ok "venv: $VENV_DIR"
    local module
    for module in flchain_fl substrateinterface torch grpc flchain_privacy; do
      if "$VENV_DIR/bin/python" -c "import $module" >/dev/null 2>&1; then
        ok "venv module: $module"
      else
        bad "venv module missing: $module"
      fi
    done
  else
    bad "venv not created yet ($VENV_DIR) — run: bash scripts/setup.sh"
  fi

  if [[ -x "$ROOT_DIR/target/debug/flchain-node" || -x "$ROOT_DIR/target/release/flchain-node" ]]; then
    ok "node binary present (target/)"
  else
    warn "node binary not built yet (local_testnet.sh will cargo-build it on first 'up')"
  fi

  if [[ "$FAILURES" -gt 0 ]]; then
    echo
    echo "${RED}${FAILURES} problem(s) found.${RESET} Run: bash scripts/setup.sh"
    return 1
  fi
  echo
  echo "${GREEN}All checks passed.${RESET} Next:"
  echo "  bash scripts/local_testnet.sh up"
  echo "  bash scripts/local_testnet.sh experiment --rounds 5"
  echo "  bash scripts/local_testnet.sh dashboard   # http://127.0.0.1:8090/"
}

# ---------- installers -------------------------------------------------------

install_system_deps_linux() {
  local packages=(build-essential clang libssl-dev pkg-config protobuf-compiler curl git)
  if ! command -v apt-get >/dev/null 2>&1; then
    warn "apt-get not found; install equivalents of: ${packages[*]}"
    return 0
  fi
  local missing=()
  command -v protoc >/dev/null 2>&1 || missing+=(protobuf-compiler)
  command -v cc >/dev/null 2>&1 || missing+=(build-essential)
  command -v clang >/dev/null 2>&1 || missing+=(clang)
  command -v pkg-config >/dev/null 2>&1 || missing+=(pkg-config)
  dpkg -s libssl-dev >/dev/null 2>&1 || missing+=(libssl-dev)
  if [[ "${#missing[@]}" -eq 0 ]]; then
    ok "system packages already present"
    return 0
  fi
  say "installing system packages: ${missing[*]}"
  local sudo_cmd=""
  [[ "$(id -u)" != "0" ]] && sudo_cmd="sudo"
  $sudo_cmd apt-get update -qq
  $sudo_cmd apt-get install -y -qq "${missing[@]}"
}

install_system_deps_macos() {
  if ! xcode-select -p >/dev/null 2>&1; then
    say "installing Xcode Command Line Tools (a dialog may appear)"
    xcode-select --install || true
    warn "re-run this script after the Command Line Tools install finishes"
  else
    ok "Xcode Command Line Tools present"
  fi
  if command -v brew >/dev/null 2>&1; then
    if ! command -v protoc >/dev/null 2>&1; then
      say "brew install protobuf"
      brew install protobuf
    else
      ok "protoc present"
    fi
  elif ! command -v protoc >/dev/null 2>&1; then
    warn "Homebrew not found and protoc missing."
    warn "Install Homebrew (https://brew.sh) then: brew install protobuf"
  fi
}

install_rust() {
  if command -v cargo >/dev/null 2>&1; then
    ok "rust toolchain present ($(cargo --version))"
    return 0
  fi
  # rustup may be installed but not on PATH in this shell.
  if [[ -f "$HOME/.cargo/env" ]]; then
    # shellcheck disable=SC1091
    source "$HOME/.cargo/env"
    if command -v cargo >/dev/null 2>&1; then
      ok "rust toolchain present after sourcing ~/.cargo/env"
      warn "add 'source ~/.cargo/env' to your shell profile"
      return 0
    fi
  fi
  say "installing Rust via rustup (toolchain version comes from rust-toolchain.toml)"
  # Global rather than function-local so the EXIT trap can still see it
  # after install_rust returns.
  RUSTUP_INIT="$(mktemp "${TMPDIR:-/tmp}/rustup-init.XXXXXX")"
  trap 'rm -f "$RUSTUP_INIT"' EXIT
  curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs -o "$RUSTUP_INIT"
  sh "$RUSTUP_INIT" -y --no-modify-path
  rm -f "$RUSTUP_INIT"
  trap - EXIT
  # shellcheck disable=SC1091
  source "$HOME/.cargo/env"
  ok "rust installed: $(cargo --version)"
  warn "add 'source ~/.cargo/env' to your shell profile for future shells"
}

setup_python_venv() {
  local py
  if ! py="$(find_python)"; then
    bad "no Python >= 3.11 on PATH — install one (e.g. apt install python3.12 / brew install python@3.12)"
    exit 1
  fi
  if [[ ! -x "$VENV_DIR/bin/python" ]]; then
    say "creating virtualenv at .venv with $py"
    "$py" -m venv "$VENV_DIR"
  else
    ok "virtualenv exists (.venv)"
  fi
  local vpy="$VENV_DIR/bin/python"
  say "installing Python dependencies into .venv"
  "$vpy" -m pip install --quiet --upgrade pip
  "$vpy" -m pip install --quiet -e "$ROOT_DIR/fl[dev,substrate,torch]" maturin
  ok "FL package + substrate/torch extras + maturin installed"
}

build_privacy_wheel() {
  local vpy="$VENV_DIR/bin/python"
  if "$vpy" -c 'import flchain_privacy' >/dev/null 2>&1; then
    ok "flchain_privacy wheel already installed"
    return 0
  fi
  say "building flchain_privacy PyO3 wheel (first build compiles Rust; takes a few minutes)"
  ( cd "$ROOT_DIR" && "$VENV_DIR/bin/maturin" build -m privacy/python/Cargo.toml --release -o dist/ -i "$vpy" )
  # dist/ can hold wheels from other interpreters; install only the newest
  # wheel matching this venv's CPython tag.
  local py_tag wheel
  py_tag="$("$vpy" -c 'import sysconfig; print("cp" + sysconfig.get_config_var("py_version_nodot"))')"
  wheel="$(ls -t "$ROOT_DIR"/dist/flchain_privacy*-"$py_tag"-*.whl 2>/dev/null | head -1)"
  if [[ -z "$wheel" ]]; then
    bad "maturin did not produce a $py_tag wheel in dist/"
    exit 1
  fi
  "$vpy" -m pip install --quiet "$wheel"
  ok "flchain_privacy installed ($(basename "$wheel"))"
}

# ---------- main --------------------------------------------------------------

require_supported_platform

case "$MODE" in
  doctor)
    doctor
    ;;
  setup|"")
    warn_slow_windows_mount
    say "step 1/4: system dependencies"
    if [[ "$OS" == "Darwin" ]]; then install_system_deps_macos; else install_system_deps_linux; fi
    say "step 2/4: rust toolchain"
    install_rust
    say "step 3/4: python virtualenv"
    setup_python_venv
    say "step 4/4: privacy wheel"
    build_privacy_wheel
    echo
    doctor
    ;;
  *)
    echo "usage: bash scripts/setup.sh [setup|doctor]"
    exit 2
    ;;
esac
