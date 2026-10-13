#!/usr/bin/env bash
# One-command user setup for macOS and Linux (including Windows via WSL2).
#
#   bash scripts/setup.sh                         # lightweight node-only setup
#   bash scripts/setup.sh --role aggregator       # control plane, no PyTorch
#   bash scripts/setup.sh --role worker           # worker runtime, includes PyTorch
#   bash scripts/setup.sh doctor --role worker    # check only, install nothing
#
# The default role only downloads the current checkout's fixed-release node
# binary and verifies its exact SHA256SUMS entry. It does
# not create a Python environment or install PyTorch. Aggregator and worker
# roles install the fixed release wheels; only the worker role includes a fixed
# CPU-only PyTorch. Native Python roles are an explicitly acknowledged
# convenience path; production uses the role image by manifest digest. No
# ordinary role invokes cargo or maturin. Developers can explicitly opt into
# the source path with FLCHAIN_BUILD_FROM_SOURCE=1.
#
# Native Windows (outside WSL) is not supported for building the Substrate
# node — use WSL2 (this script) or Docker (docker/docker-compose.yml).

set -euo pipefail

ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
VENV_DIR="$ROOT_DIR/.venv"
MODE="setup"
ROLE="node"
BUILD_FROM_SOURCE="${FLCHAIN_BUILD_FROM_SOURCE:-0}"
NATIVE_PYTHON_CONVENIENCE="${FLCHAIN_NATIVE_PYTHON_CONVENIENCE:-0}"
NATIVE_TORCH_VERSION="2.10.0"
TORCH_CPU_INDEX="https://download.pytorch.org/whl/cpu"
INSTALL_RECEIPT="$VENV_DIR/.flchain-install-receipt.json"

# shellcheck source=scripts/lib/release-assets.sh
source "$ROOT_DIR/scripts/lib/release-assets.sh"
FLCHAIN_VERSION="${FLCHAIN_VERSION:-$FLCHAIN_DEFAULT_VERSION}"

usage() {
  cat <<'EOF'
usage: bash scripts/setup.sh [setup|doctor] [--role node|aggregator|worker]

Roles:
  node        verified node binary only (default; no virtualenv or PyTorch)
  aggregator  node + aggregator Python runtime (no PyTorch)
  worker      node + worker Python runtime (includes PyTorch)

Source builds are developer-only and require FLCHAIN_BUILD_FROM_SOURCE=1.
Native aggregator/worker installation is a convenience path and requires
FLCHAIN_NATIVE_PYTHON_CONVENIENCE=1. Production uses manifest digest-pinned
OCI images.
EOF
}

while [[ "$#" -gt 0 ]]; do
  case "$1" in
    setup|doctor)
      MODE="$1"
      shift
      ;;
    --role)
      if [[ "$#" -lt 2 ]]; then
        echo "--role requires node, aggregator, or worker" >&2
        exit 2
      fi
      ROLE="$2"
      shift 2
      ;;
    --role=*)
      ROLE="${1#--role=}"
      shift
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      echo "unknown setup argument: $1" >&2
      usage >&2
      exit 2
      ;;
  esac
done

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
  if [[ "$BUILD_FROM_SOURCE" == "1" && "$IS_WSL" == "1" && "$ROOT_DIR" == /mnt/* ]]; then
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
      if "$candidate" -c 'import platform, sys; raise SystemExit(0 if sys.version_info >= (3, 11) and platform.python_implementation() == "CPython" else 1)' 2>/dev/null; then
        echo "$candidate"
        return 0
      fi
    fi
  done
  return 1
}

# ---------- doctor checks ----------------------------------------------------

prebuilt_node_cache_path() {
  local platform release_os release_arch cache_dir version
  platform="$(flchain_release_platform)"
  IFS=$'\t' read -r release_os release_arch <<<"$platform"
  version="$(flchain_release_version)"
  cache_dir="$(flchain_release_cache_dir "$version")"
  printf '%s/%s\n' "$cache_dir" "$(flchain_node_asset_name "$release_os" "$release_arch")"
}

require_native_python_convenience() {
  if [[ "$NATIVE_PYTHON_CONVENIENCE" != "1" ]]; then
    bad "native $ROLE installation is a convenience path, not the production reproducibility contract"
    warn "production: use ghcr.io/patrickeleeve/flchain-$ROLE@sha256:<digest> from release-manifest.json"
    warn "to accept native limitations, set FLCHAIN_NATIVE_PYTHON_CONVENIENCE=1"
    exit 1
  fi
  warn "native $ROLE convenience mode accepted; release artifacts and locked PyPI dependencies are hash-verified"
  if [[ "$ROLE" == "worker" ]]; then
    warn "the fixed CPU-only Torch wheel is version-pinned but is not covered by release-manifest.json"
  fi
}

doctor() {
  say "flchain doctor — role=$ROLE, $OS$( [[ "$IS_WSL" == "1" ]] && echo ' (WSL)' )"
  warn_slow_windows_mount

  if [[ "$BUILD_FROM_SOURCE" == "1" ]]; then
    if command -v cargo >/dev/null 2>&1; then
      ok "cargo: $(cargo --version)"
    else
      bad "cargo not found (required because FLCHAIN_BUILD_FROM_SOURCE=1)"
    fi
    if command -v protoc >/dev/null 2>&1; then
      ok "protoc: $(protoc --version)"
    else
      bad "protoc not found (required because FLCHAIN_BUILD_FROM_SOURCE=1)"
    fi
  else
    ok "prebuilt release mode: $FLCHAIN_VERSION (Rust toolchain not required)"
  fi

  if [[ "$ROLE" != "node" ]]; then
    local py
    if py="$(find_python)"; then
      ok "python: $($py --version) ($py)"
    else
      bad "no Python >= 3.11 found"
    fi

    if [[ -x "$VENV_DIR/bin/python" ]]; then
      ok "venv: $VENV_DIR"
      local modules=(flchain_fl substrateinterface grpc flchain_privacy numpy)
      if [[ "$ROLE" == "worker" ]]; then
        modules+=(torch)
      fi
      local module
      for module in "${modules[@]}"; do
        if "$VENV_DIR/bin/python" -c "import $module" >/dev/null 2>&1; then
          ok "venv module: $module"
        else
          bad "venv module missing for $ROLE role: $module"
        fi
      done
      if [[ "$ROLE" == "aggregator" ]] && "$VENV_DIR/bin/python" -c 'import torch' >/dev/null 2>&1; then
        bad "aggregator environment contains Torch; use a clean aggregator-only .venv"
      fi
      if [[ "$BUILD_FROM_SOURCE" == "0" ]]; then
        if [[ ! -f "$INSTALL_RECEIPT" ]]; then
          bad "native install receipt is missing; remove .venv and rerun release setup"
        else
          local cached_lock
          cached_lock="$(flchain_release_cache_dir "$FLCHAIN_VERSION")/flchain-native-python-lock-$FLCHAIN_VERSION.toml"
          if "$VENV_DIR/bin/python" "$ROOT_DIR/scripts/check_python_runtime.py" \
            --role "$ROLE" \
            --expected-version "$FLCHAIN_VERSION" \
            --source-mode 0 \
            --expected-prefix "$VENV_DIR" \
            --receipt "$INSTALL_RECEIPT" \
            --lock "$cached_lock"
        then
            ok "verified native runtime: $FLCHAIN_VERSION/$ROLE"
          else
            bad "native runtime or install receipt is invalid"
          fi
        fi
      fi
    else
      bad "venv not created yet ($VENV_DIR) — run: bash scripts/setup.sh --role $ROLE"
    fi
  fi

  if [[ -n "${FLCHAIN_NODE_BIN:-}" ]]; then
    if [[ -x "$FLCHAIN_NODE_BIN" ]]; then
      ok "node binary override: $FLCHAIN_NODE_BIN"
    else
      bad "FLCHAIN_NODE_BIN is not executable: $FLCHAIN_NODE_BIN"
    fi
  elif [[ "$BUILD_FROM_SOURCE" == "1" ]]; then
    if [[ -x "$ROOT_DIR/target/debug/flchain-node" || -x "$ROOT_DIR/target/release/flchain-node" ]]; then
      ok "source-built node binary present (target/)"
    else
      warn "source-built node binary not present yet (local_testnet.sh will build it)"
    fi
  else
    local cached_node
    cached_node="$(prebuilt_node_cache_path)"
    if [[ -x "$cached_node" ]]; then
      if [[ "${PREBUILT_NODE_BIN:-}" == "$cached_node" ]]; then
        ok "node binary verified against the $FLCHAIN_VERSION release SHA256SUMS: $cached_node"
      else
        ok "cached node binary present: $cached_node"
        warn "run setup again to revalidate it against the current release SHA256SUMS"
      fi
    else
      bad "verified node binary missing — run: bash scripts/setup.sh --role $ROLE"
    fi
  fi

  if [[ "$FAILURES" -gt 0 ]]; then
    echo
    echo "${RED}${FAILURES} problem(s) found.${RESET} Run: bash scripts/setup.sh --role $ROLE"
    return 1
  fi
  echo
  echo "${GREEN}All checks passed for role=$ROLE.${RESET}"
  if [[ "$ROLE" == "node" ]]; then
    echo "Node-only setup is complete. Start only the node with:"
    echo "  bash scripts/local_testnet.sh node"
    echo "The 'up' command also starts an aggregator and requires --role aggregator."
  elif [[ "$ROLE" == "aggregator" ]]; then
    echo "Next: bash scripts/local_testnet.sh up"
  else
    echo "Next: bash scripts/local_testnet.sh smoke"
  fi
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
    if [[ "$BUILD_FROM_SOURCE" == "0" ]]; then
      if [[ ! -f "$INSTALL_RECEIPT" ]]; then
        bad "existing .venv has no trusted FLChain install receipt; remove it before native role setup"
        exit 1
      fi
      local installed_role
      if ! installed_role="$($VENV_DIR/bin/python - "$INSTALL_RECEIPT" <<'PY'
import json
import pathlib
import sys

try:
    value = json.loads(pathlib.Path(sys.argv[1]).read_text(encoding="utf-8"))
except (OSError, ValueError) as exc:
    raise SystemExit(f"invalid install receipt: {exc}")
if not isinstance(value, dict) or value.get("schema_version") != 1:
    raise SystemExit("invalid install receipt schema")
role = value.get("role")
if role not in {"aggregator", "worker"}:
    raise SystemExit("invalid install receipt role")
print(role)
PY
      )"; then
        bad "existing .venv has an invalid FLChain install receipt; remove it before native role setup"
        exit 1
      fi
      if [[ "$installed_role" != "$ROLE" ]]; then
        bad "existing .venv belongs to role=$installed_role; remove it before installing role=$ROLE"
        exit 1
      fi
    fi
  fi
  local vpy="$VENV_DIR/bin/python"
  ok "using bundled pip: $($vpy -m pip --version)"
}

install_source_python_dependencies() {
  local vpy="$VENV_DIR/bin/python"
  local extras="dev,substrate"
  if [[ "$ROLE" == "worker" ]]; then
    extras+=",torch"
  fi
  say "installing editable Python source dependencies for role=$ROLE"
  "$vpy" -m pip install --quiet -e "$ROOT_DIR/fl[$extras]" maturin
  ok "editable FL source + $ROLE dependencies installed (developer mode)"
}

# Report a failed release fetch and exit. A missing Release (HTTP 404) is not
# a host-compatibility problem, so it gets its own message instead of $2.
fail_release_fetch() {
  local rc="$1" message="$2"
  if [[ "$rc" == "$FLCHAIN_RELEASE_MISSING_RC" ]]; then
    bad "release $FLCHAIN_VERSION is not published; nothing was installed"
    warn "build from source instead: FLCHAIN_BUILD_FROM_SOURCE=1 (docs/DEPLOYMENT.md)"
  else
    bad "$message"
  fi
  exit 1
}

resolve_prebuilt_node() {
  if [[ -n "${FLCHAIN_NODE_BIN:-}" ]]; then
    if [[ ! -x "$FLCHAIN_NODE_BIN" ]]; then
      bad "FLCHAIN_NODE_BIN is not executable: $FLCHAIN_NODE_BIN"
      exit 1
    fi
    warn "using explicit user-trusted FLCHAIN_NODE_BIN override: $FLCHAIN_NODE_BIN"
    return 0
  fi

  if [[ "$(flchain_release_version)" != "$FLCHAIN_DEFAULT_VERSION" ]]; then
    bad "the Python-free node resolver is fixed to this checkout's release: $FLCHAIN_DEFAULT_VERSION"
    warn "use a matching checkout or a manifest digest-pinned node image for another release"
    exit 1
  fi

  local platform release_os release_arch asset_name node_bin rc=0
  platform="$(flchain_release_platform)"
  IFS=$'\t' read -r release_os release_arch <<<"$platform"
  asset_name="$(flchain_node_asset_name "$release_os" "$release_arch")"
  node_bin="$(flchain_fetch_release_checksum_asset "$asset_name")" || rc=$?
  if [[ "$rc" != 0 ]]; then
    fail_release_fetch "$rc" \
      "no compatible, release-checksummed $FLCHAIN_VERSION node is available for $release_os/$release_arch"
  fi
  chmod 0755 "$node_bin"
  if [[ ! -x "$node_bin" ]]; then
    bad "verified node asset is not executable: $node_bin"
    exit 1
  fi
  PREBUILT_NODE_BIN="$node_bin"
  ok "release-checksummed $FLCHAIN_VERSION node: $node_bin"
}

resolve_prebuilt_fl_wheel() {
  local vpy="$VENV_DIR/bin/python"
  local wheel expected_name rc=0
  wheel="$(flchain_fetch_release_asset "$vpy" "$ROOT_DIR" fl-wheel any any -)" || rc=$?
  if [[ "$rc" != 0 ]]; then
    fail_release_fetch "$rc" "the verified $FLCHAIN_VERSION FL Python package wheel is unavailable"
  fi
  expected_name="flchain_fl-${FLCHAIN_VERSION#v}-py3-none-any.whl"
  if [[ "$(basename "$wheel")" != "$expected_name" ]]; then
    bad "release manifest selected an unexpected FL package wheel: $wheel"
    exit 1
  fi
  PREBUILT_FL_WHEEL="$wheel"
  ok "verified $FLCHAIN_VERSION FL package: $(basename "$wheel")"
}

resolve_prebuilt_privacy_wheel() {
  local vpy="$VENV_DIR/bin/python"
  local py_tag platform release_os release_arch wheel rc=0
  py_tag="$("$vpy" -c 'import sysconfig; print("cp" + sysconfig.get_config_var("py_version_nodot"))')"
  platform="$(flchain_python_release_platform "$vpy")"
  IFS=$'\t' read -r release_os release_arch <<<"$platform"
  wheel="$(flchain_fetch_release_asset "$vpy" "$ROOT_DIR" privacy-wheel \
    "$release_os" "$release_arch" "$py_tag")" || rc=$?
  if [[ "$rc" == "$FLCHAIN_RELEASE_MISSING_RC" ]]; then
    fail_release_fetch "$rc" ""
  elif [[ "$rc" != 0 ]]; then
    bad "no compatible, verified $FLCHAIN_VERSION privacy wheel is available for $release_os/$release_arch/$py_tag"
    warn "use the prebuilt Docker images for unsupported host/Python combinations"
    exit 1
  fi
  case "$(basename "$wheel")" in
    flchain_privacy_python-*.whl) ;;
    *)
      bad "release manifest selected an unexpected privacy wheel: $wheel"
      exit 1
      ;;
  esac
  PREBUILT_PRIVACY_WHEEL="$wheel"
  ok "verified $FLCHAIN_VERSION privacy wheel: $(basename "$wheel")"
}

resolve_prebuilt_python_lock() {
  local vpy="$VENV_DIR/bin/python"
  local lock expected_name rc=0
  lock="$(flchain_fetch_release_asset "$vpy" "$ROOT_DIR" python-lock any any -)" || rc=$?
  if [[ "$rc" != 0 ]]; then
    fail_release_fetch "$rc" "the verified $FLCHAIN_VERSION native Python dependency lock is unavailable"
  fi
  expected_name="flchain-native-python-lock-${FLCHAIN_VERSION}.toml"
  if [[ "$(basename "$lock")" != "$expected_name" ]]; then
    bad "release manifest selected an unexpected native Python lock: $lock"
    exit 1
  fi
  "$vpy" "$ROOT_DIR/scripts/native_python_lock.py" check \
    --lock "$lock" --release-version "$FLCHAIN_VERSION"
  PREBUILT_PYTHON_LOCK="$lock"
  ok "verified $FLCHAIN_VERSION native Python lock: $(basename "$lock")"
}

install_prebuilt_privacy_wheel() {
  local vpy="$VENV_DIR/bin/python"
  if [[ -z "${PREBUILT_PRIVACY_WHEEL:-}" ]]; then
    bad "prebuilt privacy wheel was not resolved"
    exit 1
  fi
  say "installing verified prebuilt privacy wheel"
  "$vpy" -m pip install --quiet --force-reinstall --no-deps "$PREBUILT_PRIVACY_WHEEL"
  env -u PYTHONPATH "$vpy" -c 'import flchain_privacy' >/dev/null
  ok "flchain_privacy installed from $FLCHAIN_VERSION ($(basename "$PREBUILT_PRIVACY_WHEEL"))"
}

install_release_python_dependencies() {
  local vpy="$VENV_DIR/bin/python"
  if [[ -z "${PREBUILT_FL_WHEEL:-}" ]]; then
    bad "prebuilt FL package wheel was not resolved"
    exit 1
  fi
  if [[ -z "${PREBUILT_PYTHON_LOCK:-}" ]]; then
    bad "native Python dependency lock was not resolved"
    exit 1
  fi
  local requirements
  requirements="$(mktemp "${TMPDIR:-/tmp}/flchain-native-requirements.XXXXXX")"
  trap 'rm -f "$requirements"' RETURN
  "$vpy" "$ROOT_DIR/scripts/native_python_lock.py" requirements \
    --lock "$PREBUILT_PYTHON_LOCK" \
    --release-version "$FLCHAIN_VERSION" \
    --role "$ROLE" \
    --output "$requirements"
  say "installing hash-locked $ROLE third-party wheels"
  "$vpy" -m pip install --quiet --no-cache-dir --force-reinstall \
    --only-binary=:all: --require-hashes --requirement "$requirements"
  say "installing manifest-verified FL package without dependency re-resolution"
  "$vpy" -m pip install --quiet --no-cache-dir --force-reinstall --no-deps \
    "$PREBUILT_FL_WHEEL"
  rm -f "$requirements"
  trap - RETURN
  ok "FL package installed from $FLCHAIN_VERSION; third-party versions came from its release lock"
}

install_cpu_only_torch() {
  [[ "$ROLE" == "worker" ]] || return 0
  local vpy="$VENV_DIR/bin/python" platform release_os release_arch
  platform="$(flchain_python_release_platform "$vpy")"
  IFS=$'\t' read -r release_os release_arch <<<"$platform"
  say "installing fixed CPU-only Torch $NATIVE_TORCH_VERSION (native convenience path)"
  case "$release_os/$release_arch" in
    linux/x86_64)
      "$vpy" -m pip install --quiet --no-cache-dir --force-reinstall \
        --only-binary=:all: --no-deps --index-url "$TORCH_CPU_INDEX" \
        "torch==$NATIVE_TORCH_VERSION"
      ;;
    linux/aarch64|macos/aarch64)
      # Official Linux aarch64 and macOS wheels are CPU-only on PyPI.
      "$vpy" -m pip install --quiet --no-cache-dir --force-reinstall \
        --only-binary=:all: --no-deps "torch==$NATIVE_TORCH_VERSION"
      ;;
    *)
      bad "no fixed CPU-only native Torch contract for $release_os/$release_arch"
      warn "use the digest-pinned worker OCI image"
      exit 1
      ;;
  esac
  "$vpy" - "$NATIVE_TORCH_VERSION" <<'PY'
import sys
import torch

expected = sys.argv[1]
actual = str(torch.__version__).split("+", 1)[0]
if actual != expected:
    raise SystemExit(f"Torch version mismatch: expected {expected}, got {torch.__version__}")
if torch.version.cuda is not None:
    raise SystemExit(
        f"native worker requires CPU-only Torch; CUDA build detected: {torch.version.cuda}"
    )
PY
  ok "CPU-only Torch $NATIVE_TORCH_VERSION verified (CUDA unavailable)"
}

write_native_install_receipt() {
  local vpy="$VENV_DIR/bin/python"
  if [[ -z "${PREBUILT_FL_WHEEL:-}" || -z "${PREBUILT_PRIVACY_WHEEL:-}" || -z "${PREBUILT_PYTHON_LOCK:-}" ]]; then
    bad "cannot write native install receipt before every release asset is resolved"
    exit 1
  fi
  local fl_hash privacy_hash lock_hash
  fl_hash="$(flchain_sha256 "$PREBUILT_FL_WHEEL")"
  privacy_hash="$(flchain_sha256 "$PREBUILT_PRIVACY_WHEEL")"
  lock_hash="$(flchain_sha256 "$PREBUILT_PYTHON_LOCK")"
  "$vpy" - "$INSTALL_RECEIPT" "$FLCHAIN_VERSION" "$ROLE" \
    "$(basename "$PREBUILT_FL_WHEEL")" "$fl_hash" \
    "$(basename "$PREBUILT_PRIVACY_WHEEL")" "$privacy_hash" \
    "$(basename "$PREBUILT_PYTHON_LOCK")" "$lock_hash" "$NATIVE_TORCH_VERSION" <<'PY'
import json
import os
import pathlib
import sys

(
    receipt_path,
    release_version,
    role,
    fl_name,
    fl_hash,
    privacy_name,
    privacy_hash,
    lock_name,
    lock_hash,
    torch_version,
) = sys.argv[1:]
torch = None
if role == "worker":
    torch = {
        "version": torch_version,
        "cpu_only": True,
        "hash_verified": False,
    }
value = {
    "schema_version": 1,
    "release_version": release_version,
    "role": role,
    "assets": {
        "fl_wheel": {"name": fl_name, "sha256": fl_hash},
        "privacy_wheel": {"name": privacy_name, "sha256": privacy_hash},
        "python_lock": {"name": lock_name, "sha256": lock_hash},
    },
    "torch": torch,
}
target = pathlib.Path(receipt_path)
temporary = target.with_name(target.name + ".tmp")
temporary.write_text(
    json.dumps(value, sort_keys=True, separators=(",", ":")) + "\n",
    encoding="utf-8",
)
os.replace(temporary, target)
PY
  ok "wrote verified native install receipt: $INSTALL_RECEIPT"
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
  wheel="$(ls -t "$ROOT_DIR"/dist/flchain_privacy_python-*-"$py_tag"-*.whl 2>/dev/null | head -1)"
  if [[ -z "$wheel" ]]; then
    bad "maturin did not produce a $py_tag wheel in dist/"
    exit 1
  fi
  "$vpy" -m pip install --quiet "$wheel"
  ok "flchain_privacy installed ($(basename "$wheel"))"
}

# ---------- main --------------------------------------------------------------

require_supported_platform

case "$BUILD_FROM_SOURCE" in
  0|1) ;;
  *)
    echo "FLCHAIN_BUILD_FROM_SOURCE must be 0 or 1" >&2
    exit 2
    ;;
esac
case "$NATIVE_PYTHON_CONVENIENCE" in
  0|1) ;;
  *)
    echo "FLCHAIN_NATIVE_PYTHON_CONVENIENCE must be 0 or 1" >&2
    exit 2
    ;;
esac
case "$ROLE" in
  node|aggregator|worker) ;;
  *)
    echo "--role must be node, aggregator, or worker (got: $ROLE)" >&2
    exit 2
    ;;
esac
flchain_release_version >/dev/null

case "$MODE" in
  doctor)
    doctor
    ;;
  setup|"")
    warn_slow_windows_mount
    if [[ "$BUILD_FROM_SOURCE" == "1" ]]; then
      say "step 1: source-build system dependencies (explicit developer mode)"
      if [[ "$OS" == "Darwin" ]]; then install_system_deps_macos; else install_system_deps_linux; fi
      say "step 2: Rust toolchain"
      install_rust
      if [[ "$ROLE" != "node" ]]; then
        say "step 3: Python virtualenv"
        setup_python_venv
        say "step 4: Python source-build dependencies"
        install_source_python_dependencies
        say "step 5: build privacy wheel from source"
        build_privacy_wheel
      else
        warn "node compilation remains deferred to local_testnet.sh (developer mode)"
      fi
    else
      say "step 1: download and verify the $FLCHAIN_VERSION node"
      resolve_prebuilt_node
      if [[ "$ROLE" != "node" ]]; then
        require_native_python_convenience
        say "step 2: Python virtualenv"
        setup_python_venv
        say "step 3: download and verify release wheels"
        resolve_prebuilt_fl_wheel
        resolve_prebuilt_privacy_wheel
        resolve_prebuilt_python_lock
        say "step 4: install the $ROLE runtime (binary wheels only)"
        install_release_python_dependencies
        install_cpu_only_torch
        install_prebuilt_privacy_wheel
        write_native_install_receipt
      fi
    fi
    echo
    doctor
    ;;
  *)
    usage
    exit 2
    ;;
esac
