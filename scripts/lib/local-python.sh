# Shared by the local testnet launcher and the smoke wrapper.
flchain_select_local_python() {
  local root="$1" candidate
  if [[ -n "${FLCHAIN_PYTHON:-}" ]]; then
    return 0
  fi
  if [[ -x "$root/.venv/bin/python" ]]; then
    FLCHAIN_PYTHON="$root/.venv/bin/python"
    return 0
  fi
  for candidate in python3.12 python3.11 python3.13 python3 python; do
    if command -v "$candidate" >/dev/null 2>&1 &&
      "$candidate" -c 'import sys; raise SystemExit(0 if sys.version_info >= (3, 11) else 1)' 2>/dev/null; then
      FLCHAIN_PYTHON="$(command -v "$candidate")"
      return 0
    fi
  done
}
