#!/usr/bin/env bash
# Generate FRAME weights for the FLChain runtime on the CURRENT host.
#
# Builds the runtime WASM with `runtime-benchmarks` and drives it with the
# standalone `frame-omni-bencher`; the node binary is not involved.
#
#   scripts/benchmark_weights.sh [pallet ...]     # default: pallet_dpos
#
# Env: STEPS (50) REPEAT (20) OUT_DIR (target/benchmarks)
#
# Output goes to OUT_DIR, never over the checked-in weights.rs. Numbers are
# only meaningful on representative validator hardware; review and merge them
# by hand (hand-tuned entries such as crank_delegation_cleanup are not
# benchmarked and must be kept).
set -euo pipefail

cd "$(dirname "$0")/.."
STEPS="${STEPS:-50}"
REPEAT="${REPEAT:-20}"
OUT_DIR="${OUT_DIR:-target/benchmarks}"
BENCHER_VERSION="0.17.3" # matches frame-benchmarking 45 / sc-cli 0.57
WASM="target/release/wbuild/flchain-runtime/flchain_runtime.compact.compressed.wasm"

if [ "$#" -eq 0 ]; then
  set -- pallet_dpos
fi

if ! command -v frame-omni-bencher >/dev/null 2>&1; then
  echo "frame-omni-bencher not found. Install the SDK-matched version:" >&2
  echo "  cargo install frame-omni-bencher --version ${BENCHER_VERSION} --locked" >&2
  exit 1
fi
installed="$(frame-omni-bencher --version | awk '{print $2}')"
if [ "$installed" != "$BENCHER_VERSION" ]; then
  echo "frame-omni-bencher $installed installed, expected $BENCHER_VERSION" >&2
  echo "A mismatched bencher fails with a TrackedStorageKey SCALE-decode trap." >&2
  exit 1
fi

cargo build -p flchain-runtime --release --features runtime-benchmarks

mkdir -p "$OUT_DIR"
for pallet in "$@"; do
  echo "== benchmarking ${pallet} (steps=${STEPS} repeat=${REPEAT})"
  frame-omni-bencher v1 benchmark pallet \
    --runtime "$WASM" \
    --genesis-builder=none \
    --pallet "$pallet" --extrinsic '*' \
    --steps "$STEPS" --repeat "$REPEAT" \
    --output "$OUT_DIR/${pallet}_weights.rs"
done
echo "weights written to $OUT_DIR (host: $(uname -m), $(nproc) cpus)"
