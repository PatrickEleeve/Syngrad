#!/usr/bin/env bash
# Offline source bundle + isolated CPU verifier for the historical CUDA output.
set -euo pipefail

if [[ ${1:-} == --help || $# -ne 2 ]]; then
  echo "Usage: bash verify_13m_cuda_baseline.sh BUNDLE_DIRECTORY ORIGINAL_OUTPUT_DIRECTORY"
  echo "Creates a separate checkout/CPU venv; reads original result.json/checkpoint.pt."
  echo "Requires bash, git, Python venv support, sha256sum, and package-index access."
  echo "Exit 0 = PASS; exit 2 = FAIL/INCONCLUSIVE; other nonzero = setup failure."
  if [[ ${1:-} == --help ]]; then exit 0; else exit 64; fi
fi

bundle_dir=$(cd -- "$1" && pwd)
original_output=$(cd -- "$2" && pwd)
test -f "$original_output/result.json"
test -f "$original_output/checkpoint.pt"
(cd -- "$bundle_dir" && sha256sum --check SHA256SUMS)
expected_revision=$(cat "$bundle_dir/REVISION")
if [[ ! $expected_revision =~ ^[0-9a-f]{40}$ ]]; then
  echo "Invalid bundled revision" >&2
  exit 1
fi

# Never replace the old experimental checkout, CUDA environment, or evidence.
verify_root=$(mktemp -d "${TMPDIR:-/tmp}/flchain-training-verify.XXXXXXXX")
echo "Independent verification directory: $verify_root"
git clone --quiet "$bundle_dir/source.bundle" "$verify_root/source"
git -C "$verify_root/source" checkout --quiet --detach "$expected_revision"
test "$(git -C "$verify_root/source" rev-parse HEAD)" = "$expected_revision"
"${VERIFY_PYTHON:-python3}" -m venv "$verify_root/venv"
verify_python="$verify_root/venv/bin/python"
"$verify_python" -m pip install 'torch==2.10.0' --index-url https://download.pytorch.org/whl/cpu
"$verify_python" -m pip install -e "$verify_root/source/fl" 'numpy==2.3.5'
mkdir "$verify_root/evidence"

"$verify_python" - "$original_output" "$verify_root/evidence/provenance.json" "$expected_revision" <<'PY'
import hashlib
import json
import platform
import sys
from pathlib import Path
import torch

checkpoint = Path(sys.argv[1]) / "checkpoint.pt"
digest = hashlib.file_digest(checkpoint.open("rb"), "sha256").hexdigest()
if digest != "aaf1f9622f98c94af2c0c76afc130dff0f5b014189e27ed88a2b43bbbe001953":
    raise SystemExit("Checkpoint differs from the recorded historical CUDA baseline; stopping")
record = {
    "verifier_revision": sys.argv[3],
    "baseline_revision": "f3f50ed76054fdb58cbfb390674d02ac98bba99d",
    "checkpoint_sha256": digest,
    "result_sha256": hashlib.sha256((checkpoint.parent / "result.json").read_bytes()).hexdigest(),
    "python": platform.python_version(),
    "torch": torch.__version__,
    "reference_device": "cpu",
    "execution_provenance_verified": False,
    "chain_settlement_tested": False,
}
with open(sys.argv[2], "x") as stream:
    json.dump(record, stream, indent=2)
PY

cd -- "$verify_root/source"
"$verify_python" -m flchain_fl.compute_training_verifier \
  fl/examples/compute-workloads/byte-lm-13m-train.json \
  fl/examples/compute-workloads \
  "$original_output" > "$verify_root/evidence/verdict.json"
cat "$verify_root/evidence/verdict.json"
echo "Preserved evidence: $verify_root/evidence"
"$verify_python" - "$verify_root/evidence/verdict.json" <<'PY'
import json
import sys
with open(sys.argv[1]) as stream:
    result = json.load(stream)
sys.exit(0 if result["status"] == "PASS" else 2)
PY
