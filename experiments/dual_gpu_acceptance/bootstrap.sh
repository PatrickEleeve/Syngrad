#!/usr/bin/env bash
set -euo pipefail
# Run only on an already-authorized rented Linux host after external guard is armed.
[[ "$(uname -s)" == Linux && "$(uname -m)" == x86_64 ]] || { echo 'Linux x86-64 only'; exit 2; }
cd "$(dirname "$0")/../.."
python3 experiments/dual_gpu_acceptance/verify_bundle.py
python3 -m venv .gpu-venv
.gpu-venv/bin/python -m pip install --only-binary=:all: torch==2.10.0 --index-url https://download.pytorch.org/whl/cu126
.gpu-venv/bin/python -m pip install --only-binary=:all: transformers==4.57.6 numpy==2.3.5 safetensors==0.8.0 psutil==7.2.2 requests==2.34.2
.gpu-venv/bin/python -m pip freeze > runtime-freeze.txt
# No editable/build installation; the bundle's frozen Python sources are used directly.
echo 'Ready. Start run_remote.py with the absolute deadline from the controller guard.'
