"""Opt-in real historical CUDA acceptance and adversarial 49-step replay.

Run pytest in a CPU-only comparison environment. CUDA_REFERENCE_PYTHON selects
the operator's installed CUDA interpreter, never a submitted worker executable.
"""

import hashlib
import json
import os
from pathlib import Path
import subprocess

import pytest
from flchain_fl.compute_cuda_reference import CUDAReference
from flchain_fl.compute_training_verifier import CUDA_POLICY_ID, POLICY_ID
from flchain_fl.compute_workloads import verify_builtin_output

pytestmark = pytest.mark.skipif(
    not all(
        os.environ.get(k)
        for k in (
            "FLCHAIN_HISTORICAL_CUDA_OUTPUT",
            "FLCHAIN_CUDA_REFERENCE_PYTHON",
            "FLCHAIN_CUDA_REFERENCE_GPU",
            "FLCHAIN_CUDA_REFERENCE_ROOT",
        )
    ),
    reason="opt-in historical CUDA reference acceptance requires operator GPU configuration",
)


def sha(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def test_historical_cuda_passes_v2_but_forged_49_steps_do_not(tmp_path):
    import torch

    assert torch.__version__ == "2.10.0+cpu", (
        "use the bounded CPU comparison environment"
    )
    source = Path(__file__).parents[2]
    outputs = Path(os.environ["FLCHAIN_HISTORICAL_CUDA_OUTPUT"])
    original = sha(outputs / "checkpoint.pt")
    assert (
        original == "aaf1f9622f98c94af2c0c76afc130dff0f5b014189e27ed88a2b43bbbe001953"
    )
    config = json.loads(
        (source / "fl/examples/compute-workloads/byte-lm-13m-train.json").read_text()
    )
    reference = CUDAReference(
        os.environ["FLCHAIN_CUDA_REFERENCE_PYTHON"],
        os.environ["FLCHAIN_CUDA_REFERENCE_GPU"],
        os.environ["FLCHAIN_CUDA_REFERENCE_ROOT"],
    )
    inputs = source / "fl/examples/compute-workloads"
    legacy = verify_builtin_output(config, inputs, outputs, policy_id=POLICY_ID)
    assert legacy["status"] == "INCONCLUSIVE"
    normal = verify_builtin_output(
        config, inputs, outputs, policy_id=CUDA_POLICY_ID, cuda_reference=reference
    )
    assert normal["status"] == "PASS", normal
    # Generate the nearest under-execution attack on the real GPU. Forge BOTH
    # the completed-step declaration and final loss; full tensor/optimizer
    # comparison must reject it, not only easy scalar inconsistencies.
    forged = tmp_path / "forged-49"
    code = """import sys,json,hashlib
from pathlib import Path
sys.path.insert(0,sys.argv[1])
import torch
from flchain_fl.compute_workloads import run_builtin,canonical_digest
source,original,destination=Path(sys.argv[2]),Path(sys.argv[3]),Path(sys.argv[4])
full=json.loads((source/'fl/examples/compute-workloads/byte-lm-13m-train.json').read_text())
short=dict(full,training=dict(full['training'],steps=49))
result=run_builtin(short,source/'fl/examples/compute-workloads',destination)
path=destination/'checkpoint.pt'
saved=torch.load(path,map_location='cpu',weights_only=True)
saved['steps']=50
torch.save(saved,path)
result.update(steps=50,config_sha256=canonical_digest(full),loss=json.loads((original/'result.json').read_text())['loss'],checkpoint_sha256=hashlib.sha256(path.read_bytes()).hexdigest())
(destination/'result.json').write_text(json.dumps(result))
"""
    environment = {
        "PATH": "/usr/lib/wsl/lib:/usr/local/bin:/usr/bin:/bin",
        "HOME": str(tmp_path),
        "CUDA_VISIBLE_DEVICES": reference.gpu_uuid,
    }
    subprocess.run(
        [
            reference.python,
            "-I",
            "-c",
            code,
            str(source / "fl"),
            str(source),
            str(outputs),
            str(forged),
        ],
        env=environment,
        check=True,
        timeout=120,
    )
    attack = verify_builtin_output(
        config, inputs, forged, policy_id=CUDA_POLICY_ID, cuda_reference=reference
    )
    assert attack["status"] == "INCONCLUSIVE", attack
    assert sha(outputs / "checkpoint.pt") == original
    # Save outside the immutable historical output directory.
    report = {
        "policy_id": CUDA_POLICY_ID,
        "normal": normal,
        "legacy_v1": legacy,
        "actual_49_steps_forged_steps_and_loss": attack,
        "original_checkpoint_sha256_before": original,
        "original_checkpoint_sha256_after": sha(outputs / "checkpoint.pt"),
        "tolerances_unchanged": {"rtol": 1e-5, "atol": 1e-6},
        "receipt_or_chain_settlement": "NOT_RUN",
    }
    (tmp_path / "cuda-acceptance.json").write_text(json.dumps(report, indent=2) + "\n")
    print("CUDA_ACCEPTANCE_REPORT=" + str(tmp_path / "cuda-acceptance.json"))
