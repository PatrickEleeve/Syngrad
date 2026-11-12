# General causal-model experiment (not funded)

Install `fl[general-lm]` in a dedicated environment. On macOS use prebuilt wheels
only. No Rust build is required. Preserve original CUDA artifacts and policies.

Prepare an immutable local model directory with config.json and safetensors
weights using a supported native Transformers architecture. Prepare a flat
int64 `tokens.npy` with token IDs from that model's tokenizer. Pin the input:

```python
import json
from flchain_fl.general_lm import bundle_manifest, sha256
spec = {
    "model_files": bundle_manifest("/models/pinned-model"),
    "tokens_sha256": sha256("/data/tokens.npy"),
    "context": 128, "steps": 50, "batch_size": 1,
    "learning_rate": 0.0001, "max_grad_norm": 1.0, "seed": 42,
    "device": "cuda", "parallelism": "ddp", "world_size": 2,
}
open("general-spec.json", "w").write(json.dumps(spec, indent=2))
```

On an actual two-GPU Linux machine:

```bash
export CUBLAS_WORKSPACE_CONFIG=:4096:8
python -m flchain_fl.general_lm_launch \
  --spec general-spec.json --model /models/pinned-model \
  --tokens /data/tokens.npy --output /evidence/new-ddp-run \
  --checkpoint-every 10 --timeout 600
```

For FSDP change parallelism to `fsdp` and use a fresh output directory. For local
CPU validation use `device=cpu`, `parallelism=single`, `world_size=1` and launch
with the same supervised launcher. It derives rank count from the specification.
No hidden precision or CPU fallback exists.
Output directories must not exist; a failed attempt is retained for diagnosis.

Inspect every rank JSON, checkpoint hash and final result.json. A completed run
is **execution only**, never a signed verification result. Full checkpoints need
adequate host RAM. Tiny GPT2/Llama two-RTX-3090 DDP/FSDP qualification passed 20/20 checks;
see [hardware evidence](evidence/dual-gpu-2026-11-12/README.md). Large-model
capacity and production general-model admission remain NOT_RUN. CPU
development-chain settlement has a separate [acceptance report](evidence/general-model-settlement-2026-11-12/README.md).

Resume a published checkpoint into a fresh output directory using the identical
specification, initial model bundle, data and runtime:

```bash
python -m flchain_fl.general_lm_launch \
  --spec general-spec.json --model /models/pinned-model \
  --tokens /data/tokens.npy --output /evidence/resumed-run \
  --resume /evidence/new-ddp-run/step-00000020 --timeout 600
```

`steps` is the total target, not an extra step count. `--stop-after 20` performs
a controlled pause with execution=CHECKPOINTED. A hard-killed run may lack a final
result but earlier committed step directories remain resumable. Never select a
`.partial` directory. No automatic rollback to a corrupted checkpoint occurs.
Model, optimizer, RNG and deterministic batch position are restored together.
Use `--checkpoint-version 2` on both initial and resumed launches for rank-local
snapshots. FSDP saves local parameter/Adam shards without a full-state gather;
DDP saves per-rank replicas. The exact topology/wrapping/source must match.
A snapshot has `state-N.pt`, `rank-N.pt`, manifest.json; the output root has
checkpoint.json. Shared storage remains required during multi-host collective
save. After publication, `general_lm_settlement.publish_output` can transfer the
complete snapshot using existing checkpoint-v2 CAS. FSDP v2 hardware validation
is NOT_RUN; the earlier GPU report covers full-state v1 only.

Run offline **CPU** verification (single or DDP) against the independently held
specification and initial model, never a candidate-supplied specification:

```bash
python -m flchain_fl.general_lm_verifier \
  --spec general-spec.json --model /models/pinned-model \
  --tokens /data/tokens.npy --candidate /evidence/resumed-run \
  --timeout 120 --verdict /evidence/verdict.json
```

This reruns training from the initial model in fresh processes and compares full
model/optimizer/step/RNG/loss state. Tolerances are fixed at 1e-5/1e-6. A diagnostic
PASS does not grant a receipt or payment. CUDA/FSDP verification, missing evidence,
runtime mismatch and timeouts return INCONCLUSIVE. The existing CUDA verifier is
unchanged. This is not a hardened untrusted-tenant execution sandbox.

The Python `verify(..., max_bytes=...)` API exposes the operator checkpoint byte
budget (default 256 MiB); oversized evidence abstains. Resume bounds
the total snapshot at 8 GiB for either format. V1 requires full-state host memory;
v2 loads rank-local state, but initial model loading is still full per rank. These are bounded
CPU development profiles, not a claim of arbitrarily large checkpoint support.
Earlier experimental outputs without snapshot manifests require a new run; they
are not silently converted into resumable or verified evidence.

The launcher writes `<output>.launcher/status.json` and training.log. Timeout or
cancellation cleans the tracked process tree, including separate torchrun rank
sessions. Partial artifacts are retained for diagnosis; completed checkpoints
are not deleted. Retry into a fresh directory after fixing the cause.

See [ADR0076](adr/0076-experimental-general-causal-models.md) for current limits
and the gates before paid integration.

Validation records distinguish macOS single-process tests from Linux single-host
Gloo tests and actual multi-GPU evidence. No paid VM is used for the CPU tests.
The original bounded replay subprocess cannot pass on this Mac because RLIMIT_AS
is rejected; it must be checked in Linux without changing its resource limits.

Offline capacity planning (no model allocation, no paid admission):

```bash
python -m flchain_fl.general_lm_capacity --parameters 7000000000 \
  --world-size 2 --parallelism fsdp --gpu-bytes 25769803776 \
  --host-bytes 137438953472
```

These are FP32 state lower bounds, not peak-memory measurements. A small model
returns REQUIRES_MEASUREMENT, never a capacity PASS. See
[ADR0077](adr/0077-general-model-capacity-and-paid-gates.md) for remaining gates.

Development receipt integration is available as `GeneralModelReceiptAdapter`.
It is explicitly CPU/local-dev only and requires operator-bound receipt terms,
attempt, CAS root and fresh finalized authorization callbacks. It reuses the
existing signer journal and settlement delivery, without changing receipt bytes
or installing a generic paid workload. See [ADR0078](adr/0078-rank-local-checkpoints-and-development-receipts.md)
for the interface and recovery contract. [ADR0079](adr/0079-finalized-general-model-settlement.md)
adds concrete finalized authorization and a real development-chain driver:

```bash
PYTHONPATH=fl python scripts/general_lm_chain_smoke.py --allow-dev-keys \
  --url ws://127.0.0.1:29946 --root /evidence/new-general-settlement \
  --max-seconds 1200
```

Use an isolated, already-running Development node with public development keys.
This driver sends funded development transactions and preserves evidence on error;
its deadline does not cancel existing chain payment rights. Keep the node alive
for reconciliation. See the report for successful claims, refunds, duplicate
protection and the remaining production/GPU boundaries.

Use `--suite faults` with a fresh evidence directory and `--max-seconds 1800`
for signer SIGKILL, cancel-Pending, dispute/Inconclusive and cancel-Reserved
expiry acceptance. These are actual development-chain transactions; cancellation
does not immediately revoke signed payment rights. See
[ADR0080](adr/0080-general-model-settlement-faults.md) for expected transitions.
