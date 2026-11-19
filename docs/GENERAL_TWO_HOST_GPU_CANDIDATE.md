# General-model two-host GPU acceptance — 2026-11-12

## Verified boundary

**PASS on two physical Vast RTX 3090 hosts:** exact-profile tiny GPT-2, 50-step
CUDA DDP training, independent fresh two-rank replay, checkpoint save/restore,
pinned-client mTLS, immutable OCI execution, v2 checkpoint delivery, one durable
sr25519 receipt and finalized Development-chain settlement.

The successful job deposited 3 CMP, paid 1 CMP and refunded 2 CMP. Duplicate
claims were rejected with `InvalidState`; a later refund changed no ledger amount.
Restarted reconciliation created no additional signed intent or payment. Five
failed deployment/execution cases refunded all 3 CMP and paid zero each. The
final audit found zero escrow obligation, role liabilities, active resource
leases, service slots, admission cache entries and artifact obligations.

[Public evidence](evidence/general-two-host-gpu-2026-11-12/acceptance.json) records
six terminal cases and 33 finalized transactions, including two expected failed
duplicate claims. Private archives include checkpoints, journals, PostgreSQL dump,
stopped chain database and raw logs; private keys/configuration are not published.

## Training and verification

- Distinct physical machines 55395 and 18284, one RTX 3090 24 GiB per host.
- Pinned PyTorch 2.10.0 / CUDA 12.8 executor, Transformers 4.57.6; immutable image
  digest and complete model/data/training profile are in the evidence.
- Tiny GPT-2: width 16, 2 heads, 1 layer, vocabulary 32, context 4, batch 2,
  learning rate 0.001, max gradient norm 1.0, seed 7, 50 steps, world size 2.
- Resumed candidate saves at step 25, restores model/optimizer/RNG and completes
  step 50. Full-state comparison against fresh execution passes unchanged rules.
- Actual two-host CUDA negative test ran 49 steps, forged step/optimizer counters
  and all affected hashes as 50, and passed structural snapshot validation. Full
  comparison returned `INCONCLUSIVE: candidate differs from complete replay`.
- Reference endpoints use separate pinned credentials, journals and workspaces;
  they receive funded initial inputs rather than candidate checkpoints.

Both executions use the same installed implementation and the same hosts
sequentially. This is independent execution, not independent implementation or
hardware attestation. Original fixed-13M CUDA baseline and tolerances are unchanged.

## Repairs verified during deployment

Fixed general-input staging to write the bytes already checked by `_bound_file`,
including readable input-directory modes. Forwarded measured network/fabric
metadata into scheduler NodeProfiles; separated the logical island identifier
from its on-chain hash. The pinned CUDA image now layers locked wheels into a
venv, avoiding the base distribution's externally-managed-environment conflict.

The smoke driver preserves its owner on confirmed-stopped resume, tolerates
historical error records while waiting for a live lease to expire, and exposes
separate new-contract wall-clock lease and block submission budgets. It never
changes an existing funded contract to obtain a pass. HTTP rejection diagnostics
include the response status without exposing server response bodies.

Deployment failures also confirmed isolation enforcement: a non-internal overlay
was rejected, an absent worker-local overlay prevented launch, and loss of NVML
inside an agent prevented GPU authorization. An encrypted **internal** attachable
network with non-GPU anchors corrected the topology. Explicit device nodes on
trusted control containers preserved GPU access across an actual systemd reload.
See [deployment checks](../experiments/general_gpu_service/README.md).

Operator containers mounted the source fixes and temporary private stack-trace
diagnostics. Training used the immutable executor image; numerical training and
comparison modules were not changed. The remaining HTTP diagnostic text change
is covered by remote CI rather than a separate paid GPU rerun.

## Regression and release evidence

The focused Linux batch passed 51 tests; its one subprocess-lock test initially
could not import the package due to the test-container mount layout, then passed
with the correct source mount. The final set is 52 passed. The added staging and
fabric regressions also passed in the 30-test focused model suite.

Instances 60439935 and 60440292 were deleted after archive hash/JSON verification.
Both direct API reads and the independent watchdog confirmed absence before the
original 90-minute deadline. Current invoice charges total **$1.129**, below the
$3 campaign cap. No Rust was compiled on Mac; unrelated WSL/runner resources were
not restarted or relabelled. PR #134 retains `no-macos-rust`.

## Still not certified

This is a tiny GPT-2 Development-chain acceptance, not large-model capacity,
arbitrary-model coverage, GPU Llama/FSDP-v2 qualification, public-network/mainnet
operation, or adversarial security certification. Midpoint restore occurs between
runner calls; injected mid-training process death and recovery remain **NOT_RUN**
for this profile. Startup failures exercised peer stop confirmation and refunds.
The new policy remains opt-in/local-dev; controlled-network activation stays gated.

Earlier infrastructure attempts and CPU results remain historical evidence; they
are not substituted for this physical two-host GPU run.
