# General-model two-host GPU candidate — 2026-11-12

## Result boundary

**Physical two-host GPU training, independent GPU replay, GPU service signing,
checkpoint recovery after process failure, refund and duplicate-payment acceptance:
NOT_RUN.** Do not promote previous CPU settlement or single-host GPU evidence to
this result. Controlled-network activation of the new policy is rejected.

Implemented candidate: exact opt-in GPU profile admission; two-rank private
checkpoint exchange; fresh replay and resumed candidate execution through
separate mTLS gang endpoints; reference-to-reservation/manifest/descriptor binding;
existing v2 delivery and service signer/settlement composition. Midpoint restore
currently occurs between two runner calls; injected peer/process death remains a
separate acceptance requirement.

## Free validation

- Two CPU processes with separate output directories: GPT2 and Llama checkpoint
  save/restore, peer file equality and fresh replay passed (2 tests).
- Focused general/checkpoint/gang regression batch: 62 passed.
- Follow-up admission/deployment/service batch: 25 passed.
- Final focused reference/admission/gang batch: 37 passed in 18.88 seconds.
- Negative reference tests cover changed manifest, descriptor, reservation,
  bytes, symlink, missing file and truncated journal; no comparison may run.
- These are CPU/unit checks, not physical GPU or paid-service acceptance.

## Infrastructure attempt

Two Vast hosts were attempted with a 90-minute external deletion watchdog.
Both initial and explicit-VM-mode attempts failed before training: SSH/key mode
errors and non-systemd container environment did not provide the required full
Linux OCI host. Instances 60426358, 60426360, 60426767 and 60426768 were deleted;
provider listing and watchdog confirmed absence. No task was funded.

GCP project inspection found global GPU quota 1 and CPU quota fully allocated
(32/32). Its existing unrelated Loxeon VM was left untouched. No GCP resources
were created. Pricing of the failed Vast pair was about $0.938/hour; final billed
cost has not been reconciled. Do not quote that as an actual charge.

Private raw logs/configuration remain outside the repository. No API keys,
private TLS keys, provider response secrets or database dumps are published.

## Deployment requirements and remaining work

Use two full Linux x86-64 GPU VMs with distinct physical host/GPU identities,
compatible CUDA drivers, pinned identical executor/operator images, encrypted
private rank transport and separately pinned mTLS control APIs. Measure actual
network performance; do not impose a universal gigabit requirement on FL users.
Set provider lifetime/deletion and an independent external watchdog before billing.

`scripts/general_gpu_service_deploy.py` prepares scoped agents and credentials;
`scripts/general_lm_service_smoke.py --gpu-island PLAN` starts the development
service driver. The plan must supply measured island policy, UUIDs, GPU model,
memory, private control addresses and chain endpoint. This is a deployment helper,
not an unattended turnkey rental orchestrator. The operator must distribute the
scoped files, start the agents and confirm their readiness before releasing the
coordinator's ready barrier. Never manufacture readiness or PASS evidence.

Before qualification: demonstrate fresh two-host training/replay, resumed state
matching, tampered/49-as-50 rejection, killed-peer stop confirmation and normal
refund, durable signed receipt, one claim and exact duplicate rejection. Preserve
finalized transaction/state evidence and zero remaining liabilities, then release
all owned paid resources. Retry/start ambiguity must retain reservations until
stops are confirmed; never solve this by manual payment-state edits.

Original fixed CUDA baseline and numerical tolerances remain unchanged.
No Rust was compiled on Mac.
