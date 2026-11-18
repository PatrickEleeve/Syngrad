# Prior GCP baseline: 2026-11-10

Source **1e52739e175c1ad88be6184483a59fd8402f2822**, before ADR0074 changes.
Two physical GCP e2-standard-4 Linux x86-64 VMs: forward/reverse/30-second delayed
CPU/Gloo training and missing/killed-peer cleanup passed. Three transferred
checkpoints matched an independent offline reference exactly (all 17 model
tensors, optimizer, scheduler, loss and per-rank RNG/cursors).

These DDP cases used explicit unfunded calibration lease fixtures. Their offline
reference was not an installed signing policy. The separately funded **CPU-batch**
real two-host mTLS/sr25519/development-chain settlement passed: one 1 CMP claim,
no duplicate receipt payment, duplicate claim InvalidState, 2 CMP refund, zero
liabilities and resource leases. All experiment VM/disk/network resources were
deleted after verified local evidence archival. Estimated compute/disk/IP cost
$0.2151, excluding small egress; this is not a final invoice.

**None of this is acceptance of the newly added DDP funded policy.** Its physical
funded training → independent verification → signed receipt → settlement run is
NOT_RUN pending a new approved allocation. Complete binary/journal/database/
checkpoint archives are retained in the operator's local acceptance directory;
this folder contains reviewable, non-secret summary and finalized-event evidence.
Original CUDA checkpoint hash and tolerances were unchanged. No Mac Rust build.
