# ADR0074: Bounded funded two-rank CPU DDP replay

## Invariant and threat model

A successful process, readable checkpoint, self-reported step count, loss, or
matching hash is not training correctness. The provider can rewrite all unsigned
metadata and recompute its artifact hashes. Unknown evidence and infrastructure
failures abstain. Existing 13M CPU/CUDA policies and their constants are unchanged.

## Decision

Add opt-in `byte-lm-ddp-cpu-replay-v1`, paired only with
`byte-lm-ddp-train-v1`: two CPU/Gloo ranks on two nodes, one rank each; the original
149-byte fixture; context4/width8/heads2/layers1/seed7; batch2/lr0.01/clip1.0;
1–50 funded steps, no resume. This is a bounded functional acceptance profile,
not arbitrary-model or GPU calibration.

A time/memory/file-bounded fresh process initializes reference weights and SGD
momentum from the funded configuration, independently computes the seeded
per-epoch shard permutation, computes each shard's gradient, averages gradients,
clips, and steps SGD and StepLR. It never initializes a reference model, optimizer,
sampler or RNG from provider state and never starts a reference DDP group.

Acceptance compares every model and optimizer tensor, scheduler, step, both
rank identities/cursors/RNG states and final mean loss. The immutable installed
descriptor supplies expected image/source/runtime and rank binding. Candidate,
completion, each rank file, full checkpoint and result hashes must agree. The
existing rtol=1e-5 and atol=1e-6 are reused without change. Numerical disagreement
is INCONCLUSIVE; established malformed/contradictory evidence is FAIL; missing,
undecodable or unavailable evidence is INCONCLUSIVE. Runtime observations and
session labels are not hardware attestations or proof that physical work occurred.

The configured remote service accepts an optional operator `gang` composition.
It reserves the exact two measured nodes, requires live topology/admission, and
uses existing mTLS gang agents, finalized chain authorization and PostgreSQL
attempt fences. Output is published as checkpoint-v2 only after global completion
and a current fence. The normal WorkerLoop commits the output, invokes independent
verification, and the existing signer journal re-verifies before signing. Existing
receipt domains, quote/input/output/evidence bindings, chain calls and payout
reconciliation are unchanged. Leases include training plus two replay passes.

## Rejected alternatives

- Accepting only loss or completed steps misses forged near-complete execution.
- Reusing worker tensors as reference allows self-consistent fabrication.
- A one-host worker reservation cannot authorize a two-host gang.
- Relaxing CUDA tolerances to obtain a green result changes the original contract.
- A two-host timing test alone does not establish funded settlement or mTLS.

## Validation boundary

Tests include actual Linux localhost torchrun followed by independent replay,
actual 49-step execution forged as 50, tensor/optimizer/scheduler/RNG/rank tampering,
missing completion/rank files, exact policy dispatch and funded checkpoint-v2
materialization. Localhost tests are not physical two-machine acceptance.
The GCP funded two-host run and exact-commit CI are tracked separately in the
acceptance report; until their evidence exists they remain NOT_RUN.

## Compatibility

New policy identifier and optional operator composition only. Existing policies,
checkpoint-v2 wire format, receipt bytes/domains, spec51/FL12 and chain storage are
unchanged; no migration. Install the same source on coordinator and both workers.
