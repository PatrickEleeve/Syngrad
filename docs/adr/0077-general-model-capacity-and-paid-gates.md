# ADR 0077: Capacity bounds and general-model paid integration gates

Status: offline capacity lower-bound tool implemented. ADR0078 implements opt-in
rank-local snapshots and a CPU/local-dev receipt adapter; production admission
and generic GPU settlement remain unqualified. ADR0079 records actual CPU
development-chain claims/refunds; ADR0080 extends its fault acceptance. The table
below records the original staging plan; see ADR0078–0080 for implemented subsets.
No new funded policy, receipt format or runtime/storage version is introduced.

## Invariant

Tiny-model dual-GPU qualification is evidence about the pinned GPT2/Llama FP32
profiles, not authority to register arbitrary models or issue payable receipts.
The fixed 13M CUDA and bounded CPU DDP policies and tolerances remain unchanged.
Unknown evidence abstains; a runtime failure is not worker fraud.

## Capacity work started without GPU rental

`general_lm_capacity` computes FP32 AdamW persistent-state lower bounds from an
operator-declared parameter count: 16P bytes for weights, gradients and moments;
DDP replicates it, FSDP shards persistent state across ranks. A full model plus
Adam snapshot needs at least 12P bytes. Current restore loads that entire snapshot
on each rank; comparison holds two checkpoints. Buffers, activations, gathers,
serialization temporaries and CUDA/NCCL/allocator memory are not measured here.
The tool never returns FIT/PASS and is not consulted by funded admission.

For 7B parameters on two GPUs, FSDP persistent state alone is 56 GB per GPU;
the full snapshot is at least 84 GB. Both exceed the two-24-GiB experiment and
current 8-GiB restore / 256-MiB verifier defaults. Adding GPUs does not remove
the full-checkpoint limit. Raising limits or switching precision to make a
capacity estimate pass is explicitly rejected. Next implementation is bounded
sharded save/load plus per-rank peak-memory/throughput measurement; then measure
increasing sizes on actual hardware when rental is authorized again.

## Funded path to implement next, in order

| Transition | Required implementation/evidence | Current state |
|---|---|---|
| Specification → admission | Operator-installed exact model/data/runtime/precision/topology/profile binding; no wildcard architectures | Existing fixed profiles only |
| Admission → reservation | Training + independent replay + transfer + signer/chain-finality lease budget; memory/shard-size bounds | Generic capacity tool is planning only |
| Global completion → checkpoint-v2 | Bind model, optimizer, per-rank RNG/cursor, all shard hashes and sizes, attempt, rank set, global steps; immutable CAS publication after all ranks | Generic full snapshots are local only |
| Output → independent verification | Fresh GPU-owned reference starts from operator initial model; entire state comparison at existing tolerance; no candidate-supplied limits or reference | Tiny diagnostic fresh-process GPU comparison passed; public generic GPU verifier still abstains |
| Verified output → sr25519 journal | Recheck finalized assignment, policy/image/spec/input/output/attempt bindings, stale-attempt fencing, cancellation and expiry before signing | No generic paid descriptor or signer integration |
| Journal → settlement | Existing receipt domain/chain route only after explicit compatibility review; duplicate submission/claim cannot double-pay | Existing bounded CPU development-chain evidence is not generic GPU evidence |
| Any failure → recovery/refund | Lost response, SIGKILL before/after CAS/sign/broadcast, partition, expiry, cancel, dispute, reorg/finality and replay protection | Must rerun full paid fault matrix for the new profile |

First free milestone: canonical generic manifest → checkpoint-v2 round-trip and
malformed/missing/extra/shard-splice/stale-attempt negatives, then an in-memory
control/signing adapter regression. Only after reviewed bindings and policy
registration should a development-chain CPU surrogate test signing/settlement;
it must remain labelled CPU simulation, not GPU paid acceptance. Final real GPU
training → independent verification → durable signature → finalized settlement
and one-time claim/refund remains NOT_RUN. No resource is provisioned by this ADR.

Any change to public descriptor semantics, receipt bytes or on-chain interfaces
requires COMPAT/version/migration review before enabling the new profile. The
scope of this commit is capacity planning, recorded qualification, and negative
regression that generic GPU results cannot enter the existing funded registry.

Primary references: [PyTorch FSDP](https://docs.pytorch.org/docs/stable/fsdp.html),
[Distributed Checkpoint](https://docs.pytorch.org/docs/stable/distributed.checkpoint.html).
