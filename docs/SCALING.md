# SCALING.md — How FLChain Grows to Arbitrary Model Sizes

> **Spec 44 / FL protocol 9 (ADR 0055):** VSS was removed from the production
> profile. References below to VSS commitments, NIZKs, CRT-prime shard binding,
> RSA setup or `rsa_params_id` describe spec 43 and earlier. `params_id` is now
> an opaque task tag, and CRT primes only fix the shard count.

**The end goal**: a network where model capacity grows *with* the network —
more nodes means more parameters means better models. This document is the
anchor for that trajectory: what already scales, what structurally does not,
the physics that constrains the design space, and the milestone ladder from
today's devnet to a network-sized model.

## Three independent scaling axes

"Scalable" conflates three axes that fail at different points and need
different fixes. Keep them separate:

| Axis | Question | Current status |
|---|---|---|
| **Verification** | Does on-chain/audit cost grow with model size d? | ✅ Already O(sketch_dim), independent of d |
| **Network** | How many workers n can aggregate together? | ≤64 per task (`MaxAssignmentsPerTask` / `MaxAttestationCommitteeSize` = 64; pairwise masking + single aggregator) |
| **Model** | How many parameters d can one round move? | ~1M dense (bandwidth + dense-delta path) |

### Axis 1: Verification — the part that already scales

The V2Sketch design was the right bet. A worker commits to its quantized
update via a coordinate Merkle root; the audit opens only `sketch_dim`
seeded coordinates (delayed shared seed, so openings are non-adaptive) and
checks them against the unmasked aggregate. Verification cost is
**independent of the model size** — a 103k-parameter CNN and a 1B-parameter
transformer cost the chain the same. The VSS layer's per-shard CRT primes
likewise make shard-parallel verification native: each shard group proves
consistency against its own prime, and reconstruction is CRT interpolation.

Nothing on this axis blocks scale. Protect this property: any future
mechanism that requires the chain (or auditors) to touch O(d) data per
commitment is a design regression.

### Axis 2: Network size — committee aggregation

What breaks as n grows:

- **Pairwise DH masking** is O(n²) key exchange and O(n·d) mask streams per
  worker. Fine at 10, tolerable at 100, absurd at 10,000.
- **The single aggregator** is O(n·d) memory/compute in one process — and,
  more fundamentally, a single semi-honest trust anchor. This is the
  biggest architectural gap between devnet and mainnet — the phased fix
  (anchor → attest → rotate → shard) is specified in
  docs/AGGREGATOR_DECENTRALIZATION.md.

The fix is hierarchical: workers are grouped into **committees of ~32**;
secure aggregation (masking, dropout recovery, sketch audit) runs *within*
a committee exactly as it does today; committee results — already unmasked
sums, individually sketch-audited — aggregate up a tree. Committee
assignment is chain-driven (VRF-seeded, stake/reputation-weighted), and
each committee's aggregator role rotates. This keeps every mechanism built
in M1 intact at the leaf level and adds only a plain summation layer above
it.

### Axis 3: Model size — the physics, faced honestly

A dense 7B-parameter delta is 28 GB in fp32; 4-bit quantized it is still
~3.5 GB **per worker per round**. No WAN worker ships that every 30
seconds. This is information theory, not an engineering gap, and no
consensus design routes around it. The proven levers, all of which FLChain
needs:

1. **Don't ship dense deltas.** Top-k sparsification with error feedback,
   low-rank (LoRA-style) update factors, PowerSGD-class compression: 100
   – 1000× smaller updates at negligible quality cost. On-chain, the
   committed object changes from "Merkle root of the dense quantized
   delta" to "Merkle root of the compressed update"; the audit replays the
   same compression pipeline. The commitment/audit *framework* is
   unchanged — only the vector fed into it changes.
2. **Don't sync every round.** DiLoCo-style outer-loop synchronization —
   hundreds of local steps between communications — cuts bandwidth another
   ~500×. This maps directly onto FL-PoW's epoch cadence: `num_steps` is
   already part of the on-chain commitment and already audited.
3. **Don't hold the whole model anywhere.** Pipeline/tensor sharding: each
   worker holds 1–2 shards, aggregation is per-shard, and — this is why
   the VSS scheme was chosen — each shard has its own CRT prime, so
   shard-level consistency proofs and global reconstruction are already in
   the cryptography. M3 makes the shard index mean actual model layers.

### "Parameters grow with the network" — the MoE thesis

For **dense** models the goal statement is actually false: a dense model's
size is capped by the VRAM of one shard group; adding nodes past that adds
redundancy, not capacity. The architecture where the goal holds natively is
**Mixture-of-Experts / modular models**:

- each expert lives on a small subset of nodes (an expert = a shard group);
- adding nodes lets the network *add experts* — total parameters grow
  linearly with network size while per-token compute stays constant;
- the router (small, replicated everywhere) is the only globally-shared
  dense component;
- FLChain's task registry becomes an **expert registry**: which expert,
  hosted by which committee, verified against which CRT prime — and
  Shapley-style reward attribution extends naturally to "which expert
  improved the loss".

The whitepaper thesis should be stated in these terms: FLChain's endgame is
not "a blockchain that trains one dense GPT" but **a chain-coordinated
distributed MoE whose capacity is the network**.

## What structurally blocks scale today (checklist)

| Blocker | Axis | Fix | Milestone |
|---|---|---|---|
| Single semi-honest aggregator | network | committee aggregation + rotation (design doc first) | M2 design, M3 impl |
| Python int-list aggregation, O(n·d) in one process | model | numpy/Rust streaming aggregation | M2 |
| Dense full-state delta per round | model | top-k / low-rank compressed update commitments | ⚠️ M6 groundwork only: `WORKER_MODEL=lora` commits adapter weights; spec 39 restricts `FLCHAIN_COMPRESSION=topk_ef` to local/dev until transform metadata and residual transitions are protocol-bound and durable |
| Every-round sync | model | DiLoCo-style outer loop (epoch-aligned) | M3 |
| Pairwise masking O(n²) | network | committee-scoped masking (unchanged inside committees) | M3 |
| `GetGlobalModel` single gRPC message | model | chunked/IPFS checkpoint distribution (CIDs already on-chain) | M2 (paged today; M6 added the streaming UPLOAD plane `WorkerDataPlaneV2` with resume for the worker→aggregator direction) |
| Probabilistic finality (longest chain) | trust | GRANDPA | ✅ M2 (fixed devnet set; DPoS-rotated set = M3) |
| Shard index is cosmetic (all workers train the full model) | model | shard = real layer range; per-shard aggregation committees | ✅ M6 groundwork (spec 15): `FLCHAIN_SHARD_RANGES=1` — shard i owns the fixed coordinate window `[i·w, (i+1)·w)`, committed/uploaded as the V2.1 vector; per-shard rounds (`ShardRoundRecord`) + per-shard masking committees = follow-up |
| ~~RSA trusted setup for VSS~~ | trust | moot: VSS removed in spec 44 (ADR 0055) | — |

## The milestone ladder

| Milestone | Scale target | Deliverables |
|---|---|---|
| **M1** (✅ done) | 3 machines, toy model, live economics | epoch progression, auditor+settlement, dropout recovery, multi-machine tooling + 72h soak gate |
| **M2** | 10–50 workers, 0.1–10M params | `WORKER_MODEL=mnist-cnn` (first real model — done alongside this doc); numpy/Rust streaming aggregation; aggregator-decentralization design doc; GRANDPA; chunked global-model distribution |
| **M3** | 100+ workers, 100M–1B params | committee aggregation; compressed-update commitments (top-k / LoRA) with matching audit; DiLoCo outer loop; real per-shard training |
| **M4** | capacity ∝ network size | distributed MoE: expert registry on-chain, per-expert committees, router training |

Each milestone keeps the invariant that made M1 work: **every scaling
mechanism must preserve the commit → mask → audit → settle loop** — a
bigger model changes what is committed, never whether it is verified.

## Practical limits of the current build (for experiment planning)

- `WORKER_MODEL=mnist-cnn` (~103k params) works today end-to-end: vector
  upload ~1.6 MB/worker/round, Merkle commitment <1 s, well inside default
  gRPC limits.
- Up to ~1M params: works, raise `AGGREGATOR_MAX_GRPC_MESSAGE_BYTES` (the
  global-model response is ~8 bytes/param) and expect a few seconds of
  Python-side aggregation per round.
- Beyond ~10M params: blocked on the M2 streaming-aggregation item; beyond
  ~100M: blocked on M3 compression/sharding. Don't fight these limits with
  configuration — they are the roadmap.
- `WORKER_MODEL=lora` (M6, spec 15): the committed/uploaded object is the
  LoRA adapter flatten only — a 7B base model with r=8 adapters is a
  ~10–40M-coordinate update (tens of MB quantized), inside the streaming
  data plane's envelope. The 10/50/100-worker 7B LoRA ACCEPTANCE runs
  remain open — they need a real GPU fleet (plan Phase 6 item 6).
