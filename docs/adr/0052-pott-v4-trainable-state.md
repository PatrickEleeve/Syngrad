# ADR 0052: PoTT v4 — trainable-parameter state, frozen root, lossless optimizer state

## Status

**Accepted (operator, 2026-10-18).** Implemented as PoTT v4 together with
`FL_PROTOCOL_VERSION` 7 → 8 and runtime spec 43. It is step M1 of the GPU / LLM
calibration roadmap (`b4/review-gpu-llm-roadmap-2026-10-18.md` §1–§2). It lays
the format only: AdamW stays outside `AUDITABLE_OPTIMIZERS`, and the AdamW
tolerance (`D_m`, `D_v`, envelope check) is ADR 0051's work. ADR 0051 takes
its encoding section from §3 below.

## Problem

A PoTT leaf commits `H(θ_{i-1}) ‖ H(o_{i-1}) ‖ H(θ_i)`. Up to v3:

1. **θ is every parameter, frozen ones included.**
   `LocalTrainer.flatten_parameters` walks all of `named_parameters()`.
   A LoRA run on a 1B base trains well under a million adapter values and
   never moves the base, yet every step flattens, hashes and retains the
   whole base twice. `PottSession.begin_round` estimates the round at
   `k · (2|θ| + |o|)` values; at 1B parameters and k = 50 that is ~1 TB,
   far above the 512 MiB `max_state_bytes`, so the round keeps no states,
   claims no transcript, and a `RequireTranscript` chain rejects the
   commitment. **A 1B LoRA worker could not commit at all.**
2. **o rides the parameters' fixed-point grid.** States hash through
   `int(round(x · 2^scale_log2))`. That is fine for momentum (the buffer is
   gradient-sized), but it leaves a free cell: any buffer inside one grid
   unit hashes the same, and the auditor restores the rounded value rather
   than the worker's. For AdamW's `v ≈ g²` most of the buffer sits below one
   unit (ADR 0051).

## Decision

### 1. The per-step parameter state covers trainable parameters only

`flatten_parameters(model, trainable_only=True)` skips parameters with
`requires_grad=False` and keeps `named_parameters()` order for the rest.
(Sorting by name would desynchronise the state from the optimizer layout's
parameter positions.) The state hash itself is the v2 chunked Merkle digest,
unchanged; only its input changed. `model_root`, every leaf's `state_before`
/ `state_after`, the update-binding state openings (ADR 0045) and the
re-executor's `_load_flat` all use the trainable vector.

### 2. Frozen parameters are bound once, by `frozen_root`

The v3 `model_root` bound the base implicitly (at grid precision). Dropping
frozen parameters from the state would lose that, so v4 adds to the hyper
preimage (`pott.hyper_hash`):

```
frozen_root = SHA-256( len‖"flchain-pott-frozen-v4" ‖ u64 count ‖
                       for each frozen parameter, sorted by name:
                         len‖name ‖ len‖dtype ‖ u32 rank ‖ u64 dims… ‖
                         u64 nbytes ‖ raw little-endian storage bytes )
```

It is hex-encoded (64 lowercase digits) as `hyper_params["frozen_root"]`,
mandatory for v4, rejected before v4 (so v1–v3 preimages keep their bytes).
It is computed once per round, so a 1B base costs one pass, not one per step.
A model with nothing frozen has a fixed `frozen_root` too.

The auditor re-executes a v4 step on **its own** frozen parameters (the
reveal carries only trainable ones). Before check 4 it compares its model's
`frozen_root` with the committed one. A mismatch means the verifier holds a
different base than the worker bound; the verifier cannot tell a cheating
worker from its own misconfiguration, so every audited step is
`not_reexecutable` (INCONCLUSIVE, invariant 5). Hard structural findings in
the same audit still FAIL, and the update binding (which maps coordinates
through the same layout) reports `update_binding_unavailable` rather than a
mismatch. Abstaining alone would hand a cheating worker a free option (commit
a made-up `frozen_root`, never be slashed), so the production verifier pins
it: `scripts/verifier_loop.py` adds its own model's `frozen_root` to the
chain-bound expected execution profile, which it only uses after its runtime
fingerprint equals the chain policy's. A worker-side mismatch is then an
`execution_profile_mismatch` FAIL. M3 additionally puts the base weights'
SHA-256 in the runtime fingerprint, so two verifiers with different bases can
no longer share a policy.

Update binding: v4 layouts list trainable parameters as `parameters` and the
rest as `frozen`. An update coordinate on a frozen parameter maps to kind
`frozen` and must be exactly 0, like padding. (v3 bound those coordinates as
state; v4 keeps them bound without opening any state.) v4 also binds an
adapter-only update, the one the `lora` family commits
(`flatten_trainable_state`: trainable parameters sorted by name), whole or
as a shard window: each coordinate maps onto the registration-ordered
trainable state. A shard window whose length fits both the full and the
adapter layout is ambiguous and stays unbound. The global-model start check
(ADR 0046) indexes the verifier's trainable-order global model, so it uses
the coordinate's trainable index in both layouts.

### 3. Optimizer state is hashed losslessly (typed layout)

`flatten_optimizer_state(optimizer, typed=True)` emits a self-describing flat
layout, so the hash needs no model:

```
for each parameter carrying state (position = 1-based index over param_groups):
    position, entry_count,
    for each entry, keys sorted:   tag, length, value_1 … value_length
```

| tag | meaning | bytes per value |
|---|---|---|
| 1 | float32 tensor | 4, IEEE-754 binary32 LE |
| 2 | bfloat16 tensor | 2, upper half of binary32 LE |
| 3 | float16 tensor | 2, IEEE-754 binary16 LE |
| 4 | float64 tensor or Python float | 8, binary64 LE |
| 5 | `step` counter or Python int | 8, exact u64 LE |

Tensors keep their stored dtype (no up-casting). `optimizer_state_hash`
(v4) hashes

```
SHA-256( len‖"flchain-pott-optimizer-v4" ‖ u64 groups ‖
         ( u32 position ‖ u32 entry_count ‖ ( u8 tag ‖ u64 length ‖ payload )* )* )
```

Positions must strictly increase, every group carries an entry, every value
must be finite and exactly representable in its tag's dtype; anything else
raises (the audit reports it as malformed). It is one flat digest, not the
chunked tree: optimizer states are opened whole, never per coordinate.
SGD momentum buffers use the same layout (tag 1), so there is one optimizer
encoding path. The empty state (step 0, ADR 0049) hashes to the digest of
`u64 0`.

**Why raw bits are safe here.** Fixed-point hashing exists because float
hashes are not comparable *across hosts*. The audit never compares hashes
across hosts: the hash binds the worker's own preimage, which the auditor
re-hashes from the reveal (same bits in, same bytes out). Cross-host
comparison happens on values, under ε, in check 4. So lossless encoding
gives up nothing and removes the free cell; the auditor now restores the
worker's exact optimizer state.

The re-executor parses the same layout when restoring (`entry_count`, `tag`
and `length` must equal what its own optimizer holds) and reports every
header field as a layout marker, so `_same_layout` compares the whole layout
exactly while values are compared under `lr · ‖o' − o‖_∞` as in v3.

Non-finite optimizer state cannot be committed: the trainer already refuses
to continue after a non-finite step (`_ensure_finite_optimizer_state`), so an
honest diverged run never reaches a v4 leaf.

### 4. Versioning

* `pott_version = 4` (`POTT_VERSION_CURRENT`); v1–v3 stay auditable under
  their own rules (`POTT_VERSIONS_SUPPORTED = (1, 2, 3, 4)`).
* `FL_PROTOCOL_VERSION` 7 → 8. A v7 auditor would hash a v4 reveal under v3
  rules and FAIL an honest worker, so v7 and v8 peers must refuse each other
  (AGENTS.md invariant 9). Completion-receipt / SelectiveOmissionV3 evidence
  keeps its protocol-6 meaning under 8.
* Runtime **spec 43**. The roadmap review expected no spec change because the
  chain stores only transcript roots (true: `fl-pow` has no state-hash twin),
  but the runtime's `FL_PROTOCOL_VERSION` constant is bound into every round
  context and receipt digest, and the aggregation pallet whitelists the
  protocols that inherit protocol-6 evidence. Moving the constant is a runtime
  change, so spec 42 → 43 (spec 42 went to ADR 0050's hardware-class
  scoping), exactly as ADR 0049 did for 6 → 7. No storage,
  SCALE layout, call or event changes.
* Calibration bundles move to schema 4 (v4 states and typed optimizer state).
* Every runtime fingerprint changes (the fingerprint hashes these sources).
  The in-flight cpu-v4 calibration measures a pinned image and is unaffected,
  but its mnist policy does not apply to v4 code; production calibration
  evidence must be collected on the final release candidate anyway.

## Rejected alternatives

* **Keep full-state hashing, raise `max_state_bytes`.** Moves the wall from
  512 MiB to disk size; 1 TB per round is not a budget, and every step would
  still flatten the base through `.tolist()`.
* **Hash trainable parameters sorted by name.** Breaks the alignment with
  the optimizer layout's parameter positions and `named_parameters()`-based
  re-execution, for no gain.
* **Separate bumps for the state definition and the optimizer encoding.**
  Both change leaf contents; two bumps would make every worker and verifier
  upgrade, re-sign fingerprints and recalibrate twice.
* **Up-cast optimizer tensors to float64 before hashing.** Also lossless,
  but doubles bf16/fp32 payloads and hides the stored dtype the restore
  path must reproduce.
* **Chunked Merkle tree for optimizer state.** Nothing opens optimizer state
  per coordinate, so the tree only adds hashing.

## Consequences

* A 1B-base LoRA round retains `k · (2|θ_trainable| + |o|)` values; with a
  few hundred thousand adapter values that is tens of MB per round.
* The audit needs the verifier's own base to be bit-identical to the
  worker's (same weights file, same dtype). M3 fingerprints the base and can
  then pin `frozen_root` in the policy.
* Disclosure is unchanged: frozen parameters were never secret (the task
  publishes the base), and the reveal now carries fewer values.
* Not done here: AdamW auditing (ADR 0051), GPU determinism (M2), the LoRA
  calibration harness (M3).
