# Consensus Protocol Specification

FLChain uses a hybrid consensus: **DPoS** for fast block production and **FL-PoW** for
verified compute contribution.  This document formally specifies both tracks and their
interaction.

---

## Overview

| Property | DPoS Track | FL-PoW Track |
|---|---|---|
| Purpose | Block production, tx ordering | Compute contribution proof |
| Cycle time | ~3 seconds (Aura slot) | ~30 seconds (training round) |
| Participants | 21 elected delegates | All registered workers |
| Finality | Instant (BFT range) | Per-epoch aggregation |
| Output | Finalized block | Verified gradient commitment |
| Pallet | `dpos` | `fl-pow` |

---

## Epoch Lifecycle

An **epoch** is 200 DPoS blocks (~10 minutes at 3 s/block).  Both tracks share the epoch
boundary for synchronisation.

```
Epoch N
│
├─ [DPoS] Delegate election
│     Dpos::run_election() selects top-21 candidates by stake weight.
│     Candidates registered via Dpos::register_candidate(stake, performance_score).
│
├─ [DPoS] Block production
│     Aura: round-robin among 21 delegates, one slot per 3 s.
│     ~200 blocks produced this epoch, containing FL-PoW submissions.
│
├─ [FL-PoW] Task scheduling
│     TaskRegistry::assign_task() distributes model shards to workers.
│     Assignment considers GPU memory, reputation, and geographic locality.
│
├─ [FL-PoW] Worker training
│     Each worker trains for k local SGD steps with DP-SGD on private data.
│     k is adaptive (see Difficulty Adjustment below).
│
├─ [FL-PoW] Commitment submission
│     Workers call FlPow::submit_commitment() with:
│       - Integer commitment C_S = g^S · h^r mod N
│       - Range proof π_range (Boudot square decomposition)
│       - Modular consistency proof π_mod (Σ-protocol)
│       - Gradient statistics (norm_quantized, num_samples, num_steps)
│       - DP noise attestation H(seed ‖ σ) and committed dp_sigma_quantized
│       - VRF output (for audit selection)
│
├─ [FL-PoW] On-chain NIZK verification
│     verify_commitment() runs five phases (see below).
│     Accepted commitments stored in VerifiedCommitments[task_id].
│
├─ [FL-PoW] Probabilistic audit
│     5% of commitments selected via VRF for off-chain re-execution.
│     Mismatches trigger slashing.
│
├─ [Aggregation] Secure aggregation
│     Aggregator collects masked gradients and reconstructs Σ g_i.
│     Requires ≥ ⌈2n/3⌉ workers to survive to Phase 2.
│
├─ [Aggregation] Model checkpoint
│     New model weights uploaded to IPFS; CID recorded on-chain.
│
└─ [Rewards] Distribution
      Rewards::distribute_rewards() splits epoch reward pool by Shapley weights.
      R_i = 0.6·ΔL_i + 0.2·Rep_i + 0.2·Stake_i
      Slashing applied for any verified violations.
      Epoch N+1 begins.
```

---

## DPoS: Delegate Election and Block Authoring

### Election Algorithm

```rust
// chain/pallets/dpos/src/election.rs

/// Select top-N delegates by composite score.
/// score(candidate) = stake * (performance_score / 10000)
/// Candidates are sorted descending; top N become active delegates.
pub fn elect_delegates(candidates: Vec<Candidate>, n: usize) -> Vec<AccountId>
```

Parameters:
- `MaxCandidates = 128` (maximum registered candidates)
- `MaxActiveDelegates = 21` (elected block producers per epoch)

### Slot Rotation

```rust
// chain/pallets/dpos/src/rotation.rs

/// Return the delegate assigned to a given slot number.
/// slot_index = block_number % num_delegates
pub fn delegate_for_slot(slot: u64) -> Option<AccountId>
```

Delegates are ordered by election score.  Each delegate gets one slot per rotation
(round-robin).  If a delegate misses its slot, the next block is produced by the
successor in the rotation.

### Aura Integration

Block authoring uses [Aura](https://docs.substrate.io/reference/glossary/#aura) (Authority
Round):
- Each authority has a fixed slot duration (3 000 ms)
- Within its slot the authority proposes a block; other authorities validate it
- Slot assignment is deterministic from `current_time / slot_duration % num_authorities`
- The `pallet-aura` stores the current authority set on-chain; `pallet-timestamp`
  provides the inherent timestamp that Aura uses to assign slots

---

## FL-PoW: Gradient Commitment Verification

The five-phase verification pipeline in `chain/pallets/fl-pow/src/verification.rs`:

### Phase 1 — Structural Checks (O(1), always)

```
1. model_hash matches task.model_hash
2. `num_steps >= MinTrainSteps` (default 50)
3. commitment epoch matches the task epoch
4. worker is registered (`WorkerRecords` contains an entry)
5. worker was assigned to the submitted shard by `task-registry`
6. `dp_noise_commitment` is present and non-zero
7. `dp_sigma_quantized >= MinDpSigmaQuantized` (the DP noise floor)
```

Errors: `ModelMismatch`, `EpochMismatch`, `WorkerNotAssigned`,
`InsufficientSteps`, `WorkerNotRegistered`, `DpAttestationInvalid`, `DpSigmaTooLow`

### Phase 2 — Range Proof Verification (O(1), always, ~50 ms)

Verifies `π_range`: `0 ≤ S < P_min` via Boudot square decomposition.

```
Lower bound (S ≥ 0):
  Σ_{j=1}^{4} E_j ≡ C_S (mod N)
  Each E_j passes SquareProof sub-verification:
    g^(z_w) ≡ T_a · A^e  (mod N)
    A^(z_w) · h^(z_r) ≡ T_c · E^e  (mod N)

Upper bound (S < P_min):
  Σ_{j=5}^{8} E_j ≡ g^(P_min-1) · C_S^(-1) (mod N)
  Each E_j passes SquareProof sub-verification (same equations)
```

Challenge: `e = H(domain ‖ proof_context ‖ N ‖ g ‖ h ‖ E ‖ A ‖ T_a ‖ T_c)`
(Fiat-Shamir, SHA-256), where `proof_context = (task_id, epoch, shard_index,
worker identity bytes, model_hash)`.

Error: `RangeProofInvalid`

### Phase 3 — Modular Consistency Proof (O(1), always, ~30 ms)

Verifies `π_mod`: `S ≡ s_i (mod p_i)` for this worker's shard.

```
Define:
  C' = C_S · g^(-s_i) mod N         (shifted commitment)
  g̃  = g^(p_i) mod N                (shifted generator)

Reconstruct challenge:
  e = H(domain ‖ proof_context ‖ N ‖ g ‖ h ‖ C_S ‖ T ‖ p_i ‖ s_i)
      (Fiat-Shamir)

Verification equation:
  g̃^(z_k) · h^(z_r) ≡ T · (C')^e  (mod N)
```

Error: `ModProofInvalid`

### Phase 4 — VRF Audit Selection (sampled, 5%)

```
submission_context = H(parent_hash, submission_block)
verify_vrf_proof(vrf_output, worker_vrf_key, task_id, epoch, shard_index, submission_context)
enqueue pending audit selection(task_id, worker, epoch, shard_index, vrf_pre_output)

# Next block:
delayed_output = H(worker, task_id, epoch, shard_index, vrf_pre_output, submitted_at, post_submission_entropy)
if VRF.evaluate(delayed_output) <= AuditProbability (0.05):
    enqueue pending audit(task_id, worker, epoch, shard_index)
```

Scheduled audits require the worker to re-run training on a 64-sample deterministic
dataset and submit the resulting gradient to an auditor. The auditor resolves the
pending audit on-chain with `resolve_audit(...)`. A failed audit is then slashable
through the rewards pallet's `slash_account(..., AuditFailure, epoch)` workflow.

Error (on audit failure): `AuditFailure` → escalating slash and reputation penalty.

### Phase 5 — Statistical Anomaly Check (O(1), always)

For a worker with a **calibrated baseline** (`std_norm < NO_BASELINE_STD_SENTINEL`):

```
norm_deviation = |S - worker_record.avg_norm|
if norm_deviation > MaxNormDeviationMultiplier * worker_record.std_norm:  // saturating
    return Err(StatisticalAnomaly)
```

`MaxNormDeviationMultiplier = 3` (3-sigma rule).

For a **fresh worker with no calibrated baseline** (placeholder/sentinel std), the
deviation test is meaningless, so instead the norm is checked against the
absolute reconstruction bound (`S < lift_prime`, else `StatisticalAnomaly`) and
the submission is **unconditionally forced into the audit set** (`should_audit`)
rather than trusted on a pass-through.

Error: `StatisticalAnomaly` → slashing at 5% of stake

---

## Adaptive Difficulty

The minimum training steps `k` is adjusted each epoch to target a 30-second FL-PoW round:

```rust
// chain/pallets/fl-pow/src/difficulty.rs

pub fn adjust_difficulty(current_k: u32, actual_ms: u64, target_ms: u64) -> u32 {
    let ratio = actual_ms as f64 / target_ms as f64;
    let clamped = ratio.clamp(0.75, 1.25);  // ±25% per epoch, prevents oscillation
    (current_k as f64 * clamped) as u32
        .clamp(MIN_TRAIN_STEPS, MAX_TRAIN_STEPS)  // [50, 500]
}
```

---

## Slashing

```rust
// chain/pallets/rewards/src/slashing.rs

pub enum SlashReason {
    AuditFailure,       // 10.0% base, +2.5pp per prior offence
    ByzantineGradient,  // 35.0% base, +5.0pp per prior offence
    MalformedProof,     // 15.0% base, +3.0pp per prior offence
    Inactivity,         //  2.0% base, +0.5pp per prior offence
}
```

Slashing is capped at 80% after escalation. Slashed reward balance is removed
from the worker's accounting balance, providing a deflationary pressure that
disincentivises negligent or malicious behaviour.

---

## Reward Distribution

End-of-epoch reward pool split by:

```
R_i = α · ΔL_i + β · Rep_i + γ · Stake_i

α = 0.6  (performance: marginal loss reduction via Shapley approximation)
β = 0.2  (reliability: EMA reputation score)
γ = 0.2  (skin-in-the-game: normalised stake)
```

**Shapley approximation**: 20 random permutation samples, each measuring the marginal
decrease in validation loss when worker `i` is added.  Computationally tractable at
O(20 · n) forward passes.

---

## Key Protocol Constants

```rust
pub const EPOCH_DURATION_BLOCKS: u32  = 200;       // ~10 min at 3s blocks
pub const BLOCK_TIME_MS:          u64  = 3_000;    // Aura slot duration
pub const NUM_DELEGATES:          u32  = 21;        // Active DPoS set
pub const MIN_TRAIN_STEPS:        u32  = 50;        // Adaptive k lower bound
pub const MAX_TRAIN_STEPS:        u32  = 500;       // Adaptive k upper bound
pub const AUDIT_PROBABILITY:      f64  = 0.05;      // 5% re-execution sampling
pub const AUDIT_SAMPLE_SIZE:      usize= 64;        // Data points for re-check
pub const COSINE_SIM_THRESHOLD:   f64  = 0.95;      // Audit gradient match
pub const SLASH_FRACTION_RANGE:   Perbill = 20%;    // Invalid range/mod proof
pub const MAX_GRADIENT_NORM:      f64  = 10.0;      // Pre-proof norm cap
pub const RSA_MODULUS_BITS:       u32  = 2048;      // VSS security parameter
pub const QUANTIZATION_BITS:      u32  = 32;        // float → fixed-point
pub const SECURITY_SLACK_BITS:    u32  = 128;       // Σ-protocol hiding slack
```

---

## Security Arguments

### FL-PoW Soundness

**V1 Claim**: a worker cannot have a scalar norm commitment accepted unless the
norm proof is valid, context-bound, and consistent with the task assignment.

**Argument**:
1. `C_S` is computationally binding under Strong RSA: the worker cannot open it to a
   different value without breaking RSA.
2. `π_range` proves `S` is in `[0, P_min)`: the worker cannot inflate the committed norm.
3. `π_mod` proves norm residue consistency for the configured shard/lift prime.
4. The 5% probabilistic audit catches non-training with probability `1 - 0.95^k` over
   `k` audited opportunities; for `k = 20`, this is ~64%.
5. The statistical anomaly check catches sudden norm shifts not consistent with genuine
   training history.

This does not prove that the masked aggregation payload is the same vector whose
norm was committed. Production V2 tasks use delayed-randomness sketch openings
and aggregate sketch checks, specified in `docs/V2_DESIGN.md`, before finalizing
rewards.

### DPoS Liveness

**Claim**: the chain continues producing blocks as long as ≥ 14 of 21 delegates are honest.

**Argument**: Aura produces a block every slot; if a delegate is offline, the next
honest delegate produces the block in its own slot.  With ≥ ⌈2/3⌉ honest delegates,
the BFT safety threshold is met and finality is guaranteed.

### Privacy

See `docs/PRIVACY.md` for the formal privacy argument.  The VSS + DP + secure
aggregation stack provides:
- (ε, δ)-DP for individual training examples
- Semantic security for individual gradient vectors (secure aggregation)
- Soundness for gradient commitments (VSS NIZKs)
