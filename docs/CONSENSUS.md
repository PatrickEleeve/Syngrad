# Consensus Protocol Specification

FLChain uses **Aura block authoring and GRANDPA finality** over a
DPoS-elected Session validator set. FL-PoW is the separate contribution-
admission and sampled-audit protocol; it does not participate in block
production or chain fork choice. Its checks do not prove every claimed
training step. This document specifies both tracks and their interaction.

<!-- FLCHAIN-CURRENT-IMPLEMENTATION:START -->
| Capability | Value |
|---|---:|
| Runtime `spec_version` | `40` |
| FL protocol version | `6` |
| Consensus | `aura, grandpa` |
| Validator source | `dpos-session` |
| Audit probability (bps) | `2500` |
| Audited PoTT steps per round | `3` |
| Base audit committee size | `7` |
| Minimum eligible audit verifiers | `7` |
| Minimum assigned workers per shard | `3` |
| Audit commit phase (blocks) | `100` |
| Audit vote total window (blocks) | `200` |
| Audit outcomes | `PASS, FAIL, INCONCLUSIVE` |
| `INCONCLUSIVE` reward policy | `withhold-task-no-slash` |
| `retry_audit_committee` call index | `18` |
| Reward funding model | `task-reserve-to-sovereign-pot` |
| Reward sovereign `PalletId` | `fl/rewar` |
| Reward claimable on chain | `True` |
| Reward maturity policy | `audit-finality-then-delay` |
| Reward maturity delay (blocks) | `1` |
| Reward maturity batch cap | `64` |
| `mature_rewards` / `claim_rewards` call indices | `10` / `11` |
| Legacy Root reward funding | `False` |
| Undrawn task escrow policy | `refund-creator` |
| Reward slash/residue sink | `burn` |
| Per-epoch reward backing | `strict-per-epoch-pool-equality` |
| Legacy epoch-pool rollout | `fail-closed-reset-required` |
| Task completion policy | `creator-request-permissionless-drained-finalize` |
| Task completion request/finalize call indices | `18` / `4` |
| Task completion cooldown (blocks) | `1400` |
| Task completion drain scope | `aggregation-audit-reward` |
| Rejects new commitments after completion request | `True` |
| Completion escrow recipient | `stored-task-creator` |
| Completion snapshot policy | `transactional-bounded-shard-snapshot` |
| Missing completion snapshot | `fail-closed-reset-required` |
| Completion request weight bound | `MaxAssignmentsPerTask` |
| Completion carry policy | `preserve-barrier-carry-drain-admitted-only` |
| Completion guard storage | `TaskRegistry.TaskCompletionRequests, Aggregation.CompletionDrainStatus, Aggregation.CompletionDrainPendingShards, FlPow.PendingSelectionsByTask, FlPow.VerifiedV2CommitmentShards, Rewards.UnsettledRewardEpochsByTask` |
| Closing-epoch terminal failure | `closing-epoch-withhold-no-worker-fault` |
| Creator reward escrow accounting | `aggregate-named-reserve-equality` |
| Creator reward escrow storage | `TaskRegistry.CreatorRewardEscrowTotal` |
| Commitment profiles | `v1-dev, v2-legacy, v2.1` |
| Runtime pallets | `System, Balances, TransactionPayment, Sudo, Dpos, TaskRegistry, FlPow, Rewards, Timestamp, Authorship, Session, Historical, Aura, Grandpa, Offences, Aggregation` |
| Protobuf package | `flchain.v1` |
| Protobuf `protocol_version` fields | `18` |
| Protobuf `protocol_version` read defaults | `0` |
| Python min supported runtime spec | `40` |
| PoTT required in production | `True` |
| Payload root required in production | `True` |
| Default audit policy configured in production | `True` |
| Unattested finalize allowed in production | `False` |
| Per-shard aggregation rounds | `True` |
| Production insecure demo RSA params | `False` |
| Production unpriced tasks | `False` |

<!-- FLCHAIN-CURRENT-IMPLEMENTATION:END -->

---

## Overview

| Property | Block Consensus | FL Verification |
|---|---|---|
| Purpose | Block production, tx ordering | Probabilistic, challengeable contribution evidence |
| Cycle time | ~3 seconds (Aura slot) | ~30 seconds (training round) |
| Participants | 21 elected delegates | All registered workers |
| Finality | GRANDPA, DPoS-rotated session voter keys | Per-epoch aggregation |
| Output | Authored block | Admitted commitment with verified scalar proofs |
| Pallet | `dpos` | `fl-pow` |

---

## Epoch Lifecycle

The DPoS/Session election epoch and each task's training epoch are distinct
counters. Session rotation controls Aura/GRANDPA keys; a task epoch advances
only through its own aggregation state machine and all-shards barrier. They
may have similar operator-facing cadence, but neither counter is substituted
for the other.

```
Session epoch N / task training epoch E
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
│     Each worker trains for k local SGD steps on private data; per-sample
│     DP-SGD is an optional profile capability, not chain-enforced.
│     k is adaptive (see Difficulty Adjustment below).
│
├─ [FL-PoW] Commitment submission
│     Workers call FlPow::submit_commitment() with:
│       - Integer commitment C_S = g^S · h^r mod N
│       - Range proof π_range (Boudot square decomposition)
│       - Modular consistency proof π_mod (Σ-protocol)
│       - Untrusted norm telemetry plus bounded num_samples/num_steps claims
│       - DP noise attestation H(seed ‖ σ) and committed dp_sigma_quantized
│       - VRF output (for audit selection)
│
├─ [FL-PoW] On-chain commitment checks
│     verify_commitment() runs the phases below; since spec 40 the NIZKs of
│     Phases 2–3 are decoded and claim-checked but not verified (ADR 0047).
│     Accepted commitments stored in VerifiedCommitments[task_id].
│
├─ [FL-PoW] Probabilistic audit
│     25% of commitments selected via VRF. The DP policy/seed reveal is
│     verified against its pre-commitment; sampled verifiers re-execute
│     PoTT-selected transcript steps and vote commit–reveal
│     (ceil(2c/3) of the sampled committee).
│
├─ [Aggregation] Secure aggregation
│     Aggregator collects masked gradients and reconstructs Σ g_i.
│     Requires ≥ ⌈2n/3⌉ workers to survive to Phase 2.
│
├─ [Aggregation] Model checkpoint
│     New model weights uploaded to IPFS; CID recorded on-chain.
│
└─ [Rewards] Distribution
      Rewards::settle_epoch_rewards_batch() (permissionless crank) pays a base
      amount per admitted commitment, scaled by a worker-local quality factor
      from audit pass rate, reliability, and clipped round-loss/alignment
      performance. It does not currently split the pool by ContributionWeight.
      A worker is deferred while its delayed audit draw or any
      scheduled/provisional audit remains unresolved; other ready workers in
      the bounded batch may settle.
      Awards enter a one-block-delayed pending queue; a bounded permissionless
      maturity crank makes them claimable, then only the beneficiary can claim
      a real transfer from the reward pot. Slashing burns matching pot backing.
      The task advances to E+1 only after every active shard finalizes.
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

> **Spec 40 (ADR 0047):** Phases 2 and 3 describe the proof relations, which
> the runtime no longer evaluates. At the production 2048-bit width they cost
> ~1.25 s in wasm32, more than the 750 ms normal-class block budget, and they
> bind only spec-39 telemetry. The runtime decodes the proofs and enforces the
> claim checks (`PublicValueOutOfRange`, `RangeProofMismatch`,
> `ModProofMismatch`); anyone can verify the equations off chain.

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

Error: `RangeProofInvalid` (never returned since spec 40: the runtime no
longer evaluates these equations, ADR 0047; only the claim-consistency check
`RangeProofMismatch` remains on chain)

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

### Phase 4 — VRF Audit Selection (sampled, 25% with PoTT re-execution)

```
submission_context = H(parent_hash, submission_block)
verify_vrf_proof(vrf_output, worker_vrf_key, task_id, epoch, shard_index, submission_context)
enqueue pending audit selection at (submission_block + AuditEntropyDelayBlocks)

# AuditEntropyDelayBlocks (default 5) blocks later, in on_initialize:
entropy = H("FLCHAIN-AUDIT-ENTROPY-V1", block_hash(n-1) || block_hash(n-2) || block_hash(n-3))
delayed_output = H(worker, task_id, epoch, shard_index, vrf_pre_output, submitted_at, entropy)
if VRF.evaluate(delayed_output) <= AuditProbability (0.25):
    enqueue pending audit(task_id, worker, epoch, shard_index)
```

A scheduled audit derives `AuditedStepsPerRound` (3) step indices from the
same delayed beacon (`AuditBeacons` pins it, so worker and committee cannot
disagree about scope) and the worker opens those steps of its committed
training transcript: `θ_{i-1}`, the optimizer state, `θ_i`, the batch
records with Merkle paths into the pre-committed `data_root`, and the round
seed. Each committee member RE-EXECUTES one optimizer step and accepts iff
the recomputed state matches within `ε` (docs/FLPOW_SECURITY.md S1).

Before seven eligible bonded verifiers remain after excluding the audited
worker, the active DPoS delegates are the audit bootstrap fallback. The
one-way latch then closes permanently and the base committee is sampled 7/7
from the eligible bonded-verifier pool. This conditionally separates the
roles; it does not prove operator independence. If an already scheduled audit
cannot draw that minimum, it remains pending and reward-escrowed; any signed
operator can use call 18 to retry the exact draw after the immutable beacon and
policy snapshot exist, without re-rolling an opened voting window.
The committee votes commit–reveal (`commit_audit_vote` /
`reveal_audit_vote` / `close_audit_vote`) across two chain-enforced phases:
all commitments close before any reveal is accepted, and close is allowed only
after the reveal deadline. Call 4's plaintext vote ABI is retired. The verdict
lands once ceil(2c/3) members agree. That base PASS/FAIL is provisional and does not reach Rewards
until its challenge window closes or a second committee decides it. Additive
per-(epoch, worker) counters also escrow reward settlement while the delayed
selection or any scheduled/provisional audit remains unresolved. A terminal
failed verdict therefore excludes the failed task contribution at settlement
instead of becoming a partially clawed-back late payout. Root cannot resolve
or forge audits.

Submission recovery preserves the same cryptographic statement across an
ambiguous RPC response. Workers fsync `prepared → submitting → confirmed` and
query the exact signer identity before any same-epoch retraining or DP spend;
verifiers fsync the vote nonce before commit and reuse it across commit/reveal
until the chain explicitly proves no commitment exists. Unknown inclusion is a
liveness park, never permission to overwrite an opening or rotate a live vote.

A terminal no-quorum result is `INCONCLUSIVE`, not worker `FAIL`. It releases
the lifecycle counter only after Rewards marks the affected task component
nonpayable without a slash or reliability change. A persistent bounded
settlement cursor skips unresolved entries fairly, so they cannot starve ready
workers later in the storage prefix.

A settled verdict is itself challengeable for `ChallengeWindowBlocks` via
`challenge_audit_verdict`: `OpenAuditChallenges` exposes the work coordinates
and a larger second committee, excluding the worker, challenger and complete
original committee (including non-revealers), uses calls 16/17
to commit/reveal under the challenge key before `close_audit_challenge`
adjudicates. The losing side is slashed. This makes the committee accountable
rather than merely trusted.

**Residual trust in audit selection (as implemented).** The resolution entropy
is derived several blocks after submission and folds together the hashes of
multiple recent blocks (authored, in general, by different delegates). This makes
it materially harder for a worker to grind the ≤25% audit outcome than the earlier
single-parent-hash source. It is **not** perfectly unbiasable: a coalition
controlling a majority of the consecutive block authors across the delay window
could still bias the outcome. Fully unbiasable selection (e.g. a VRF/randomness
beacon with a longer commit–reveal window) is future work; the current design
raises the cost of grinding rather than eliminating it.

Error (on audit failure): `AuditFailure` → escalating slash and reputation penalty.

### Phase 5 — Worker identity and legacy norm-record compatibility (spec 39)

`gradient_norm_quantized` is worker-selected telemetry. Its NIZKs prove only
range and commitment consistency; no deployed proof binds it to the training
run. Its numeric value is therefore excluded from training/statistical
rejection, cohort comparison, audit selection, rewards and slashing. Its own
encoding and range/mod proofs remain mandatory.

`NO_BASELINE_STD_SENTINEL` and every other legacy norm-record value are inert
compatibility telemetry. They are not verified onboarding state and do not
override audit selection; workers receive the ordinary delayed-VRF audit
probability. `StatisticalAnomaly` and cohort metadata remain decodable
historical discriminants but are not emitted by spec-39 execution. See ADR
0041.

---

## Adaptive Difficulty

The minimum training steps `k` is adjusted each epoch to target a 30-second
FL-PoW round. When rounds finish *faster* than target, `k` (work per round)
*increases* (multiply by `target/actual > 1`); when they run slow, `k`
decreases. The runtime is integer-only (floating point is a determinism hazard
in the WASM consensus path):

```rust
// chain/pallets/fl-pow/src/difficulty.rs (integer-only)

pub fn adjust_difficulty(
    current_k: u32, actual_round_time_ms: u64, target_round_time_ms: u64,
    min_k: u32, max_k: u32,
) -> u32 {
    if target_round_time_ms == 0 || actual_round_time_ms == 0 {
        return current_k.clamp(min_k, max_k);
    }
    // k * (target/actual): faster-than-target rounds raise k, slower rounds lower it.
    let scaled = (current_k as u128) * (target_round_time_ms as u128)
        / (actual_round_time_ms as u128);
    let lower = (current_k as u128) * 3 / 4;   // -25% per epoch
    let upper = (current_k as u128) * 5 / 4;   // +25% per epoch, prevents oscillation
    (scaled.clamp(lower, upper) as u32).clamp(min_k, max_k)  // e.g. [50, 500]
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

Slashing is capped at 80% after escalation. The fraction is computed once over
the worker's effective pending plus claimable backed rewards, debited from
pending first and then claimable. The same actual amount is burned from the
`fl/rewar` sovereign pot and removed from total reward liability. A lazy
pending-slash debt prevents a previously slashed gross queue entry from
reappearing when it matures. The frozen pre-spec-34 `RewardBalances` ledger may
still be reduced for historical telemetry, but it has no claim path and causes
no pot burn.

---

## Reward Distribution

Current settlement pays each eligible worker in deterministic account order:

```
R_i = min(pool_remaining,
          BaseRewardPerCommitment × admitted_commitments_i × quality_i / 10_000)
```

`quality_i` is batch-size independent. It combines the worker's audit pass
rate, task-registry reliability, and a clipped performance factor. The latter
multiplies the committee-median **round** loss delta by the worker's
leave-one-out alignment with the opened-coordinate consensus direction. Stake
is not an additive reward term. Failed or unresolved audit/task components are
excluded or withheld according to the finality gates above.

The repository also exposes a `contribution_weights` helper. It samples 16–64
deterministic permutations and measures marginals of a concave utility over
samples, steps, commitment count, shard coverage, and quality, then applies the
same identity factors before normalization. The current
`settle_epoch_rewards_batch` path does **not** use those normalized weights.
Neither implementation evaluates coalition models or held-out validation loss,
so current payouts are not model-update Shapley contributions. A
validation-set-backed Shapley mechanism remains a future design target.

### Custody, maturity, and claim

Task creation reserves the creator's reward budget under the task reserve ID.
When a protocol-admitted commitment becomes reward-eligible, task-registry moves only the amount
actually available from that reserve into the rewards pallet's stable
`PalletId(*b"fl/rewar")` account. Rewards records the epoch-pool liability only
after that currency movement succeeds. Because a creator's tasks share one
named reserve, `CreatorRewardEscrowTotal` must match its aggregate currency
reserve; a corrupt task ledger cannot draw or refund a sibling's backing.

Task shutdown is two-phase. Creator/Root call 18 snapshots `drain_epoch`,
closes new commitment admission, and starts a 1,400-block cooldown. Afterward
call 4 is permissionless but remains blocked until aggregation, delayed/open
audit/challenge, and reward state drains. The refund is transactionally sent
to the stored creator, never the finalizer; already-drawn funds remain in the
shared epoch pool.

Settlement remains gated on audit finality: delayed selection, provisional
verdicts, and open challenges cannot be bypassed by the maturity delay. A
settled award is queued with an `unlock_at` block (one block in spec 34).
`mature_rewards(max_items)` is permissionless, bounded by the runtime cap, and
advances a persistent FIFO cursor. `claim_rewards(amount)` is signed by the
beneficiary, supports partial claims, and transactionally transfers ordinary
free balance from the pot. Zero, over-, repeat, and transfer-failed claims do
not create value.

The solvency invariant is:

```text
reward_pot_free_balance
  >= TotalEpochPoolLiability + TotalRewardLiability

for every epoch e:
  EpochRewardPool[e] == BackedEpochRewardPool[e]
```

where total reward liability covers effective pending plus claimable rewards.
Unallocated epoch residue is explicitly burned from both pot balance and pool
liability. Legacy Root call 0 retains its public index but is a tombstone:
authorized Root receives `LegacyRewardFundingRetired`; signed callers remain
`BadOrigin`. Pre-spec-34 `RewardBalances` is deliberately unbacked and
unclaimable. There is no storage migration: spec 34 requires a testnet reset.
On an accidental live upgrade, any historical non-zero epoch pool has zero
local backing and settlement fails closed even if another epoch funds the pot;
operators must reset/rollback rather than bypass the guard. `FL_PROTOCOL_VERSION`
stays 3 because wire bytes and proof/signature domains did not change.

---

## Key Protocol Constants

```rust
pub const EPOCH_DURATION_BLOCKS: u32  = 200;       // ~10 min at 3s blocks
pub const BLOCK_TIME_MS:          u64  = 3_000;    // Aura slot duration
pub const NUM_DELEGATES:          u32  = 21;        // Active DPoS set
pub const MIN_TRAIN_STEPS:        u32  = 50;        // Adaptive k lower bound
pub const MAX_TRAIN_STEPS:        u32  = 500;       // Adaptive k upper bound
pub const AUDIT_PROBABILITY:      f64  = 0.25;      // 25% (raised in S8; an
                                                    // audit costs ~0.6% of a
                                                    // round since P2b)
// SUPERSEDED: the real T1 reveal is AuditedStepsPerRound * batch_size
// records (~192), bounded by pott.MAX_AUDIT_RECORDS_PER_ROUND = 256.
pub const AUDIT_SAMPLE_SIZE:      usize= 64;        // (superseded, unused)
// SUPERSEDED by P2b. The audit no longer compares gradient statistics by
// cosine similarity — it re-executes `AuditedStepsPerRound` (3) of the
// worker's committed transcript steps and compares the recomputed parameter
// state under an L-inf tolerance epsilon. See docs/FLPOW_SECURITY.md S1.
pub const COSINE_SIM_THRESHOLD:   f64  = 0.95;      // (superseded, unused)
pub const SLASH_FRACTION_RANGE:   Perbill = 20%;    // Invalid range/mod proof
pub const MAX_GRADIENT_NORM:      f64  = 10.0;      // Worker telemetry clip bound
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
2. `π_range` proves the worker-selected `S` is in `[0, P_min)`; it does not
   prove that `S` is the submitted vector's norm or came from training.
3. `π_mod` proves scalar residue consistency for the configured shard/lift prime.
4. The 25% probabilistic audit plus PoTT re-execution catches non-training:
   a worker that skipped a fraction `j/k` of steps evades all `m` probes with
   probability `((k−j)/k)^m`, and across `n` audited opportunities the chance
   that no audit ever runs is `0.75^n`. For `n = 20` that background evasion
   probability is already below 1%.

The scalar commitment is telemetry, not training evidence. Production V2 tasks
bind the masked aggregation payload through delayed-randomness sketch openings
and aggregate sketch checks, specified in `docs/V2_DESIGN.md`, before
finalizing rewards; PoTT provides probabilistic sampled training evidence.

### DPoS Liveness

**Claim**: the chain continues producing blocks as long as a majority of the elected
delegates are online.

**Argument**: Aura produces a block every slot; if a delegate is offline, the next
online delegate produces the block in its own slot, so liveness degrades gracefully
with offline delegates.

**Finality (as implemented)**: the runtime runs standard `pallet_grandpa`,
so finalized blocks carry BFT safety under the ⌈2/3⌉-honest threshold — a
GRANDPA-finalized block will not be reverted by a reorg. Aura and GRANDPA
keys rotate atomically with the DPoS-elected validator set through
pallet-session, and GRANDPA equivocation reports are wired end-to-end
(Historical key-ownership proofs → Offences → DPoS bond slash). Before
finalization, best-chain blocks are not yet BFT-final; wait for the finalized
head before treating a block as settled.

### Privacy

See `docs/PRIVACY.md` for the formal privacy argument. The VSS + optional
DP-SGD + secure aggregation stack provides distinct, conditional properties:

- `(ε, δ)` example-level DP only when the worker explicitly executes the
  supported Opacus DP-SGD profile; the chain binds declarations but does not
  prove that execution
- Semantic security for individual gradient vectors (secure aggregation)
- Soundness only for the stated scalar commitment relations (VSS NIZKs), and
  since spec 40 only for a party that verifies them off chain (ADR 0047)
