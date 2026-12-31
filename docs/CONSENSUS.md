# Consensus Protocol Specification

FLChain uses **Aura block authoring and GRANDPA finality** over a
DPoS-elected Session validator set. FL-PoW is the separate contribution-
admission and sampled-audit protocol; it does not participate in block
production or chain fork choice. Its checks do not prove every claimed
training step. This document specifies both tracks and their interaction.

<!-- FLCHAIN-CURRENT-IMPLEMENTATION:START -->
| Capability | Value |
|---|---:|
| Runtime `spec_version` | `54` |
| FL protocol version | `13` |
| Consensus | `aura, grandpa` |
| Validator source | `dpos-session` |
| Audit probability (bps) | `2500` |
| Audited PoTT steps per round | `5` |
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
| Runtime pallets | `System, Balances, TransactionPayment, Sudo, Dpos, TaskRegistry, FlPow, Rewards, Timestamp, Authorship, Session, Historical, Aura, Grandpa, Offences, Aggregation, ComputeSettlement, ComputeEconomics, ComputeGovernance` |
| Protobuf package | `flchain.v1` |
| Protobuf `protocol_version` fields | `18` |
| Protobuf `protocol_version` read defaults | `0` |
| Python min supported runtime spec | `54` |
| PoTT required in production | `True` |
| Payload root required in production | `True` |
| Default audit policy configured in production | `True` |
| Unattested finalize allowed in production | `False` |
| Per-shard aggregation rounds | `True` |
| VSS in commitments | `False` |
| Production unpriced tasks | `False` |

<!-- FLCHAIN-CURRENT-IMPLEMENTATION:END -->

---

## Overview

| Property | Block Consensus | FL Verification |
|---|---|---|
| Purpose | Block production, tx ordering | Probabilistic, challengeable contribution evidence |
| Timing | 3-second Aura slots and 200-block sessions | Task-specific epochs, with a 30-second difficulty target |
| Participants | Up to 21 elected delegates | Assigned workers, aggregators, attesters and audit verifiers |
| Decision | GRANDPA finality | Per-shard attestation and separate audit verdicts |
| Output | Ordered transactions | Bound updates and sampled replay evidence |
| Pallets | `Dpos`, `Session`, `Aura`, `Grandpa` | `TaskRegistry`, `FlPow`, `Aggregation`, `Rewards` |

---

## Epoch Lifecycle

Sessions rotate Aura and GRANDPA keys independently of each task's epoch.
The [whitepaper](whitepaper/) illustrates the two clocks and the normal
contribution path.

1. **Commit.** Assigned workers bind the quantized update, prepared masked
   payload and PoTT transcript. The runtime checks context, policy, limits
   and the VRF proof. A delayed audit draw runs separately.
2. **Mask.** Workers transmit the prepared masked chunks once the aggregator
   can check the exact finalized commitment.
3. **Opening.** Workers open seed-selected coordinates. A MAD anomaly holds
   the frozen cohort for evidence under [ADR 0084](adr/0084-math-review-economic-and-statistical-boundaries.md).
4. **Propose.** The leader submits the result for the shard and attempt.
   The aggregate sketch must match the opened-coordinate sum.
5. **Attest.** The round's delegate snapshot votes on the proposal. The
   per-shard barrier accounts for every active shard before advancing the
   task. Releasing a terminally failed shard creates no successful result.
6. **Settle.** When rewards are active, resolution of audit selections,
   votes and challenges gates eligibility. The candidate halts rewards
   on chain under [ADR 0088](adr/0088-onchain-reward-kill-switch.md).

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

The verification pipeline in `chain/pallets/fl-pow/src/verification.rs`:

> **Spec 44 (ADR 0055):** commitments no longer carry the VSS integer
> commitment, Boudot range proof or modular-consistency proof. Spec 40
> (ADR 0047) had already stopped verifying them on chain, and they bound only
> a worker-chosen norm scalar. The former Phases 2 and 3 are gone.

### Phase 1 — Structural Checks (O(1), always)

```
1. model_hash matches task.model_hash
2. `shard_index < task.model.num_shards`; for V2 tasks `params_id` equals the
   task's `SketchConfig::params_id`
3. `max(adaptive_floor, task.min_train_steps) <= num_steps <= MaxTrainSteps` (50–500 runtime bounds)
4. commitment epoch matches the task epoch
5. worker is registered (`WorkerRecords` contains an entry)
6. worker was assigned to the submitted shard by `task-registry`
7. `dp_noise_commitment` is present and non-zero
8. `dp_sigma_quantized >= MinDpSigmaQuantized` (the DP noise floor)
```

Errors: `ModelMismatch`, `UnknownShard`, `ParamsIdMismatch`, `EpochMismatch`,
`WorkerNotAssigned`, `InsufficientSteps`, `WorkerNotRegistered`,
`DpAttestationInvalid`, `DpSigmaTooLow`

### Phase 2 — VRF Audit Selection (sampled, 25% with PoTT re-execution)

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

FL protocol 13 derives five distinct indices from the pinned beacon. Three
anchors and their added neighbors guarantee a three-step window, with overlaps
filled from the remaining draws. Verifiers authenticate the selected batches
and transcript paths, then re-execute all five steps. They also carry the
recomputed model and optimizer state through the canonical continuous window.
Each prefix must satisfy the same policy tolerance. Unavailable replay calls
for abstention. See [PoTT replay](FLPOW_SECURITY.md).

Until seven fingerprint-compatible bonded verifiers remain after excluding
the audited worker, the active DPoS delegates are the audit bootstrap fallback. The
one-way latch then closes permanently and the base committee has seven
members drawn from the eligible pool. This does not prove operator independence.
Any signer can retry an unavailable committee (call 18) with the same beacon
and policy. Expiry without a committee releases the worker's collateral and
withholds the contribution without a penalty.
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

When the digest is timely, no quorum leads to `INCONCLUSIVE`. The affected
task component is withheld without slashing or changing worker reliability.
Missing the on-chain digest deadline when a worker was obliged to submit
incurs the separate `MissingAuditReveal` penalty. A persistent bounded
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

### Phase 3 — Worker identity and legacy norm records

Spec 44 (ADR 0055) removed `gradient_norm_quantized` from the on-chain
commitment. Since spec 39 its value had no security or reward role, because no
deployed proof bound it to the training run.

`NO_BASELINE_STD_SENTINEL` and every other legacy norm-record value are inert
compatibility telemetry. They are not verified onboarding state and do not
override audit selection; workers receive the ordinary delayed-VRF audit
probability. `StatisticalAnomaly` and cohort metadata remain decodable
historical discriminants but are not emitted by spec-39 execution. The current MAD evidence gate in aggregation is
separate from this retired norm detector. See ADRs 0041 and 0084.

---

## Adaptive Difficulty

The controller targets 30 seconds using the inclusive span from the first
to the last submission block in a completed task epoch, clipped to 15–60
seconds. A shorter span raises the adaptive step floor and a longer one lowers
it. The observation excludes work before the first submission and is not a
measurement of the whole training round. The runtime uses integer arithmetic to keep the controller deterministic.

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
    SketchMismatch,      // 25.0% base, +4.0pp per prior offence
    PayloadInconsistency,// 30.0% base, +5.0pp per prior offence
    MissingSketchOpening,// 10.0% base, +2.5pp per prior offence
    MissingAuditReveal,  // 10.0% base, +2.5pp per prior offence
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

The candidate blocks contribution creation, escrow draws, settlement, maturation
and claims while halted. When active, settlement processes eligible workers
in deterministic account order.

```
R_i = min(pool_remaining,
          BaseRewardPerCommitment × eligible_commitments_i × quality_i / 10_000)
```

`quality_i` is batch-size independent. It combines the worker's audit pass
rate, task-registry reliability, and a clipped performance factor. The performance
discount depends on the sign and magnitude of the committee-median round
loss change and the worker's leave-one-out alignment on opened coordinates.
It cannot raise the award above the funded base. Stake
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
When rewards are active, a contribution requires a full base-reward draw
from that reserve into the rewards pallet's `PalletId(*b"fl/rewar")` account.
An exhausted or partially funded task creates no unbacked award. Because a creator's tasks share one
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
operators must reset/rollback rather than bypass the guard. That historical spec-34 change kept FL protocol 3. The current version is listed above.

---

## Key Protocol Constants

The generated table above tracks the [capability manifest](../protocol/current-capabilities.json).
The separate [T1 disclosure limit](PRIVACY.md#the-audit-reveals-raw-records--bounded-but-real)
is 256 raw record occurrences across all five selected batches.

---

## Security Arguments

### FL-PoW Soundness

The runtime checks task, assignment, epoch, model, parameter identity and
worker VRF key. The update and payload roots bind different representations.
Sketch equality tests the opened coordinates. It leaves discrepancies elsewhere
outside the scope of that test.

An ordinary audit draw selects a commitment with probability 25%. Given
selection and ideal distinct draws, the probability of missing a fixed set
of `j` detectable bad steps among `k` is at most `C(k-j,3)/C(k,3)` from the
three anchors. The window adds correlated openings. Detection also depends on
availability, tolerance and committee behavior. See [the analysis](FLPOW_SECURITY.md).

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

See `docs/PRIVACY.md` for the formal privacy argument. The optional DP-SGD +
secure aggregation stack provides distinct, conditional properties:

- `(ε, δ)` example-level DP only when the worker explicitly executes the
  supported Opacus DP-SGD profile; the chain binds declarations but does not
  prove that execution
- Conditional confidentiality under the threshold and operator assumptions in
  `docs/PRIVACY.md`. Opened coordinates and selected raw batches are disclosed.
- Binding of the committed update vector through salted Merkle roots, checked
  by sampled openings rather than a zero-knowledge proof
