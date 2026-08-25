# ADR 0035: Backed reward pot, maturity, and on-chain claims

- Status: Accepted for runtime spec 34
- Date: 2026-08-25
- Scope: `pallet-task-registry`, `pallet-rewards`, runtime and operator clients

## Context and invariant

Before spec 34, a verified commitment slashed the task creator's named
reserve and dropped the resulting negative imbalance. That burned real
currency. Settlement then increased `Rewards::RewardBalances`, an internal
number with no on-chain redemption path. Root call 0 could increase the same
number without funding it. The implementation therefore enforced a cap on an
IOU ledger, not solvency of a payable reward.

The spec-34 invariant is:

```text
reward_pot_free_balance
    >= sum(EpochRewardPool)
     + sum(effective PendingRewards)
     + sum(ClaimableRewards)

for every epoch e:
    EpochRewardPool[e] == BackedEpochRewardPool[e]
```

At the network level, every unit moved out of creator task reserves must be
observable in exactly one of these sinks:

```text
remaining task reserve + reward pot balance + rewards claimed
  + rewards explicitly slashed/burned + task escrow refunded
  = task funding admitted across the same accounting boundary
```

Per-task accounting remains exact until funds are drawn into the shared pot.
After draw, contribution scoring intentionally commingles task funding in an
epoch pool, so conservation is asserted globally rather than inventing a
false per-task attribution for later claims.

## Threat model

The design must prevent:

- reward minting by Root, settlement, migration, or claim;
- claiming while audit selection, a provisional verdict, or a challenge is
  unresolved;
- double claim, overclaim, and ledger changes when a transfer fails;
- escaping a pre-claim reward slash by keeping an entitlement pending;
- deleting a task while silently stranding or burning its undrawn reserve;
- refunding task escrow while admitted aggregation, audit, or reward work can
  still consume it, or admitting new commitments after shutdown starts;
- using a newly funded epoch (or a new draw into the same epoch) to make a
  pre-spec-34 unbacked epoch pool appear solvent;
- turning historical unbacked IOUs into spendable currency during upgrade;
- unbounded maturity work in one block.

Infrastructure failure and committee shortage remain abstention/pending
conditions. They do not become worker failure merely to unblock rewards.

## Decision

### Custody and funding

Rewards uses the stable `PalletId(*b"fl/rewar")` sovereign account. When a
verified commitment is admitted, task-registry slashes only the requested
portion of the creator's `TASK_RESERVE_ID` reserve and passes the returned
negative imbalance to `Currency::resolve_creating` for that sovereign
account. This is one currency movement: it neither burns then remints nor
requires the pot account to exist in advance. Only the amount actually moved
reduces `TaskRewardEscrow` and enters `EpochRewardPool`.

The observer draws funding before recording a reward contribution. An empty
or inconsistent escrow therefore fails closed as no reward contribution; it
cannot create an unfunded liability.

All tasks owned by one creator share the same currency reserve identifier, so
the currency API exposes only one aggregate named balance. The additive
`CreatorRewardEscrowTotal` companion equals the sum of that creator's live
per-task ledgers. Creation preserves, draw requires, and completion requires
the equality
`reserved_balance_named(TASK_RESERVE_ID, creator) == CreatorRewardEscrowTotal`.
Draw and completion update both the selected task and aggregate total. A
corrupt task ledger therefore fails closed instead of consuming or refunding
reserve backing that belongs to a sibling task.

Task completion is two-phase. The creator (or Root) first calls
`request_task_completion` at TaskRegistry call index 18. This snapshots the
task's `drain_epoch`, records `complete_after = requested_at + 1,400` blocks,
and immediately makes FlPow reject every new commitment for that task. It does
not invalidate work already admitted. The request is transactional with a
runtime `TaskCompletionObserver`: Aggregation freezes every shard with a
pre-request verified commitment (plus any already-live empty round) into the
epoch barrier and writes bounded `CompletionDrainPendingShards` and
`CompletionDrainStatus` caches. If that snapshot cannot be constructed, the
completion request itself rolls back, closing the race where one live shard
could finalize against an incomplete barrier.

The observer unions those admitted candidates into the existing
`EpochActiveShards`; it never deletes a carry-forward sibling merely because
that sibling has no newly admitted commitment. Removing it would allow one
committed shard to satisfy a multi-shard barrier alone. Carry-only siblings do
not enter `CompletionDrainPendingShards`, however, and cannot open a shutdown
round: only committed/already-live pending shards retain bounded open/retry
rights. When that finite frontier empties without the all-shards barrier,
`CompletionDrainStatus` records terminal aggregation failure. Rewards then
withholds without worker fault, and the terminal carry does not wedge guarded
task completion forever.

The snapshot reads FlPow's additive `VerifiedV2CommitmentShards` task/epoch
index rather than repeatedly decoding proof-bearing `VerifiedCommitments`.
Submission and pruning maintain that compact index; absence of an index key
falls back to the authoritative commitment vector so pre-index state cannot
look empty. The call-18 weight passes `MaxAssignmentsPerTask` into
`request_task_completion` and charges the observer's bounded shard scan. This
is safe upper-bound accounting for the rollout; target-hardware generated
benchmark weights remain a separate performance follow-up.

After the cooldown, `complete_task` at its existing call index 4 is a
permissionless signed (or Root) finalization crank. It succeeds only when the
runtime guard proves that aggregation rounds, delayed/open audits and
challenges, and reward contribution/epoch-pool state for the snapshotted task
epoch have drained. The finalizer never chooses the refund destination:
task-registry unreserves the still-undrawn escrow to the immutable
`TaskCreators[task_id]` account. Completion is transactional, and a
reserve/escrow mismatch aborts instead of deleting accounting records. Funds
already drawn into the shared epoch pool remain available to workers.

The hot guards use task-local counters/caches: FlPow counts delayed selections
in `PendingSelectionsByTask` and reads bounded pending-audit length, Rewards
counts unsettled task epochs in `UnsettledRewardEpochsByTask`, and Aggregation
reads `CompletionDrainPendingShards` plus the O(1) terminal-failure bit in
`CompletionDrainStatus`. This avoids repeatedly decoding proof-bearing
commitments per reward recipient. Each shard terminal transition updates the
cache; successful completion invokes `finish_completion_drain` before removing
the request and reclaims its temporary barrier state. The terminal-failure bit
can become true only after a completion request has sealed the cadence and the
snapshotted shards have drained without completing the epoch barrier; Rewards
withholds without assigning worker fault.

The fixed cooldown is only a minimum observation window. It is not a
substitute for the state-based drain proof; unavailable audit or aggregation
infrastructure keeps completion pending rather than becoming worker failure.

### Audit finality, pending rewards, and maturity

The existing `AuditFinalityProvider` remains the authoritative security gate.
`settle_epoch_rewards_batch` does not process a worker while delayed audit
selection, a provisional base verdict, or a challenge remains unresolved.
There is no fixed-time substitute for audit finality; committee shortage can
delay it indefinitely without creating a payable reward.

After terminal audit state and deterministic settlement, each non-zero award
is appended to an ordered `PendingRewards` queue with a unique `RewardId`,
account, epoch, amount, and `unlock_at`. Runtime spec 34 adds a one-block
post-settlement delay so settlement and maturity remain independently
observable. `mature_rewards(max_items)` is permissionless and advances a
persistent cursor through at most the runtime cap. It stops at the first
unripe entry; stored unlock blocks are monotonic so a later entry cannot be
starved behind an incorrectly ordered queue.

`PendingRewardBalances` stores each account's effective (unslashed) pending
amount. `PendingSlashDebt` suppresses the corresponding portions of queued
gross entries when they mature, avoiding an unbounded per-account scan during
slashing. Maturity moves only the unslashed remainder to
`ClaimableRewards`; it does not change total reward liability.

### Claim and slash

Runtime calls are appended without reusing retired indices:

| Index | Call | Origin |
|---:|---|---|
| 10 | `mature_rewards(max_items)` | any signed account or Root |
| 11 | `claim_rewards(amount)` | signed beneficiary only |

Indices 1, 2, 4, 5, 6, and 8 remain retired. Call 0 `fund_account` keeps its
ABI slot but deterministically returns `LegacyRewardFundingRetired`; Root can
no longer create a reward claim.

`claim_rewards` rejects zero and amounts above the caller's claimable balance.
It transfers real free balance from the sovereign pot to the signed caller in
one storage transaction, so a failed transfer rolls back the ledger. Partial
claims are supported; a full or repeated claim cannot exceed the entitlement.

Reward slashing applies the existing reason/escalation fraction to both
claimable and effective pending rewards. The matching currency is explicitly
slashed from the sovereign pot and the backed liability is reduced by the same
actual amount. Pending debt prevents that amount from reappearing at maturity.
The pre-spec-34 legacy ledger may still be reduced for historical telemetry,
but no pot currency is created for it. Unallocated epoch-pool residue is also
explicitly burned from the pot when the epoch closes; it is never silently
dropped from only one side of the balance sheet.

### Legacy state and rollout

`RewardBalances` retains its old storage prefix as a frozen, unbacked legacy
ledger. It is neither copied into `ClaimableRewards` nor accepted by
`claim_rewards`. Recovering value for a future non-reset chain would require a
separate governance plan that first transfers real treasury currency into the
pot and then migrates no more liability than that backing. Silent minting is
not a migration.

`BackedEpochRewardPool` is additive and starts at zero for historical state.
Every spec-34 draw increments both the aggregate epoch pool and this
epoch-local backing. Settlement requires exact equality and decrements both on
allocation or residue burn. Consequently an accidental live upgrade with an
old non-zero epoch pool fails closed with
`EpochRewardPoolBackingMismatch`: currency deposited for another epoch, or a
new draw mixed into the same old epoch, cannot subsidize it. That safety guard
does not invent a migration or make the old work drainable.

Spec 34 is therefore a testnet reset boundary. Before reset, operators must
request completion, stop task admission, and drain or explicitly abandon
active aggregation rounds, delayed/open audits and challenges, epoch pools,
pending settlement, and reward queues. The new chain starts with empty legacy,
`CreatorRewardEscrowTotal`, `TaskCompletionRequests`, Aggregation
`CompletionDrainStatus` / `CompletionDrainPendingShards`, FlPow
`VerifiedV2CommitmentShards` / `PendingSelectionsByTask`, Rewards
`UnsettledRewardEpochsByTask`, epoch-pool/backing, pending, and claimable reward
state. A live completion request without its transactional Aggregation
snapshot fails closed as undrained; missing snapshot state is never interpreted
as terminal worker failure. An accidental live upgrade must be paused and
rolled back or replaced by a separately reviewed, fully funded migration;
operators must not bypass either guard. The FL wire protocol remains version 3
because no protobuf field, receipt digest, signature, or proof domain changes.

## Rejected alternatives

- **Continue burn-and-IOU.** A capped number is not a redeemable reward and
  cannot establish pot solvency.
- **Mint on claim.** This would recreate Root/ledger inflation at the final
  step and break conservation.
- **Treat old `RewardBalances` as claimable.** Historical entries have no
  backing; interpreting them differently would silently mint value.
- **Use a chain-external payout bridge.** It introduces an unspecified
  custodian and leaves the protocol's advertised reward loop incomplete.
- **Use only a fixed challenge delay.** Committee shortage and retried
  challenge work are not bounded by a guessed maturity timestamp.
- **Let only the creator finalize completion.** Once the creator has made the
  shutdown request, requiring that key again can strand escrow; the guarded
  final step is deterministic and safely permissionless.
- **Use the 1,400-block cooldown as the drain proof.** Time cannot prove that
  an unavailable committee, live aggregation attempt, or reward settlement
  finished. The runtime must inspect all three state machines.
- **Repatriate into a not-yet-existing pot account.** The reservable-currency
  API may fail for a missing beneficiary. Resolving the exact imbalance can
  create the sovereign account without issuance.
- **Return scored epoch residue to creators.** The current epoch pool mixes
  multiple tasks before quality scoring, so there is no honest deterministic
  source attribution. Burning is explicit and conservative; a future
  per-task-pool redesign may choose a different policy.

## Consequences

- Worker rewards become ordinary spendable balances only after terminal audit,
  bounded maturity, and a beneficiary-signed claim.
- Task completion refunds funding that never entered the reward loop.
- A creator-authorized request closes admission; any signer can finalize only
  after the 1,400-block cooldown and the cross-pallet drain proof.
- Operators must crank both settlement and maturity, but neither operation is
  trusted and both are bounded/idempotent.
- Monitoring must report pot balance, pool liability, pending liability,
  claimable liability, claims, slashes, refunds, and the solvency margin.
- Runtime spec and Python minimum rise to 34; protocol version stays 3.
