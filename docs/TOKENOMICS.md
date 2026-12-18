# Tokenomics — the economic safety condition

Scope note, up front: this document covers **S8 of `docs/FLPOW_SECURITY.md`**
— the inequality that has to hold for cheating to be negative-EV, the worked
numbers behind it, and the conservation boundary that makes an earned reward
redeemable. It is not a full token-design document. Runtime constants, pallet
storage, and the generated protocol manifest are authoritative; this document
explains the economic relationship between the bond, slash, audit rate, task
budget, and backed reward liability.

Runtime 53's governance reward halt blocks settlement, maturation, claims and
new reward contributions without erasing pre-halt rights; unsettled liabilities
still block unbonding until resumption and settlement (see
[ADR 0088](adr/0088-onchain-reward-kill-switch.md)).

---

## 1. The condition

Cheating is negative-EV only if the expected loss from being caught exceeds
the cost of doing the work honestly, with margin:

```
P_audit · f_slash · Bond  >=  λ · max(C_round, (1-P_audit) · R_base)
```

| Symbol | Meaning | Where it lives |
|---|---|---|
| `P_audit` | probability a submission is audited | `FlPow::AuditProbability` |
| `f_slash` | fraction of bond slashed on audit failure | `SlashReason::AuditFailure::base_bps()` |
| `Bond` | worker's at-risk stake | `TaskRegistry::MinWorkerBond` |
| `C_round` | compute cost of one honest round | `TrainingTask.expected_round_cost` |
| `R_base` | maximum funded reward per commitment | rewards `BaseRewardPerCommitment`, wired to task-registry `MaxRewardPerCommitment` |
| `λ` | safety margin (≥ 3) | `TaskRegistry::EconomicSafetyMarginX100` |

**Enforced at task creation** (`ensure_economically_deterred`): a task whose
declared `expected_round_cost` the configured bond cannot deter is
**rejected**. Creation is the only honest place for the check — accepting
such a task means running one where cheating is positive-EV *by
construction*, and no amount of later auditing repairs that.

`expected_round_cost` is stored on the task, so the value the check was
evaluated against stays auditable afterwards. A check whose input is not
recorded cannot be re-derived.

---

## 2. Why the audit rate could rise, and what it bought

The single biggest lever here is not the bond — it is `P_audit`, and it moved
only because P2b made auditing cheap.

| | before P2b | after P2b |
|---|---|---|
| what an audit does | a committee votes | re-executes `m` of `k` steps |
| cost of one audit | ~100% of a round (full re-execution) or nothing at all | **~0.6%** (`m=3`, `k=500`) |
| affordable `P_audit` | 5% | **25%** |
| bond required for the same deterrence | `B` | **`B / 5`** |

This is the strongest argument for the transcript construction beyond
soundness: cheap verification is what makes the economics close at a bond
workers will actually post. **Historical comparison (pre-P2b)**: at the old
5% audit rate the required bond was 5× larger
for identical deterrence, which prices out exactly the small honest
participants the network wants.

---

## 3. Worked numbers (7B reference workload)

Deployed constants: `P_audit = 25%`, `f_slash = 10%`, `λ = 3.0`.

```
deterrent per unit of bond = 0.25 · 0.10 = 0.025
max securable round cost   = 0.025 · Bond / 3.0 = Bond / 120
required bond              = 120 · C_round
```

So **the bond must be 120× the cost of one round.** Reading that off for the
reference workloads:

| workload | `C_round` (bond units) | required `MinWorkerBond` |
|---|---|---|
| `demo` (smoke) | 1 | 120 |
| `mnist-cnn`, k=50 | 10 | 1 200 |
| 7B adapter, k=500 | 1 000 | 120 000 |

**The checked-in `MinWorkerBond = 15_000` therefore secures round costs up to
125 bond units.** That covers the demo, smoke and `mnist-cnn` profiles and is
*not* enough for the 7B reference workload — a production chain running it
must raise the bond to ~120 000, or the task is refused at creation. That
refusal is the intended behaviour, not a limitation to work around: the
alternative is a chain that accepts work it cannot secure.

**What "bond units" are is a deployment decision.** The inequality is
homogeneous — it constrains the *ratio* of bond to round cost, not the
absolute scale — so a network sets `C_round` in whatever unit its bond is
denominated in, and the condition holds regardless. What must not happen is
`C_round` being declared in one unit and the bond configured in another;
nothing on-chain can detect that, and it is the most likely way for this
check to be satisfied on paper and meaningless in practice.

---

## 4. The constants must not drift

The check reads task-registry constants that **mirror** parameters owned by
other pallets:

* `AuditProbabilityBps` must equal `FlPow::AuditProbability`
* `AuditFailureSlashBps` must equal `SlashReason::AuditFailure::base_bps()`

Substrate offers no way to make one pallet's constant *be* another's here
(the dependency runs task-registry → fl-pow, not back), so this is enforced
by test: `economic_constants_match_the_live_parameters`. Silent drift would
leave the check looking enforced while comparing against numbers the network
no longer uses — worse than not having it, because it produces false
confidence.

`scripts/check_prod_spec.py` additionally asserts
`TaskRegistry.AllowUnpriced == false` on production genesis: an unpriced task
(`expected_round_cost = 0`) is one whose bond **cannot be shown** to deter
cheating, so permitting them re-opens the gap for any task that opts out.

---

## 5. Reward custody and conservation (spec 34)

Deterrence is meaningful only if honest rewards are payable without introducing
an inflation path. Task creation therefore reserves a creator-funded budget.
When a protocol-admitted contribution becomes eligible for the epoch pool,
task-registry moves the amount actually drawn from that named reserve into the
rewards pallet's `fl/rewar` sovereign account. The epoch pool is recorded only
after that currency movement. This is a transfer of existing issuance, not a
burn followed by an internal IOU.

One creator's tasks share the same `TASK_RESERVE_ID` currency bucket.
`CreatorRewardEscrowTotal` is therefore the authoritative aggregate companion
to the individual task ledgers. Create/draw/complete preserve or require
equality with the named reserve; if one task ledger is corrupt, the protocol
refuses to draw or refund rather than consuming a sibling task's funding.

Settlement first waits for terminal audit/challenge state, then allocates the
backed pool into `PendingRewards`. Spec 34 imposes a one-block maturity delay;
the bounded `mature_rewards` crank moves the unslashed remainder to
`ClaimableRewards`, and `claim_rewards` transfers real free balance to the
signed beneficiary. Pending and claimable rewards form one backed liability:

```text
reward_pot_free_balance
  >= TotalEpochPoolLiability + TotalRewardLiability

for each epoch e:
  EpochRewardPool[e] == BackedEpochRewardPool[e]
```

The second invariant is deliberately stricter than global solvency. Only
spec-34 draws increment `BackedEpochRewardPool`; allocation and residue burn
decrement/clear it with the aggregate pool. A legacy pool cannot become
payable merely because another epoch funded the same sovereign account or a
new draw was added to the old epoch.

Reward slashing applies its fraction once across effective pending plus
claimable rewards and burns the same actual amount from the pot. Lazy pending
debt ensures a slashed queued entry cannot reappear at maturity. Unallocated
epoch residue is explicitly burned. When a task completes, any creator escrow
that never entered the shared pool is unreserved and refunded. Completion is a
two-phase shutdown: creator/Root call 18 closes new commitment admission and
starts a 1,400-block minimum cooldown. That call is transactional with a
bounded Aggregation snapshot of all committed or already-live drain shards;
FlPow `VerifiedV2CommitmentShards` supplies the compact shard set, Aggregation
stores it in `CompletionDrainPendingShards` with terminal state in
`CompletionDrainStatus`, and task-local `PendingSelectionsByTask` /
`UnsettledRewardEpochsByTask` close the audit/reward sides. Missing snapshot
state fails closed as undrained, while missing terminal state withholds rather
than blaming a worker. Existing epoch-barrier carry is preserved, so one
committed shard cannot finalize a multi-shard epoch alone; a carry-only sibling
is not actionable drain work and gains no shutdown round right. An incomplete
barrier after all admitted shards terminate is cached as terminal aggregation
failure and produces reward abstention. Existing call 4 is
then permissionless but remains blocked until aggregation, audit/challenge,
and reward state for the snapshotted epoch has drained. It cleans the snapshot
on success. The finalizer cannot redirect funds: the stored creator is the
fixed beneficiary.

The old `RewardBalances` storage is a frozen unbacked ledger and is never
accepted by `claim_rewards`. Root call 0 is retained only to preserve its public
call index: Root receives `LegacyRewardFundingRetired`, and signed callers fail
the origin check. Spec 34 uses a testnet reset instead of a storage migration;
historical non-zero epoch pools have no per-epoch backing and fail closed on an
accidental live upgrade. Converting them on a non-reset network would require
real treasury backing plus separately reviewed reward and creator-total
migrations. The reset also starts `TaskCompletionRequests`,
`CompletionDrainStatus`, `CompletionDrainPendingShards`,
`VerifiedV2CommitmentShards`, `PendingSelectionsByTask`, and
`UnsettledRewardEpochsByTask` empty; bypassing either equality or snapshot
guard is not a rollout strategy.

---

## 6. What this does not cover

Stated plainly, because an economic argument that hides its assumptions is
worse than none:

* **λ ≥ 3 is a convention, not a derivation.** It is not calibrated against
  a measured attacker cost model; it is headroom against the estimate of
  `C_round` being wrong by a factor of a few.
* **`C_round` is creator-declared.** The chain cannot verify a task's true
  compute cost. A creator who under-declares gets a task admitted at too low
  a bond. What bounds this is that the creator is also the party funding the
  reward budget, so under-declaring cost to weaken the security of one's own
  task is self-defeating — but it is an incentive argument, not a mechanism.
* **The condition is per-round and per-worker.** It does not price a
  coordinated group amortising one fabrication across many identities, which
  is Sybil resistance and rests on the bond being capital-costly, not on this
  inequality.
* **Slashing must actually be collectable.** That is A2's unbonding delay
  (`TaskRegistry.UnbondingDelay > 0`, asserted in the production spec gate);
  without it a cheater exits before the audit resolves and `f_slash · Bond`
  is zero regardless of what this document says.


## Spec 52 economic corrections

Attributable missing reveals use the same shared offence escalation as failed
audits (1000 + 250*prior bps, capped at 8000), but remain INCONCLUSIVE rather
than fabricating a fraud verdict. A present digest with unavailable replay does
not imply a missing-reveal offence; since spec 55 it does forfeit that
commitment's collateral unless threshold signed vote receipts prove
availability. Admission uses checked arithmetic and the
larger of declared cost and unaudited reward gain; overflow rejects.
The per-commitment formula assumes detectably invalid full fabrication and an
effective honest audit. Partial cheating and simultaneous liabilities need
separate analysis; this is not a universal negative-EV theorem.

Live quality no longer divides by 16000. With full reliability, no failed
audits and neutral loss, it is 10000 bps. A useful round discounts workers that
disagree or contribute near zero; a harmful round discounts those aligned with
it. Factors never exceed the funded base, so batch order cannot fund a bonus
from somebody else's pool. Intentional quality/reliability discounts, failed
work and rounding residues still burn under the existing policy.
See ADR 0084 for the exact integer formula and upgrade drain requirements.
