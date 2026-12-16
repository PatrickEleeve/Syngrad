# ADR 0090 — MoE epoch barrier: deadline release with a stall penalty

## Status

**Proposed (2026-12-14), design only.** This ADR applies to the proposed
distributed path-MoE design. No runtime, protocol or client code changes
here. The guarantees below are proved in `formal/lean/FlchainFormal/MoE.lean`,
sections 13 and 14.

## Invariant

Invariant 3 of the MoE design, "the epoch barrier cannot be bypassed", means
the following. **The epoch advances only when no group in the epoch's
expected set is still open.** Every expected group is finalized or released
first (`advance_needs_terminal`). It does *not* mean that every expected group
is finalized. A released group keeps its parameters, is paid no round
reward, and is not carried into the next epoch's expected set
(`released_not_carried`, `released_epoch_keeps`).

## Threats

* **Wedge.** If the barrier waited for every group to finalize, one stuck
  group could stop the whole network (section 5: liveness decays with the
  number of groups).
* **Forced release.** Under the deadline release alone, a member that keeps
  its group's round open until the deadline makes the honest members of that
  group do the work unpaid (`break_forced_release_honest_loses`). Participation
  then depends on a release probability that the attacker controls.
* **Wrongful blame.** A penalty that punishes the wrong member drives honest
  members away, or lets an attacker frame them.
* **Self-compensation.** A party holding several seats in one group could
  stall with one seat and collect compensation with the others.

## Options

* **(a) Barrier waits for every expected group to finalize.** This is
  invariant 3 read as "all finalized". It is safe for settlement, but one
  group can wedge the epoch. The current release rule violates it
  (`break_release_advances_unfinalized`), so the rule would need a redesign,
  for example a replacement worker taking over a stuck group.
* **(b) Deadline release, no penalty.** The network stays live, but a forced
  release costs honest members their work.
* **(c) Deadline release plus a stall penalty.** The network stays live, and
  whoever stalls the round pays the honest members.
* **(d) Quorum finalization** (k of n replicas). This lowers how often a round
  is released, but it does not remove the forced-release attack once enough
  seats are held. It can be combined with (c) later.

## Decision

Adopt **(c)**, decided by the maintainer on 2026-12-14.

* **Obligations are on-chain messages with deadlines.** Every step a group's
  round waits on is an on-chain message due before the epoch deadline `D`.
  This covers the worker commitment and reveal, and the leader proposal and
  openings. A message is owed only once the messages it depends on are on
  chain. A leader is therefore never blamed for a worker's missing reveal.
  This follows ADR 0056, which skips the withholding slash when no opening
  was possible. Start a commitment clock at confirmed assignment and input
  availability, a reveal clock at the confirmed commitment and opening of
  its phase, and a proposal or opening clock at verifiable receipt of the
  required upstream material. Record the role, evidence digest, round and
  height. Allow a full role-specific grace interval. If the interval would
  end after D, release on time without blaming the downstream party.
* **Attribution.** Require verifiable evidence of breach and a closed appeal
  before collection. Missing inclusion, an unavailable dependency or an
  absent relay receipt alone is inconclusive. Resolve appeals within a fixed
  window and unlock unproven liabilities. Bound grace and appeal durations
  in the implementation ADR before enabling any slash.
* **Penalty and compensation.** Collect π once per proven staller and round.
  Cap total compensation by actual proceeds, using separate accounting
  subject to the reward freeze. Default κ = R per keeper applies only with
  sufficient funds. Distribute shortfalls pro rata with rounding residue
  and surplus to treasury. No attributable breach means no transfer.
  The full-payment theorems assume complete collection. Replaying a close
  cannot collect again, including for an account occupying multiple roles.
* **Size.** `π = stallPenalty(n, R, G) = max(G + 1, (n − 1)·R)`. Here `G` is a
  protocol parameter that bounds what a staller can gain outside the
  protocol (`stallPenalty_works`).
* **Admission reserves the penalty.** A worker may serve a group only if
  `bond ≥ max(MinWorkerBond, bondThreshold(R, C))` and its bond still covers
  everything it already backs plus this round's `π`:
  `L0 + Σ π(open rounds) + π ≤ bond`. Here `L0` is what the bond already
  secures, such as per-commitment collateral. The admission reserves `π`
  for the round. Finalizing a round frees its reservation, and settling a
  release collects only proven liabilities and frees the balance (`admit_reserves`, `close_frees`). A per-round check
  alone is not enough. One bond could then back many concurrent rounds and
  fall short if the worker stalls them all. With five members,
  `R = C = 100` and `G = 0`, a bond of 15,000 passes the per-round check for
  each of 38 rounds, yet stalling all of them owes 15,200
  (`break_unreserved_admission`). The reservation also caps a worker at
  `(bond − L0) / π` open rounds (`reserved_round_count`).
* **Barrier unchanged.** Record each group once as finalized or released.
  A released group keeps its previous weights and earns no training reward.
  Advance only after *every* group is terminal. The crank after `D` and its batched form stay as in
  section 13. The penalty is settled after release and does not delay the
  barrier.

## Guarantees under the binary, fully attributable model (proved)

* An honest member that kept its obligations, with true cost `c ≤ min(R, κ)`,
  never ends a round below zero, whatever the others do
  (`keeper_never_loses`). Participation no longer depends on the release
  probability, including a forced release (`honest_payoff_pen_nonneg`,
  `honest_payoff_pen_pos`).
* Under the reservation rule, a worker that stalls any subset of its open
  rounds owes no more than its bond holds beyond `L0`. Every stalled
  round's penalty is therefore collected in full, and that round's keepers
  are paid (`reserved_stalls_collectable` with `treasury_nonneg`).
* Stalling is strictly worse than keeping when outside gains stay below `π`
  (`stall_unprofitable`).
* A coalition with any number of seats in one group, at least one of them
  stalling, does strictly worse than letting the round finalize. Paying
  itself through its own keeper seats does not help, because `κ ≤ R`
  (`coalition_stall_loses`).

## Assumptions (not proved)

* **Inclusion.** A member that sends its messages in time has them included
  before `D`. This needs chain liveness and no censorship over the round's
  window. If it fails, the binary model would slash an honest member
  (`break_missed_inclusion_slashed`).
* **Honest liveness.** If an honest member misses inclusion with probability
  `q`, it participates profitably exactly when `(1 − q)·w > c + q·π`
  (`honest_payoff_with_miss_iff`). A larger `π` deters stalling more but
  raises this bar, so `G`, and with it `π`, should be no larger than needed.
* **Bounded outside gain.** `G` is a modelling choice. No proof shows that a
  real attacker gains less than `G`.
* **On-chain observability.** Off-chain stalls, such as refusing to forward
  data that is not posted on chain, cannot be attributed. The design must
  keep everything a round waits on on chain or behind an on-chain
  availability receipt.

## Consequences

* Each open round locks up to `(n − 1)·R` more of a worker's bond, on top
  of the fabrication bond threshold. That bounds how many rounds a worker
  can serve at once.
* Released rounds still lose that epoch's training progress for the group.
  The expected landed fraction is unchanged by this ADR
  (`expected_landed_no_release`, `all_land_unchanged_by_release`).
* Implementing this needs runtime work (obligation tracking, settlement of
  released rounds, the bond floor), to be specified in a later ADR with a
  spec bump.
