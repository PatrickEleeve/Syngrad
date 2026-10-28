# ADR 0058: Attributable audit-reveal miss (silent-worker penalty)

## Status

**Implemented in runtime spec 47 / `FL_PROTOCOL_VERSION` 10 (unchanged).**
New additive FlPow storage prefix `MissedAuditReveals`
(`AccountId -> u32`, saturating); no in-place migration — a spec-46 chain
is drained and reset per docs/COMPAT.md. New appended events
`FlPow.AuditRevealMissed` and `TaskRegistry.WorkerBondSlashed`; one new
FlPow `#[pallet::constant]` `MissedAuditRevealSlashBps`; new
task-registry pallet helper `slash_worker_bond`. No call index, error
variant, SCALE layout or wire-format change; `transaction_version` is
unchanged.

## Problem

A worker selected for a PoTT audit could stay completely silent: never
submit `commit_audit_reveal` (FlPow call 19), let the vote window elapse,
and watch `close_audit_vote` resolve the audit `INCONCLUSIVE` — no
reward for the audited epoch, but also no reliability loss and no bond
at risk. Withholding the reveal was strictly free, so a cheating worker
could absorb audits indefinitely at zero marginal cost.

The protocol's fail-closed rule ("unknown or unverifiable is never
`PASS`; infrastructure failure is never worker `FAIL`") is correct and
is kept — the bug is that "missing" was treated as a single undifferentiated
bucket when the chain can actually observe WHICH side went silent:

- `AuditRevealDigests[key]` EMPTY at close ⇒ the worker never ran its
  own extrinsic. Call 19 is signed-worker-only, its binding preconditions
  (pending audit, frozen beacon/policy, drawn committee) are exactly the
  state a vote window already proves existed, and `close_audit_vote` may
  only run after `AuditVoteDeadlines`, which is strictly after the
  call-19 window `AuditVoteCommitDeadlines` shut. The miss is therefore
  an objective on-chain fact: the worker had a bounded, provably-open
  window and did not use it.
- `AuditRevealDigests[key]` PRESENT but no quorum / unreadable envelope
  ⇒ the failure lives in verifier-side off-chain fetch and re-execution
  (mailbox transport, object store, decoding). That is infrastructure,
  never worker fault, and must stay a pure `INCONCLUSIVE`.

## Options

- **(a) Treat a missing digest as audit FAIL.** Violates the
  fail-closed invariant: silence proves the worker stayed silent, not
  that a reveal would have failed re-execution. A fabricated FAIL also
  hands a griefing committee-free path — slash-at-FAIL-rates for an
  unproven offence. Rejected.
- **(b) Leave the miss a free `INCONCLUSIVE`.** The vulnerability being
  fixed; rejected.
- **(c) Attributable liveness miss.** Keep the verdict `INCONCLUSIVE`,
  but charge the worker for the miss itself: a saturating per-worker
  `MissedAuditReveals` counter, one `note_worker_audit(false)`
  reliability observation, and a small `WORKER_RESERVE_ID` slash.
- **(d) Withhold only, never touch the bond.** A worker with no accrued
  rewards pays nothing — the reserve is the only stake that always
  exists. Rejected as the sole mechanism.
- **(e) Escalate repeated misses to FAIL.** Tempting, but a miss still
  is not evidence of bad work; the saturating counter + reliability EMA
  already make chronic silence visible and expensive without converting
  a liveness signal into a correctness verdict. Rejected for now; the
  on-chain count leaves a governance hook if calibration ever wants
  escalation.

## Decision

Adopt **(c)**.

- `close_audit_vote` splits its inconclusive branch on
  `AuditRevealDigests::contains_key` once the commit deadline has
  provably passed. Missing digest ⇒ `MissedAuditReveals[worker]`
  saturating-increments, `TaskRegistry::note_worker_audit(worker, false)`
  folds a failure observation into the EMA
  (`updated = (current*7 + 0)/8`), and
  `TaskRegistry::slash_worker_bond(worker, MissedAuditRevealSlashBps)`
  burns that fraction of the named reserve and emits `WorkerBondSlashed`.
  FlPow emits `AuditRevealMissed { task, worker, epoch, shard, misses }`.
- Present digest ⇒ unchanged: terminal `INCONCLUSIVE`, contribution
  withheld, zero worker penalty of any kind.
- **`MissedAuditRevealSlashBps` = 500 bps (5%)** in the runtime: (i)
  exactly the committee's own `MissedRevealSlashBps` — the same offence
  shape (bound to participate, then silent) priced identically on both
  sides; (ii) strictly below `AuditFailureSlashBps` (1,000 bps), so a
  rational worker always prefers silence to a proven FAIL, preserving
  the incentive gradient; (iii) real money — 5% of the 15,000-unit
  `MinWorkerBond` is 750 units per miss, cumulative and repeatable.
- The counter is `u32::saturating_add(1)`: bounded storage per worker,
  immune to overflow, and it is deliberately NOT cleaned with the
  per-audit bindings — it is a career liveness record, not audit state.
- Idempotent by construction: the penalty is applied once, inside the
  same state transition that resolves the audit; a resolved audit cannot
  be closed a second time (`AuditAlreadyResolved`), so the same miss can
  never be charged twice.

## Consequences

- The silent-worker cheat now has a floor price: 750 units of bond plus
  an EMA-visible reliability hit per occurrence, with no upper bound on
  repetitions other than the remaining bond.
- Honest workers are unaffected: an on-time call-19 costs one extrinsic;
  a committed digest whose committee fails to reach quorum or whose
  envelope cannot be fetched stays a penalty-free `INCONCLUSIVE`, so no
  infrastructure outage can be mistaken for worker silence.
- `MissedAuditReveals` reads as zero for every pre-spec-47 account
  (new prefix, drain-and-reset posture — no migration supplied or
  needed).
- `slash_worker_bond` reaches a bond still parked in its unbonding
  delay, so a deregistering worker cannot outrun the miss price.
- Residual risk: this prices the miss but does not prove the mailbox
  path; a committed-but-never-fetched digest still resolves
  `INCONCLUSIVE` with the contribution withheld (fail-closed, as
  designed). Sizing (500 bps, EMA weight 1/8) is unit-test-reasoned, not
  fleet-calibrated — production economics remain a calibration item.
