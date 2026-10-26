# ADR 0054: Draw the round attestation committee from the bonded verifier pool

## Status

**Proposed.** This ADR changes no code. It changes the runtime's
`AttestationCommitteeProvider`, which means a spec bump and an aggregation
storage addition, and it touches no fingerprinted Python source unless the
verifier daemon starts attesting (see Rollout).

## Problem

Since M4 a secure-aggregation round finalizes through `attest_round`. Members
of `T::AttestationCommittee` vote on the canonical proposal binding hash. With
`ceil(2c/3)` approvals the round is `Finalized` (checkpoint pointer and epoch
advance). With `ceil(2c/3)` rejections the leader is slashed at the
wrong-aggregate tier and evicted. The same membership gates
`report_round_loss`, the committee-median loss delta that feeds every
worker's reward `quality_i`.

The runtime wires this to `DposAttestationCommittee`:

```rust
fn is_member(who: &AccountId) -> bool { Dpos::active_delegates().contains(who) }
fn member_count() -> u32 { Dpos::active_delegates().len() as u32 }
```

So the 21 block authors also decide:

- which aggregate becomes the global model, since 14 approvals finalize a
  wrong aggregate and 14 rejections slash an honest leader;
- the performance term in every worker's reward, through the loss reports.

That puts block production, aggregation finality and reward quality behind a
single coalition, which is residual item 4 in `docs/THREAT_MODEL.md`. The
audit committee already moved off this design. It now samples from the
bonded `VerifierList`, keeps only verifiers that declared the task policy's
runtime fingerprint (ADR 0050), excludes the audited worker, snapshots
membership per audit, and falls back to delegates only until a bootstrap
latch closes. The attestation path has none of this.

Two smaller defects come from reading the delegate set live:

- **No snapshot.** `member_count()` is read at every vote. If the delegate set
  rotates during `Attesting`, the threshold changes mid-vote and votes from
  members who have since left still count.
- **No replay capability.** A delegate has no obligation to hold the model or
  the round's openings, so its approval is a vote, not a check. Audit
  verifiers, by contrast, must declare the fingerprint they replay with.

## Decision (proposed)

Make attestation follow the audit-committee design, reusing its pieces:

1. **Pool.** Candidates are `task_registry::VerifierList` members that hold a
   live `VerifierBonds` entry and declared the task's pinned runtime
   fingerprint (`verifier_declares_fingerprint`). This is the same filter as
   `draw_audit_committee`.
2. **Exclusions.** Exclude the round's current leader and any account that
   submitted to this round's cohort (role overlap is allowed by
   task-registry, as with auditors).
3. **Per-attempt snapshot.** When an attempt enters `Attesting`, draw
   `MaxAttestationCommittee` members (proposed: 7) without replacement, using
   the audit entropy source (ADR 0053), into a new `AttestationCommittees`
   storage keyed by `(task, shard, round_id, attempt)`. `is_member` and the
   threshold read the snapshot, never the live pool. The threshold stays
   `ceil(2c/3)` of the snapshot size.
4. **Bootstrap fallback.** While fewer than `MinAttestationCommittee`
   eligible verifiers exist, snapshot the active delegates, as the audit
   committee does today. A one-way latch closes the fallback once the pool
   is large enough. The latch is shared with, or mirrors,
   `DelegateFallbackClosed`.
5. **Accountability.** A member that votes against the final outcome of a
   later successful `submit_round_challenge` loses part of its verifier bond.
   A member that does not vote before the deadline is recorded, just like a
   non-revealing auditor. Both use the existing verifier slashing tier, so no
   new economic parameter is introduced.
6. **Loss reports.** `report_round_loss` is gated by the same snapshot, so
   the reward performance term comes from bonded, fingerprint-matched
   verifiers instead of block authors.

## Alternatives considered

- **Keep delegates and add a bond.** Delegates already have stake. The
  problem is the role overlap, not missing collateral.
- **Use the whole verifier pool, no sampling.** It is simpler, but the cost
  is O(pool) votes per round and the threshold scales with the pool, so a
  large pool stalls finality.
- **Use the audit committee of the round's audited worker.** Wrong scope: a
  round can have no audited worker, and audit committees are drawn per
  worker, not per round.

## Consequences

- **Runtime.** Add a new `AttestationCommitteeProvider` implementation (it
  needs the round key, so the trait gains `task_id`/`shard_index`/`attempt`
  parameters), the `AttestationCommittees` storage, the drawing hook on entry
  to `Attesting`, the latch, and weights for the draw. Bump the spec. No
  existing storage changes layout. In-flight attempts drain under the old
  rule (same drain-and-upgrade procedure as ADR 0047).
- **Python.** The attestation client in the leader/verifier sidecars must ask
  whether it is in the snapshot before voting. If that logic lives in
  `verifier_loop.py`, it is a fingerprinted source change and must land
  before B4 calibration or wait for the next calibration cycle. Prefer a
  separate attestation daemon (`scripts/attest_loop.py`, not fingerprinted)
  so the change can land independently.
- **Threat model.** Residual item 4 shrinks to "a coalition controlling 2/3
  of a sampled verifier committee". With ADR 0053 in place, this needs a
  large share of the bonded verifier pool, not a share of the 21 delegates.
- **Tests.** Snapshot stability across a delegate rotation mid-attempt;
  leader and cohort exclusion; latch behaviour; fingerprint filtering; the
  threshold computed from the snapshot size; and loss reports rejected from
  non-members.
