# ADR 0096 — Reserve worker capacity across active tasks

Proposed for runtime spec 59 and FL protocol 14, following
[ADR 0095](0095-five-worker-shard-capacity.md). Rewards stay halted.

## Problem and threat model

Spec 58's deterministic flow enforces a worker's declared concurrency
within one assignment. Both entry points rebuild the next graph from
the full declaration. In the [signed development run](https://github.com/PatrickEleeve/Syngrad/actions/runs/49910270746),
320 active accounts each declared one slot. Across 64 additional tasks
the same 80 accounts received 5,120 placements. Each task still had five
distinct accounts per shard. The fixture uses deterministic scores. This
demonstrates a possible schedule and says nothing about its prevalence.

A creator can fill a queue, a worker can change its declaration or leave
and return, and the same account can recur in several local task epochs.
A partial write or a reset of the account's occupancy would manufacture
capacity. A premature release could saddle the next task with an already
busy worker. Counting by task would miss multiple shards held by one
account. Counting by epoch would free slots at every training round.

## Decision

At registry storage version 2, for each account `a`:

```text
used(a) = count(row in all retained TaskAssignments where row.worker_id == a)
free(a) = max(0, declared_max_concurrent_shards(a) - used(a))
```

`WorkerAssignedShards` stores positive counts as `u32`. The bound of
10,000 active tasks times 80 slots fits this type even when a legacy count
exceeds the largest `u16` declaration. A missing counter represents zero
after backfill. A malformed encoded counter blocks the attempt.

1. Load at most 320 active identities once per page, preserve index order,
   and load each eligible account's capabilities, declared fingerprints
   and occupancy. Ignore duplicated index entries. Filter against the
   task's pinned policy. Feed remaining capacity into both the existing
   score function and the flow graph. Preserve unit shard-to-worker
   edges and deterministic score tie breaking.
2. Creator assignment, signed queue cranks and mandatory epoch work share
   the same transaction per attempt. Check task identity, status, no
   existing schedule, full cardinality, shard bounds and account deltas.
   A failed attempt rolls back its policy pin and writes. Only after all
   checks succeed does the page advance the account counters. Subsequent
   tasks in that page see those reservations immediately.
3. Rotate the inspected queue prefix, including a page blocked entirely
   by exhausted slots. Keep infeasible tasks pending. At most eight
   queued tasks are inspected by one dispatch. The existing one-task
   observer budget and previous-epoch fallback still apply. A successful
   crank can assign zero tasks. Read the actual roster at finality.
4. The assignment survives round advancement, inactivity, deregistration,
   unbonding and re-registration. A reduction in advertised capacity or
   a legacy overcommit yields no free slots until the debt clears. No
   active assignment is evicted or silently moved.
5. A completion request starts the existing drain. Only successful
   completion after cooldown and aggregation, audit and reward guards
   releases capacity. Subtract the actual multiplicity per account and
   delete zeros with the schedule in the same escrow transaction.
   Missing rows, underflow or a later refund failure rolls everything back.
   Existing unbond, evidence and liability rules apply independently.

## Upgrade and recovery

The [compatibility inventory](../COMPAT.md) specifies the storage keys,
version gates and cutover procedure. Complete the v0 to v1 count walk
first if needed. The next walk enumerates the existing assignment map
in raw key order, two tasks per invocation, up to 160 placements. Both
upgrade and initialization hooks can execute in one block. Commit the
cursor and counts per page. On the first invocation, require an empty
destination. Validate the raw key and complete SCALE values, task status
and each retained row. Count inactive and overloaded owners too.

The final prefix probe clears the cursor and advances to v2 atomically.
Creation, both assignment paths, completion requests and completion wait
for v2. Other task work may advance local epochs without changing the
retained rows. A malformed page rolls back, latches a blocked flag and
emits an event once. Preserve the snapshot and investigate before a
reviewed repair upgrade. Never clear counters or the cursor to skip a
bad page. Fresh genesis installs v2 without a scan. This index cannot
recover previously lost source rows. Compare the source roster and
pending index with task status before cutover.

## Alternatives and limits

- A full history scan at assignment makes dispatch cost depend on
  completed work and all active tasks.
- A page-local budget forgets completed pages and other entry points.
- A single task per worker prevents valid multi-slot declarations.
- Releasing on inactivity, timeout or completion request permits double
  allocation while existing work drains.
- Rejecting every previously overloaded account during backfill would
  stop valid legacy tasks from draining. Preserve the exact debt instead.

This policy operates per account. It cannot attest the GPU, enforce
operator independence or detect one device behind several accounts.
Long-lived tasks can retain slots. Reassignment, expiry and abandonment
need a separate safety decision. The reward ledger has a separate bound
on distinct task IDs per worker and reward epoch. Sequential reuse can
still exceed that bound. This change does not authorize a payout, a
penalty for index saturation, or lifting the reward halt.

## Evidence

- [Signed scheduling and release](../testing/signed-capacity.md) starts
  with 320 empty slots, 64 tasks of 80 positions and a real cooldown.
- [Upgrade rehearsal](../testing/runtime-upgrade.md) covers both drained
  routes, fresh genesis and an occupied spec 58 database.
- [Weight checks](../BENCHMARKING.md) cover a successful page, a blocked
  page, direct scheduling, release and the bounded migration. The measured
  host, declared budget and database accounting must be reported separately.
