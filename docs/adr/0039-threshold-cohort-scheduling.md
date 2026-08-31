# ADR 0039: Chain-reachable threshold cohorts

## Status

Accepted for runtime spec 38. FL protocol remains version 6.

## Invariant and threat model

Protocol-6 threshold unmasking requires at least three distinct holders in
one shard. A `PASS`-equivalent production path must therefore be reachable
from ordinary chain calls: every assigned shard needs a cohort large enough to
run setup, encrypted share exchange, the durable ACK barrier, and the finalized
release plan.

Before spec 38, `TaskAssignments` contained exactly one placement per model
shard. Off-chain code correctly rejected that singleton cohort, so every legal
production task wedged before threshold setup. Increasing a worker's
`max_concurrent_shards` could cover more model shards but could not create more
distinct holders for one shard.

The scheduler must also find a placement whenever one exists. A cursor-greedy
algorithm can consume a low-capacity worker on an early shard and falsely
report `NotEnoughWorkers` even when total capacity has a valid distinct-worker
matching.

## Decision

- Add `task-registry::Config::MinWorkersPerShard`. The FLChain runtime fixes it
  at three; task creators cannot lower it.
- A complete schedule contains
  `model.num_shards * MinWorkersPerShard` assignment records. Repeated
  `shard_index` values are intentional, but the worker identities within one
  shard must be distinct.
- Use a deterministic, bounded bipartite max-flow matcher. Shard-to-worker
  edges have capacity one, and worker-to-sink edges use the registered
  `max_concurrent_shards` limit. Manual and automatic assignment commit only a
  complete matching.
- Task creation rejects a checked assignment-count product above
  `MaxAssignmentsPerTask`. The runtime bounds remain compatible:
  `16 shards * 3 workers = 48 <= 64`.
- Commitment admission re-checks the immutable shard cohort. Legacy singleton
  assignments fail closed instead of entering a round that cannot be securely
  unmasked.

`TaskAssignments` retains its existing `BoundedVec<ShardAssignmentData>` SCALE
layout. Existing Python and pallet consumers already filter by exact shard and
worker identity, so no protobuf, receipt, proof, signature, or domain bytes
change. This requires a runtime `spec_version` bump to 38, while
`FL_PROTOCOL_VERSION` remains 6.

## Rejected alternatives

- **Change only the smoke worker capacity.** This covers more model shards but
  leaves every same-shard cohort at one and does not make protocol 6 reachable.
- **Let task creators choose a replication factor.** A production task could
  request one holder and silently disable the mandatory threshold guarantee.
- **Hard-code three inside the scheduler.** A runtime configuration constant is
  visible to metadata/manifest checks and keeps pallet test runtimes explicit.
- **Keep the greedy cursor.** It can reject feasible heterogeneous-capacity
  fleets; bounded max flow provides the required completeness.
- **Rewrite existing assigned tasks during upgrade.** Adding holders after a
  contribution begins cannot synthesize their frozen keys, encrypted shares,
  ACKs, or finality-bound plan and could change a live security context.

## Rollout

No storage migration is supplied. Before upgrading a persistent testnet, stop
new admission and drain or abandon active aggregation, audit/challenge, reward,
and prepared threshold state. Reset the testnet or recreate tasks so every
spec-38 `Assigned` task is scheduled under the new cohort rule. Do not carry a
spec-37 singleton assignment into production.

Single-host smoke tests may run the three distinct worker accounts as separate
processes on one machine. That proves protocol reachability and crash behavior,
not independent operators, failure domains, or fleet acceptance.
