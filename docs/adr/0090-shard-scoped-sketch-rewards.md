# ADR 0090 — Bind sketch rewards to finalized shards

Status: accepted for runtime spec 55 / FL protocol 13 (unchanged).

## Invariant and threat model

Every rewarded V2.1 shard commitment must complete its own
`commit → mask → opening → propose → attest → settle` loop. A bonded worker can
legitimately be assigned to several shards of one task and epoch, but opening
one shard must not authorize reward or reputation for a sibling shard from
whose finalized participant set the worker was dropped.

Before spec 55 the fl-pow observer counted each commitment but discarded its
`shard_index`. Aggregation excluded a worker with no opening from that shard,
then notified rewards without the shard index when another shard finalized.
The resulting task-wide `Verified` status authorized every counted commitment.

## Decision

- Keep bounded `EpochSketchCommitmentShards` and
  `EpochSketchVerifiedShards` values per `(task, epoch, worker)`, using
  fl-pow's existing verified-commitment bound.
- Pass `shard_index` through `SketchStatusNotifier`. Aggregation emits the
  callback only for a shard's finalized `RoundParticipants`; rewards refuses
  callbacks for shards absent from the worker's committed set.
- At settlement, a chain-verified V2.1 task is clean only when every committed
  shard appears in the exact finalized set. A missing shard excludes that
  task and retains the existing `MissingSketchOpening` penalty. A fully opened
  multi-shard contribution keeps its existing payout and reputation behavior.
- Keep `EpochSketchStatus` and the bonded reporter for legacy V2.0 only. The
  task-wide `EpochSketchChainVerified` value remains a write-ownership latch,
  not payout authorization.
- Treat a pre-spec-55 chain latch without exact shard records as unknown:
  withhold the task contribution without slashing. Tracker overflow also
  withholds rather than silently accepting incomplete authorization state.

## Rejected alternatives

Counting a worker once per task would underpay legitimate multi-shard work and
would not prove which sibling completed. Reading current `RoundParticipants`
at settlement is unsafe because a later attempt can replace that per-shard
state. Treating `RoundAlignment` as authorization is also unsuitable: missing
alignment deliberately degrades to a neutral score and is not proof that a
worker failed its opening.

## Compatibility and rollout

Runtime spec 55 is required because reward semantics, the notifier interface,
and rewards storage metadata change. FL protocol 13, transaction version 2,
calls, events, errors, receipt bytes, and signature/proof domains are
unchanged. The two storage items are additive and need no value migration.

Exact shard history cannot be reconstructed from an already-written task-wide
latch. Drain V2 rewards and aggregation rounds before upgrading, or reset a
development/test chain. If such state is nevertheless present, settlement
withholds it without worker-fault attribution. Python accepts spec 55 only.

The Rust regression specifies the exploit and control together: one verified
shard cannot pay an omitted sibling, an uncommitted callback creates no
authority, and a worker verified on both committed shards still receives its
ordinary reward.
