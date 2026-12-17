# ADR 0095 — Five-worker shard capacity and epoch retention

Proposed for runtime spec 58, FL protocol 14, on top of [ADR 0094](0094-commitment-batches.md).

[ADR 0096](0096-global-shard-capacity.md) supersedes the per-task
concurrency limit from spec 59. The cohort, retention and page bounds
below still apply.

## Invariants and failure modes

Each of 16 shards needs five distinct holders for the median/MAD detector
to have a chance to run. The old 64 placements and shared 64-commitment
vector cannot hold even one full task. Five shards alone need 75 records
across the current and two retained epochs. A large pending prefix can
starve later work. Raising both dimensions of the old matching weight to
80 would cost about 886 ms against a 750 ms normal-class block budget.
Dropping old evidence to make room could strand challenges and release
a duplicate submission key too early.

The epoch barrier, replay requirement, collateral, completion guards and
reward halt remain in force. A missing verdict stays unresolved.

## Decision

| Resource | Capacity and scope |
|---|---|
| Active registration index | 320 accounts network-wide, enough for 64 groups of five separate accounts |
| Epoch scheduling backlog | 64 pending tasks per target epoch |
| Scheduling call | 1–8 task attempts, including unsuccessful attempts |
| Task | 16 shards, five distinct accounts per shard, up to 80 placements |
| Submission | 32 signed leaves per batch or one VRF-backed commitment |
| Evidence | 80 commitments per task epoch, latest page and at most three older pages |
| Pending audits, open challenges and final results | Each holds 320 records per task |
| Verifiers | Existing 64-account bound, separate from workers |
| Reward index | Existing 16 distinct tasks per worker per epoch |

The scheduler reads all active capabilities and fingerprint declarations
once per page, retaining the existing deterministic max-flow constraints
and rank order. An account can hold multiple shards within its declared
per-task capacity. The registry does not reserve hardware across tasks.
The 320-account limit is an admission ceiling, with no spare capacity at
64 groups of five. It does not guarantee balanced placement across groups
or independent operators. Plan placement and keep each worker within the
16-task reward index before enabling rewards. Overflows remain subject to
the existing conservative reward treatment.

Rotate the examined prefix to the back of the bounded queue and remove
completed or stale entries. A signed caller can continue a past epoch
without waiting for another session. The Python assignment helper stops
after the target page, a stalled queue, or one bounded sweep (up to eight
fee-paying calls). The session observer tries one current task and at most
one previous task when the current queue drains. It accounts for that work
as mandatory block weight. See [weight assumptions](../BENCHMARKING.md).

The first admitted leaf of a later epoch moves the previous hot vector
to a page keyed by task and epoch, atomically with signature checks, DP
spend, collateral and the audit queue. No page is created for a skipped
epoch. Three historical slots allow two retained epochs and one additional
pinned epoch alongside a full current page. More pinned history can block
submission. Report `CommitmentHistoryFull`, retain evidence, resolve the
outstanding work and prune before retrying. A fourth archived page is
never allocated, even by a batch.

A signed prune at task epoch E can use at most `before_epoch = E - 2`
and removes only older records. Check delayed selections (conservative
per-worker/epoch pin), pending audits, vote deadlines, provisional verdicts
and open challenges. Move a partially retained page behind other pages.
Maintain V2 presence and remove historical dedup keys only for reclaimed
records. Each call scans one page. The operator retries independently of
reward settlement, at most once per 20 finalized blocks within an unchanged
epoch. The chain rechecks retention. Readers pin the directory, hot vector
and archived pages to one head. An inconsistent page is an RPC error.

## Opening and recovery rules

* Five assignments do not guarantee five openings. At five valid openings
  the statistical check can run. A flag requests replay of every participant.
* With too few actual openings the statistical result remains absent.
  Request full-cohort audits, hold proposals and require every final PASS.
  A final failure or elapsed evidence deadline aborts the round. Infrastructure
  failure alone never penalizes a worker. Even after replay an unscored
  sample has no clean MAD marker.
* For five frozen members the existing secure-aggregation release plan
  requires four survivors. Three shares reconstruct a secret and one
  additional survivor covers a post-plan outage. A three-survivor plan is
  rejected. A future three-of-five MoE merge needs a separate acceptance
  test and design. It cannot override this release rule.

## Alternatives and rollout

Reject partial placement, a truncated candidate list, a single larger
multi-epoch vector, automatic eviction of disputed evidence and conversion
of live three-person rosters. Each loses either feasible assignments,
bounded costs, replay evidence or the original frozen key context.
Use the [drain or testnet reset procedure](../COMPAT.md). Compare fresh
genesis, drained upgrade markers and repeated hooks in tests. Rehearse
real spec-54 snapshots and successive runtime binaries before release.
Do not infer production throughput, operator independence or calibrated
audit policy from these fixtures.

## Reading the development smoke

A strict run with independently sampled demo minibatches recorded five
transcripts and five openings but stayed in `SeedFinalized`. A pending
cohort audit holds exactly that phase. The development chain has no
seven-verifier replay committee. The leader now yields to the operator
crank when `RoundAuditPending` is true. A pending audit fails the smoke
explicitly instead of reporting successful closure.

For a reproducible positive test, the strict fixture uses a local-only
demo-v2 trainer with 128 distinct observations of a common synthetic input.
Sampling, SGD, model, clipping, commitments, MAD, threshold unmasking and
held-out evaluation stay enabled. The trainer has its own runtime fingerprint.
Set `SMOKE_STRICT_POTT=1 SMOKE_STRICT_DATA=diverse` for the original
heterogeneous workload. A trigger there needs replay infrastructure or
an abort. The five-holder pallet test checks a flagged cohort with no
verdict through the evidence deadline. Neither fixture measures detector
false positives or validates the production audit policy.
