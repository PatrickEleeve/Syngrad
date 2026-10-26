# Per-Shard Rounds — Design (M6 follow-up)

> **Spec 44 / FL protocol 9 (ADR 0055):** VSS was removed from the production
> profile. References below to VSS commitments, NIZKs, CRT-prime shard binding,
> RSA setup or `rsa_params_id` describe spec 43 and earlier. `params_id` is now
> an opaque task tag, and CRT primes only fix the shard count.

Status: **all five phases landed** (phase 4 = chain pallet keyed rounds +
epoch barrier, spec 21; phase 5 = shard DA layout + windowed checkpoints +
cross-shard rewards aggregation, spec 22 — live-verified by the
multi-shard `SMOKE_SHARD_RANGES=1` three-daemon smoke). This document is
the design reference.

## Problem

Today one Aggregation-pallet round exists per `(task)` and one masking
group per `(task, epoch)`. With `FLCHAIN_SHARD_RANGES=1` each worker
trains and commits only its shard's coordinate window (window =
`shard_index * slice_width`), but ALL workers of the epoch still share
ONE pairwise-masking group. Pairwise masks cancel only over the **full
survivor sum**, so:

* a round whose survivors all hold the SAME window can be unmasked and
  scattered into the full-length global vector (works today);
* a round mixing DIFFERENT windows cannot be separated — the per-window
  sums are each polluted by the other windows' uncancelled masks.
  Until phase 1 the aggregator silently fell back to a whole-vector
  fold (semantically wrong); it now refuses such rounds loudly
  (`shard_mixed_round_rejected` + `FAILED_PRECONDITION`, the round
  times out and rotates).

Sequential consequence: with `n` shards only one shard window can make
progress per round, so full-model coverage costs `n` rounds even with
enough workers to run all shards concurrently. For the 7B/4-shard and
70B/8-shard targets (CLAUDE.md) this serializes the pipeline.

## Design

### Round identity

Rounds become per-shard: the Aggregation state machine keys change from
`task_id` to `(task_id, shard_index)`:

* `Rounds: (TaskId, ShardIndex) -> RoundState` (today `TaskId -> ...`)
* `AttemptHistory`, `RoundOutcomes`, `RoundOpenings`, votes, loss
  reports: gain the same `ShardIndex` key component
  (`ShardRoundRecord` = today's outcome record + `shard_index`).
* Extrinsics gain a `shard_index: u16` argument (`crank_round`,
  `close_commits`, …, `report_round_loss`). New call variants at NEW
  call indices; the old task-scoped calls remain for
  single-shard/legacy tasks (shard 0), so old clients interoperate.

### Leadership & committees

* Leader election stays hash-based but over `(task, shard, round)`, so
  different shards elect (usually) different bonded aggregators —
  natural horizontal scaling of the leader role.
* The masking group becomes per `(task, epoch, shard)`: at registration
  the aggregator returns only SAME-shard peers (`peer_worker_ids`), and
  every DH bookkeeping structure (`_public_keys_by_epoch`,
  unmask commitments, survivor sets, stream reveals, round seeds) is
  keyed by `(task, epoch, shard)`. Masks then cancel within a shard
  group, which is exactly the per-window sum the scatter fold needs.
* The attestation committee is unchanged (chain-level delegates); each
  shard round is attested independently.

### Epoch semantics

`task.epoch` advances when **every shard** of the task has a
`Finalized` round for that epoch (an all-shards barrier), recorded via
a per-task bitmap `EpochShardProgress: TaskId -> BoundedVec<bool>`.
A shard whose round exhausts `MaxAttemptsPerRound` marks the epoch
`Closed` for that shard; governance/task policy decides whether the
epoch advances degraded (quorum of shards) or stalls — initial
implementation: strict barrier, degraded mode behind a task flag.

### Data plane / DA

* The DA key layout gains a shard segment:
  `da/task-{t}/shard-{s}/round-{r}/attempt-{a}/...`; shard 0 keeps the
  legacy layout for single-shard tasks so existing verifiers work
  unchanged.
* `RoundCheckpoint` gains `shard_index` + the window's
  `(offset, length)`; the verifier evaluates per-shard deltas against
  the same global-model contract (deterministic init + accumulated
  delta; scatter by window).
* Chunk-level DA (already landed) keeps per-shard checkpoint objects
  bounded.

### Rewards / verifier

* `report_round_loss` becomes per shard-round; contribution weights are
  already per-worker so no schema change beyond the key.
* The verifier sidecar loops over `(task, shard)` pairs (env
  `VERIFIER_SHARDS`, default all).

## Compatibility & migration

* Chain: new storage + new call indices, old calls retained → additive
  spec bump; single-shard tasks are bit-identical to today.
* Python: `InMemoryChainClient` mirrors the keyed rounds first (it is
  the executable spec for the daemons); the gRPC aggregator's
  per-shard masking groups can land independently of the chain change
  (groups are an aggregator-local concern — the chain only sees
  commitments and openings).

## Phasing

1. **Fail loudly on mixed windows** (landed): shard-range rounds whose
   survivors span windows are rejected instead of mis-folded
   (`_resolve_shard_fold` / `MixedShardRoundError`).
2. **Aggregator per-shard masking groups** (landed, superseding the
   phase-1 rejection): shard-scoped peer sets via Register/ShareKey,
   per-group unmasking + per-window scatter; live-verified by the
   2-shard `SMOKE_SHARD_RANGES=1` smoke.
3. **`InMemoryChainClient` per-shard rounds + daemon loops** (landed):
   round state keyed `(task, shard)` with the all-shards epoch barrier;
   `ShardScopedChain` proxy + `LEADER_SHARDS`/`VERIFIER_SHARDS`
   daemon instances; closed-loop tests drive concurrent shard rounds
   and a full daemon round on a non-zero shard.
4. **Chain pallet keyed rounds + epoch barrier** (landed, spec 21):
   every Aggregation storage item keyed `(task, shard)`; `*_shard` call
   variants at indices 14–25 (legacy calls = shard 0, same code path);
   `RoundOutcomeData` gained `shard_index` (the `ShardRoundRecord` of
   this design); the barrier implemented as `EpochActiveShards` /
   `EpochShardProgress` shard-index vectors (registered by `open_round`,
   advanced by finalize — a more faithful mirror of the in-memory
   active/progress sets than the bitmap sketched above);
   `FinalizedEpochRounds` written only at barrier completion with value
   `(shard, round_id)`; shard rounds scope participants/openings to
   commitments with the matching `shard_index`; leader election over
   `(task, shard, round)` (`FLCHAIN-AGG-LEADER-V3` for shards > 0;
   shard 0 keeps the V2 domain bit-identically); receipt digests moved
   to `FLCHAIN-AGG-RECEIPT-V2` with an embedded `shard_index` so a
   receipt from one shard's data plane cannot back an omission challenge
   against another shard's participant set; `SubstrateRPCClient` gained
   the same `shard_index=0` keywords as the in-memory client, so
   `ShardScopedChain` drives the real chain.
5. **DA layout + verifier + rewards follow-through; multi-shard smoke**
   (landed, spec 22): shard > 0 DA objects live under
   `da/task-{t}/shard-{s}/round-{r}/attempt-{a}/…` (shard 0 keeps the
   legacy layout byte-for-byte); the manifest and v2 checkpoint declare
   their `shard_index`, and a windowed checkpoint's `round_delta` must
   vanish outside the shard's `(window_offset, window_length)` — enforced
   by `RoundCheckpoint.from_json`, so verifiers prove a shard round moved
   only its own window while `accumulated_delta` stays full-length. The
   window reaches the leader via the aggregator's extended
   `RoundAnchorResponse` (`vector_length` + `shard_ranges`). Rewards:
   `EpochShardProgress`/`FinalizedEpochRounds` carry
   `(shard, round_id)` entries and `epoch_round_loss_delta` sums the
   per-shard committee medians (the "per-shard loss aggregation across
   shards" deferred from phase 4). Aggregator receipt contexts are keyed
   `(task, shard)` and receipts on a shard-partitioned data plane embed
   the worker's shard. The worker daemon scopes its openings submitter to
   its resolved shard; the operator loop cranks/settles per
   `OPERATOR_SHARDS`; the `SMOKE_SHARD_RANGES=1` smoke drives concurrent
   per-shard rounds via `LEADER_SHARDS`/`VERIFIER_SHARDS` and passes only
   when every shard finalizes with a loss report AND the all-shards epoch
   barrier advanced `task.epoch`.

## Interactions & risks

* **Dropout**: per-shard groups shrink the dropout-recovery quorum to
  the shard population — `min_workers` checks become per-shard.
* **Small shards**: a shard group of 1 worker has NO masking privacy
  (its "sum" is its own vector). Runtime spec 38 enforces three distinct
  assignments per shard, which is also the minimum protocol-6 threshold
  cohort; there is no task-level degraded-privacy override.
* **Cross-shard consistency**: the VSS mod-proofs already bind each
  worker's committed norm to its shard prime; per-shard rounds do not
  weaken the R_mod story.
* **Leader monopolies**: per-shard election reuses the bonded set; one
  aggregator may lead several shards concurrently — the gRPC service
  is already multi-task/epoch keyed, so this is load, not correctness.
