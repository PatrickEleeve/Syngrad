# ADR 0057: Permissionless empty-epoch skip (RequireTranscript rescue)

## Status

**Implemented in runtime spec 46 / `FL_PROTOCOL_VERSION` 10 (unchanged).**
New additive storage prefix `TaskEpochStartedAt`; no in-place migration —
a spec-45 chain is drained and reset per docs/COMPAT.md. New FlPow call
index 20 `skip_empty_task_epoch`; new event `EmptyTaskEpochSkipped`; new
appended errors `EpochNotEmpty`, `EpochGraceNotElapsed`,
`EpochStartUnknown`. `transaction_version` is unchanged.

## Problem

Two independently-correct rules compose into a permanent wedge on every
`requireTranscript` production chain:

- **Anti-retroactivity.** `commit_task_dataset` sets
  `effective_from_epoch = task.epoch + 1` — an audit-selected worker must
  not publish a fabricated dataset retroactively covering the audited
  epoch. This rule must not change.
- **Epoch binding.** `submit_commitment` requires
  `commitment.epoch == task.epoch`, and under `requireTranscript` it must
  resolve a dataset commitment covering that epoch
  (`DatasetCommitmentMissing` otherwise).

A fresh task therefore deadlocks: at epoch `E` the worker's dataset only
covers `E + 1`, every submission is refused as unauditable, the epoch can
never produce a verified commitment, and every advance path requires one
— `advance_task_epoch`'s `EpochNotComplete` gate (V1), and for V2 the
spec-45 `ShardWithoutCommitments` gate keeps `open_round` from minting a
participant set, so the epoch barrier can never complete either.
`task.epoch` sat at `params.epoch` forever; the escrow locked.

The same shape can recur on any later epoch that produces zero verified
commitments (e.g. a silent cohort), so the fix must be a protocol path,
not a one-off.

## Options

- **(a) Let dataset coverage start at the current epoch.** Deletes the
  anti-retroactivity guarantee the commitment exists for: a worker could
  register a fabricated dataset *after* learning it was assigned, and the
  dataset root would no longer predate its audited round. Rejected.
- **(b) Admit the first-epoch commitment without coverage.** Weakens
  `requireTranscript` by exception — exactly the silent fail-open the
  flag exists to prevent. Rejected.
- **(c) Permissionless empty-epoch skip.** Stamp the block each epoch
  starts; allow anyone to advance a task whose CURRENT epoch carries
  ZERO verified commitments once `now >= started_at +
  EmptyEpochGraceBlocks`. The dataset commitment then covers the new
  epoch and the normal commit → aggregate → settle loop resumes.
- **(d) Governance/Root rescue.** Works but turns a liveness guarantee
  into an operational dependency and tempts a governance bypass where a
  bounded permissionless rule suffices.

## Decision

Adopt **(c)**.

- Task-registry `TaskEpochStartedAt` (`TaskId -> BlockNumber`) is stamped
  when a task flips to `Assigned` (`assign_task` and the epoch observer's
  auto-assign alike), re-stamped inside the single
  `advance_task_epoch_unchecked` path shared by every epoch transition —
  V1 crank, this skip, and the aggregation barrier — and removed on
  `complete_task` with the other per-task index storage.
- FlPow call 20 `skip_empty_task_epoch` is permissionless and signed
  only: assigned status, `task_accepts_new_work` (a completion request
  owns the drain frontier — an EMPTY drain epoch already reports
  `is_drained` and completes normally, so refusing is strictly safer),
  zero `VerifiedCommitments` entries at `task.epoch` (`EpochNotEmpty`),
  present stamp (`EpochStartUnknown` — an unverifiable age fails closed),
  and `EmptyEpochGraceBlocks` elapsed (`EpochGraceNotElapsed`). It then
  calls the shared `advance_task_epoch_unchecked`, so `TaskEpochObserver`
  difficulty/cohort maintenance runs exactly as on a normal advance.
- The emptiness gate is the exact inverse of `advance_task_epoch`'s
  `EpochNotComplete` gate, so the skip can never move an epoch that
  produced work. For V2 tasks it is also vacuously safe against live
  rounds: `open_round` requires a verified-commitment shard, so an
  all-empty epoch cannot have one.
- `EmptyEpochGraceBlocks` (runtime: 100 blocks ≈ 5 min at 3 s) is the
  anti-churn bound — without it a crank could churn epochs faster than
  workers can land a first commitment. The window restarts on every
  advance, including the skip itself.

## Consequences

The standard operator (`scripts/auditor_settle_loop.py`) preflights this rescue
once per task before either the V1 epoch driver or the V2 per-shard drivers.
It reads the task, epoch start, grace constant, completion request and verified
commitments at one GRANDPA-finalized block. Missing/invalid state or RPC errors
never authorize a skip. Eligibility is still rechecked by the runtime at
dispatch, so a competing commitment, completion request or operator is safe.
`OPERATOR_EMPTY_EPOCH_RETRY_BLOCKS` (default 20, positive) bounds signed retries
for an unchanged epoch/start frontier, including after ambiguous submission
errors; the limiter survives RPC client replacement. A process restart derives
eligibility from chain state again. This operator-only addition changes no
runtime, storage, proof, wire format or calibration source fingerprint.

- The first-epoch rescue costs one grace window (≈5 min) before workers
  can submit — bounded, permissionless, and audible via
  `EmptyTaskEpochSkipped`.
- Tasks assigned before spec 46 carry no stamp; an unknown epoch age is
  never proof of staleness, so their skip fails closed until one normal
  advance re-stamps — or a chain reset, matching the existing deployment
  posture (no storage migration).
- `VerifiedCommitments` remains the single authoritative vector the
  emptiness check reads — the same source `VerifiedV2CommitmentShards`
  and `advance_task_epoch` derive from — so a permissionless pruner can
  never make a work-carrying epoch look empty (non-root pruning is
  bounded to `before_epoch + PruneRetentionEpochs <= task.epoch`).
- Aggregation's `ShardWithoutCommitments` gate is unchanged: a shard
  with no verified commitments still cannot enter `EpochActiveShards`,
  and the epoch barrier remains non-bypassable — the rescue only ever
  moves an epoch that produced NOTHING.
