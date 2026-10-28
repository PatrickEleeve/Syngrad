# ADR 0059: num_samples bounded by the committed step budget

## Status

**Implemented in runtime spec 48 / `FL_PROTOCOL_VERSION` 10 (unchanged).**
No storage, SCALE layout, call index or event change — one new FlPow
`#[pallet::constant]` `MaxBatchSizePerStep` (runtime: 256), one appended
error `NumSamplesExceedsStepBudget`, and one new
`VerificationContext.max_batch_size_per_step` field (not a storage item).
`transaction_version` stays 2 and every existing error index is stable.
The Python client supports exactly spec 48 and mirrors the bound in
`chain_client._encode_transcript_meta`.

## Problem

`num_samples` is the reward-side contribution weight, yet admission
bounded it only by `MaxSamplesPerRound` (a flat 1,000,000 ceiling) and,
when a dataset commitment exists, by `n_records`. Neither bound ties the
claim to training volume:

- `n_records` is the size of the worker's committed SHARD — a static
  property of the data it registered, not of the round it trained.
- The PoTT audit re-executes `m` selected transcript steps and checks
  each step's batch. It never recounts total samples, so a
  `num_samples` claim is only challenged where a step happens to be
  audited, and even then the check is about the batch that produced the
  step, not the aggregate figure.

A worker could therefore train a handful of tiny batches and declare
`num_samples = n_records` (or any value up to `MaxSamplesPerRound`),
inflating its contribution weight at zero audit risk — a Medium-severity
reward-inflation channel.

The one piece of evidence the chain already holds is the PoTT binding:
`transcript_meta.num_leaves` is required to equal `num_steps`, so the
committed transcript fixes the round's step count. What was missing was
a per-step sample ceiling to multiply it by.

## Options

- **(a) Verify `num_samples` inside the audit.** Make audited steps
  recount records and compare against the claim. Rejected: the reveal
  only ever discloses `m` steps' batches, so exact-sample verification
  would need a new reveal field and a new proof obligation — a wire and
  audit-semantics change far beyond the severity of the gap, and still
  only sampled.
- **(b) Derive the bound from the audit's own reveal budget.** Any round
  whose per-step batch exceeds `MAX_AUDIT_RECORDS_PER_ROUND` (256
  records) can never construct a compliant reveal, so no DEFENSIBLE
  commitment can claim more than 256 samples per step. Capping
  `num_samples` at `num_leaves × MaxBatchSizePerStep` therefore rejects
  only claims the worker could never defend under audit anyway — a
  fail-closed admission check with zero new machinery.
- **(c) Tighten to `num_leaves × budget / AuditedStepsPerRound` (= 85).**
  Rejected: the audit re-executes only `m` of `k` steps. An unaudited
  step may legitimately train on a batch as large as the whole 256-record
  budget; bounding every step by `256/3` would reject honest rounds whose
  batch size exceeds 85 yet still fit the disclosure budget on the
  audited subset. 256 is the largest per-step figure that cannot be
  ruled out by the audit design itself.
- **(d) Apply the bound to all commitments.** Rejected: without
  `transcript_meta` there is no committed step count to bound against,
  and non-`RequireTranscript` chains intentionally accept the legacy
  unauditable commitment form. `RequireTranscript` chains reject a
  missing binding earlier in the same check, so the bound effectively
  covers every auditable commitment.

## Decision

Adopt **(b)** with the whole-budget ceiling of **(c)'s** rejected
alternative kept deliberately loose: when `transcript_meta` is present,

```
num_samples <= transcript_meta.num_leaves * MaxBatchSizePerStep
```

inside `validate_transcript_meta`, after the existing
`num_leaves == num_steps` equality, using checked multiplication that
fails closed as `NumSamplesExceedsStepBudget` on overflow (unreachable at
`num_leaves <= MaxTrainSteps` = 500, but a budget that cannot be computed
must not admit). Without the binding the check is skipped entirely.

- `MaxBatchSizePerStep` is a new `#[pallet::constant]` `Get<u32>`; the
  runtime fixes it at **256**, the same figure as the Python-side
  `MAX_AUDIT_RECORDS_PER_ROUND` reveal budget.
- `VerificationContext` gains `max_batch_size_per_step`, wired from
  `T::MaxBatchSizePerStep::get()` in `submit_commitment` — verifier-only
  admission metadata, so no storage or SCALE change.
- The verifier error maps to the appended pallet error
  `NumSamplesExceedsStepBudget`; all prior error indices are unchanged.
- The Python `_encode_transcript_meta` mirror rejects
  `num_samples > num_leaves * MAX_AUDIT_RECORDS_PER_ROUND` when the
  binding is present, turning a wasted submission into an actionable
  local error; without the binding it applies no step budget, matching
  the chain.

## Consequences

- The trivially profitable "declare `n_records`, train one batch"
  inflation is closed: the claim is now bounded by the committed
  trajectory length times the largest batch that could ever be revealed.
- Honest workers are unaffected by construction. The worker declares the
  actual trained total (`LocalTrainer` sums real batch sizes), and PoTT
  rounds already refuse `AuditedStepsPerRound × batch_size > 256` at
  `begin_round`, so a compliant round sits far below
  `num_leaves × 256`.
- The bound is a conservative cap, not a proof: within
  `num_leaves × 256` a worker can still under-train relative to its
  claim. That residual is inherent to sampled audits and is recorded in
  docs/FLPOW_SECURITY.md §6; tightening it requires per-step sample
  verification (option (a)), which is a wire-format change left out of
  scope.
- No migration: no storage prefix changed, a spec-47 chain drains and
  upgrades per the existing posture, and the appended constant/error keep
  all existing indices stable.
