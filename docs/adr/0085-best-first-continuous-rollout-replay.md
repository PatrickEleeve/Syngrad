# ADR 0085 — Best-first continuous rollout replay

Status: implemented; final-fingerprint B4 fleet validation remains required.

## Problem and invariant

The three-step continuous window carries actual parameters and optimizer
state forward and compares every prefix against one epsilon. Infrastructure
failure and incomplete near-tie search are INCONCLUSIVE, never worker FAIL;
unknown is never PASS. Workers may fabricate or skip training, so a replay
must still be a genuine execution, not a fit to claimed intermediate states.

The local single-machine oneDNN-on worker vs portable auditor emulation in
`experiments/replay_overflow/` produced 21/40 inconclusive rounds: 14 exceeded
the 64-path breadth-first cap and 7 raised per-step tie overflow during rollout.
Ten independent-step overflows were rescued by guided candidates. Maximum
measured drift was 1.19e-7; no positive-pool winner flips were captured. An
identical-path control overflowed with zero drift. These are local synthetic
measurements, **not fleet evidence**, Intel/AMD acceptance, or a B4 calibration.

## Decision

Use a deterministic best-first bottleneck search. A node contains depth,
parameters, optimizer state, and the maximum combined deviation seen so far.
The priority is this running maximum, then insertion order. Expand a node
with one candidate-recomputation call for the next step, never resetting to a
worker's claimed intermediate state. Drop bit-identical sibling parameter
and optimizer states before enqueueing (signed zero remains distinct).

`MAX_ROLLOUT_EXPANSIONS=64` limits replay calls, not frontier paths. The outcome
reports deviation, whether any expanded node used guided candidates,
expansions, and candidate replays before sibling deduplication. Candidate
replays are not a count of every internal backend operation or auxiliary
forward pass. Exhaustion and unsupported/invalid replay still raise and
become INCONCLUSIVE. Per-step caps and guided search are unchanged.

When `TieOverflowError` contains guided candidates, expand those genuine
executions and mark the search guided. Without candidates, propagate it.
Calibration supplies no epsilon and records the resulting exact search value,
guided flag and work counters as a measurement, like independent-step guided
replay. With guided branches the minimum is over the explored candidate tree,
not necessarily the minimum over all honest branches.

The auditor supplies epsilon. If the frontier minimum exceeds epsilon, it
may return that lower bound early. A completed match at or below epsilon is
accepted; above epsilon is a rollout mismatch only for an unguided search.
Above epsilon with any guided expansion is NOT_REEXECUTABLE (soft), since a
guided search can miss the honest branch. Independent per-step and proof
checks run first and still reject skipped/fabricated training.

## Security and exactness

Running maximum is monotone along every path. The first terminal node popped
is therefore the minimum of the full prefix-max metric when candidates are
exhaustive, exactly matching unbounded enumeration. A smaller hidden terminal
would require an ancestor with no larger priority, which would have been
expanded first. Likewise a frontier minimum above epsilon excludes all
remaining exhaustive paths at or below epsilon. Guided omissions invalidate
that exclusion for guilt, hence the conservative soft outcome. A guided
match remains a genuine complete execution, sufficient to establish existence.
Sibling deduplication removes identical successor execution states only and
cannot remove a better continuation. Budgets never manufacture a match.

## Rejected alternatives

* Raising the path cap: retains exponential breadth-first work and memory.
* Widening epsilon: weakens detection without resolving resource exhaustion.
* Sampling paths: a miss cannot establish worker guilt and is not exact.
* Treating overflow as PASS: unknown is never evidence of execution.

## Limits and compatibility

The expansion bound is finite, not a guarantee that every honest window fits.
The frontier and individual per-step candidate search still consume memory
and CPU; no global state deduplication or new per-step search is introduced.
Guided measured tails may still prevent calibration acceptance. Replays on
real heterogeneous hosts and production checkpoint regimes remain necessary.

`step_reexec.py` and `transcript_audit.py` are fingerprinted runtime sources.
Changing the latter changes `modelRuntimeFingerprint` even though the former
is unchanged. Regenerate declarations and run B4 on the **final fingerprint**;
old evidence cannot authorize it. There is no runtime version, SCALE/storage,
wire-format, signature domain, or FL_PROTOCOL_VERSION change.
