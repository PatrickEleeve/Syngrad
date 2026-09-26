# ADR 0042: Check PoTT trajectory continuity with a hash-only reveal skeleton

## Status

Accepted for the off-chain transcript opening only. Runtime `spec_version`
stays 39, `FL_PROTOCOL_VERSION` stays 6, and the transcript leaf format,
`transcript_root`, `training_commitment`, SCALE layouts, call indices, the
V5 audit envelope schema and every signature/proof domain are unchanged.

## Current invariant

A PoTT audit PASS means every chain-selected step was re-executed within the
policy ε, and every revealed state/record opens against the committed roots.
It was *read* as "the committed trajectory is one continuous run of real
training that was spot-checked", but the auditor never checked continuity.

## Threat model

The honest `TranscriptRecorder` refuses a step whose `state_before` differs
from the previous `state_after`. A malicious worker does not have to use it:
it can build the leaves and the Merkle tree itself. The local audit campaign
(`reports/audit_campaign_v1`) exhibited two such counterexamples against the
`aeb4faa` baseline. Leaf 1 was forged either from a perturbed `θ_0` or from a
reset optimizer, then genuinely re-executed and committed. The auditor
returned PASS with deviation 0, even when steps `[0, 1, 2]` were all audited.
Each revealed leaf is individually correct, and nothing compares one leaf's
output with the next leaf's input.

A splice matters because it decouples the committed trajectory from real
work. A worker can commit individually valid transitions from states it never
reached, for example many cheap one-step transitions from `θ_0`. Then every
probe passes while the claimed run never happened.

## Decision

1. The worker's transcript opening becomes **reveal v2**
   (`pott.AUDIT_REVEAL_VERSION = 2`). Besides the `m` audited steps it carries
   `trajectory`: for every one of the `k` committed leaves, in order, the four
   fields `transcript_leaf` hashes — `state_before`, `optimizer_before` and
   `state_after` digests (hex) and the integer `grad_norm_quantized`.
2. The worker builds the skeleton from its retained per-step hashes and
   refuses to answer (`LookupError`) if they do not rebuild its own committed
   leaves, before any record is placed in the reveal.
3. The auditor, after the chain binding (`data_root`, `training_commitment`,
   `transcript_root`) resolves and matches:
   * rebuilds all `k` leaves from the skeleton and requires their Merkle root
     to equal the committed `transcript_root` (else
     `trajectory_root_mismatch`, FAIL). The chain's `num_leaves` fixes the
     length, which also removes the odd-level duplicate-leaf ambiguity;
   * requires step 0 to start at `model_root` and `state_before` of step
     `i+1` to equal `state_after` of step `i` for **every** `i` (else
     `trajectory_discontinuity`, FAIL);
   * treats a malformed skeleton (wrong length, non-hex, non-32-byte digest,
     non-integer or negative norm, missing field) as `malformed_reveal`
     (FAIL). The skeleton is worker-authored evidence.
   Findings accumulate, so the per-step checks still report which audited
   steps were also wrong.
4. A reveal **without** a skeleton (a pre-v2 worker on the same FL protocol)
   yields `trajectory_unavailable`. That finding is soft: alone it produces
   INCONCLUSIVE, never PASS and never FAIL. Any hard finding from checks 0–4
   still makes the verdict FAIL.
5. The reveal's own `task_id`/`epoch`/`shard_index` labels must equal the
   audited scope (`reveal_context_mismatch`, FAIL). A v2 reveal must carry
   all three labels. The check runs only after the chain binding matched. A
   verifier that scoped its query to the wrong round therefore abstains
   (INCONCLUSIVE) before reaching it, and a verifier mistake cannot become a
   worker FAIL.

## Why this is sufficient for parameter continuity

Each leaf commits to its index, so skeleton entries cannot be reordered. With
the leaf count fixed by the chain, a skeleton that rebuilds
`transcript_root` is (under SHA-256 collision resistance) exactly the committed
sequence of leaf preimages. Hash equality at every boundary then means the
committed parameter trajectory is one chain from `model_root`. Re-execution
remains the probabilistic part: each committed transition is still only
*spot-checked*, with the unchanged evasion bound `((k−j)/k)^m`. The difference
is that a worker can no longer make a transition cheap by choosing where it
starts.

## Rejected alternatives

* **Compare adjacent steps only when both are audited.** This closes nothing
  under ordinary `m = 3` sampling of `k = 50–500` steps, because
  non-adjacent probes leave every other boundary unconstrained.
* **Change the leaf to chain the previous leaf hash.** A hash chain has the
  same effect but changes `transcript_root`, the on-chain meaning of every
  committed transcript and the Rust twin. That needs a protocol/spec bump and
  a testnet reset for a property the skeleton gives without either.
* **Reveal every state vector.** This costs `O(k·|θ|)` bytes and discloses far
  more than digests.
* **Hard-FAIL a reveal without a skeleton now.** Pre-v2 workers on protocol 6
  would be slashed for running older software. INCONCLUSIVE withholds the
  contribution without inventing guilt. A future protocol bump should make
  the skeleton mandatory.

## Cost and disclosure

The skeleton is `k` entries of three 32-byte digests plus one integer, about
130 KB of JSON at `k = 500`, well inside the audit transport caps. The auditor
does `k` leaf hashes and one Merkle root, which is negligible next to one
re-executed step. The committee additionally learns the per-step clipped
gradient-norm integers. These were already committed inside the leaves, and
the committee already receives up to 256 raw records per audited round under
T1. No state vector or record is added.

## Residual gaps (not closed here)

* **Optimizer-state continuity.** A leaf commits to `optimizer_before`, not
  `optimizer_after`. A worker can reset optimizer state while keeping the
  parameter chain continuous. Such a round still performs every step, so it
  is a training-quality deviation rather than skipped work. Binding it
  requires a tolerance for optimizer buffers that the audit policy does not
  carry yet.
* **Cross-epoch replay** (`replay_new_epoch`). The round seed is derived from
  a worker-observed "current" beacon that the auditor cannot recompute, so an
  old transcript can be recommitted in a new epoch. Closing this needs a
  chain-pinned training beacon, which is a protocol change.
* **Final state ↔ submitted update** (`final_update_mismatch`). Nothing yet
  relates the last `state_after` to the round's payload root.
* **Chain-level evidence.** The closure conditions in
  `docs/research/audit_binding_followup.md` also include real admission, the
  authenticated V5 envelope path and dev-chain final state. This ADR supplies
  the code-level regression only.

## Tests

* `fl/tests/test_transcript_audit.py`: a self-consistent splice fails with
  both boundary discontinuities whether the forged step is sampled, adjacent
  or far away (`[0,1,2]`, `[1,2,3]`, `[0,2,3]`, `[3]`). With the continuity
  check disabled, the same forgery returns PASS with deviation 0. Further
  tests cover v1 reveals (INCONCLUSIVE; still FAIL on a v1-visible fault),
  root mismatch, seven malformed-skeleton shapes and mislabelled scope.
* `fl/tests/test_pott_session.py`: the skeleton rebuilds the root and is
  continuous; a worker whose hashes disagree with its leaves refuses to reveal.
* `experiments/audit_campaign/test_campaign.py`: the campaign's splice
  (parameter and optimizer forgery, adjacent and gapped sampling) and
  mislabelled-reveal contracts now pass. Replay and final-update remain strict
  xfails. The archived L0 results are not re-graded.
