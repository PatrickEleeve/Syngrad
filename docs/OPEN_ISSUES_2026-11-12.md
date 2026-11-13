# Open issues after the 2026-11-12 math review

Context: runtime 52 / FL 13 candidate on `fix/math-audit-findings`, uncommitted
and undeployed. Decisions are in [ADR 0070](adr/0070-math-review-economic-and-statistical-boundaries.md);
the claim-by-claim check is in [MATH_REVIEW_2026-11-12](MATH_REVIEW_2026-11-12.md).
Each item says what is known, how it was established, and the proposed next step.

## 1. Per-commitment collateral locks a lot of honest capital

- **Known.** Each commitment reserves `K = ceil(lambda*max(C,(1-P)R)/P)` under
  `flcollat` (900 at C=0, 1500 at C=125). Unselected commitments hold K for 5
  blocks; selected ones for vote (200) plus challenge window (600) or longer.
  Mean hold is about 204 blocks.
- **Estimate (Little's law, not measured).** Steady-state lock per task per
  worker: about 18,300 / 9,200 / 3,700 at 10 / 20 / 50 blocks per round (C=0);
  about 30,600 / 15,300 / 6,100 at C=125. Same order as the 15,000 worker bond,
  multiplied by the number of concurrent tasks.
- **Proposed fix.** Encumber the existing worker bond first and spill to free
  balance only beyond it. An encumbered slice is forfeited only by its own
  commitment's FAIL or missing reveal; bond-percentage slashes apply only to the
  unencumbered remainder, so no other penalty can consume it. Deterrence still
  comes entirely from per-commitment K. Alternatives with security tradeoffs:
  shorter challenge window, higher P.
- **Before production.** Measure real round cadence and compute the average
  lock per task.

## 2. Committee-unavailable lock — corrected in follow-up

- **Initial finding.** A selected audit with too few verifiers could wait in
  "selected, no committee" without a deadline, keeping collateral reserved.
- **Follow-up implemented.** `retry_audit_committee` closes after the fixed
  request-time entropy + vote + challenge horizon: non-attributable
  INCONCLUSIVE, release K, withhold contribution, no penalty. A signed crank
  remains necessary. See [follow-up evidence](MATH_REVIEW_FOLLOWUP_2026-11-12.md).

## 3. Game-theoretic gaps that remain open

Per-commitment collateral closes concurrent liability for **full fabrication
only**. Still open:

- Within-epsilon drift: per-step deviations under the audit tolerance are not
  detected; the three-step window bounds local accumulation, not the whole
  trajectory.
- Self-declared round cost C: the task creator declares it; nothing measures it.
- lambda = 3 is a convention, not derived from an attacker model.
- Committee collusion: detection bounds assume an honest audit committee.

## 4. Verification not yet done for the collateral change

- Follow-up built the real WASM/runtime and node and verified spec52 finality
  on a temporary development chain; this is not a production upgrade.
- `scripts/three_daemon_smoke.sh` end-to-end not run.
- New weights are conservative hand estimates, not benchmarks.
- The Python worker surfaces `InsufficientCommitmentCollateral` only as a
  generic `ExtrinsicFailed`; no user-facing message.

## 5. Earlier test failure during concurrent fixture edits

`a_present_digest_with_no_quorum_stays_a_pure_inconclusive` (fl-pow) failed
once when four pallet crates ran together, then passed 1 standalone and 4 full
suite runs. The follow-up fixture now initializes its task explicitly. These runs overlapped
fixture edits, so they do not establish an independently reproducible flake. Panic was `TaskRegistry::tasks(0).expect("task stored")` at
`chain/pallets/fl-pow/src/tests.rs:1870`.

## 6. Smaller observations from the review

- CLAUDE.md is stale: it says dev uses manual-seal (none exists), that compose
  runs "4 validators + 10 workers" (default is 1+1+1), and that audits
  re-execute 3 steps (now 5, of which only 3 are uniform anchors).
- `derive_round_seed` binds beacon, task, epoch and shard, not the worker key.
  Batch selection differs across workers only through their own `data_root`.
- With `MinRobustCohort = 5` and exactly 3 workers per shard, MAD scoring never
  runs at current constants, so the cohort-wide anomaly audit path is
  unreachable.
- The release path (v0.5.0 binaries and images) is unpublished; a fresh clone
  must build from source.

## Evidence

Copied to [`docs/evidence/2026-11-12/`](evidence/2026-11-12/):

- `concurrency_ev.py`: break-even under the shared bond. Run `python3 concurrency_ev.py`.
- `with_collateral.py`: same with collateral. Run `python3 with_collateral.py concurrency_ev.py`.
- `AuditLifecycle.tla` with `spec51.cfg` / `spec52.cfg`: the missing-reveal
  penalty breaks "silence not cheaper" under spec 51 and holds under spec 52.
- `CollateralLifecycle.tla` with `collateral.cfg`: collateral exit paths,
  11 invariants hold.
- `view*.mjs`: chart labels for the pstack statechart tool.
