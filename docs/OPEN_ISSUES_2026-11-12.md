# Open issues after the 2026-11-12 math review

Current status: runtime 55 / FL 13; no deployment is claimed. Spec-53 decisions
are in [ADR 0087](adr/0087-audit-risk-fixes.md), with verifier participation
recovery in [ADR 0090](adr/0090-verifier-participation-and-base-replacement.md).
The findings below retain their
historical spec-52 evidence; the status table supersedes their old next steps.
Original decisions are in [ADR 0084](adr/0084-math-review-economic-and-statistical-boundaries.md);
the claim-by-claim check is in [MATH_REVIEW_2026-11-12](MATH_REVIEW_2026-11-12.md).
Each item says what is known, how it was established, and the proposed next step.

## Spec 53 disposition

| Finding | Status / remaining boundary |
|---|---|
| 7.2 MaxTrainSteps bypass | **Fixed (spec 53)**: absolute admission cap and task-minimum validation. |
| 7.2 no-policy selected audit locks K | **Fixed (spec 53)**: fixed-horizon timeout precedes policy and beacon prerequisites. |
| 7.2 anomaly re-audit lacks K | **Fixed (spec 53)**: atomic task-derived re-lock; insufficient collateral fails without clearing aggregation's evidence barrier; unresolved rounds abort. |
| 7.2 fractional budget / partial credit | **Fixed (spec 53)**: whole-base-reward task budgets; legacy partial escrow cannot fund full contribution credit. |
| 7.2 unclipped LOO sum | **Fixed (spec 53)**: sum clipped peer terms and subtract clipped own term. |
| 7.3 reliability stops at 9993 | **Fixed (spec 53)**: PASS rounds upward to reach 10000; FAIL rounding unchanged. |
| 7.3 upper-median comment | **Fixed (spec 53)**: comment matches `values[len/2]`; calculation unchanged. |
| 7.3 stale CollateralLifecycle.tla | **Fixed (spec 53)**: committee timeout and bounded anomaly re-audit added; TLC checks the finite abstraction, not the Rust implementation. |
| 7.1 digest-only withholding | **Open-with-launch-assumption**: open worker admission is unsafe until an availability receipt with fault attribution exists; first launch requires permissioned worker admission. |
| 3 committee collusion | **Open-with-launch-assumption**: permissioned, independently controlled verifiers; honest-committee assumption is not removed. |
| 7.2 free committee blocking | **Fixed (spec 55)**: sampled-seat accounting slashes present-digest silent members without commit rows; all-zero preserves explicit INCONCLUSIVE abstention, and base no-quorum retains evidence for a disjoint replacement until the fixed timeout. |
| 7.2 second-vote challenge | **Open-with-launch-assumption**: not a fraud proof; pools below 21 have unchallengeable verdicts, and exclusions can require more. Provision disjoint fingerprint-compatible challenge capacity. |
| 6 MAD at three workers | **Open**: assigned cohort 3 remains below robust floor 5. |
| 3 drift, declared C and lambda | **Open**: no whole-trajectory proof, measured-cost admission or attacker-derived lambda. |

Permissioning is a first-launch operational requirement, not an on-chain
admission restriction implemented by spec 53. These fixes do not establish
safe adversarial open admission or certify a deployment.

## 1. Per-commitment collateral locks a lot of honest capital

- **Known.** Each commitment reserves `K = ceil(lambda*max(C,(1-P)R)/P)` under
  `flcollat` (900 at C=0, 1500 at C=125). Unselected commitments hold K for 5
  blocks; selected ones for vote (200) plus challenge window (600) or longer.
  Mean hold is about 204 blocks.
- **Estimate (Little's law, not measured).** Steady-state lock per task per
  worker: about 18,300 / 9,200 / 3,700 at 10 / 20 / 50 blocks per round (C=0);
  about 30,600 / 15,300 / 6,100 at C=125. Same order as the 15,000 worker bond,
  multiplied by the number of concurrent tasks.
- **Bond-first encumbrance rejected (2026-11-13).** Six other slash reasons
  (ByzantineGradient, SketchMismatch, PayloadInconsistency,
  MissingSketchOpening, MalformedProof, Inactivity) deter only through the
  `flworker` bond (`rewards/src/lib.rs` slash_account_for_reason,
  `task-registry` slash_worker_bond). A busy worker's steady-state lock
  (~18,000 per task) exceeds the 15,000 bond, so slashing only the
  unencumbered remainder would make those penalties about zero. Letting them
  spill into encumbered slices instead makes penalties overlap rather than
  add. Either way the saving is capped at one bond per worker, while the lock
  grows per task.
- **Levers that scale.** Lock per task is about `K * hold / round_interval`
  with mean hold `5 + P*(vote + challenge)`. At 10 blocks/round, C=0:
  P=25%/window 600 gives 18,450; window 300 gives 11,700; P=50%/window 300
  gives 7,650; P=50%/window 100 gives 4,650. Both are security tradeoffs
  (verifier load, time to challenge) and need a decision.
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
- Present-digest INCONCLUSIVE exit: a selected worker can avoid FAIL alone,
  so the collateral bound's premise does not hold. See section 7.1.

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

## 7. Findings from the Lean formalization (2026-11-13)

A Lean 4 model of the audit economics lives in [`formal/lean/`](../formal/lean/)
(untracked; `cd formal/lean && lake build`). It was transcribed by hand from
the Rust at `22d75cf`; nothing links the two mechanically. Each item below says
how it was established: **read** means the cited code was re-read during
aggregation, **reported** means a formalization worker cited it and it was not
independently re-read, **model** means it holds in the Lean model only.

### 7.1 Digest-only withholding voids the collateral premise (read)

- **Known.** A selected worker can call `commit_audit_reveal` with any
  non-zero digest (`fl-pow/src/lib.rs:3191-3194`) and never publish the
  envelope. The reference verifier explicitly abstains on a missing reveal.
  Since spec 55 each present-digest no-quorum attempt retains K and opens a
  disjoint replacement opportunity, but the fixed request-time horizon still
  ends INCONCLUSIVE, releases K and applies no worker penalty when no committee
  can obtain the bytes. `on_audit_inconclusive` only withholds that contribution.
- **Consequence.** A worker who fabricates everything and takes this exit
  when selected expects `(1-P)*R = 75` per commitment at zero compute, for
  every K. That is positive outright and beats honest work once true cost
  exceeds `P*R = 25`. No colluding verifier is needed.
- **Why it matters.** Every positive deterrence theorem (ADR 0084's
  `P*K >= lambda*max(C,(1-P)*R)` included) assumes a selected fabrication
  ends in FAIL or a missing reveal. This exit is neither.
- **Already documented, not priced.** `THREAT_MODEL.md:139,330` and
  `PRODUCTION_READINESS.md:222` state there is no availability receipt and
  name permissioned admission as a first-launch assumption. The economic
  consequence above is not stated there or in ADR 0084.
- **Lean.** `Selection.data_withholding_beats_honest_work`,
  `Lifecycle.break_present_digest_no_quorum_exit`,
  `Collateral.break_release_path_profitable_collateralOnly`.
- **Next step.** A design decision: a signed availability receipt, a
  per-worker cap or escalating cost on present-digest inconclusives, or an
  explicit statement that open admission is unsafe until one exists.

### 7.2 Other gaps

- **`MaxTrainSteps` is not a hard cap (read / reported).** Admission rejects
  only `num_steps > max(MaxTrainSteps, task.min_train_steps)`
  (`fl-pow/src/verification.rs:97`). Reported: task creation checks only
  `min_train_steps > 0`, so a creator can raise k and shrink the audited
  fraction.
- **Anomaly re-audit never re-locks K (read; unreachable today).**
  `request_anomaly_audit` (`fl-pow/src/lib.rs:4175-4221`) has no collateral
  lock, so a not-selected commitment that is later re-audited to FAIL burns
  nothing. Gated on the MAD path, which section 6 says cannot run at three
  workers per shard.
- **No-policy task locks K forever once selected (read; reported scope).**
  `retry_audit_committee` checks `AuditPolicySnapshots` before the timeout
  branch (`fl-pow/src/lib.rs:3130-3144`). Reported: only dev and local chain
  specs lack a default policy.
- **Committee blocking was free (fixed in spec 55).** Three of seven members
  staying silent formerly forced immediate INCONCLUSIVE while avoiding the
  commit-map-only slash. Close now enumerates the sampled committee, slashes
  present-digest silent non-revealers, preserves explicit all-zero abstention,
  and retains the audit for a disjoint call-18 replacement until the fixed
  timeout. Operator independence remains open.
- **`challenge_audit_verdict` is a second vote, not a fraud proof
  (reported).** It needs 14 further verifiers, so pools under 21 have
  unchallengeable verdicts, and 5 of those 14 staying silent in both attempts
  finalizes the original verdict.
- **Under-declared cost (model).** At declared C = 125, fabrication beats
  honest work once true cost exceeds 400 on collateral alone, 775 with a
  first-offence slash. Admission also accepts C up to 125 against R = 100,
  where honest work loses money.
- **Within-tolerance drift (model).** Per-step deviation of at most
  epsilon/3 passes every audit for every selection; in an additive model the
  end state is k*epsilon/3 away, not the k*epsilon in the math review.
- **Pool shortfall and settlement order (reported).** `create_task` does not
  require the budget to be a multiple of the base reward, so the epoch pool
  can fall short and the last-settled worker bears it.
- **Alignment sign control needs one worker (reported; reproduced against
  compiled Rust).** The coordinate cap clips only the worker's own term; the
  leave-one-out sum is unclipped (`aggregation/src/alignment.rs:57,71`).
- **Entropy grinding (model).** A block author who is also a worker, choosing
  between two candidate blocks, is selected on fewer than 1/15 of outcomes.
  ADR 0053 describes the mechanism.

### 7.3 Corrections to earlier statements

- **"15-20 merged" belongs to the script (read).** `concurrency_ev.py` pays
  `(K-s)*R` for same-epoch merged failures. Settlement scales the
  worker-epoch payout by `passes/(passes+failures)`
  (`rewards/src/contribution.rs:235-248`, stats read at
  `rewards/src/lib.rs:2139-2142`). With that factor merged fabrication never
  beats abstaining. The 150-200 separate-epoch break stands, so the case for
  per-commitment collateral is unchanged.
- **The 80% slash cap is unreachable for audit failures (read).**
  `MaxSlashHistory = 16` (`runtime/src/lib.rs:1034`) bounds prior offences,
  so AuditFailure and MissingAuditReveal top out at 50%.
- **The bond is not slashed by `apply_slash` (read).** The reserved bond uses
  `Perbill` round-to-nearest (`rewards/src/lib.rs:1719-1720`); `apply_slash`
  only touches the legacy ledger.
- **Full base reward is not reachable (read).** Reliability starts at 5000
  and the update `(r*7 + target)/8` (`task-registry/src/lib.rs:2440`) has a
  floor fixed point at 9993, so a fresh worker is paid 75 per 100 and the
  ceiling is 99.96%. ADR 0084 and TOKENOMICS say neutral full-reliability
  work earns the full base.
- **`robust.rs` median is the upper median (read).** The comment at
  `aggregation/src/robust.rs:156` says lower; `values[len/2]` is upper for
  even lengths.
- **The S8 rustdoc states a strict inequality without the reward term
  (reported).** The code uses `>=` and `max(cost, reward)`; C = 125 is
  admitted only because of `>=`.
- **`CollateralLifecycle.tla` predates the committee-unavailable timeout and
  has no anomaly re-audit (reported),** so `LockedWhileUnresolved` and half of
  `ForfeitOnlyForOwnFault` do not hold of the current code.

### 7.4 What the Lean model does establish

Under the assumption that a selected fabrication ends in FAIL:
`commitment_collateral` returns the least sufficient K with no rounding
exploit; full fabrication is strictly worse than honest work for any number
of concurrent commitments and any correlation between audit draws; skipping
j of k steps is never better than full fabrication; a missed reveal and a
failed audit cost the same; collateral settles exactly once; payouts never
exceed the pool. Cryptography, Aura/GRANDPA safety, epsilon calibration and
real training dynamics are outside the model.

## Evidence

- [`formal/lean/`](../formal/lean/): Lean 4.35, core only. Seven files, one
  per slice; see its README.

Copied to [`docs/evidence/2026-11-12/`](evidence/2026-11-12/):

- `concurrency_ev.py`: break-even under the shared bond. Run `python3 concurrency_ev.py`.
- `with_collateral.py`: same with collateral. Run `python3 with_collateral.py concurrency_ev.py`.
- `AuditLifecycle.tla` with `spec51.cfg` / `spec52.cfg`: the missing-reveal
  penalty breaks "silence not cheaper" under spec 51 and holds under spec 52.
- `CollateralLifecycle.tla` with `collateral.cfg`: collateral exit paths,
  10 invariants hold.
- `view*.mjs`: chart labels for the pstack statechart tool.
