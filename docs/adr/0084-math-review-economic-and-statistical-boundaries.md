# ADR 0084 — Economic and statistical review corrections

Status: implemented candidate; deployment and fleet validation are not performed.
Baseline: origin/main `04cfd3c`, runtime 51 / FL protocol 12.
Candidate: runtime 52 / FL protocol 13.

## Invariant and threat model

An attributable missing audit reveal must not offer a cheaper offence schedule
than submitting a failing reveal. Infrastructure uncertainty remains INCONCLUSIVE.
Task admission prices both saved compute and an unearned funded reward. Reward
allocation stays worker-local, batch-order independent and bounded by its base
funding. Coordinate alignment must not turn mixed-direction work into perfect
agreement merely because the worker increases its magnitude.

## Decisions

- Append `MissingAuditReveal` to SlashReason, preserving all previous SCALE
  indices. Use the same base (1000 bps), increment (250 bps per prior offence),
  cap (8000 bps), reputation penalty (2000) and shared SlashCount as AuditFailure.
  The observer applies the sanction immediately. The verdict stays INCONCLUSIVE,
  with no fabricated failed-audit stats. A present digest and missing quorum
  does not invoke this handler. Isolated observers retain a 1000-bps bond fallback.
- Admission checks `P*f*B >= lambda*max(C,(1-P)*R)`, using checked integer
  arithmetic and the runtime's actual BaseRewardPerCommitment type for R.
  Unpriced development tasks retain their explicit genesis bypass. This is a
  per-commitment, full-fabrication bound, not a proof against partial cheating,
  concurrent liabilities, or dishonest cost declarations.
- Live quality has a neutral performance factor of 10000, rather than dividing
  by the maximum hypothetical performance factor 16000. Let d be loss change
  clipped to [-M,M], a alignment clipped to [-10000,10000]. The performance factor
  is `clamp(10000 - abs(d)*s*6000/(M*10000),2500,10000)`, with s = 10000-a for
  nonnegative d and 10000+a otherwise. Multiply by the existing audit-pass and
  reliability factors. Thus neutral/full-reliability work earns the full funded
  base, useful but poorly aligned work is discounted, and harmful aligned work
  is discounted. No unfunded positive bonus or batch-dependent pro-rata rule.
  Intentional discounts, failed work and residual rounding still follow the
  existing explicit burn policy; this does not refund all unused task funding.
- Alignment uses raw signed agreement divided by `max(own clipped L1 norm,
  cohort median clipped L1 norm,1)`. The cohort floor preserves the tiny-update
  discount; the own norm prevents a typical mixed-direction update buying full
  marks by uniform amplification. This remains a heuristic, not training proof.
- Statistical anomalies trigger audits of the ENTIRE frozen cohort, not just
  the flagged minority. `RoundAuditPending` holds the round in SeedFinalized;
  no proposal or mask plan is authorized. Only final PASS for every member
  (after challenges) opens the gate. Any final FAIL or expiry closes the round
  without retrying the same suspect cohort. Existing evidence-based audit
  sanctions remain; MAD itself causes no individual exclusion or penalty.
  `AbortedAuditEpochs` makes reward settlement abstain even when closing the
  round releases the epoch barrier. A leader is not slashed for this wait or
  a subsequent delivery timeout. A retained false pending-map entry marks a
  completed evidence gate until the next attempt clears it.
  Runtime admission/scoring floors remain 3/5 and capacities remain 64.
  Unscored small cohorts remain explicitly unscored, not evidence of honesty.
- Protocol 13 preserves the original three uniform anchors and adds up to two
  openings to guarantee a contiguous three-step window (five distinct steps).
  Replay propagates actual parameter AND optimizer states through that window,
  compares every prefix against one calibrated epsilon, and caps branching at
  64 replay expansions via best-first search (superseding the original 64-path
  cap; [ADR 0085](0085-best-first-continuous-rollout-replay.md)). Unsupported
  replay/budget exhaustion is INCONCLUSIVE. Calibration
  uses the identical whole-window metric. The 256-record cap remains; five
  batches of 51 fit, five of 52 do not. Golden vectors cover Rust and Python.
- Calibration can warm up synthetic training and scale trainable initial
  parameters. State regimes are hashed into bundles, reports, frozen candidates
  and manifests; a candidate cannot validate a different regime. These are
  separate campaigns, not silently pooled environment strata. Real checkpoint
  lifecycle coverage still needs operator evidence. Kernel fingerprints do not
  substitute for checkpoint coverage.
- Keep the reputation helper unchanged: production already uses reason-specific
  penalties. Keep the opt-in contribution_weights API: the review's quadratic
  utility is not its code. These were false-positive repair targets.
- `--checkpoint` loads a weights-only model AND optimizer snapshot, validates
  finite state and binds its exact SHA-256 into the state regime. Calibration
  and held-out validation cannot silently use different snapshots/regimes.
  Reports, frozen epsilon candidates and manifests use schema 2; old evidence
  cannot certify the new replay predicate. Policy candidate wire schema stays 1.

- Per-commitment collateral closes the concurrent-liability gap. The shared
  worker bond is slashed by percentage of what remains, and same-epoch audit
  failures across tasks settle as one slash, so total loss is capped by the
  bond while gains grow with the number of outstanding commitments. With the
  runtime schedule (10% + 2.5% per offence, cap 80%, B=15000, R=100, P=25%,
  lambda=3) full fabrication became profitable from about 15–20 concurrent
  commitments when failures merge, and 150–200 when they do not. Each
  admitted commitment now reserves its own
  `K = ceil(lambda * max(C, (1-P)*R) / P)` under `flcollat`, keyed by the
  audit key. Its own final FAIL or missing reveal forfeits (burns) K; not
  selected, final PASS and present-digest INCONCLUSIVE release it. No other
  commitment's penalty can reach it, so `P*K >= lambda*max(C,(1-P)*R)` holds
  per commitment for any concurrency. A selection that finds no audit slot
  releases K but withholds that contribution, so escaping the audit never
  earns the unaudited reward. Bond-percentage slashes still apply on top.
  Honest workers lock `K` per outstanding commitment: about 900 at C=0, held
  for about 5 blocks when not selected, and through vote and challenge
  (about 800+ blocks) when selected.

## Rejected shortcuts and remaining work

Raising cohort size is not Sybil resistance; stake/reputation does not prove
independent organizations. No external identity authority is introduced here.
A three-step window prevents resetting the tolerance at each step WITHIN the
sampled window. It is not a full-trajectory bound: unselected windows, bounded
perturbations, unstable dynamics and dishonest data can still evade detection.
The original three uniform anchors retain their conditional detection bound;
the five correlated openings must NOT be advertised as five uniform probes.
No epsilon is production-approved without new hardware/state coverage evidence.

Sparse poisoning, majority collusion, non-stationary checkpoint coverage and T1
raw-record disclosure remain explicit security limitations. T1 is not end-to-end
DP; adding noise to updates cannot erase a raw-record disclosure to a committee.

## Compatibility and rollout

Upgrade runtime and Python daemons together (spec 52 / FL 13). Five-step
selection and RoundContext bindings change; retained audit-envelope subprotocol
8 is distinct and unchanged. SlashReason appends index 7. Additive
RoundAuditPending and AbortedAuditEpochs storage retain existing SCALE layouts.
Drain all FL audits, contributions and aggregation rounds before upgrade, or
reset the development network; never change outstanding audit obligations.
No migration, deployment or reset was performed. Regenerate runtime-source
fingerprints and repeat cross-host calibration before production use. Weights
are conservative estimates, not measured production benchmarks.

The chain evidence budget is 1600 blocks. Shorter local worker/aggregator
watchdogs may conservatively abandon delivery before final evidence arrives;
that round must not settle or charge a leader for the audit-induced timeout.
Workers continue publishing selected audit reveals while waiting for the seed.
An operator seeking same-round continuation must configure delivery retention
and timeouts to cover the audit/challenge lifecycle. Safety does not depend on
an indefinite data-plane wait.


Follow-up review: terminal INCONCLUSIVE audits retain `InconclusiveAuditKeys`
until the owning verified commitment is pruned. Statistical requests cannot
resurrect an immutable audit scope with a new beacon. Every terminal close
following the evidence gate marks the task epoch non-payable, including a bad
leader proposal; independent leader misconduct remains punishable without
framing workers. The calibration reporter clears numeric deviations on an
inconclusive rollout and records the exact checkpoint regime in local reports.
These remain part of the unreleased spec52 / FL13 candidate and require the
same drain/reset upgrade discipline.
