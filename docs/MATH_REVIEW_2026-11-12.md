# Mathematical review verification — 2026-11-12

The supplied review was checked against origin/main 04cfd3c (spec 51 / FL12).
Changes are specified in [ADR 0070](adr/0070-math-review-economic-and-statistical-boundaries.md).

| Claim | Verification and disposition |
|---|---|
| Missing reveal is cheaper than a failed audit | Confirmed. Shared offence schedule added, preserving INCONCLUSIVE. Actual old failure escalation was 10%, 12.5%, 15%, … capped at 80%, not 10/25/50/100%. |
| S8 ignores unearned rewards | Confirmed. Admission includes `(1-P)*R`, wired to actual base payout, with fail-closed overflow. Runtime B=15000 already covers R=100 at lambda=3; the omission was an unenforced invariant, not proof of profitable exploitation at these constants. |
| Shared bond under concurrent commitments (follow-up) | Confirmed. Loss is capped by the bond while gains scale with outstanding commitments; same-epoch failures across tasks settle as one slash. Break-even about 15–20 commitments (merged) or 150–200 (separate). Fixed with per-commitment collateral K = ceil(lambda*max(C,(1-P)R)/P), forfeited only on its own FAIL or missing reveal; best cheating advantage is negative for all N up to 1000 under the same schedule. |
| Neutral quality is 6250 and pool residue burns | Confirmed for full reliability. Neutral performance now pays 100% before reliability/audit discounts. Intentional discounts and rounding still burn; no claim that all escrow is refunded. |
| Reason-specific reputation penalties unused | False in production: slash_account_for_reason already invokes reputation_penalty. Helper left unchanged. Actual AuditFailure penalty is 2000. |
| Dead Shapley helper has quadratic scalar utility | Incorrect formula. The opt-in API uses square-root coalition resources and a mean-quality term, and has callers/tests. It is not used by live settlement; retained rather than deleting an API on a false premise. |
| Alignment can reward magnitude inflation | Confirmed heuristic weakness. Own-norm normalization with a cohort magnitude floor added; mixed-direction uniform inflation regression added. Not a proof against adaptive poisoning. |
| 3/5 collusion can exclude honest workers | MAD can mislabel honest peers; the 3/5 example cannot pass the existing four-survivor quorum, so guaranteed fold/leakage was overstated. Statistical labels now request whole-cohort audits and never authorize individual mask recovery or punishment. Unverifiable rounds abort. Floors remain 3/5; no Sybil identity proof is invented. |
| Sparse poisoning always passes | Overstated: sampled outlier count is random, not always its population proportion. Some attacks pass, including bounded deviations. A sampled sketch does not upper-bound the impact of unseen coordinates without independent full-vector constraints. Residual risk, not fixed by changing a budget constant. |
| Per-step epsilon allows cumulative drift | Confirmed as a limitation. k*epsilon is attainable for suitable dynamics but is not a general upper bound; model/optimizer dynamics may amplify it. Full skeleton continuity authenticates transitions, not their correctness. FL13 adds a continuous three-step window without resetting parameter/optimizer state; the same epsilon covers all prefixes. Five authenticated openings retain the original three uniform anchors. This detects local accumulation, not every whole-trajectory attack. |
| Initial-state calibration certifies later checkpoints | It does not. Existing finalization already requires explicit checkpoint-lifecycle scope attestation and a precommitted epsilon ceiling. Added warmed/scaled campaigns and exact model/optimizer checkpoint loading with SHA-256 regime binding. Real late-training cross-host coverage still requires an actual campaign. |
| Hypergeometric detection formula | Valid for a fixed set of detectably invalid steps and uniform sampling without replacement, conditional on an effective honest audit. It does not cover within-tolerance manipulations or compromised committees. |
| Update binding bound is tight and universally zero-FP | Quantization triangle bound is useful; tightness and zero-FP require the precise rounding, clipping and arithmetic assumptions. Merkle binding only authenticates sampled openings. |
| AdamW derivative is finite at zero | Incorrect: for f(v)=1/(sqrt(v)+a), f'(v)=-1/(2*sqrt(v)*(sqrt(v)+a)^2) diverges as v approaches zero. Current supported successor metric remains restricted; no unsupported AdamW acceptance added. |
| Integer sketch and mask arithmetic | Mod-ring identities hold, but fixed-point fractional bits are not a signed amplitude bound: 24 fractional bits alone does not imply abs(x)<=2^23. Center lifting needs an actual aggregate range bound; no invented 32-bit safety margin. |
| GF(256) Shamir limit / dropout tradeoff | Nonzero abscissae limit n to 255. Privacy/availability depends on configured threshold and survivors; not a defect solved by reducing the threshold without a threat-model change. |
| RDP formula is the tight Balle conversion | The pasted formulas are not algebraically equivalent. The implementation uses a conservative conversion; omitting the additional negative log(alpha)/(alpha-1) term is looser, not evidence of an underestimated budget. |
| T1 disclosure lies outside update DP | Confirmed and already scoped in privacy docs. Raw records disclosed to auditors cannot acquire finite end-to-end DP merely because a model-update accountant exists. T2/T3 are not implemented as replacements here. |

## Validation

The original 17 failing regressions now pass (403-test targeted run): failures
were stale 3-step expectations, old calibration schema fixtures, raw-record
capacity boundaries and an outdated generated manifest. Validation was not
weakened: the five-step disclosure boundary is 51/52 records per batch, old
schema evidence is rejected, and an over-runtime policy remains invalid.

Final local verification (macOS ARM64, Python 3.13; no deployed upgrade):

- `SKIP_WASM_BUILD=1 cargo test --workspace`: **581 passed** (native, not WASM).
- `SKIP_WASM_BUILD=1 cargo clippy --workspace -- -D warnings`: passed.
- Python FL regression suite: **1915 passed, 2 skipped**, excluding
  `test_compute*`, `test_e2e.py`, and `test_ipfs_client.py`.
- The broader earlier Python attempt reached 594 passes and 8 failures in
  unchanged compute HTTPS fixtures (Python 3.13 rejects missing Authority Key
  Identifier), then was stopped at a hanging compute remote-service test.
  This change does not weaken TLS or claim the entire compute suite passes.
- Rust formatting, protocol manifest, generated-doc consistency, production
  genesis structure (explicit seed allowance), critical Python lint, shell
  syntax and `git diff --check`: passed.
- New tests cover delayed/idempotent anomaly audits, full-cohort PASS gating,
  no leader penalty on unavailable evidence/delivery timeout, aborted-epoch
  settlement exclusion, no statistical mask recovery, actual honest continuous
  replay, accumulated-drift rejection, branch-overflow abstention and trained
  model/optimizer checkpoint replay/binding.

The checked-in genesis still has seed calibration fingerprints and no eligible
matching audit committee. Structural acceptance with `--allow-seed-audit-policy`
is NOT production calibration approval. New cross-host checkpoint coverage,
production epsilon approval and actual WASM/network acceptance remain unrun.

Native tests and local synthetic/checkpoint replays are not hardware-fleet
acceptance or a deployed upgrade. Majority-controlled audit committees,
unseen-coordinate poisoning, unselected trajectory drift and T1 raw-record
privacy remain explicit threat-model limitations.
