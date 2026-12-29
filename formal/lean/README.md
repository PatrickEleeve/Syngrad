# FLChain FL-PoW economics in Lean 4

The current entry points model runtime spec 54 and FL protocol 13
(runtime sources at `b4a5dee`). Some unchanged arithmetic and the proof
history cite the original spec 52 revision. The `Spec52/` namespace
keeps the earlier lifecycle and alignment counterexamples separate.
The current modules reuse the common voting, challenge and scoring primitives.

This is not a proof that the protocol is unbreakable. Each file proves what
holds under named assumptions and proves concrete counterexamples (`break_*`
theorems and others listed in each file's header) where a property fails.
Cryptography (VRF, hashes), GRANDPA/Aura safety, the audit tolerance
calibration and real training dynamics are outside the model.

## Check

```bash
cd formal/lean
lake build        # Lean 4.35.0, core only, no Mathlib; about 30 s
```

The build prints one `#print axioms` line per headline theorem. Only
`propext`, `Classical.choice` and `Quot.sound` appear. There is no `sorry`,
`axiom` or `native_decide`.

## Files

| File | Covers |
|---|---|
| `Params.lean` | Runtime constants shared by the other files |
| `Collateral.lean` | `commitment_collateral`, the admission inequality, full-fabrication deterrence for any concurrency |
| `Slashing.lean` | `apply_slash`, the bond slash, missing-reveal parity, the shared-bond break |
| `Detection.lean` | `audit_step_indices`, evasion probability, partial cheating, within-tolerance drift |
| `Rewards.lean` | `quality_factor_bps`, payout caps, pool conservation, settlement order |
| `Lifecycle.lean` | Audit and collateral state machine; mirrors the TLA+ invariants in `docs/evidence/2026-11-12/` |
| `Alignment.lean` | `alignment_bps` and the robust outlier statistic |
| `Selection.lean` | Audit selection arithmetic, entropy grinding, committee capture and challenge |
| `AuditScale.lean` | Design study, not current runtime: a sampled element-level trace audit whose cost does not grow with group size; detection bounds derived from an explicit sampling model, deterrence under the unchanged collateral rule with the savings bound derived from an explicit cost model (and a counterexample when its tensor premise fails), bounds on shifts inside the tolerance, conditional floating-point error bounds under the stated arithmetic assumptions, Merkle binding (also for whole optimizer-state trajectories), two-sided tolerances for checks against committed softmax statistics, and trillion-parameter traffic arithmetic for four trace layouts |
| `MoE.lean` | Proposed distributed path-MoE design: expert-group non-interference, per-group collateral, routing-check margin rule, reward split dust, epoch-barrier liveness, audit traffic and trillion-scale arithmetic; corrected rules for routing (2ε margin), per-group bond threshold (pool servability, forced-release counterexample) and epoch deadline release (multi-epoch carry, batched crank) and its stall penalty (ADR 0090) |
| `Improvements.lean` | Design study, not current runtime: lazy trace commitment (commit per-step gradients, build the audited step's trace after the step draw; coordinate-local derived state; site draw requires fresh randomness after the root), `c` rounds of sites with detection `1 - 2^-c` and the matching collateral margin, counterfactual pay-on-release for delivered commitments (release-independent payoffs, lower reward floor, fabrication still loses), aggregate collateral for batched commitments, paid committee checks with planted sites, and the hashing arithmetic |

The Python checks in `fl/tests/test_spec54_math.py` compare the 13 shared
constants with runtime sources, exercise all 451 supported step counts,
and check the ideal sampling distribution on small exhaustive domains.
They also check economic assumptions and the zero-failure sample size.
Source checks detect drift in selected expressions. Changes to the Rust
implementation still need review against the model.

## Spec 54 scope

* The reliability update rounds a successful increment up. From the initial
  reliability, 53 consecutive successes can reach full quality. Funding
  requires the complete base amount.
* Alignment uses the clipped cohort in both the aggregate and the subtraction.
  The equivalence result assumes a fixed cap. Changing the median can change it.
* Committee timeout, reserve rollback, and halt/resume proofs are conditional
  on the stated inputs. The model treats the operator gate as given.
  It does not prove governance, real-world identity independence or liveness.

From the repository root, run `bash scripts/check_audit_models.sh` with
Java and curl. For offline runs, set `TLA2TOOLS_JAR` to a local copy of
the pinned jar. Both paths verify its SHA-256. TLC checks the two spec 52
baselines and `formal/tla/Spec54.tla`. The last model covers one commitment,
a bounded challenge history, one possible re-audit and one FL liability.
The halt property allows audits to continue while the payout state is frozen.
The model checks safety and timeout availability, without assuming a fair
scheduler. State counts are specific to the supplied configurations.
