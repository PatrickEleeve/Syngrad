# FLChain FL-PoW economics in Lean 4

Machine-checked statements about the FL-PoW audit layer's arithmetic and
incentives, transcribed from the Rust at commit `22d75cf` (runtime spec 52 /
FL protocol 13). Each definition cites the `path:line` it mirrors.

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

If the Rust changes, the cited lines and the transcribed definitions must be
re-checked by hand; nothing links the Lean to the Rust mechanically.
