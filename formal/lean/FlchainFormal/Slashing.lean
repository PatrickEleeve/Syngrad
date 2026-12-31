import FlchainFormal.Params

/-!
# Slashing schedule and the shared-bond concurrency break

Slice of the FL-PoW audit-economics formalisation. Everything is transcribed
from the repository at commit `22d75cffca3e59922edfa3c8cf82b55a0dc6c469`
(branch `fix/math-audit-findings`, runtime spec 52). "Spec 51" refers to
`04cfd3c` (origin/main at review time). Line numbers in §0-§8 refer to that
commit unless a section says otherwise.

Rechecked against runtime spec 54 / FL protocol 13 at `91bc0ea` (the chain
sources are unchanged since `b4a5dee`). `apply_slash`, `slash_worker_bond`,
`slash_account_for_reason`, `recent_slash_offences`, `quality_factor_bps`,
`live_audit_failed_tasks`, `mark_known_failed_tasks_slashed` and
`settle_commitment_collateral` are byte-identical to `22d75cf`, and no
runtime constant used here changed, so §1-§7 hold for spec 54 as stated.
Spec 53 changed how `on_audit_resolved` books a verdict (live-contribution
tally and the overflow presence bit). §7a models that change and proves the
slashes are the same as in spec 52.

Contents

* §0  machine widths (`u32`, `u128` saturating arithmetic).
* §1  `apply_slash` (floor arithmetic, `rewards/src/slashing.rs`) and its
      schedule-sanity theorems.
* §2  the reserved-bond slash. The bond is **not** slashed by `apply_slash`:
      it is `Perbill::from_rational(bps, 10_000) * reserved`, which rounds to
      nearest (ties down). The two rounding modes are formalised separately
      and the places where they differ are proved.
* §3  sequences of slashes: conservation, bounded total loss, when the bond
      can and cannot reach zero.
* §4  "silence is not cheaper" (spec 52) and its failure in spec 51.
* §5  expectation over independent audits and the shared-bond break.
* §6  what the Rust reward formula does to the "merged" figure of the docs.
* §7  residual risk: slash reasons that deter only through the bond.
* §7a spec 53/54 audit-failure accounting: same slashes as spec 52, the
      overflow presence bit is necessary, unfunded failures no longer lower
      the pass-rate factor.
* §8  what this file does not model.

All money amounts are `Nat` (Rust `u128`), all rates are basis points.
Expectations are kept as cross-multiplied integers (`Int`), never rationals.
Theorems whose name starts with `break_` are machine-checked
counterexamples to a property one might want; they are results, not
defects of the proof.
-/

namespace FlchainFormal.Slashing

open FlchainFormal

/-! ## §0. Machine widths -/

/-- `u32::MAX`. -/
def u32Max : Nat := 4294967295

/-- `u128::MAX`. -/
def u128Max : Nat := 340282366920938463463374607431768211455

/-- `u32::saturating_mul`: the product, clamped at `u32::MAX`. -/
def satMulU32 (a b : Nat) : Nat := min (a * b) u32Max

/-- `u32::saturating_add`: the sum, clamped at `u32::MAX`. -/
def satAddU32 (a b : Nat) : Nat := min (a + b) u32Max

/-- `u128::saturating_mul`: the product, clamped at `u128::MAX`. -/
def satMulU128 (a b : Nat) : Nat := min (a * b) u128Max

/-! ## §1. `apply_slash` -/

/-- `SlashReason` (`chain/pallets/rewards/src/slashing.rs:17-27`), in SCALE
index order. `MissingAuditReveal` (index 7) was appended in spec 52. -/
inductive SlashReason where
  | AuditFailure
  | ByzantineGradient
  | MalformedProof
  | Inactivity
  | SketchMismatch
  | PayloadInconsistency
  | MissingSketchOpening
  | MissingAuditReveal
  deriving DecidableEq, Repr

/-- `SlashReason::base_bps` (`chain/pallets/rewards/src/slashing.rs:30-41`),
a `u16` in basis points. -/
def baseBps : SlashReason → Nat
  | .AuditFailure => 1000
  | .MissingAuditReveal => 1000
  | .ByzantineGradient => 3500
  | .MalformedProof => 1500
  | .Inactivity => 200
  | .SketchMismatch => 2500
  | .PayloadInconsistency => 3000
  | .MissingSketchOpening => 1000

/-- `SlashReason::escalation_bps` (`chain/pallets/rewards/src/slashing.rs:43-54`),
a `u16`: basis points added per prior offence. -/
def escalationBps : SlashReason → Nat
  | .AuditFailure => 250
  | .MissingAuditReveal => 250
  | .ByzantineGradient => 500
  | .MalformedProof => 300
  | .Inactivity => 50
  | .SketchMismatch => 400
  | .PayloadInconsistency => 500
  | .MissingSketchOpening => 250

/-- `SlashReason::reputation_penalty` (`chain/pallets/rewards/src/slashing.rs:56-67`),
a `u32` subtracted (saturating) from the reputation score at
`chain/pallets/rewards/src/lib.rs:1737`. -/
def reputationPenalty : SlashReason → Nat
  | .AuditFailure => 2000
  | .MissingAuditReveal => 2000
  | .ByzantineGradient => 4000
  | .MalformedProof => 2500
  | .Inactivity => 750
  | .SketchMismatch => 3000
  | .PayloadInconsistency => 3500
  | .MissingSketchOpening => 2000

/-- `applied_bps` inside `apply_slash`
(`chain/pallets/rewards/src/slashing.rs:90-92`):
`((base as u32).saturating_add(prior.saturating_mul(esc as u32))).min(8_000) as u16`.
Both `u32` operations saturate at `u32::MAX`; the final cast to `u16` is
lossless because the value is at most 8000 (`appliedBps_lt_u16`). -/
def appliedBps (r : SlashReason) (prior : Nat) : Nat :=
  min (satAddU32 (baseBps r) (satMulU32 prior (escalationBps r))) Params.slashCapBps

/-- `SlashOutcome` (`chain/pallets/rewards/src/slashing.rs:82-87`). -/
structure SlashOutcome where
  remainingBalance : Nat
  slashedAmount : Nat
  appliedBps : Nat
  priorOffences : Nat
  deriving DecidableEq, Repr

/-- `apply_slash` (`chain/pallets/rewards/src/slashing.rs:89-101`).
`slashed_amount = balance.saturating_mul(applied_bps as u128) / 10_000`
(the `u128` product saturates, the division rounds DOWN) and
`remaining_balance = balance.saturating_sub(slashed_amount)` (truncated
subtraction, which is exactly `Nat` subtraction). -/
def applySlash (balance : Nat) (r : SlashReason) (prior : Nat) : SlashOutcome :=
  { remainingBalance := balance - satMulU128 balance (appliedBps r prior) / Params.bpsDenom
    slashedAmount := satMulU128 balance (appliedBps r prior) / Params.bpsDenom
    appliedBps := appliedBps r prior
    priorOffences := prior }

/-- The constants in `Params` are the ones `apply_slash` uses. -/
theorem params_agree :
    baseBps .AuditFailure = Params.auditFailureSlashBps ∧
    escalationBps .AuditFailure = Params.auditFailureEscalationBps ∧
    Params.slashCapBps = 8000 ∧ Params.bpsDenom = 10000 := by
  decide

/-- The `u32` saturation never binds: for every prior-offence count (even
beyond `u32::MAX`) the applied rate is `min(base + prior * esc, 8000)`. -/
theorem appliedBps_eq (r : SlashReason) (k : Nat) :
    appliedBps r k = min (baseBps r + k * escalationBps r) 8000 := by
  cases r <;>
    simp only [appliedBps, satAddU32, satMulU32, baseBps, escalationBps, u32Max,
      Params.slashCapBps] <;>
    omega

/-- Item 1: the applied rate never exceeds the 80% cap. -/
theorem appliedBps_le_cap (r : SlashReason) (k : Nat) : appliedBps r k ≤ 8000 := by
  rw [appliedBps_eq]; omega

/-- The `as u16` cast at `slashing.rs:92` is lossless. -/
theorem appliedBps_lt_u16 (r : SlashReason) (k : Nat) : appliedBps r k < 65536 := by
  have := appliedBps_le_cap r k; omega

/-- Item 1: the applied rate is monotone non-decreasing in prior offences. -/
theorem appliedBps_mono (r : SlashReason) {k k' : Nat} (h : k ≤ k') :
    appliedBps r k ≤ appliedBps r k' := by
  rw [appliedBps_eq, appliedBps_eq]
  cases r <;> simp only [baseBps, escalationBps] <;> omega

/-- The applied rate is never below the first-offence rate. -/
theorem baseBps_le_appliedBps (r : SlashReason) (k : Nat) : baseBps r ≤ appliedBps r k := by
  rw [appliedBps_eq]
  cases r <;> simp only [baseBps, escalationBps] <;> omega

/-- Every first-offence rate is at least 2% and at most 35%. -/
theorem baseBps_bounds (r : SlashReason) : 200 ≤ baseBps r ∧ baseBps r ≤ 3500 := by
  cases r <;> decide

/-- `MaxSlashHistory = ConstU32<16>` (`chain/runtime/src/lib.rs:1034`).
`recent_slash_offences` (`chain/pallets/rewards/src/lib.rs:1560-1570`) counts
entries of a `BoundedVec<_, MaxSlashHistory>` that fall inside the
10-chain-epoch window (`SLASH_ESCALATION_WINDOW_EPOCHS`, `lib.rs:1293`), so
the `prior_offences` argument the pallet passes is at most 16. -/
def maxSlashHistory : Nat := 16

/-- With the history bound the audit-failure rate tops out at 50%, not at
the 80% cap the docs quote: the cap is unreachable for `AuditFailure` and
`MissingAuditReveal` through `slash_account_for_reason`. -/
theorem appliedBps_audit_le_of_history {r : SlashReason} {k : Nat}
    (hr : r = .AuditFailure ∨ r = .MissingAuditReveal) (hk : k ≤ maxSlashHistory) :
    appliedBps r k ≤ 5000 := by
  rw [appliedBps_eq]
  rcases hr with rfl | rfl <;> simp only [baseBps, escalationBps, maxSlashHistory] at * <;> omega

/-- The 80% cap binds for `AuditFailure` exactly from 28 prior offences on,
which exceeds `maxSlashHistory`. -/
theorem appliedBps_auditFailure_cap_iff (k : Nat) :
    appliedBps .AuditFailure k = 8000 ↔ 28 ≤ k := by
  rw [appliedBps_eq]; simp only [baseBps, escalationBps]; omega

/-- Under the history bound the rate of every reason, and whether the cap is
reachable for it. `ByzantineGradient`, `SketchMismatch` and
`PayloadInconsistency` do reach 8000 bps within 16 prior offences. -/
theorem appliedBps_at_history_bound :
    appliedBps .AuditFailure 16 = 5000 ∧ appliedBps .MissingAuditReveal 16 = 5000 ∧
    appliedBps .MissingSketchOpening 16 = 5000 ∧ appliedBps .Inactivity 16 = 1000 ∧
    appliedBps .MalformedProof 16 = 6300 ∧ appliedBps .SketchMismatch 16 = 8000 ∧
    appliedBps .ByzantineGradient 16 = 8000 ∧ appliedBps .PayloadInconsistency 16 = 8000 := by
  decide

/-- The slashed amount is at most the unsaturated floor
`⌊balance * bps / 10000⌋`; saturation can only make it smaller. -/
theorem slashedAmount_le_floor (b : Nat) (r : SlashReason) (k : Nat) :
    (applySlash b r k).slashedAmount ≤ b * appliedBps r k / 10000 := by
  show satMulU128 b (appliedBps r k) / Params.bpsDenom ≤ _
  exact Nat.div_le_div_right (Nat.min_le_left _ _)

/-- Below `u128::MAX / 8000` (about `4.25e34`) the `u128` saturation cannot
bind and the slashed amount is exactly `⌊balance * bps / 10000⌋`. -/
theorem slashedAmount_eq_floor {b : Nat} (r : SlashReason) (k : Nat)
    (hb : b * 8000 ≤ u128Max) :
    (applySlash b r k).slashedAmount = b * appliedBps r k / 10000 := by
  show satMulU128 b (appliedBps r k) / Params.bpsDenom = _
  have h1 : b * appliedBps r k ≤ b * 8000 := Nat.mul_le_mul_left b (appliedBps_le_cap r k)
  simp only [satMulU128, Params.bpsDenom]
  rw [Nat.min_eq_left (Nat.le_trans h1 hb)]

/-- Item 1: the slashed amount never exceeds the balance (with or without
saturation). -/
theorem slashedAmount_le_balance (b : Nat) (r : SlashReason) (k : Nat) :
    (applySlash b r k).slashedAmount ≤ b := by
  have h1 : b * appliedBps r k ≤ b * 8000 := Nat.mul_le_mul_left b (appliedBps_le_cap r k)
  have h2 := slashedAmount_le_floor b r k
  omega

/-- Item 1: conservation. Nothing is created or lost by `apply_slash`. -/
theorem remaining_add_slashed (b : Nat) (r : SlashReason) (k : Nat) :
    (applySlash b r k).remainingBalance + (applySlash b r k).slashedAmount = b := by
  have h := slashedAmount_le_balance b r k
  show b - (applySlash b r k).slashedAmount + (applySlash b r k).slashedAmount = b
  omega

/-- Item 1: at least 20% of the balance survives one `apply_slash`, stated
without division: `10000 * remaining ≥ 2000 * balance`. Because the slash
is rounded down, the survivor is in fact at least `⌈balance / 5⌉`
(`remaining_ge_ceil_fifth`). -/
theorem remaining_ge_twenty_percent (b : Nat) (r : SlashReason) (k : Nat) :
    2000 * b ≤ 10000 * (applySlash b r k).remainingBalance := by
  have h1 : b * appliedBps r k ≤ b * 8000 := Nat.mul_le_mul_left b (appliedBps_le_cap r k)
  have h2 := slashedAmount_le_floor b r k
  show 2000 * b ≤ 10000 * (b - (applySlash b r k).slashedAmount)
  omega

/-- The floor form of the 20% guarantee: `remaining ≥ ⌈balance / 5⌉`. -/
theorem remaining_ge_ceil_fifth (b : Nat) (r : SlashReason) (k : Nat) :
    (b + 4) / 5 ≤ (applySlash b r k).remainingBalance := by
  have := remaining_ge_twenty_percent b r k
  omega

/-- Under floor arithmetic a positive balance stays positive. -/
theorem remaining_pos {b : Nat} (r : SlashReason) (k : Nat) (hb : 0 < b) :
    0 < (applySlash b r k).remainingBalance := by
  have := remaining_ge_twenty_percent b r k
  omega

/-- For a fixed balance the slashed amount is monotone in prior offences. -/
theorem slashedAmount_mono (b : Nat) (r : SlashReason) {k k' : Nat} (h : k ≤ k') :
    (applySlash b r k).slashedAmount ≤ (applySlash b r k').slashedAmount := by
  show satMulU128 b (appliedBps r k) / Params.bpsDenom ≤
    satMulU128 b (appliedBps r k') / Params.bpsDenom
  have h1 : b * appliedBps r k ≤ b * appliedBps r k' :=
    Nat.mul_le_mul_left b (appliedBps_mono r h)
  apply Nat.div_le_div_right
  simp only [satMulU128]
  omega

/-- Floor division at tiny balances: without saturation the offence costs
nothing exactly when `balance * bps < 10000`. -/
theorem slashedAmount_eq_zero_iff {b : Nat} (r : SlashReason) (k : Nat)
    (hb : b * 8000 ≤ u128Max) :
    (applySlash b r k).slashedAmount = 0 ↔ b * appliedBps r k < 10000 := by
  rw [slashedAmount_eq_floor r k hb]
  omega

/-- A first audit failure against a ledger balance of 9 or less is free
under `apply_slash`; 10 is the first balance that loses a unit. -/
theorem auditFailure_free_iff_le_nine (b : Nat) (hb : b * 8000 ≤ u128Max) :
    (applySlash b .AuditFailure 0).slashedAmount = 0 ↔ b ≤ 9 := by
  have h0 : appliedBps .AuditFailure 0 = 1000 := by decide
  rw [slashedAmount_eq_zero_iff _ _ hb, h0]
  omega

/-- Width observation: at `u128::MAX` the saturating product binds and the
slash is far below the nominal 10% (it is `u128::MAX / 10000`). No balance
of this size exists on the chain; the point is that the unsaturated formula
is not unconditionally the Rust behaviour. -/
theorem saturation_underslashes :
    (applySlash u128Max .AuditFailure 0).slashedAmount = u128Max / 10000 ∧
    (applySlash u128Max .AuditFailure 0).slashedAmount < u128Max * 1000 / 10000 := by
  decide

/-! ## §2. The reserved bond is slashed by `Perbill`, not by `apply_slash`

`slash_account_for_reason` (`chain/pallets/rewards/src/lib.rs:1651-1759`)
applies `apply_slash` only to the frozen legacy ledger `RewardBalances`
(`lib.rs:1663-1665`). The reserved worker bond is slashed at
`lib.rs:1719-1720` by

    let fraction = Perbill::from_rational(outcome.applied_bps as u32, 10_000u32);
    let stake_slash = fraction * reserved;

and `task-registry::slash_worker_bond` does the same at
`chain/pallets/task-registry/src/lib.rs:2405-2406`. `Perbill * N` is
`overflow_prune_mul(.., Rounding::NearestPrefDown)` in `sp-arithmetic 28.0.1`
(`src/per_things.rs:997-999`, `536-546`, `552-593`; version pinned in
`Cargo.lock`), i.e. round to nearest, ties down. -/

/-- `Perbill::ACCURACY`. -/
def perbillAccuracy : Nat := 1000000000

/-- `Perbill::from_rational(bps, 10_000)`: `ACCURACY * bps / 10_000`, rounded
DOWN (`sp-arithmetic 28.0.1`, `per_things.rs:385-391`, `699-722`). It is exact
here because `10_000` divides `ACCURACY`. -/
def perbillFromBps (bps : Nat) : Nat := perbillAccuracy * bps / 10000

/-- `Perbill * x` with `Rounding::NearestPrefDown`
(`sp-arithmetic 28.0.1`, `per_things.rs:536-546` and `552-593`):
`(x / ACC) * part + c` where `c = (x % ACC) * part / ACC`, plus one when
`(x % ACC) * part % ACC > ACC / 2`. Round to nearest, ties DOWN. The Rust
uses plain (unchecked) `u128` operations for the outer expression and `u64`
for `(x % ACC) * part`; neither can overflow for `part ≤ ACC`, because the
result is at most `x` (`bondSlash_le`) and `(x % ACC) * part < 10^18 < 2^64`,
so unbounded `Nat` arithmetic is exact. -/
def perbillMul (x part : Nat) : Nat :=
  (x / perbillAccuracy) * part +
    ((x % perbillAccuracy) * part / perbillAccuracy +
      if (x % perbillAccuracy) * part % perbillAccuracy > perbillAccuracy / 2 then 1 else 0)

/-- The amount taken from a reserved bond for a rate of `bps` basis points
(`rewards/src/lib.rs:1719-1720`; `task-registry/src/lib.rs:2405-2406`). -/
def bondSlash (reserved bps : Nat) : Nat := perbillMul reserved (perbillFromBps bps)

/-- Closed form: the bond slash is `⌊(reserved * bps + 4999) / 10000⌋`,
i.e. round-to-nearest with ties rounded down. -/
theorem bondSlash_eq (x bps : Nat) : bondSlash x bps = (x * bps + 4999) / 10000 := by
  have hpart : perbillFromBps bps = bps * 100000 := by
    simp only [perbillFromBps, perbillAccuracy]; omega
  simp only [bondSlash, perbillMul, hpart, perbillAccuracy]
  have hx : x * (bps * 100000)
      = 1000000000 * (x / 1000000000 * (bps * 100000)) + x % 1000000000 * (bps * 100000) := by
    have h := Nat.div_add_mod x 1000000000
    calc x * (bps * 100000)
        = (1000000000 * (x / 1000000000) + x % 1000000000) * (bps * 100000) := by rw [h]
      _ = _ := by rw [Nat.add_mul, Nat.mul_assoc]
  have hy : x * (bps * 100000) = x * bps * 100000 := by rw [Nat.mul_assoc]
  generalize x / 1000000000 * (bps * 100000) = u at *
  generalize x % 1000000000 * (bps * 100000) = t at *
  generalize x * bps = y at *
  split <;> omega

/-- The bond slash is the floor slash or one unit more. -/
theorem bondSlash_floor_bounds (x bps : Nat) :
    x * bps / 10000 ≤ bondSlash x bps ∧ bondSlash x bps ≤ x * bps / 10000 + 1 := by
  rw [bondSlash_eq]; omega

/-- For any rate up to 100% the bond slash never exceeds the reserve. -/
theorem bondSlash_le {x bps : Nat} (h : bps ≤ 10000) : bondSlash x bps ≤ x := by
  rw [bondSlash_eq]
  have : x * bps ≤ x * 10000 := Nat.mul_le_mul_left x h
  omega

/-- The bond slash is monotone in the rate. -/
theorem bondSlash_mono_bps (x : Nat) {bps bps' : Nat} (h : bps ≤ bps') :
    bondSlash x bps ≤ bondSlash x bps' := by
  rw [bondSlash_eq, bondSlash_eq]
  have : x * bps ≤ x * bps' := Nat.mul_le_mul_left x h
  omega

/-- For rates up to 50% at least half of the bond survives. -/
theorem bondSlash_half {x bps : Nat} (h : bps ≤ 5000) : 2 * bondSlash x bps ≤ x := by
  rw [bondSlash_eq]
  have : x * bps ≤ x * 5000 := Nat.mul_le_mul_left x h
  omega

/-- Nearest rounding weakens the 20% guarantee by half a unit:
`10000 * remaining + 4999 ≥ 2000 * reserved` for every rate up to the cap. -/
theorem bond_remaining_ge_twenty_percent_minus_half {x bps : Nat} (h : bps ≤ 8000) :
    2000 * x ≤ 10000 * (x - bondSlash x bps) + 4999 := by
  rw [bondSlash_eq]
  have : x * bps ≤ x * 8000 := Nat.mul_le_mul_left x h
  omega

/-- From a reserve of 3 or more the capped bond slash leaves something. -/
theorem bondSlash_lt_of_three_le {x bps : Nat} (h : bps ≤ 8000) (hx : 3 ≤ x) :
    bondSlash x bps < x := by
  rw [bondSlash_eq]
  have : x * bps ≤ x * 8000 := Nat.mul_le_mul_left x h
  omega

/-- BREAK (rounding): the floor guarantees of §1 do not transfer to the
bond. At the 80% cap a reserve of 1 or 2 is slashed to zero, so
"remaining ≥ 20%" and "a positive bond stays positive" are both false for
the `Perbill` path. -/
theorem break_bond_can_reach_zero :
    bondSlash 1 8000 = 1 ∧ bondSlash 2 8000 = 2 ∧
    (applySlash 1 .ByzantineGradient 9).remainingBalance = 1 ∧
    (applySlash 2 .ByzantineGradient 9).remainingBalance = 1 ∧
    appliedBps .ByzantineGradient 9 = 8000 := by
  decide

/-- The zero-cost threshold differs between the two paths: a first audit
failure (1000 bps) takes nothing from a bond of 5 or less, and one unit
from 6 (floor: 9 and 10, `auditFailure_free_iff_le_nine`). -/
theorem bond_auditFailure_free_iff_le_five (x : Nat) :
    bondSlash x (appliedBps .AuditFailure 0) = 0 ↔ x ≤ 5 := by
  have h0 : appliedBps .AuditFailure 0 = 1000 := by decide
  rw [bondSlash_eq, h0]
  omega

/-- A concrete tiny-balance case in which an offence costs the bond nothing. -/
theorem bond_auditFailure_free_at_five :
    bondSlash 5 (appliedBps .AuditFailure 0) = 0 ∧ bondSlash 6 (appliedBps .AuditFailure 0) = 1 := by
  decide

/-! ## §3. Sequences of slashes against one balance

A `SlashEvent` is one call of `slash_account_for_reason`: the reason, and
the prior-offence count the pallet computed for it. The count is left
arbitrary, so the theorems cover every window/reset/merge behaviour of
`recent_slash_offences`. -/

/-- One slash as issued by `slash_account_for_reason`
(`chain/pallets/rewards/src/lib.rs:1651-1664`). -/
structure SlashEvent where
  reason : SlashReason
  prior : Nat
  deriving DecidableEq, Repr

/-- Rate applied by an event. -/
def SlashEvent.bps (e : SlashEvent) : Nat := appliedBps e.reason e.prior

/-- Reserved bond after one event (`rewards/src/lib.rs:1716-1725`).
`slash_reserved_named` takes at most the reserve; `bondSlash_le` shows the
requested amount never exceeds it, so no further clamp is needed. -/
def bondStep (b : Nat) (e : SlashEvent) : Nat := b - bondSlash b e.bps

/-- Reserved bond after a list of events, oldest first. -/
def bondAfter : Nat → List SlashEvent → Nat
  | b, [] => b
  | b, e :: es => bondAfter (bondStep b e) es

/-- Total taken from the reserved bond by a list of events. -/
def bondLost : Nat → List SlashEvent → Nat
  | _, [] => 0
  | b, e :: es => bondSlash b e.bps + bondLost (bondStep b e) es

/-- Floor-ledger balance (`RewardBalances`, and the pending-plus-claimable
sum slashed with the same floor formula at `rewards/src/lib.rs:1673-1678`)
after a list of events. -/
def ledgerAfter : Nat → List SlashEvent → Nat
  | b, [] => b
  | b, e :: es => ledgerAfter (applySlash b e.reason e.prior).remainingBalance es

/-- Total taken from a floor ledger by a list of events. -/
def ledgerLost : Nat → List SlashEvent → Nat
  | _, [] => 0
  | b, e :: es =>
    (applySlash b e.reason e.prior).slashedAmount +
      ledgerLost (applySlash b e.reason e.prior).remainingBalance es

theorem SlashEvent.bps_le_cap (e : SlashEvent) : e.bps ≤ 8000 := appliedBps_le_cap _ _

/-- Item 2: bond conservation over any sequence of slashes. -/
theorem bond_conservation : ∀ (es : List SlashEvent) (b : Nat),
    bondLost b es + bondAfter b es = b
  | [], b => by simp [bondLost, bondAfter]
  | e :: es, b => by
    have h1 : bondSlash b e.bps ≤ b := bondSlash_le (by have := e.bps_le_cap; omega)
    have h2 := bond_conservation es (bondStep b e)
    simp only [bondLost, bondAfter]
    simp only [bondStep] at h2 ⊢
    omega

/-- Item 2 (headline): for ANY sequence of slashes, of any reasons and any
prior-offence counts, the cumulative amount taken from the bond is at most
the initial bond. -/
theorem bondLost_le_bond (es : List SlashEvent) (b : Nat) : bondLost b es ≤ b := by
  have := bond_conservation es b; omega

/-- Floor-ledger conservation over any sequence of slashes. -/
theorem ledger_conservation : ∀ (es : List SlashEvent) (b : Nat),
    ledgerLost b es + ledgerAfter b es = b
  | [], b => by simp [ledgerLost, ledgerAfter]
  | e :: es, b => by
    have h1 := remaining_add_slashed b e.reason e.prior
    have h2 := ledger_conservation es (applySlash b e.reason e.prior).remainingBalance
    simp only [ledgerLost, ledgerAfter]
    omega

/-- Cumulative floor-ledger loss is at most the initial balance. -/
theorem ledgerLost_le (es : List SlashEvent) (b : Nat) : ledgerLost b es ≤ b := by
  have := ledger_conservation es b; omega

/-- Under floor arithmetic no sequence of slashes empties a positive ledger. -/
theorem ledgerAfter_pos : ∀ (es : List SlashEvent) {b : Nat}, 0 < b → 0 < ledgerAfter b es
  | [], _, hb => hb
  | e :: es, _, hb => ledgerAfter_pos es (remaining_pos e.reason e.prior hb)

/-- If every event applies at most 50%, a positive bond stays positive. -/
theorem bondAfter_pos_of_half : ∀ (es : List SlashEvent) {b : Nat},
    (∀ e ∈ es, e.bps ≤ 5000) → 0 < b → 0 < bondAfter b es
  | [], _, _, hb => hb
  | e :: es, b, h, hb => by
    have h1 : 2 * bondSlash b e.bps ≤ b := bondSlash_half (h e (List.mem_cons_self ..))
    have h2 : 0 < bondStep b e := by simp only [bondStep]; omega
    exact bondAfter_pos_of_half es (fun e' he' => h e' (List.mem_cons_of_mem _ he')) h2

/-- NAMED ASSUMPTION for the "never zero" statement: every event is an
`AuditFailure` or `MissingAuditReveal` whose prior-offence count respects
the `MaxSlashHistory = 16` bound that `recent_slash_offences` enforces. -/
def AuditOnlyWithinHistory (es : List SlashEvent) : Prop :=
  ∀ e ∈ es, (e.reason = .AuditFailure ∨ e.reason = .MissingAuditReveal) ∧
    e.prior ≤ maxSlashHistory

/-- Item 2 (headline): audit-failure / missing-reveal slashing alone never
takes a positive bond to zero, for any number of slashes, provided the
prior-offence count respects the history bound. The threshold is 1: no
"small balance" exception is needed. -/
theorem bond_never_zero_by_audit_slashing {es : List SlashEvent} {b : Nat}
    (h : AuditOnlyWithinHistory es) (hb : 0 < b) : 0 < bondAfter b es :=
  bondAfter_pos_of_half es (fun e he => appliedBps_audit_le_of_history (h e he).1 (h e he).2) hb

/-- BREAK: the history bound in `bond_never_zero_by_audit_slashing` is
needed. As a pure function `apply_slash` accepts any `u32` count; with 17
prior offences the audit-failure rate is 52.5% and a bond of 1 is wiped. -/
theorem break_audit_schedule_alone_can_zero_bond :
    appliedBps .AuditFailure 17 = 5250 ∧ bondAfter 1 [⟨.AuditFailure, 17⟩] = 0 := by
  decide

/-- The `k`-th consecutive offence of one reason inside the escalation
window: prior counts `0, 1, …, k-1`. -/
def consecutive (r : SlashReason) : Nat → List SlashEvent
  | 0 => []
  | k + 1 => consecutive r k ++ [⟨r, k⟩]

/-- As `consecutive`, with the prior-offence count clamped at
`maxSlashHistory` exactly as the bounded `SlashHistory` clamps it
(`chain/pallets/rewards/src/lib.rs:1748-1751` evicts the oldest record). -/
def consecutiveCapped (r : SlashReason) : Nat → List SlashEvent
  | 0 => []
  | k + 1 => consecutiveCapped r k ++ [⟨r, min k maxSlashHistory⟩]

/-- BREAK: slashing for other reasons CAN empty the bond. Eleven
consecutive `ByzantineGradient` slashes (prior counts 0…10, all inside the
history bound) take the minimum worker bond of 15 000 to exactly zero. -/
theorem break_min_bond_zeroed_by_byzantine :
    bondAfter Params.minWorkerBond (consecutive .ByzantineGradient 11) = 0 ∧
    bondLost Params.minWorkerBond (consecutive .ByzantineGradient 11) = Params.minWorkerBond := by
  decide

/-- Sixteen consecutive audit failures from the minimum bond leave 54
units; the same sequence against a floor ledger leaves a different amount.
(Illustrates `bond_never_zero_by_audit_slashing` and the rounding gap.) -/
theorem sixteen_audit_failures_from_min_bond :
    bondAfter Params.minWorkerBond (consecutive .AuditFailure 16) = 54 ∧
    bondAfter Params.minWorkerBond (consecutive .AuditFailure 1) = 13500 ∧
    0 < ledgerAfter Params.minWorkerBond (consecutive .AuditFailure 16) := by
  decide

/-- Bond lost to `k` successive FLAT slashes of `bps` basis points through
`task-registry::slash_worker_bond`
(`chain/pallets/task-registry/src/lib.rs:2395-2423`), which records no
offence and therefore never escalates. -/
def flatLost (bps : Nat) : Nat → Nat → Nat
  | _, 0 => 0
  | b, k + 1 => bondSlash b bps + flatLost bps (b - bondSlash b bps) k

/-- Flat slashing is bond-capped as well. -/
theorem flatLost_le {bps : Nat} (h : bps ≤ 10000) : ∀ (k b : Nat), flatLost bps b k ≤ b
  | 0, b => by simp [flatLost]
  | k + 1, b => by
    have h1 : bondSlash b bps ≤ b := bondSlash_le h
    have h2 := flatLost_le h k (b - bondSlash b bps)
    simp only [flatLost]
    omega

/-! ## §4. Silence is not cheaper (spec 52), and was cheaper (spec 51) -/

/-- Item 3: `MissingAuditReveal` has the same base, escalation and
reputation penalty as `AuditFailure` (`slashing.rs:32-33, 45-46, 58-59`);
the cap is the shared `.min(8_000)`. -/
theorem missingAuditReveal_same_parameters :
    baseBps .MissingAuditReveal = baseBps .AuditFailure ∧
    escalationBps .MissingAuditReveal = escalationBps .AuditFailure ∧
    reputationPenalty .MissingAuditReveal = reputationPenalty .AuditFailure := by
  decide

/-- Item 3: same applied rate for every offence count. -/
theorem missingAuditReveal_appliedBps (k : Nat) :
    appliedBps .MissingAuditReveal k = appliedBps .AuditFailure k := rfl

/-- Item 3 (headline): `apply_slash` returns the same outcome for a missing
reveal and a failed audit, for every balance and every offence count. -/
theorem missingAuditReveal_applySlash (b k : Nat) :
    applySlash b .MissingAuditReveal k = applySlash b .AuditFailure k := rfl

/-- Item 3: the reserved bond is reduced identically as well. -/
theorem missingAuditReveal_bondStep (b k : Nat) :
    bondStep b ⟨.MissingAuditReveal, k⟩ = bondStep b ⟨.AuditFailure, k⟩ := rfl

/-- Spec 52 call sites differ in the cheater's disfavour: a missing reveal
is slashed per event (`rewards/src/lib.rs:2567-2570`), whereas live audit
failures of one `(epoch, worker)` settle as one slash (`lib.rs:2094-2102`).
So any non-empty run of missing-reveal slashes costs at least the single
merged failure slash with the same starting offence count. -/
theorem silence_run_ge_merged_failure (b k : Nat) (es : List SlashEvent) :
    bondSlash b (appliedBps .AuditFailure k) ≤ bondLost b (⟨.MissingAuditReveal, k⟩ :: es) := by
  show _ ≤ bondSlash b (appliedBps .MissingAuditReveal k) + _
  rw [missingAuditReveal_appliedBps]
  omega

/-- Spec 51 (`04cfd3c`): `MissedAuditRevealSlashBps = ConstU32<500>`
(`04cfd3c:chain/runtime/src/lib.rs:910`), applied as a flat
`slash_worker_bond` at `04cfd3c:chain/pallets/fl-pow/src/lib.rs:2740-2743`.
That path does not go through `slash_account_for_reason`: no `SlashHistory`
record (hence no escalation, then or later), no reputation penalty and no
reward-ledger slash. `spec51.cfg` records the same pair
(`MissSlash = 500`, `FailSlash = 1000`). -/
def spec51MissedAuditRevealBps : Nat := 500

/-- Spec 51 bond loss for one missing reveal. -/
def spec51MissSlash (b : Nat) : Nat := bondSlash b spec51MissedAuditRevealBps

/-- Spec 51: silence never cost more than a failed audit, at any balance
and any offence count. -/
theorem spec51_silence_never_dearer (b k : Nat) :
    spec51MissSlash b ≤ bondSlash b (appliedBps .AuditFailure k) := by
  have h : spec51MissedAuditRevealBps ≤ appliedBps .AuditFailure k := by
    have := baseBps_le_appliedBps .AuditFailure k
    simp only [baseBps, spec51MissedAuditRevealBps] at *; omega
  exact bondSlash_mono_bps b h

/-- BREAK (spec 51): for every bond of at least 20 units and every offence
count, withholding the reveal was STRICTLY cheaper than submitting a failing
one. -/
theorem break_spec51_silence_strictly_cheaper {b : Nat} (hb : 20 ≤ b) (k : Nat) :
    spec51MissSlash b < bondSlash b (appliedBps .AuditFailure k) := by
  have h : 1000 ≤ appliedBps .AuditFailure k := baseBps_le_appliedBps .AuditFailure k
  have h1 : bondSlash b 1000 ≤ bondSlash b (appliedBps .AuditFailure k) := bondSlash_mono_bps b h
  have h2 : spec51MissSlash b < bondSlash b 1000 := by
    simp only [spec51MissSlash, spec51MissedAuditRevealBps, bondSlash_eq]; omega
  omega

/-- Spec 51 at the minimum bond: silence cost 750 flat; a failing reveal
cost 1500 on a first offence and 7500 at the history bound. -/
theorem spec51_silence_at_min_bond :
    spec51MissSlash Params.minWorkerBond = 750 ∧
    bondSlash Params.minWorkerBond (appliedBps .AuditFailure 0) = 1500 ∧
    bondSlash Params.minWorkerBond (appliedBps .AuditFailure 16) = 7500 ∧
    0 < reputationPenalty .AuditFailure := by
  decide

/-- The TLA+ invariant `SilenceNotCheaper == missed ∧ settled ⇒ slash ≥ FailSlash`
of `docs/evidence/2026-11-12/AuditLifecycle.tla`, reduced to its arithmetic
content for a single missed reveal. -/
def tlaSilenceNotCheaper (missSlash failSlash : Nat) : Prop := failSlash ≤ missSlash

/-- `spec51.cfg` (500 / 1000) violates the invariant; `spec52.cfg`
(1000 / 1000) satisfies it, and 1000 is the first-offence rate of both
reasons in the Rust. -/
theorem tla_configs :
    ¬ tlaSilenceNotCheaper spec51MissedAuditRevealBps (baseBps .AuditFailure) ∧
    tlaSilenceNotCheaper (baseBps .MissingAuditReveal) (baseBps .AuditFailure) := by
  simp only [tlaSilenceNotCheaper]; decide

/-- Spec 52 fallback: `MissedAuditRevealSlashBps = ConstU32<1_000>`
(`chain/runtime/src/lib.rs:931`) is applied flat by `slash_worker_bond`
only when the commitment observer declines the event
(`chain/pallets/fl-pow/src/lib.rs:2805-2809`). The runtime's observer is
`Rewards` (`chain/runtime/src/lib.rs:889`), which always accepts
(`rewards/src/lib.rs:2567-2570`), so this path is dead in the runtime. -/
def fallbackMissedAuditRevealBps : Nat := 1000

/-- BREAK (configuration-conditional, not reachable in the spec 52 runtime):
under the flat fallback, silence is strictly cheaper than a failed audit as
soon as the worker has one prior offence and a bond of at least 40. -/
theorem break_fallback_silence_cheaper_once_escalated {b k : Nat} (hb : 40 ≤ b) (hk : 1 ≤ k) :
    bondSlash b fallbackMissedAuditRevealBps < bondSlash b (appliedBps .AuditFailure k) := by
  have h : 1250 ≤ appliedBps .AuditFailure k := by
    rw [appliedBps_eq]; simp only [baseBps, escalationBps]; omega
  have h1 : bondSlash b 1250 ≤ bondSlash b (appliedBps .AuditFailure k) := bondSlash_mono_bps b h
  have h2 : bondSlash b fallbackMissedAuditRevealBps < bondSlash b 1250 := by
    simp only [fallbackMissedAuditRevealBps, bondSlash_eq]; omega
  omega

/-! ## §5. Expectation over independent audits; the shared-bond break

Model. A worker has `n` outstanding fabricated commitments. Each is selected
for audit independently with weight `p` out of `p + q` (runtime: 2500 out of
10 000). `ev p q n f` is the numerator of `E[f(s)]`, `s` the number of
audited commitments, over the common denominator `(p + q)^n`:

    ev p q n f = Σ_s C(n, s) · p^s · q^(n-s) · f(s).

A selected fabricated commitment is assumed to fail with certainty (honest
committee, full fabrication) and is not paid. -/

/-- Numerator of the expectation of `f(number of audited commitments)` over
`n` independent audits, denominator `(p + q)^n`. Defined by conditioning on
one commitment: audited (weight `p`, count shifts by one) or not (weight `q`). -/
def ev (p q : Int) : Nat → (Nat → Int) → Int
  | 0, f => f 0
  | n + 1, f => p * ev p q n (fun s => f (s + 1)) + q * ev p q n f

theorem ev_const (p q c : Int) : ∀ n, ev p q n (fun _ => c) = (p + q) ^ n * c
  | 0 => by simp [ev]
  | n + 1 => by
    simp only [ev, ev_const p q c n, Int.pow_succ]
    grind

theorem ev_add (p q : Int) : ∀ (n : Nat) (f g : Nat → Int),
    ev p q n (fun s => f s + g s) = ev p q n f + ev p q n g
  | 0, f, g => by simp [ev]
  | n + 1, f, g => by
    simp only [ev]
    rw [ev_add p q n, ev_add p q n]
    grind

theorem ev_smul (p q c : Int) : ∀ (n : Nat) (f : Nat → Int),
    ev p q n (fun s => c * f s) = c * ev p q n f
  | 0, f => by simp [ev]
  | n + 1, f => by
    simp only [ev]
    rw [ev_smul p q c n, ev_smul p q c n]
    grind

/-- Monotonicity: a pointwise bound on outcomes with at most `n` audits
transfers to the expectation (weights are non-negative). -/
theorem ev_mono {p q : Int} (hp : 0 ≤ p) (hq : 0 ≤ q) : ∀ (n : Nat) (f g : Nat → Int),
    (∀ s, s ≤ n → f s ≤ g s) → ev p q n f ≤ ev p q n g
  | 0, f, g, h => by simpa [ev] using h 0 (Nat.le_refl 0)
  | n + 1, f, g, h => by
    simp only [ev]
    have h1 := ev_mono hp hq n (fun s => f (s + 1)) (fun s => g (s + 1))
      (fun s hs => h (s + 1) (by omega))
    have h2 := ev_mono hp hq n f g (fun s hs => h s (by omega))
    exact Int.add_le_add (Int.mul_le_mul_of_nonneg_left h1 hp)
      (Int.mul_le_mul_of_nonneg_left h2 hq)

/-- Probability of "no commitment audited" (numerator): `q^n`. -/
theorem ev_zero_indicator (p q c : Int) : ∀ n,
    ev p q n (fun s => if s = 0 then c else 0) = q ^ n * c
  | 0 => by simp [ev]
  | n + 1 => by
    have h0 : (fun s : Nat => if s + 1 = 0 then c else (0 : Int)) = fun _ => 0 := by
      funext s; simp
    simp only [ev, h0, ev_const, ev_zero_indicator p q c n, Int.pow_succ]
    grind

/-- "Pick the audited commitment": `E_{n+1}[s · g(s)] = (n+1) · p · E_n[g(s+1)]`. -/
theorem ev_audited (p q : Int) : ∀ (n : Nat) (g : Nat → Int),
    ev p q (n + 1) (fun s => (s : Int) * g s)
      = ((n : Int) + 1) * p * ev p q n (fun s => g (s + 1))
  | 0, g => by simp [ev]
  | n + 1, g => by
    have ih1 := ev_audited p q n (fun s => g (s + 1))
    have ih2 := ev_audited p q n g
    have hsplit : ev p q (n + 1) (fun s => ((s + 1 : Nat) : Int) * g (s + 1))
        = ev p q (n + 1) (fun s => (s : Int) * g (s + 1))
          + ev p q (n + 1) (fun s => g (s + 1)) := by
      rw [← ev_add]
      congr 1; funext s; push_cast; grind
    rw [ev]
    rw [hsplit, ih1, ih2]
    simp only [ev]
    push_cast
    grind

/-- Expected number of audited commitments (numerator), `n ≥ 1` form. -/
theorem ev_count_succ (p q : Int) (n : Nat) :
    ev p q (n + 1) (fun s => (s : Int)) = ((n : Int) + 1) * p * (p + q) ^ n := by
  have h := ev_audited p q n (fun _ => 1)
  rw [ev_const] at h
  have h' : (fun s : Nat => (s : Int) * 1) = fun s : Nat => (s : Int) := by funext s; simp
  rw [h'] at h
  rw [h]; grind

/-- Expected number of audited commitments, cross-multiplied by `p + q`:
`(p + q) · E_n[s] = n · p · (p + q)^n`. -/
theorem ev_count (p q : Int) : ∀ n : Nat,
    (p + q) * ev p q n (fun s => (s : Int)) = (n : Int) * p * (p + q) ^ n
  | 0 => by simp [ev]
  | n + 1 => by
    rw [ev_count_succ, Int.pow_succ]; push_cast; grind

/-- Affine function of the audit count plus a "nothing audited" bonus. -/
theorem ev_affine (p q a b c : Int) (n : Nat) :
    ev p q n (fun s => a + b * (s : Int) + (if s = 0 then c else 0))
      = (p + q) ^ n * a + b * ev p q n (fun s => (s : Int)) + q ^ n * c := by
  rw [ev_add p q n (fun s => a + b * (s : Int)) (fun s => if s = 0 then c else 0),
    ev_add p q n (fun _ => a) (fun s => b * (s : Int)), ev_const, ev_smul, ev_zero_indicator]

theorem int_pow_pos {a : Int} (h : 0 < a) : ∀ n : Nat, 0 < a ^ n
  | 0 => by simp
  | n + 1 => by rw [Int.pow_succ]; exact Int.mul_pos (int_pow_pos h n) h

theorem int_pow_nonneg {a : Int} (h : 0 ≤ a) : ∀ n : Nat, 0 ≤ a ^ n
  | 0 => by simp
  | n + 1 => by rw [Int.pow_succ]; exact Int.mul_nonneg (int_pow_nonneg h n) h

theorem pow_le_pow_add {p q : Int} (hp : 0 ≤ p) (hq : 0 ≤ q) : ∀ n : Nat, q ^ n ≤ (p + q) ^ n
  | 0 => by simp
  | n + 1 => by
    rw [Int.pow_succ, Int.pow_succ]
    have h1 := pow_le_pow_add hp hq n
    have h2 : q ^ n * q ≤ (p + q) ^ n * q := Int.mul_le_mul_of_nonneg_right h1 hq
    have h3 : (p + q) ^ n * q ≤ (p + q) ^ n * (p + q) :=
      Int.mul_le_mul_of_nonneg_left (by omega) (int_pow_nonneg (by omega) n)
    omega

/-- With a positive audit weight, "at least one audit" has positive
probability once `n ≥ 1`: `q^n < (p + q)^n`. -/
theorem pow_lt_pow_add {p q : Int} (hp : 0 < p) (hq : 0 ≤ q) {n : Nat} (hn : 1 ≤ n) :
    q ^ n < (p + q) ^ n := by
  obtain ⟨m, rfl⟩ : ∃ m, n = m + 1 := ⟨n - 1, by omega⟩
  rw [Int.pow_succ, Int.pow_succ]
  have h1 := pow_le_pow_add (Int.le_of_lt hp) hq m
  have h2 : q ^ m * q ≤ (p + q) ^ m * q := Int.mul_le_mul_of_nonneg_right h1 hq
  have h3 : 0 < (p + q) ^ m * p := Int.mul_pos (int_pow_pos (by omega) m) hp
  have h4 : (p + q) ^ m * (p + q) = (p + q) ^ m * p + (p + q) ^ m * q := by grind
  omega

/-- "Merged" loss: nothing if no commitment is audited, one slash of size
`ℓ` otherwise. This is the settlement rule of
`chain/pallets/rewards/src/lib.rs:2094-2102`: all live audit failures of one
`(training-epoch number, worker)` across tasks are collected by
`live_audit_failed_tasks` (`lib.rs:1612-1621`), marked by
`mark_known_failed_tasks_slashed` (`lib.rs:1601-1608`) and answered with ONE
`slash_account_for_reason(.., AuditFailure, ..)`; the same holds on the
task-index-overflow path (`lib.rs:2039-2051`). -/
def mergedLoss (ℓ : Int) (s : Nat) : Int := if s = 0 then 0 else ℓ

/-- Fabricator's payoff relative to NOT PARTICIPATING: `r` for each
unaudited commitment, minus the loss `L s` when `s` commitments are audited. -/
def advAbstain (n : Nat) (r : Int) (L : Nat → Int) (s : Nat) : Int :=
  ((n : Int) - (s : Int)) * r - L s

/-- Fabricator's payoff relative to HONEST WORK at compute cost `C` per
commitment. Honest: `n * (R - C)`. Fabricator: `(n - s) * R - L s` at zero
cost. Difference: `n * C - s * R - L s`. -/
def advHonest (n : Nat) (C R : Int) (L : Nat → Int) (s : Nat) : Int :=
  (n : Int) * C - (s : Int) * R - L s

/-- The two baselines differ by the honest worker's own profit `n * (R - C)`. -/
theorem advHonest_eq_advAbstain (n : Nat) (C R : Int) (L : Nat → Int) (s : Nat) :
    advHonest n C R L s = advAbstain n R L s - (n : Int) * (R - C) := by
  simp only [advHonest, advAbstain]; grind

theorem ev_mergedLoss (p q ℓ : Int) (n : Nat) :
    ev p q n (mergedLoss ℓ) = ℓ * ((p + q) ^ n - q ^ n) := by
  have h : mergedLoss ℓ = fun s : Nat => ℓ + 0 * (s : Int) + (if s = 0 then -ℓ else 0) := by
    funext s; simp only [mergedLoss]; split <;> omega
  rw [h, ev_affine]; grind

/-- Exact expectation in the merged model, relative to abstaining:
`(p+q) · E = n·q·r·(p+q)^n − (p+q)·ℓ·((p+q)^n − q^n)`. -/
theorem ev_advAbstain_merged (p q r ℓ : Int) (n : Nat) :
    (p + q) * ev p q n (advAbstain n r (mergedLoss ℓ))
      = (n : Int) * q * r * (p + q) ^ n - (p + q) * ℓ * ((p + q) ^ n - q ^ n) := by
  have h : advAbstain n r (mergedLoss ℓ)
      = fun s : Nat => ((n : Int) * r - ℓ) + (-r) * (s : Int) + (if s = 0 then ℓ else 0) := by
    funext s; simp only [advAbstain, mergedLoss]; split <;> grind
  have hc := ev_count p q n
  rw [h, ev_affine]
  grind

/-- Exact expectation in the merged model, relative to honest work:
`(p+q) · E = n·(C·(p+q) − p·R)·(p+q)^n − (p+q)·ℓ·((p+q)^n − q^n)`. -/
theorem ev_advHonest_merged (p q C R ℓ : Int) (n : Nat) :
    (p + q) * ev p q n (advHonest n C R (mergedLoss ℓ))
      = (n : Int) * (C * (p + q) - p * R) * (p + q) ^ n
        - (p + q) * ℓ * ((p + q) ^ n - q ^ n) := by
  have h : advHonest n C R (mergedLoss ℓ)
      = fun s : Nat => ((n : Int) * C - ℓ) + (-R) * (s : Int) + (if s = 0 then ℓ else 0) := by
    funext s; simp only [advHonest, mergedLoss]; split <;> grind
  have hc := ev_count p q n
  rw [h, ev_affine]
  grind

/-- ASSUMPTION "bond-only penalty": the loss is zero when nothing is
audited and never exceeds `B`. By `bondLost_le_bond` this holds for every
slashing schedule whose only sanction is a percentage of one shared bond,
merged or not, escalating or not. -/
structure BondCapped (B : Int) (L : Nat → Int) : Prop where
  zero : L 0 = 0
  le : ∀ s, L s ≤ B

theorem mergedLoss_bondCapped {ℓ : Int} (h : 0 ≤ ℓ) : BondCapped ℓ (mergedLoss ℓ) :=
  ⟨rfl, fun s => by simp only [mergedLoss]; split <;> omega⟩

theorem pos_of_mul_pos_left {a b : Int} (ha : 0 < a) (h : 0 < a * b) : 0 < b := by
  apply Int.lt_of_not_ge
  intro hb
  have : a * b ≤ a * 0 := Int.mul_le_mul_of_nonneg_left hb (Int.le_of_lt ha)
  omega

/-- Item 4 (headline, general): under a bond-only penalty, fabricating `n`
commitments has strictly positive expected payoff relative to abstaining as
soon as the expected unaudited reward covers the bond:
`(p + q) · B ≤ n · q · r`. Strictness comes from the positive probability
`q^n` that nothing is audited. -/
theorem bond_only_break_abstain {p q r B : Int} (hp : 0 ≤ p) (hq : 0 < q) (hB : 0 < B)
    {n : Nat} (hn : (p + q) * B ≤ (n : Int) * q * r) {L : Nat → Int} (hL : BondCapped B L) :
    0 < ev p q n (advAbstain n r L) := by
  have hmono : ev p q n (advAbstain n r (mergedLoss B)) ≤ ev p q n (advAbstain n r L) := by
    apply ev_mono hp (Int.le_of_lt hq)
    intro s _
    have h1 : L s ≤ mergedLoss B s := by
      simp only [mergedLoss]; split
      · next h => subst h; rw [hL.zero]; omega
      · exact hL.le s
    simp only [advAbstain]; omega
  have hpq : 0 < p + q := by omega
  have hX : 0 ≤ (p + q) ^ n := int_pow_nonneg (by omega) n
  have hY : 0 < q ^ n := int_pow_pos hq n
  have h1 : (p + q) * B * (p + q) ^ n ≤ (n : Int) * q * r * (p + q) ^ n :=
    Int.mul_le_mul_of_nonneg_right hn hX
  have h2 : 0 < (p + q) * B * q ^ n := Int.mul_pos (Int.mul_pos hpq hB) hY
  have h3 : 0 < (p + q) * ev p q n (advAbstain n r (mergedLoss B)) := by
    rw [ev_advAbstain_merged]
    have e : (p + q) * B * ((p + q) ^ n - q ^ n)
        = (p + q) * B * (p + q) ^ n - (p + q) * B * q ^ n := by grind
    omega
  have := pos_of_mul_pos_left hpq h3
  omega

/-- Item 4 (general, honest baseline): relative to honest work at cost `C`,
fabrication pays as soon as `(p + q) · B ≤ n · (C·(p + q) − p·R)`. -/
theorem bond_only_break_honest {p q C R B : Int} (hp : 0 ≤ p) (hq : 0 < q) (hB : 0 < B)
    {n : Nat} (hn : (p + q) * B ≤ (n : Int) * (C * (p + q) - p * R))
    {L : Nat → Int} (hL : BondCapped B L) :
    0 < ev p q n (advHonest n C R L) := by
  have hmono : ev p q n (advHonest n C R (mergedLoss B)) ≤ ev p q n (advHonest n C R L) := by
    apply ev_mono hp (Int.le_of_lt hq)
    intro s _
    have h1 : L s ≤ mergedLoss B s := by
      simp only [mergedLoss]; split
      · next h => subst h; rw [hL.zero]; omega
      · exact hL.le s
    simp only [advHonest]; omega
  have hpq : 0 < p + q := by omega
  have hX : 0 ≤ (p + q) ^ n := int_pow_nonneg (by omega) n
  have hY : 0 < q ^ n := int_pow_pos hq n
  have h1 : (p + q) * B * (p + q) ^ n ≤ (n : Int) * (C * (p + q) - p * R) * (p + q) ^ n :=
    Int.mul_le_mul_of_nonneg_right hn hX
  have h2 : 0 < (p + q) * B * q ^ n := Int.mul_pos (Int.mul_pos hpq hB) hY
  have h3 : 0 < (p + q) * ev p q n (advHonest n C R (mergedLoss B)) := by
    rw [ev_advHonest_merged]
    have e : (p + q) * B * ((p + q) ^ n - q ^ n)
        = (p + q) * B * (p + q) ^ n - (p + q) * B * q ^ n := by grind
    omega
  have := pos_of_mul_pos_left hpq h3
  omega

/-- Item 4 (existence, fully general): for ANY bond `B`, any positive
per-commitment reward `r` and any audit probability below one, there is an
`N` beyond which fabricating every commitment beats abstaining in
expectation, whatever bond-only slashing schedule is used. A percentage
slash of one shared bond cannot deter unbounded concurrency. -/
theorem exists_bond_only_break {p q r B : Int} (hp : 0 ≤ p) (hq : 0 < q) (hr : 0 < r)
    (hB : 0 < B) :
    ∃ N : Nat, ∀ n : Nat, N ≤ n → ∀ L : Nat → Int, BondCapped B L →
      0 < ev p q n (advAbstain n r L) := by
  refine ⟨((p + q) * B).toNat, fun n hn L hL => bond_only_break_abstain hp hq hB ?_ hL⟩
  have h1 : (p + q) * B ≤ (n : Int) := by
    have := Int.self_le_toNat ((p + q) * B)
    omega
  have h2 : (1 : Int) ≤ q * r := Int.mul_pos hq hr
  have h3 : (n : Int) * 1 ≤ (n : Int) * (q * r) :=
    Int.mul_le_mul_of_nonneg_left h2 (by omega)
  have h4 : (n : Int) * (q * r) = (n : Int) * q * r := by grind
  omega

/-- Fabrication never beats honest work that is free (`C = 0`): the "break"
figures at `C = 0` in the docs are relative to abstaining, not to honesty. -/
theorem no_break_over_free_honesty {p q R : Int} (hp : 0 ≤ p) (hq : 0 ≤ q) (hR : 0 ≤ R)
    (n : Nat) {L : Nat → Int} (hL : ∀ s, 0 ≤ L s) :
    ev p q n (advHonest n 0 R L) ≤ 0 := by
  have h := ev_mono hp hq n (advHonest n 0 R L) (fun _ => 0) (fun s _ => by
    have h1 : 0 ≤ (s : Int) * R := Int.mul_nonneg (by omega) hR
    have h2 := hL s
    simp only [advHonest]; omega)
  rw [ev_const] at h
  omega

/-- Link between §3 and the `BondCapped` assumption: whatever list of
slash events the chain issues when `s` commitments are audited (merged,
separate, escalating, windowed, any reasons), the resulting bond loss is
bond-capped, provided no slash is issued when nothing is audited. -/
theorem schedule_bondCapped (B : Nat) (sched : Nat → List SlashEvent) (h0 : sched 0 = []) :
    BondCapped (B : Int) (fun s => ((bondLost B (sched s) : Nat) : Int)) :=
  ⟨by simp [h0, bondLost], fun s => Int.ofNat_le.mpr (bondLost_le_bond (sched s) B)⟩

/-- The spec 51 "stay silent" strategy (flat 500 bps per missed reveal, no
escalation) is bond-capped too. -/
theorem flat_bondCapped (B bps : Nat) (h : bps ≤ 10000) :
    BondCapped (B : Int) (fun s => ((flatLost bps B s : Nat) : Int)) :=
  ⟨by simp [flatLost], fun s => Int.ofNat_le.mpr (flatLost_le h s B)⟩

/-! ### Runtime instances -/

/-- Audit weight: `AuditProbabilityBps` (`chain/runtime/src/lib.rs:601`). -/
def pAudit : Int := (Params.auditProbabilityBps : Int)

/-- No-audit weight: `10_000 − AuditProbabilityBps`. -/
def qClear : Int := ((Params.bpsDenom - Params.auditProbabilityBps : Nat) : Int)

/-- `MinWorkerBond` (`chain/runtime/src/lib.rs:596`) as an integer. -/
def bondInt : Int := (Params.minWorkerBond : Int)

/-- `BaseRewardPerCommitment` (`chain/runtime/src/lib.rs:1040`) as an integer. -/
def rewardInt : Int := (Params.baseRewardPerCommitment : Int)

/-- Largest declared round cost the S8 admission bound allows at the minimum
bond (`chain/runtime/src/lib.rs:592`, `1723`); the `C = 125` case of
`docs/evidence/2026-11-12/concurrency_ev.py`. Note `125 > R = 100`: honest
work at this cost loses 25 per commitment. -/
def maxDeclaredCost : Int := 125

/-- Bond loss of one merged first-offence audit-failure slash at the minimum
bond: 1500, under both rounding modes. -/
theorem merged_first_loss :
    bondSlash Params.minWorkerBond (appliedBps .AuditFailure 0) = 1500 ∧
    (applySlash Params.minWorkerBond .AuditFailure 0).slashedAmount = 1500 := by
  decide

/-- BREAK (spec 51 shared bond, any schedule, baseline: abstain): with the
runtime constants (`P = 25%`, `R = 100`, `B = 15 000`) fabricating 200
commitments has strictly positive expected payoff under EVERY bond-only
loss function. Matches the docs' "200 (separate)" figure. -/
theorem break_shared_bond_abstain_200 {L : Nat → Int} (hL : BondCapped bondInt L) :
    0 < ev pAudit qClear 200 (advAbstain 200 rewardInt L) :=
  bond_only_break_abstain (by decide) (by decide) (by decide) (by decide) hL

/-- BREAK (spec 51 shared bond, any schedule, baseline: honest work at
`C = 125`): 150 commitments suffice. Matches the docs' "150 (separate)". -/
theorem break_shared_bond_honest_150 {L : Nat → Int} (hL : BondCapped bondInt L) :
    0 < ev pAudit qClear 150 (advHonest 150 maxDeclaredCost rewardInt L) :=
  bond_only_break_honest (by decide) (by decide) (by decide) (by decide) hL

/-- Smallest payout the quality factor can leave for one unaudited
commitment in an epoch with no failed audit: reliability term at its floor
5000 (`contribution.rs:237`), performance at its floor 2500
(`contribution.rs:247`), i.e. `⌊100 · 1250 / 10000⌋ = 12`. Defined in §6
terms; stated here so the break does not depend on full payment. -/
def worstQualityReward : Int := 12

/-- BREAK, robust to the quality factor: even if every unaudited fabricated
commitment is paid only the floor reward 12 instead of 100, 1667
commitments in separate epochs beat abstaining under every bond-only loss.
The docs' 200 assumes full payment; the break itself does not. -/
theorem break_shared_bond_abstain_worst_quality_1667 {L : Nat → Int}
    (hL : BondCapped bondInt L) :
    0 < ev pAudit qClear 1667 (advAbstain 1667 worstQualityReward L) :=
  bond_only_break_abstain (by decide) (by decide) (by decide) (by decide) hL

/-- BREAK (spec 51, the escalating schedule of the Rust, separate epochs,
every failure inside the escalation window): the general theorem applied to
the `AuditFailure` schedule with the history clamp. -/
theorem break_separate_epochs_escalating_200 :
    0 < ev pAudit qClear 200
      (advAbstain 200 rewardInt
        (fun s =>
          ((bondLost Params.minWorkerBond (consecutiveCapped .AuditFailure s) : Nat) : Int))) :=
  break_shared_bond_abstain_200
    (schedule_bondCapped Params.minWorkerBond (consecutiveCapped .AuditFailure) rfl)

/-- BREAK (spec 51, silent fabricator): withholding every reveal costs a
flat 500 bps per audited commitment and is bond-capped, so 200 commitments
beat abstaining. -/
theorem break_spec51_silent_fabrication_200 :
    0 < ev pAudit qClear 200
      (advAbstain 200 rewardInt
        (fun s => ((flatLost spec51MissedAuditRevealBps Params.minWorkerBond s : Nat) : Int))) :=
  break_shared_bond_abstain_200
    (flat_bondCapped Params.minWorkerBond spec51MissedAuditRevealBps (by decide))

/-- Closed-form numerator of the docs' merged model, baseline abstain. -/
def docsMergedAbstainNum (n : Nat) : Int :=
  (n : Int) * qClear * rewardInt * (pAudit + qClear) ^ n
    - (pAudit + qClear) * 1500 * ((pAudit + qClear) ^ n - qClear ^ n)

/-- Closed-form numerator of the docs' merged model, baseline honest work. -/
def docsMergedHonestNum (n : Nat) : Int :=
  (n : Int) * (maxDeclaredCost * (pAudit + qClear) - pAudit * rewardInt) * (pAudit + qClear) ^ n
    - (pAudit + qClear) * 1500 * ((pAudit + qClear) ^ n - qClear ^ n)

theorem docsMergedAbstainNum_nonpos : ∀ n, n < 20 → docsMergedAbstainNum n ≤ 0 := by decide

theorem docsMergedHonestNum_nonpos : ∀ n, n < 15 → docsMergedHonestNum n ≤ 0 := by decide

/-- BREAK (model of `concurrency_ev.py`, merged, baseline abstain): with one
merged 1500 slash and every unaudited commitment paid in full, fabrication
has positive expected payoff EXACTLY from 20 commitments. The Lean least
`N` agrees with the docs' "20". See §6 for why this model overstates the
cheater's reward relative to the Rust. -/
theorem docs_merged_break_abstain_iff (n : Nat) :
    0 < ev pAudit qClear n (advAbstain n rewardInt (mergedLoss 1500)) ↔ 20 ≤ n := by
  constructor
  · intro h
    apply Nat.le_of_not_lt
    intro hlt
    have h1 := docsMergedAbstainNum_nonpos n hlt
    have h2 := ev_advAbstain_merged pAudit qClear rewardInt 1500 n
    have h3 : 0 < (pAudit + qClear) * ev pAudit qClear n (advAbstain n rewardInt (mergedLoss 1500)) :=
      Int.mul_pos (by decide) h
    simp only [docsMergedAbstainNum] at h1
    omega
  · intro h
    refine bond_only_break_abstain (B := 1500) (by decide) (by decide) (by decide) ?_
      (mergedLoss_bondCapped (by decide))
    simp only [pAudit, qClear, rewardInt, Params.auditProbabilityBps, Params.bpsDenom,
      Params.baseRewardPerCommitment]
    omega

/-- BREAK (model of `concurrency_ev.py`, merged, baseline honest work at
`C = 125`): positive expected advantage EXACTLY from 15 commitments. Agrees
with the docs' "15". The baseline is loss-making honest work
(`C = 125 > R = 100`); against the better alternative, abstaining, the
threshold is the 20 of `docs_merged_break_abstain_iff`. -/
theorem docs_merged_break_honest_iff (n : Nat) :
    0 < ev pAudit qClear n (advHonest n maxDeclaredCost rewardInt (mergedLoss 1500)) ↔ 15 ≤ n := by
  constructor
  · intro h
    apply Nat.le_of_not_lt
    intro hlt
    have h1 := docsMergedHonestNum_nonpos n hlt
    have h2 := ev_advHonest_merged pAudit qClear maxDeclaredCost rewardInt 1500 n
    have h3 : 0 < (pAudit + qClear) *
        ev pAudit qClear n (advHonest n maxDeclaredCost rewardInt (mergedLoss 1500)) :=
      Int.mul_pos (by decide) h
    simp only [docsMergedHonestNum] at h1
    omega
  · intro h
    refine bond_only_break_honest (B := 1500) (by decide) (by decide) (by decide) ?_
      (mergedLoss_bondCapped (by decide))
    simp only [pAudit, qClear, rewardInt, maxDeclaredCost, Params.auditProbabilityBps,
      Params.bpsDenom, Params.baseRewardPerCommitment]
    omega

/-! ## §6. The Rust reward formula and the "merged" figure

`concurrency_ev.py` pays the cheater `R` for every unaudited commitment even
when sibling commitments of the same epoch fail their audits. The pallet
does not. At settlement the worker's whole epoch payout is

    BaseRewardPerCommitment * commitment_count * quality / 10_000
        (`chain/pallets/rewards/src/lib.rs:2199-2203`)

with `quality = passes * reliability * performance / (audits * 10_000)`,
`passes = 1 + audit_passes`, `audits = passes + audit_failures`
(`chain/pallets/rewards/src/contribution.rs:235-248`), and the pass/fail
tallies are per `(epoch, worker)` across all tasks
(`rewards/src/lib.rs:2139-2142`, `2513-2521`). Settlement waits for every
audit of that `(epoch, worker)` (`lib.rs:1988-1989`). A full fabricator with
`s` failed audits and no passes therefore has its clean commitments paid at
`1 / (1 + s)` of the base reward at most. The same factor existed in
spec 51.

Spec 53+ tallies a verdict only when the task has a recorded contribution
(§7a, `tally54_failures`). Every paid commitment has one when the worker's
16-task index has not overflowed, so for a fabricator whose `n` commitments
are all funded the bound below is unchanged. An overflowed worker epoch is
withheld in full (`rewards/src/lib.rs:2065-2091` at `91bc0ea`), which pays
less still. -/

/-- `quality_factor_bps` (`chain/pallets/rewards/src/contribution.rs:227-249`)
as a function of the audit tallies, the reliability term
(`5_000 + reliability_bps.min(10_000) / 2`, at most 10 000) and the
performance term (clamped to `[2_500, 10_000]`). Division rounds DOWN. The
Rust evaluates this in plain `u128` (tallies are `u32`, so the product is
below `2^32 · 10^8` and cannot overflow) and casts the result, at most
10 000, to `u32` without loss. -/
def qualityFactorBps (auditPasses auditFailures reliability performance : Nat) : Nat :=
  (1 + auditPasses) * reliability * performance / ((1 + auditPasses + auditFailures) * 10000)

/-- Epoch payout before the pool cap (`rewards/src/lib.rs:2199-2202`),
rounded DOWN. The Rust uses `u128::saturating_mul`; this definition omits
the clamp, which can only make the Rust value smaller, so every UPPER bound
proved about `epochPayout` also bounds the Rust payout. The subsequent
`.min(pool_remaining)` (`lib.rs:2203`) likewise only lowers it. -/
def epochPayout (baseReward commitmentCount quality : Nat) : Nat :=
  baseReward * commitmentCount * quality / 10000

/-- `worstQualityReward` is the payout formula at its floors. -/
theorem worstQualityReward_eq :
    ((epochPayout Params.baseRewardPerCommitment 1 (qualityFactorBps 0 0 5000 2500) : Nat) : Int)
      = worstQualityReward := by
  decide

/-- Upper bound on a full fabricator's same-epoch reward when `s` of its `n`
commitments are audited (and fail): `⌊(n − s) · R / (1 + s)⌋`. -/
def passRateGain (n R s : Nat) : Int := (((n - s) * R / (1 + s) : Nat) : Int)

/-- The Rust payout of a full fabricator is bounded by `passRateGain`:
zero passes, `s` failures, at most `n − s` clean commitments, reliability
and performance terms at most 10 000. -/
theorem epochPayout_le_passRateGain {n R s count rel perf : Nat}
    (hrel : rel ≤ 10000) (hperf : perf ≤ 10000) (hcount : count ≤ n - s) :
    ((epochPayout R count (qualityFactorBps 0 s rel perf) : Nat) : Int) ≤ passRateGain n R s := by
  apply Int.ofNat_le.mpr
  simp only [epochPayout, qualityFactorBps, Nat.add_zero]
  generalize hQ : 1 * rel * perf / ((1 + s) * 10000) = Q
  have hQ1 : Q * ((1 + s) * 10000) ≤ 1 * rel * perf := by
    rw [← hQ]; exact Nat.div_mul_le_self _ _
  have hrp : 1 * rel * perf ≤ 10000 * 10000 := by
    rw [Nat.one_mul]; exact Nat.mul_le_mul hrel hperf
  have hQ2 : Q * (1 + s) ≤ 10000 := by
    have : Q * (1 + s) * 10000 ≤ 10000 * 10000 := by
      rw [Nat.mul_assoc]; exact Nat.le_trans hQ1 hrp
    omega
  rw [Nat.le_div_iff_mul_le (by omega)]
  have h1 : R * count * Q / 10000 * 10000 ≤ R * count * Q := Nat.div_mul_le_self _ _
  have h2 : R * count * Q * (1 + s) ≤ R * count * 10000 := by
    rw [Nat.mul_assoc]; exact Nat.mul_le_mul_left _ hQ2
  have h3 : R * count ≤ (n - s) * R := by
    rw [Nat.mul_comm R count]; exact Nat.mul_le_mul_right R hcount
  have h4 : R * count * Q / 10000 * (1 + s) * 10000 ≤ R * count * Q * (1 + s) := by
    have := Nat.mul_le_mul_right (1 + s) h1
    calc R * count * Q / 10000 * (1 + s) * 10000
        = R * count * Q / 10000 * 10000 * (1 + s) := by
          rw [Nat.mul_assoc, Nat.mul_comm (1 + s) 10000, ← Nat.mul_assoc]
      _ ≤ R * count * Q * (1 + s) := this
  generalize R * count * Q / 10000 * (1 + s) = A at *
  generalize R * count = Rc at *
  generalize (n - s) * R = T at *
  generalize Rc * Q * (1 + s) = M at *
  omega

/-- Expected same-epoch reward under the pass-rate factor:
`p · E_n[⌊(n−s)R/(1+s)⌋] ≤ R · q · ((p+q)^n − q^n)`, i.e. at most
`R · q / p` in total, however many commitments are outstanding. -/
theorem ev_passRateGain_le {p q : Int} (hp : 0 ≤ p) (hq : 0 ≤ q) (R n : Nat) :
    p * ev p q n (passRateGain n R) ≤ (R : Int) * q * ((p + q) ^ n - q ^ n) := by
  -- `g (s+1) = gain s`, so that `s * g s ≤ (n + 1 - s) * R` for `s ≥ 1`.
  let g : Nat → Int := fun s => match s with
    | 0 => 0
    | t + 1 => passRateGain n R t
  have haud := ev_audited p q n g
  have hshift : (fun s => g (s + 1)) = passRateGain n R := rfl
  rw [hshift] at haud
  have hbound : ev p q (n + 1) (fun s => (s : Int) * g s)
      ≤ ev p q (n + 1) (fun s => (((n : Int) + 1) * R) + (-(R : Int)) * (s : Int)
          + (if s = 0 then -(((n : Int) + 1) * R) else 0)) := by
    apply ev_mono hp hq
    intro s hs
    cases s with
    | zero => simp [g]; omega
    | succ t =>
      have ht : t ≤ n := by omega
      have hN : (1 + t) * ((n - t) * R / (1 + t)) ≤ (n - t) * R := Nat.mul_div_le _ _
      have hZ : (((1 + t) * ((n - t) * R / (1 + t)) : Nat) : Int) ≤ (((n - t) * R : Nat) : Int) :=
        Int.ofNat_le.mpr hN
      rw [Int.natCast_mul, Int.natCast_mul, Int.natCast_add, Int.natCast_sub ht] at hZ
      have hne : ¬ (t + 1 = 0) := by omega
      simp only [g, passRateGain, hne, ↓reduceIte]
      push_cast at hZ ⊢
      grind
  rw [ev_affine, ev_count_succ, haud] at hbound
  have hcancel : ((n : Int) + 1) * (p * ev p q n (passRateGain n R))
      ≤ ((n : Int) + 1) * ((R : Int) * q * ((p + q) ^ n - q ^ n)) := by
    have e1 : ((n : Int) + 1) * (p * ev p q n (passRateGain n R))
        = ((n : Int) + 1) * p * ev p q n (passRateGain n R) := by grind
    have e2 : (p + q) ^ (n + 1) * (((n : Int) + 1) * R)
          + -(R : Int) * (((n : Int) + 1) * p * (p + q) ^ n)
          + q ^ (n + 1) * -(((n : Int) + 1) * R)
        = ((n : Int) + 1) * ((R : Int) * q * ((p + q) ^ n - q ^ n)) := by
      rw [Int.pow_succ, Int.pow_succ]; grind
    omega
  exact Int.le_of_mul_le_mul_left hcancel (by omega)

/-- Doc/code mismatch, core inequality. BASELINE: ABSTAINING. With reward
exactly `passRateGain` and loss exactly one merged slash `ℓ`, same-epoch
("merged") full fabrication has negative expected payoff for every number
of commitments whenever `R · q < ℓ · p` (expected unaudited reward per
audit below the merged slash). `passRate_merged_never_profitable_of_bounds`
extends this to any smaller reward and any larger loss; the honest-work
baseline is treated separately below. -/
theorem passRate_merged_never_profitable {p q ℓ : Int} (hp : 0 < p) (hq : 0 ≤ q) {R : Nat}
    (h : (R : Int) * q < ℓ * p) {n : Nat} (hn : 1 ≤ n) :
    ev p q n (fun s => passRateGain n R s - mergedLoss ℓ s) < 0 := by
  have h1 := ev_passRateGain_le (Int.le_of_lt hp) hq R n
  have h2 := ev_mergedLoss p q ℓ n
  have hsplit : ev p q n (fun s => passRateGain n R s - mergedLoss ℓ s)
      = ev p q n (passRateGain n R) + (-1) * ev p q n (mergedLoss ℓ) := by
    rw [← ev_smul, ← ev_add]; congr 1; funext s; omega
  have hD : 0 < (p + q) ^ n - q ^ n := by have := pow_lt_pow_add hp hq hn; omega
  have h3 : ((R : Int) * q - ℓ * p) * ((p + q) ^ n - q ^ n) < 0 :=
    Int.mul_neg_of_neg_of_pos (by omega) hD
  have h4 : p * ev p q n (fun s => passRateGain n R s - mergedLoss ℓ s)
      ≤ ((R : Int) * q - ℓ * p) * ((p + q) ^ n - q ^ n) := by
    rw [hsplit, h2]
    have e : p * (ev p q n (passRateGain n R) + -1 * (ℓ * ((p + q) ^ n - q ^ n)))
        = p * ev p q n (passRateGain n R) - ℓ * p * ((p + q) ^ n - q ^ n) := by grind
    have e' : ((R : Int) * q - ℓ * p) * ((p + q) ^ n - q ^ n)
        = (R : Int) * q * ((p + q) ^ n - q ^ n) - ℓ * p * ((p + q) ^ n - q ^ n) := by grind
    omega
  apply Int.lt_of_not_ge
  intro hge
  have : p * 0 ≤ p * ev p q n (fun s => passRateGain n R s - mergedLoss ℓ s) :=
    Int.mul_le_mul_of_nonneg_left hge (Int.le_of_lt hp)
  omega

/-- Same conclusion for ANY reward bounded by `passRateGain` and ANY loss at
least the merged slash (a worker with prior offences, or one that is also
slashed for other reasons, loses more). Baseline: abstaining. -/
theorem passRate_merged_never_profitable_of_bounds {p q ℓ : Int} (hp : 0 < p) (hq : 0 ≤ q)
    {R : Nat} (h : (R : Int) * q < ℓ * p) {n : Nat} (hn : 1 ≤ n) {g L : Nat → Int}
    (hg : ∀ s, s ≤ n → g s ≤ passRateGain n R s) (hL : ∀ s, s ≤ n → mergedLoss ℓ s ≤ L s) :
    ev p q n (fun s => g s - L s) < 0 := by
  have h1 := ev_mono (Int.le_of_lt hp) hq n (fun s => g s - L s)
    (fun s => passRateGain n R s - mergedLoss ℓ s)
    (fun s hs => by have := hg s hs; have := hL s hs; omega)
  have h2 := passRate_merged_never_profitable hp hq h hn
  omega

/-- Baseline: HONEST WORK at cost `C ≤ R` (honest work not loss-making).
The fabricator's payoff relative to honesty is its payoff relative to
abstaining minus the honest profit `n · (R − C) ≥ 0`, so it is negative too. -/
theorem passRate_merged_never_beats_honest {p q ℓ C : Int} (hp : 0 < p) (hq : 0 ≤ q)
    {R : Nat} (h : (R : Int) * q < ℓ * p) (hC : C ≤ (R : Int)) {n : Nat} (hn : 1 ≤ n)
    {g L : Nat → Int}
    (hg : ∀ s, s ≤ n → g s ≤ passRateGain n R s) (hL : ∀ s, s ≤ n → mergedLoss ℓ s ≤ L s) :
    ev p q n (fun s => g s - L s - (n : Int) * ((R : Int) - C)) < 0 := by
  have hnn : 0 ≤ (n : Int) * ((R : Int) - C) := Int.mul_nonneg (by omega) (by omega)
  have h1 := ev_mono (Int.le_of_lt hp) hq n
    (fun s => g s - L s - (n : Int) * ((R : Int) - C)) (fun s => g s - L s)
    (fun s _ => by omega)
  have h2 := passRate_merged_never_profitable_of_bounds hp hq h hn hg hL
  omega

/-- BREAK (baseline: LOSS-MAKING honest work, `C > R`): relative to honest
work that costs more than it earns, merged fabrication does win once
`n · (C − R)` exceeds the merged slash, for any non-negative reward. This is
not a profitable deviation: abstaining beats that honest work by the same
`n · (C − R)`, and fabrication never beats abstaining
(`passRate_merged_never_profitable_of_bounds`). It is recorded because the
docs' "15" uses exactly this baseline (`C = 125 > R = 100`). -/
theorem break_merged_beats_lossmaking_honesty {p q ℓ C R : Int} (hp : 0 ≤ p) (hq : 0 ≤ q)
    (hpq : 0 < p + q) (hℓ : 0 ≤ ℓ) {n : Nat} (h : ℓ < (n : Int) * (C - R))
    {g : Nat → Int} (hg : ∀ s, 0 ≤ g s) :
    0 < ev p q n (fun s => g s - mergedLoss ℓ s - (n : Int) * (R - C)) := by
  have e : (n : Int) * (R - C) = -((n : Int) * (C - R)) := by grind
  have h1 := ev_mono hp hq n (fun _ => (n : Int) * (C - R) - ℓ)
    (fun s => g s - mergedLoss ℓ s - (n : Int) * (R - C))
    (fun s _ => by
      have h2 : mergedLoss ℓ s ≤ ℓ := by simp only [mergedLoss]; split <;> omega
      have := hg s
      omega)
  rw [ev_const] at h1
  have h3 : 0 < (p + q) ^ n * ((n : Int) * (C - R) - ℓ) :=
    Int.mul_pos (int_pow_pos hpq n) (by omega)
  omega

/-- Runtime instance, baseline abstaining: at `P = 25%`, `R = 100` and a
merged first-offence slash of 1500, same-epoch full fabrication paid at most
`passRateGain` has strictly negative expected payoff for EVERY `n ≥ 1`,
in particular at the docs' 20. -/
theorem runtime_merged_fabrication_unprofitable {n : Nat} (hn : 1 ≤ n) :
    ev pAudit qClear n
      (fun s => passRateGain n Params.baseRewardPerCommitment s - mergedLoss 1500 s) < 0 :=
  passRate_merged_never_profitable (by decide) (by decide) (by decide) hn

/-- Runtime instance stated on the transcribed Rust payout: for any clean
commitment count `count s ≤ n − s`, any reliability and performance terms
within their ranges and any loss at least the merged first-offence slash,
the fabricator's expected payoff relative to abstaining is negative, and so
is its payoff relative to honest work at any cost `C ≤ R`. -/
theorem runtime_rust_merged_fabrication_unprofitable {n : Nat} (hn : 1 ≤ n)
    (count rel perf : Nat → Nat) (hcount : ∀ s, count s ≤ n - s)
    (hrel : ∀ s, rel s ≤ 10000) (hperf : ∀ s, perf s ≤ 10000)
    {L : Nat → Int} (hL : ∀ s, s ≤ n → mergedLoss 1500 s ≤ L s)
    {C : Int} (hC : C ≤ rewardInt) :
    ev pAudit qClear n (fun s =>
        ((epochPayout Params.baseRewardPerCommitment (count s)
          (qualityFactorBps 0 s (rel s) (perf s)) : Nat) : Int) - L s) < 0 ∧
    ev pAudit qClear n (fun s =>
        ((epochPayout Params.baseRewardPerCommitment (count s)
          (qualityFactorBps 0 s (rel s) (perf s)) : Nat) : Int) - L s
        - (n : Int) * (rewardInt - C)) < 0 :=
  ⟨passRate_merged_never_profitable_of_bounds (by decide) (by decide) (by decide) hn
      (fun s _ => epochPayout_le_passRateGain (hrel s) (hperf s) (hcount s)) hL,
   passRate_merged_never_beats_honest (by decide) (by decide) (by decide) hC hn
      (fun s _ => epochPayout_le_passRateGain (hrel s) (hperf s) (hcount s)) hL⟩

/-- BREAK (runtime, baseline: loss-making honest work at `C = 125`): from 61
same-epoch commitments fabrication beats that honest work even under the
pass-rate factor. Abstaining beats it by more. -/
theorem break_merged_vs_lossmaking_honesty_61 {n : Nat} (hn : 61 ≤ n) :
    0 < ev pAudit qClear n (fun s =>
      passRateGain n Params.baseRewardPerCommitment s - mergedLoss 1500 s
        - (n : Int) * (rewardInt - maxDeclaredCost)) :=
  break_merged_beats_lossmaking_honesty (by decide) (by decide) (by decide) (by decide)
    (by simp only [rewardInt, maxDeclaredCost, Params.baseRewardPerCommitment]; omega)
    (fun s => by simp only [passRateGain]; exact Int.natCast_nonneg _)

/-! ## §7. Residual risk in spec 52: reasons that deter only through the bond

Per-commitment collateral (spec 52) is forfeited only on a commitment's own
final FAIL or missing reveal: of the four call sites of
`settle_commitment_collateral` (`chain/pallets/fl-pow/src/lib.rs:3620-3628`)
only `2794` (`forfeit = reveal_missing`) and `3434` (`forfeit = !passed`) can
forfeit; `3151` and `3788` always release. `ByzantineGradient`, `SketchMismatch`, `PayloadInconsistency`,
`MissingSketchOpening`, `MalformedProof` and `Inactivity` reach the worker
only through `slash_account_for_reason` / `slash_worker_bond`, i.e. through
a percentage of the one shared bond (plus the same percentage of unclaimed
reward balances) and a reputation decrement
(`docs/OPEN_ISSUES_2026-11-12.md` §1). -/

/-- First-offence bond loss at the minimum bond for each bond-only reason,
and the largest single slash the 80% cap allows. -/
theorem bond_only_first_offence_at_min_bond :
    bondSlash Params.minWorkerBond (appliedBps .ByzantineGradient 0) = 5250 ∧
    bondSlash Params.minWorkerBond (appliedBps .PayloadInconsistency 0) = 4500 ∧
    bondSlash Params.minWorkerBond (appliedBps .SketchMismatch 0) = 3750 ∧
    bondSlash Params.minWorkerBond (appliedBps .MalformedProof 0) = 2250 ∧
    bondSlash Params.minWorkerBond (appliedBps .MissingSketchOpening 0) = 1500 ∧
    bondSlash Params.minWorkerBond (appliedBps .Inactivity 0) = 300 ∧
    bondSlash Params.minWorkerBond 8000 = 12000 := by
  decide

/-- One slash never takes more than the capped rate of the current bond. -/
theorem single_slash_le_cap (b : Nat) (e : SlashEvent) : bondSlash b e.bps ≤ bondSlash b 8000 :=
  bondSlash_mono_bps b e.bps_le_cap

/-- Item 5 (headline): for ANY sequence of slashes of ANY reasons the
attacker's monetary loss is bounded by its on-chain holdings: the bond `B`
plus the slashable reward balance `W`. The number, order and escalation of
offences do not matter. -/
theorem total_loss_le_holdings (es : List SlashEvent) (B W : Nat) :
    bondLost B es + ledgerLost W es ≤ B + W := by
  have h1 := bondLost_le_bond es B
  have h2 := ledgerLost_le es W
  omega

/-- BREAK / residual risk (item 5): an attacker whose gain `G` from such
faults exceeds the bond is never out of pocket on the bond, however often
it is caught and whatever the escalation: `bondLost < G` for every
sequence. The six bond-only reasons therefore cannot deter an attack worth
more than one bond (15 000 at the runtime minimum). -/
theorem break_gain_above_bond_undeterred {B G : Nat} (h : B < G) (es : List SlashEvent) :
    bondLost B es < G := by
  have := bondLost_le_bond es B; omega

/-- Same statement including the reward-ledger clawback. -/
theorem break_gain_above_holdings_undeterred {B W G : Nat} (h : B + W < G)
    (es : List SlashEvent) : bondLost B es + ledgerLost W es < G := by
  have := total_loss_le_holdings es B W; omega

/-! ## §7a. Spec 53/54 audit-failure accounting for one `(epoch, worker)`

Spec 53 changed how `on_audit_resolved` (`rewards/src/lib.rs:2546-2611` at
`91bc0ea`) books a verdict, and spec 54 kept it:

* the pass/fail tally `EpochAuditStats` now counts a verdict only when the
  worker's epoch is live AND the task has a recorded per-task contribution
  (`lib.rs:2561-2571`); spec 52 counted every verdict of an unsettled task;
* a failure on a task that was never indexed because the worker's 16-task
  index overflowed sets the new bit `EpochAuditFailureOverflowPresent`
  (`lib.rs:2581-2589`), and the overflow settlement path reads that bit next
  to the tally (`lib.rs:2065-2088`).

The reason for the bit is that a never-indexed task has no
`EpochTaskContributions` entry (`record_contribution_internal`,
`lib.rs:1805-1846`), so under the spec 53 tally rule its failure would no
longer reach the tally that spec 52 used to trigger the overflow slash.

The model follows ONE `(training-epoch, worker)` bucket through a list of
verdicts that all arrive before the task's epoch settles
(`task_settled = false`) and then through one settlement pass. It assumes
the worker's epoch is live (`EpochContributions` present) whenever the
bucket is settled, no unresolved audits, no pending V2 round and no legacy
corrupt INCONCLUSIVE marker (those branches skip or withhold without an
`AuditFailure` slash, `lib.rs:2052-2100`). The failed-task list
`EpochAuditFailedTasks` holds only indexed tasks, and both lists are bounded
by 16 (`lib.rs:623`, `:770`), so the failed-task overflow path is not
reachable before settlement and is not modelled. `u32` saturation of the
tallies is not modelled.

Results:

* `settlement_slashes_unchanged`, `immediate_slashes_unchanged`: for every
  verdict list, spec 54 issues exactly the same `AuditFailure` slashes as
  spec 52, at settlement and inside the observer;
* `settlement_slashes_eq`: at most one settlement slash, and one exactly when
  some failure fell on an indexed task, or on any task once the index
  overflowed (the "merged" rule of §5 on both paths);
* `break_live_tally_without_presence_bit`: the presence bit is necessary;
  with the spec 53 tally rule and no bit, an overflow-path failure is never
  slashed;
* `tally54_failures`, `break_spec52_unfunded_failure_lowers_payout`: the
  spec 54 tally counts only verdicts on tasks with a recorded contribution,
  so a failure on an unfunded commitment no longer lowers the pass-rate
  factor of the worker's paid work. Spec 52 lowered it. -/

/-- One verdict reaching `on_audit_resolved` before its task's epoch settles. -/
structure Verdict where
  /-- `passed`. -/
  passed : Bool
  /-- The task is in `EpochWorkerTasks(epoch, worker)`. -/
  tracked : Bool
  /-- `EpochTaskContributions((task, epoch, worker))` exists. -/
  contributed : Bool
  /-- `audit_failure_already_penalized(task, epoch, worker)`. -/
  penalized : Bool
  deriving DecidableEq, Repr

/-- The storage of one `(epoch, worker)` that the verdicts touch. -/
structure Bucket where
  /-- `EpochContributions(epoch, worker)` exists. -/
  live : Bool
  /-- `EpochWorkerTasksOverflow(epoch, worker)`. -/
  indexOverflow : Bool
  /-- `EpochAuditStats(epoch, worker)`. -/
  passes : Nat
  failures : Nat
  /-- Failures booked into `EpochAuditFailedTasks` / `EpochAuditFailures`. -/
  failedTracked : Nat
  /-- `EpochAuditFailureOverflowPresent(epoch, worker)` (spec 53+). -/
  overflowPresent : Bool
  /-- `AuditFailure` slashes applied inside the observer (`lib.rs:2592-2611`). -/
  immediate : Nat
  deriving DecidableEq, Repr

/-- The bucket before any verdict. -/
def Bucket.start (live indexOverflow : Bool) : Bucket :=
  ⟨live, indexOverflow, 0, 0, 0, false, 0⟩

/-- Which observer is meant. `spec53NoBit` is hypothetical: the spec 53
tally rule with the spec 52 overflow branch. It is used only to show that
the presence bit is needed. -/
inductive Rule where
  | spec52
  | spec54
  | spec53NoBit
  deriving DecidableEq, Repr

/-- Whether the verdict reaches `EpochAuditStats`. Spec 52: whenever the task
is unsettled (`22d75cf`, `rewards/src/lib.rs` `on_audit_resolved`). Spec 53+:
only for a live epoch with a recorded task contribution (`lib.rs:2560-2563`). -/
def countsInTally : Rule → Bucket → Verdict → Bool
  | .spec52, _, _ => true
  | _, b, v => b.live && v.contributed

/-- The tally update. -/
def tally (r : Rule) (b : Bucket) (v : Verdict) : Bucket :=
  if countsInTally r b v then
    if v.passed then { b with passes := b.passes + 1 } else { b with failures := b.failures + 1 }
  else b

/-- `on_audit_resolved` for an unsettled task. -/
def observe (r : Rule) (b : Bucket) (v : Verdict) : Bucket :=
  let b := tally r b v
  if v.passed then b
  else if b.live && v.tracked then { b with failedTracked := b.failedTracked + 1 }
  else if b.live && b.indexOverflow then
    match r with
    | .spec54 => { b with overflowPresent := true }
    | _ => b
  else if v.penalized then b
  else { b with immediate := b.immediate + 1 }

/-- All verdicts of the epoch, in arrival order. -/
def runBucket (r : Rule) (b : Bucket) (vs : List Verdict) : Bucket := vs.foldl (observe r) b

/-- `AuditFailure` slashes issued by `settle_epoch_rewards_batch` for a live
bucket (`lib.rs:2065-2088` overflow path, `:2131-2139` indexed path). -/
def settleSlashes (r : Rule) (b : Bucket) : Nat :=
  if b.indexOverflow then
    if 0 < b.failedTracked ∨ 0 < b.failures ∨ (r = .spec54 ∧ b.overflowPresent = true) then 1 else 0
  else if 0 < b.failedTracked then 1 else 0

/-- A failure that settlement answers: on an indexed task, or on any task
once the index has overflowed. -/
def settledFailure (ov : Bool) (v : Verdict) : Bool := !v.passed && (v.tracked || ov)

/-- A failure that the observer slashes at once. -/
def immediateFailure (ov : Bool) (v : Verdict) : Bool :=
  !v.passed && !v.tracked && !ov && !v.penalized

theorem observe_live (r : Rule) (b : Bucket) (v : Verdict) :
    (observe r b v).live = b.live ∧ (observe r b v).indexOverflow = b.indexOverflow := by
  obtain ⟨p, t, c, pen⟩ := v
  obtain ⟨l, o, ps, fs, ft, op, im⟩ := b
  cases r <;> cases p <;> cases t <;> cases c <;> cases pen <;> cases l <;> cases o <;>
    simp [observe, tally, countsInTally]

/-- Invariant of a live bucket under spec 52 or spec 54. -/
def Inv (r : Rule) (ov : Bool) (b : Bucket) (vs : List Verdict) : Prop :=
  b.live = true ∧ b.indexOverflow = ov ∧
  (0 < b.failedTracked ↔ vs.any (fun v => !v.passed && v.tracked) = true) ∧
  b.immediate = (vs.filter (immediateFailure ov)).length ∧
  (ov = true →
    ((0 < b.failedTracked ∨ 0 < b.failures ∨ (r = .spec54 ∧ b.overflowPresent = true)) ↔
      vs.any (fun v => !v.passed) = true)) ∧
  (r = .spec52 → b.overflowPresent = false)

theorem inv_start (r : Rule) (ov : Bool) : Inv r ov (Bucket.start true ov) [] := by
  simp [Inv, Bucket.start]

theorem inv_step (r : Rule) (hr : r = .spec52 ∨ r = .spec54) (ov : Bool) (b : Bucket)
    (vs : List Verdict) (v : Verdict) (h : Inv r ov b vs) :
    Inv r ov (observe r b v) (vs ++ [v]) := by
  obtain ⟨hl, ho, hf, hi, hov, h52⟩ := h
  obtain ⟨p, t, c, pen⟩ := v
  obtain ⟨l, o, ps, fs, ft, op, im⟩ := b
  simp only at hl ho
  subst hl ho
  rcases hr with rfl | rfl <;> cases p <;> cases t <;> cases c <;> cases pen <;> cases o <;>
    simp_all [Inv, observe, tally, countsInTally, immediateFailure, List.any_append,
      List.filter_append] <;> omega

theorem inv_fold (r : Rule) (hr : r = .spec52 ∨ r = .spec54) (ov : Bool) :
    ∀ (vs : List Verdict) (b : Bucket) (ws : List Verdict), Inv r ov b ws →
      Inv r ov (vs.foldl (observe r) b) (ws ++ vs)
  | [], b, ws, h => by simpa using h
  | v :: vs, b, ws, h => by
    have := inv_fold r hr ov vs (observe r b v) (ws ++ [v]) (inv_step r hr ov b ws v h)
    simpa [List.foldl_cons] using this

theorem inv_run (r : Rule) (hr : r = .spec52 ∨ r = .spec54) (ov : Bool) (vs : List Verdict) :
    Inv r ov (runBucket r (Bucket.start true ov) vs) vs := by
  simpa [runBucket] using inv_fold r hr ov vs (Bucket.start true ov) [] (inv_start r ov)

/-- At settlement a live bucket is slashed once exactly when some failure
reached the merged rule, under spec 52 and spec 54 alike. -/
theorem settlement_slashes_eq (r : Rule) (hr : r = .spec52 ∨ r = .spec54) (ov : Bool)
    (vs : List Verdict) :
    settleSlashes r (runBucket r (Bucket.start true ov) vs) =
      if vs.any (settledFailure ov) then 1 else 0 := by
  obtain ⟨-, ho, hf, -, hov, -⟩ := inv_run r hr ov vs
  generalize runBucket r (Bucket.start true ov) vs = b at ho hf hov ⊢
  unfold settleSlashes
  rw [ho]
  cases ov
  · have key : 0 < b.failedTracked ↔ vs.any (settledFailure false) = true := by
      rw [hf]; simp [settledFailure]
    by_cases h : vs.any (settledFailure false) = true
    · simp [h, key.mpr h]
    · simp [h, show ¬ 0 < b.failedTracked from fun hh => h (key.mp hh)]
  · have key : (0 < b.failedTracked ∨ 0 < b.failures ∨ (r = .spec54 ∧ b.overflowPresent = true)) ↔
        vs.any (settledFailure true) = true := by
      rw [hov rfl]; simp [settledFailure]
    by_cases h : vs.any (settledFailure true) = true
    · simp [h, key.mpr h]
    · simp only [h, show ¬ (0 < b.failedTracked ∨ 0 < b.failures ∨
          (r = .spec54 ∧ b.overflowPresent = true)) from fun hh => h (key.mp hh)]
      simp

/-- At most one settlement slash per bucket. -/
theorem settlement_slashes_le_one (r : Rule) (b : Bucket) : settleSlashes r b ≤ 1 := by
  unfold settleSlashes; split <;> (try split) <;> omega

/-- Spec 54 settles with exactly the `AuditFailure` slashes of spec 52. -/
theorem settlement_slashes_unchanged (ov : Bool) (vs : List Verdict) :
    settleSlashes .spec54 (runBucket .spec54 (Bucket.start true ov) vs) =
      settleSlashes .spec52 (runBucket .spec52 (Bucket.start true ov) vs) := by
  rw [settlement_slashes_eq _ (Or.inr rfl), settlement_slashes_eq _ (Or.inl rfl)]

/-- The observer's own slashes are unchanged as well. -/
theorem immediate_slashes_unchanged (ov : Bool) (vs : List Verdict) :
    (runBucket .spec54 (Bucket.start true ov) vs).immediate =
      (runBucket .spec52 (Bucket.start true ov) vs).immediate := by
  rw [(inv_run .spec54 (Or.inr rfl) ov vs).2.2.2.1, (inv_run .spec52 (Or.inl rfl) ov vs).2.2.2.1]

/-- BREAK (hypothetical spec 53 rule without the presence bit): a worker whose
task index overflowed fails the audit of a never-indexed task. The failure
reaches neither the tally nor the failed-task list, so nothing is slashed. -/
theorem break_live_tally_without_presence_bit :
    let vs := [Verdict.mk false false false false]
    let b := runBucket .spec53NoBit (Bucket.start true true) vs
    settleSlashes .spec53NoBit b = 0 ∧ b.immediate = 0 ∧
      settleSlashes .spec54 (runBucket .spec54 (Bucket.start true true) vs) = 1 := by
  decide

/-- Spec 54 tallies only verdicts on tasks with a recorded contribution. -/
theorem tally54_failures (b : Bucket) (hl : b.live = true) (vs : List Verdict) :
    (runBucket .spec54 b vs).failures =
        b.failures + (vs.filter (fun v => v.contributed && !v.passed)).length ∧
      (runBucket .spec54 b vs).passes =
        b.passes + (vs.filter (fun v => v.contributed && v.passed)).length := by
  induction vs generalizing b with
  | nil => simp [runBucket]
  | cons v vs ih =>
    have hl' : (observe .spec54 b v).live = true := by rw [(observe_live _ b v).1, hl]
    obtain ⟨h1, h2⟩ := ih (observe .spec54 b v) hl'
    unfold runBucket at *
    simp only [List.foldl_cons]
    rw [h1, h2]
    obtain ⟨p, t, c, pen⟩ := v
    obtain ⟨l, o, ps, fs, ft, op, im⟩ := b
    simp only at hl
    subst hl
    cases p <;> cases t <;> cases c <;> cases pen <;> cases o <;>
      simp [observe, tally, countsInTally] <;> omega

/-- BREAK (spec 52, fixed in spec 53): a worker with one paid commitment that
passed its audit also has a commitment of another task that was never funded
(no contribution recorded, so it earns nothing) and fails its audit. Spec 52
tallies that failure, which halves the pass-rate factor of the paid work.
Spec 54 does not. Reliability and performance are at their maxima. -/
theorem break_spec52_unfunded_failure_lowers_payout :
    let vs := [Verdict.mk true true true false, Verdict.mk false false false false]
    let b52 := runBucket .spec52 (Bucket.start true false) vs
    let b54 := runBucket .spec54 (Bucket.start true false) vs
    epochPayout Params.baseRewardPerCommitment 1 (qualityFactorBps b52.passes b52.failures 10000 10000)
      < epochPayout Params.baseRewardPerCommitment 1 (qualityFactorBps b54.passes b54.failures 10000 10000) ∧
    b52.immediate = 1 ∧ b54.immediate = 1 := by
  decide

/-! ## §8. What this file does not model

* Detection. A selected fabricated commitment is assumed to fail with
  certainty and an honest one to pass with certainty. Committee collusion,
  within-tolerance drift and partial fabrication are outside this slice.
* Outcomes are summarised by the NUMBER `s` of audited commitments. A loss
  that depends on which commitments were audited (escalation-window timing,
  history eviction) is covered only through the `BondCapped` bound, which
  holds pathwise by `bondLost_le_bond`.
* One-shot game. The bond after a slash, top-ups, deregistration below
  `MinWorkerBond`, unbonding delays and repeated play are not modelled.
* Reward side. `advAbstain` / `advHonest` take a fixed reward per unaudited
  commitment. In the Rust it is scaled by reliability and performance
  (`worstQualityReward` gives the floor) and, within one epoch, by the audit
  pass rate (§6). Pool exhaustion, task-level exclusion of a failed task and
  the 16-task-per-epoch index bound (`rewards/src/lib.rs:620-648`) only
  lower the cheater's reward further and are not modelled.
* Reward clawback. Each slash also removes the same percentage of pending
  and claimable rewards (`rewards/src/lib.rs:1673-1678`); §7 bounds it by the
  balance `W` but §5 does not subtract it from the cheater's gain.
* Reputation penalties are transcribed but have no monetary model here.
* §7a follows one `(epoch, worker)` bucket. Verdicts that arrive after the
  task's epoch settled, the failed-task list overflow, legacy INCONCLUSIVE
  markers, V2 sketch failures (other slash reasons) and `u32` saturation of
  the tallies are outside it.
* Spec 52 per-commitment collateral is not modelled in this file; §5 is
  about the spec 51 design and §7 about the reasons collateral never backs.
* `Perbill` multiplication is transcribed from `sp-arithmetic 28.0.1`, which
  lives in the cargo registry, not in the repository.
* The compute cost `C` is the task creator's declaration; nothing here says
  it is the true cost.
-/

/-! ## Instantiations at runtime constants

Each `example` shows that the hypotheses of a headline theorem are
satisfiable at the runtime's values. -/

/-- A bond-capped loss exists at the runtime bond: the merged first-offence slash. -/
theorem runtime_merged_bondCapped : BondCapped bondInt (mergedLoss 1500) :=
  ⟨rfl, fun s => by simp only [mergedLoss]; split <;> decide⟩

example : appliedBps .AuditFailure 3 ≤ appliedBps .AuditFailure 4 :=
  appliedBps_mono .AuditFailure (by decide)

example : appliedBps .AuditFailure 2
    = min (Params.auditFailureSlashBps + 2 * Params.auditFailureEscalationBps) 8000 :=
  appliedBps_eq .AuditFailure 2

example : appliedBps .MissingAuditReveal maxSlashHistory ≤ 5000 :=
  appliedBps_audit_le_of_history (Or.inr rfl) (Nat.le_refl _)

example : (applySlash Params.minWorkerBond .PayloadInconsistency 16).slashedAmount
    ≤ Params.minWorkerBond :=
  slashedAmount_le_balance _ _ _

example : (applySlash Params.minWorkerBond .SketchMismatch 1).remainingBalance
    + (applySlash Params.minWorkerBond .SketchMismatch 1).slashedAmount = Params.minWorkerBond :=
  remaining_add_slashed _ _ _

example : bondSlash Params.minWorkerBond Params.auditFailureSlashBps
    = (Params.minWorkerBond * Params.auditFailureSlashBps + 4999) / 10000 :=
  bondSlash_eq _ _

example : bondSlash Params.minWorkerBond fallbackMissedAuditRevealBps
    < bondSlash Params.minWorkerBond (appliedBps .AuditFailure 1) :=
  break_fallback_silence_cheaper_once_escalated (by decide) (by decide)

example : ev pAudit qClear 20 (advHonest 20 0 rewardInt (mergedLoss 1500)) ≤ 0 :=
  no_break_over_free_honesty (by decide) (by decide) (by decide) 20
    (fun s => by simp only [mergedLoss]; split <;> decide)

example : ((epochPayout Params.baseRewardPerCommitment 19 (qualityFactorBps 0 1 7500 10000) : Nat)
    : Int) ≤ passRateGain 20 Params.baseRewardPerCommitment 1 :=
  epochPayout_le_passRateGain (by decide) (by decide) (by decide)

example : bondLost Params.minWorkerBond (consecutive .SketchMismatch 3)
    + ledgerLost 500 (consecutive .SketchMismatch 3) ≤ Params.minWorkerBond + 500 :=
  total_loss_le_holdings _ _ _

example : ev pAudit qClear 15 (fun s =>
    ((epochPayout Params.baseRewardPerCommitment (15 - s) (qualityFactorBps 0 s 10000 10000) : Nat)
      : Int) - mergedLoss 1500 s) < 0 :=
  (runtime_rust_merged_fabrication_unprofitable (by decide) (fun s => 15 - s) (fun _ => 10000)
    (fun _ => 10000) (fun _ => Nat.le_refl _) (fun _ => Nat.le_refl _) (fun _ => Nat.le_refl _)
    (fun _ _ => Int.le_refl _) (C := rewardInt) (Int.le_refl _)).1

example : 0 < ev pAudit qClear 61 (fun s =>
    passRateGain 61 Params.baseRewardPerCommitment s - mergedLoss 1500 s
      - (61 : Int) * (rewardInt - maxDeclaredCost)) :=
  break_merged_vs_lossmaking_honesty_61 (Nat.le_refl 61)

example : (applySlash Params.minWorkerBond .AuditFailure 0).remainingBalance = 13500 ∧
    (applySlash Params.minWorkerBond .AuditFailure 0).slashedAmount = 1500 ∧
    (applySlash Params.minWorkerBond .AuditFailure 0).appliedBps = Params.auditFailureSlashBps := by
  decide

example : 2000 * Params.minWorkerBond
    ≤ 10000 * (applySlash Params.minWorkerBond .ByzantineGradient 16).remainingBalance :=
  remaining_ge_twenty_percent _ _ _

example : (applySlash Params.minWorkerBond .AuditFailure 0).slashedAmount
    = Params.minWorkerBond * appliedBps .AuditFailure 0 / 10000 :=
  slashedAmount_eq_floor _ _ (by decide)

example : bondLost Params.minWorkerBond (consecutive .AuditFailure 16) ≤ Params.minWorkerBond :=
  bondLost_le_bond _ _

example : 0 < bondAfter Params.minWorkerBond (consecutive .AuditFailure 16) :=
  bond_never_zero_by_audit_slashing (by unfold AuditOnlyWithinHistory; decide) (by decide)

example : applySlash Params.minWorkerBond .MissingAuditReveal 2
    = applySlash Params.minWorkerBond .AuditFailure 2 :=
  missingAuditReveal_applySlash _ _

example : spec51MissSlash Params.minWorkerBond
    < bondSlash Params.minWorkerBond (appliedBps .AuditFailure 0) :=
  break_spec51_silence_strictly_cheaper (by decide) 0

example : 0 < ev pAudit qClear 200 (advAbstain 200 rewardInt (mergedLoss 1500)) :=
  break_shared_bond_abstain_200 runtime_merged_bondCapped

example : 0 < ev pAudit qClear 150 (advHonest 150 maxDeclaredCost rewardInt (mergedLoss 1500)) :=
  break_shared_bond_honest_150 runtime_merged_bondCapped

example : 0 < ev pAudit qClear 20 (advAbstain 20 rewardInt (mergedLoss 1500)) :=
  (docs_merged_break_abstain_iff 20).mpr (by decide)

example : ¬ 0 < ev pAudit qClear 19 (advAbstain 19 rewardInt (mergedLoss 1500)) :=
  fun h => absurd ((docs_merged_break_abstain_iff 19).mp h) (by decide)

example : 0 < ev pAudit qClear 15 (advHonest 15 maxDeclaredCost rewardInt (mergedLoss 1500)) :=
  (docs_merged_break_honest_iff 15).mpr (by decide)

example : ∃ N : Nat, ∀ n : Nat, N ≤ n → ∀ L : Nat → Int, BondCapped bondInt L →
    0 < ev pAudit qClear n (advAbstain n rewardInt L) :=
  exists_bond_only_break (by decide) (by decide) (by decide) (by decide)

example : ev pAudit qClear 20
    (fun s => passRateGain 20 Params.baseRewardPerCommitment s - mergedLoss 1500 s) < 0 :=
  runtime_merged_fabrication_unprofitable (by decide)

example : 0 < ev pAudit qClear 1667 (advAbstain 1667 worstQualityReward (mergedLoss 1500)) :=
  break_shared_bond_abstain_worst_quality_1667 runtime_merged_bondCapped

example : bondLost Params.minWorkerBond (consecutive .ByzantineGradient 11) < 15001 :=
  break_gain_above_bond_undeterred (by decide) _

#print axioms appliedBps_eq
#print axioms appliedBps_mono
#print axioms appliedBps_audit_le_of_history
#print axioms slashedAmount_le_balance
#print axioms remaining_add_slashed
#print axioms remaining_ge_twenty_percent
#print axioms slashedAmount_eq_floor
#print axioms saturation_underslashes
#print axioms bondSlash_eq
#print axioms break_bond_can_reach_zero
#print axioms bondLost_le_bond
#print axioms bond_never_zero_by_audit_slashing
#print axioms break_audit_schedule_alone_can_zero_bond
#print axioms break_min_bond_zeroed_by_byzantine
#print axioms missingAuditReveal_applySlash
#print axioms break_spec51_silence_strictly_cheaper
#print axioms break_fallback_silence_cheaper_once_escalated
#print axioms bond_only_break_abstain
#print axioms bond_only_break_honest
#print axioms exists_bond_only_break
#print axioms no_break_over_free_honesty
#print axioms break_shared_bond_abstain_200
#print axioms break_shared_bond_honest_150
#print axioms break_shared_bond_abstain_worst_quality_1667
#print axioms break_separate_epochs_escalating_200
#print axioms break_spec51_silent_fabrication_200
#print axioms docs_merged_break_abstain_iff
#print axioms docs_merged_break_honest_iff
#print axioms epochPayout_le_passRateGain
#print axioms passRate_merged_never_profitable
#print axioms runtime_merged_fabrication_unprofitable
#print axioms runtime_rust_merged_fabrication_unprofitable
#print axioms break_merged_vs_lossmaking_honesty_61
#print axioms total_loss_le_holdings
#print axioms break_gain_above_bond_undeterred

#print axioms settlement_slashes_eq
#print axioms settlement_slashes_le_one
#print axioms settlement_slashes_unchanged
#print axioms immediate_slashes_unchanged
#print axioms break_live_tally_without_presence_bit
#print axioms tally54_failures
#print axioms break_spec52_unfunded_failure_lowers_payout
end FlchainFormal.Slashing
